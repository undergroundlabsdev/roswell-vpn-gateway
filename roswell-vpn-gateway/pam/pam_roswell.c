// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>
//
// pam_roswell: sudo and SSH with the gateway's accounts (D321). As sudo's
// "auth" it takes the name and the password; as sshd's "account" (D362),
// after sshd verified a public key, the name and the remote host; as its
// "session" also which key it was, which sshd says only then. It asks the
// gateway's API server through /usr/sbin/vgw-auth, which alone checks a
// login: the gateway's accounts and their keys, the directories, the locks,
// the roles.
//
// sshd's "auth" line of the releases before 1.12, with the argument "code",
// is still understood (D364): it is in force from the unpacking of an
// upgrade to its end, and goes on when the step that replaces it fails.

#define PAM_SM_AUTH
#define PAM_SM_ACCOUNT
#define PAM_SM_SESSION
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <security/pam_modules.h>
#include <security/pam_ext.h>

#define HELPER "/usr/sbin/vgw-auth"
// The fields of a question: step, service, name, password, from, ticket and
// code, as the helper of 1.11 takes them, and the key, which alone sshd's
// later steps have.
#define NPASSWORD 7
#define NKEY 8

// ask runs the helper with the fields on its standard input, each ended
// by a NUL byte, and reads the one line it answers into out.
static int ask(const char *fields[], int nfields, char *out, size_t outlen) {
    int in[2], back[2];
    if (pipe2(in, O_CLOEXEC) != 0)
        return -1;
    if (pipe2(back, O_CLOEXEC) != 0) {
        close(in[0]);
        close(in[1]);
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(in[0]); close(in[1]); close(back[0]); close(back[1]);
        return -1;
    }
    if (pid == 0) {
        char *argv[] = {(char *)HELPER, NULL};
        char *envp[] = {(char *)"PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL};
        if (dup2(in[0], 0) < 0 || dup2(back[1], 1) < 0)
            _exit(127);
        int null = open("/dev/null", O_WRONLY);
        if (null >= 0)
            dup2(null, 2);
        // Nothing of sshd's goes to the helper but the two pipes.
        close_range(3, ~0U, 0);
        execve(HELPER, argv, envp);
        _exit(127);
    }
    close(in[0]);
    close(back[1]);
    // A helper that does not read must not stop sshd: no SIGPIPE.
    struct sigaction ign = {.sa_handler = SIG_IGN}, old;
    sigaction(SIGPIPE, &ign, &old);
    int ok = 1;
    for (int i = 0; i < nfields && ok; i++) {
        const char *f = fields[i] ? fields[i] : "";
        size_t n = strlen(f) + 1;  // with its NUL
        while (n > 0) {
            ssize_t w = write(in[1], f, n);
            if (w < 0 && errno == EINTR)
                continue;
            if (w <= 0) {
                ok = 0;
                break;
            }
            f += w;
            n -= (size_t)w;
        }
    }
    close(in[1]);
    sigaction(SIGPIPE, &old, NULL);
    size_t got = 0;
    while (got + 1 < outlen) {
        ssize_t r = read(back[0], out + got, outlen - 1 - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        got += (size_t)r;
    }
    out[got] = '\0';
    close(back[0]);
    int status;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    char *nl = strchr(out, '\n');
    if (nl)
        *nl = '\0';
    return ok && got > 0 ? 0 : -1;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)flags;
    int want_code = 0;
    for (int i = 0; i < argc; i++)
        if (strcmp(argv[i], "code") == 0)
            want_code = 1;
    const char *user = NULL, *pass = NULL, *service = NULL;
    const void *rhost = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || user == NULL || *user == '\0')
        return PAM_USER_UNKNOWN;
    if (pam_get_authtok(pamh, PAM_AUTHTOK, &pass, NULL) != PAM_SUCCESS || pass == NULL)
        return PAM_AUTH_ERR;
    pam_get_item(pamh, PAM_SERVICE, (const void **)&service);
    pam_get_item(pamh, PAM_RHOST, &rhost);

    char line[512];
    const char *first[NPASSWORD] = {"password", service, user, pass, (const char *)rhost, "", ""};
    if (ask(first, NPASSWORD, line, sizeof line) != 0)
        return PAM_AUTHINFO_UNAVAIL;
    if (strncmp(line, "ok ", 3) == 0)
        return PAM_SUCCESS;
    // Not the gateway's to decide: a name it has no account for, or a
    // machine not converted yet. The modules after this one decide.
    if (strcmp(line, "skip") == 0)
        return PAM_IGNORE;
    if (strcmp(line, "down") == 0) {
        pam_error(pamh, "the gateway's API server did not answer");
        return PAM_AUTHINFO_UNAVAIL;
    }
    if (strncmp(line, "code ", 5) == 0 && want_code) {
        char ticket[sizeof line];
        snprintf(ticket, sizeof ticket, "%s", line + 5);
        char *code = NULL;
        if (pam_prompt(pamh, PAM_PROMPT_ECHO_ON, &code, "Verification code: ") != PAM_SUCCESS || code == NULL)
            return PAM_AUTH_ERR;
        const char *second[NPASSWORD] = {"code", service, user, "", (const char *)rhost, ticket, code};
        int r = ask(second, NPASSWORD, line, sizeof line);
        explicit_bzero(code, strlen(code));
        free(code);
        if (r != 0)
            return PAM_AUTHINFO_UNAVAIL;
        if (strncmp(line, "ok ", 3) == 0)
            return PAM_SUCCESS;
    }
    if (strncmp(line, "no ", 3) == 0 && line[3] != '\0')
        pam_error(pamh, "%s", line + 3);
    return PAM_AUTH_ERR;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}

// sshd_step asks about a login whose key sshd has verified; refused is what
// PAM is told when the gateway says no. Nothing is said to the person at the
// other end, whoever it is: the reason is in the gateway's log. Without an
// answer the login goes on: the key came from the file that only vgwd
// writes for the superusers, and this may be the way to mend the gateway.
static int sshd_step(pam_handle_t *pamh, const char *step, const char *key, int refused) {
    const char *user = NULL, *service = NULL;
    const void *rhost = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || user == NULL || *user == '\0')
        return PAM_USER_UNKNOWN;
    pam_get_item(pamh, PAM_SERVICE, (const void **)&service);
    pam_get_item(pamh, PAM_RHOST, &rhost);

    char line[512];
    const char *fields[NKEY] = {step, service, user, "", (const char *)rhost, "", "", key};
    if (ask(fields, NKEY, line, sizeof line) != 0 || strcmp(line, "down") == 0) {
        pam_syslog(pamh, LOG_WARNING, "the gateway's API server did not answer (%s): %s logs in by the key alone, without a check of the role", step, user);
        return PAM_IGNORE;
    }
    if (strncmp(line, "ok ", 3) == 0)
        return PAM_SUCCESS;
    if (strcmp(line, "skip") == 0)
        return PAM_IGNORE;
    return refused;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)flags; (void)argc; (void)argv;
    return sshd_step(pamh, "account", "", PAM_PERM_DENIED);
}

PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)flags; (void)argc; (void)argv;
    return sshd_step(pamh, "session", pam_getenv(pamh, "SSH_AUTH_INFO_0"), PAM_SESSION_ERR);
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh; (void)flags; (void)argc; (void)argv;
    return PAM_SUCCESS;
}
