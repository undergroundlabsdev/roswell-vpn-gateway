// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>
//
// pam_roswell: SSH and sudo with the gateway's accounts (D321). It takes
// the name, the password and the remote host, asks the gateway's API
// server through /usr/sbin/vgw-auth, and, with the argument "code", asks
// the 6-digit code in the same conversation. The API server alone checks
// a login: the gateway's accounts, the directories, the locks, the roles.

#define PAM_SM_AUTH
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <security/pam_modules.h>
#include <security/pam_ext.h>

#define HELPER "/usr/sbin/vgw-auth"
#define NFIELDS 7

// ask runs the helper with the fields on its standard input, each ended
// by a NUL byte, and reads the one line it answers into out.
static int ask(const char *fields[NFIELDS], char *out, size_t outlen) {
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
    for (int i = 0; i < NFIELDS && ok; i++) {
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
    const char *first[NFIELDS] = {"password", service, user, pass, (const char *)rhost, "", ""};
    if (ask(first, line, sizeof line) != 0)
        return PAM_AUTHINFO_UNAVAIL;
    if (strncmp(line, "ok ", 3) == 0)
        return PAM_SUCCESS;
    // Not the gateway's to decide: a name it has no account for, or a
    // machine not converted yet. The modules after this one decide.
    if (strcmp(line, "skip") == 0)
        return PAM_IGNORE;
    if (strncmp(line, "code ", 5) == 0 && want_code) {
        char ticket[sizeof line];
        snprintf(ticket, sizeof ticket, "%s", line + 5);
        char *code = NULL;
        if (pam_prompt(pamh, PAM_PROMPT_ECHO_ON, &code, "Verification code: ") != PAM_SUCCESS || code == NULL)
            return PAM_AUTH_ERR;
        const char *second[NFIELDS] = {"code", service, user, "", (const char *)rhost, ticket, code};
        int r = ask(second, line, sizeof line);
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
