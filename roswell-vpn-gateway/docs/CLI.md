# Roswell VPN Gateway: command line reference

This document describes every command an administrator can type on a gateway. It was written for release 1.12.0.

- [1. Introduction](#1-introduction)
- [2. All commands at a glance](#2-all-commands-at-a-glance)
- [3. Configuration](#3-configuration)
- [4. Interfaces](#4-interfaces)
- [5. Certificates](#5-certificates)
- [6. Certificates of the web interface](#6-certificates-of-the-web-interface)
- [7. Admin accounts](#7-admin-accounts)
- [8. Cluster](#8-cluster)
- [9. Backups and replacement hardware](#9-backups-and-replacement-hardware)
- [10. Status](#10-status)
- [11. Restarting the IKE daemons](#11-restarting-the-ike-daemons)
- [12. Troubleshooting](#12-troubleshooting)
- [13. Other `vgw` commands](#13-other-vgw-commands)
- [14. `vgw-init`: examine and convert a machine](#14-vgw-init-examine-and-convert-a-machine)
- [15. `vgw-setup`: the setup wizard](#15-vgw-setup-the-setup-wizard)
- [16. Service programs](#16-service-programs)
- [17. Common tasks](#17-common-tasks)

The addresses, names and keys in the examples are made up. Long output is shortened.

---

## 1. Introduction

### 1.1 The programs

| Program | Use it to |
|---|---|
| `vgw` | Run a gateway: configuration, certificates, accounts, cluster, status, troubleshooting. This is the one you use every day. |
| `vgw-setup` | Set up a new gateway with a wizard that asks for everything it needs. |
| `vgw-init` | Examine a machine, convert it into a gateway without the wizard, or confirm a setup. |
| `vgwd` and others | The gateway's services. They start by themselves; see [section 16](#16-service-programs). |

`vgw` changes nothing itself. It sends each request to the service `vgwd`, which does the work and answers. If `vgwd` is not running, `vgw` can only show its help and its version.

### 1.2 Who may run them

All commands need root. On a gateway set up with the wizard, root cannot log in: log in as an administrator and put `sudo` before the command.

```
$ sudo vgw show status
```

You can log in

- at the gateway's console, with the operating system's account (`admin` when the wizard made it), or
- over SSH through the management interface, with a **superuser** account of the gateway and one of its SSH keys: [`vgw admin key add`](#vgw-admin-key-add). SSH takes a public key and never a password, whoever logs in. Accounts with another role cannot log in over SSH.

The programs are in `/usr/sbin`. The package adds that directory to the `PATH` of login shells. If a shell still says "command not found", use the full path, for example `sudo /usr/sbin/vgw show status`.

The examples below leave `sudo` out.

### 1.3 How changes work

The gateway holds two configurations:

- the **running** configuration, which is in force, and
- the **candidate**, where changes are prepared. Until you change something, it is the same as the running one.

The steps are always the same:

1. **Change the candidate**: `vgw edit`, `vgw load`, `vgw web certificate set`, or the web interface. Nothing happens to the gateway yet. There is one candidate: what you prepare on the command line also shows in the web interface, and the other way round.
2. **Check it**: `vgw validate`.
3. **Put it in force**: `vgw commit`, or drop it with `vgw discard`.
4. **Confirm, if asked**: a commit that changes who or what can reach the management interface is undone after 5 minutes unless you run `vgw confirm` from a new session. This protects you from locking yourself out.

The configuration that a commit replaces is kept as a **revision**. The last 50 are kept, and any of them can be loaded again.

Some commands do not use the candidate and **take effect at once**: accounts, certificates, cluster, VLAN sub-interfaces, restarts and bundles. Each section below says which kind a command is.

### 1.4 In a cluster

Two gateways in a cluster share one configuration, one set of certificates and one set of admin accounts. A commit, a certificate change or an account change made on one member is sent to the other. Work on one member at a time.

Status commands show the gateway you are logged in to. [`vgw show status other`](#vgw-show-status-vgw-show-status-other) and the option `--other` of the [troubleshooting commands](#12-troubleshooting) ask the other member.

### 1.5 Help and completion

- `vgw help` (also `vgw -h` and `vgw --help`) prints all commands. `vgw` with a command it does not understand prints the same text.
- In bash, the Tab key completes commands and options, also after `sudo`. This needs the Debian package `bash-completion`. For root (for example after `sudo -i`), Tab also completes the names the gateway has: VPN Connections, Virtual Routers, interfaces, BGP neighbors, revisions, certificates and accounts.

### 1.6 Exit status

For use in scripts:

| Status | Meaning |
|---|---|
| 0 | Done. |
| 1 | Not done, or done with problems: the gateway refused, a check found problems, a question was not answered with yes, or `vgwd` does not answer. The reason is on standard error. |
| 2 | The command was not understood: a wrong word, a missing argument or an unknown option. |

Two cases to know:

- `vgw load`, `vgw edit` and `vgw web certificate set` end with 1 when the new candidate has problems, **although the candidate was saved**.
- `vgw ping` and `vgw traceroute` end with 0 even when nothing answered. Read their output.

### 1.7 Passwords in scripts

Commands that need a password or passphrase ask for it twice and do not show it. When standard input is not a terminal, they read it from there once, without asking:

```
vgw admin password alice < /root/new-password
```

Never put a password on the command line itself: other users of the machine could see it, and the shell keeps it in its history.

### 1.8 Messages any `vgw` command can give

| Message | Meaning |
|---|---|
| `cannot reach vgwd (is it running, and are you root?)` | You forgot `sudo`, or the service is down: `systemctl status roswell-vgwd.service`. |
| `cannot reach the API server (is vgwd running, and are you root?)` | The same, for `vgw admin`. |
| `no answer from vgwd` | `vgwd` did not answer in time, or stopped while it worked. Look at `vgw show system-log`. |
| `problem: ...` | Something in the configuration is wrong. The text names the object and what to change. |

### 1.9 Names used in this document

| Word | Meaning |
|---|---|
| **Management** | The network through which the gateway is administered. Its interface has the label `Mgmt`; further ones are `Mgmt-02`, `Mgmt-03` and so on. |
| **Outside interface** | Faces the internet or the peers; VPN tunnels end here. Label `OUT-0001` to `OUT-0998`. |
| **Inside interface** | Faces your own networks. Label `IN-0001` to `IN-9999`. |
| **Tunnel Interface** | Where the traffic of a VPN Connection enters and leaves the tunnel: `TUN-0001` and so on. |
| **Virtual Router** | A routing table of its own for Inside and Tunnel Interfaces: `VR-01` and so on. |
| **VPN Connection** | One tunnel to one peer, with its addresses, authentication and encryption settings. |
| **IKE daemon** | The process that negotiates tunnels. Each Outside interface with a VPN Connection has its own. |

---

## 2. All commands at a glance

"Takes effect": **reads** means that nothing changes; **candidate** means at the next `vgw commit`; **at once** means immediately.

| Command | What it does | Takes effect |
|---|---|---|
| [`vgw show candidate`](#vgw-show-candidate-vgw-show-running) | The configuration being prepared | reads |
| [`vgw show running`](#vgw-show-candidate-vgw-show-running) | The configuration in force | reads |
| [`vgw show revisions`](#vgw-show-revisions) | The configurations that ran before | reads |
| [`vgw show revision`](#vgw-show-revision) | One of them | reads |
| [`vgw load`](#vgw-load) | Replace the candidate with a file | candidate |
| [`vgw load revision`](#vgw-load-revision) | Replace the candidate with an earlier configuration | candidate |
| [`vgw edit`](#vgw-edit) | Edit the candidate in an editor | candidate |
| [`vgw validate`](#vgw-validate) | Check the candidate | reads |
| [`vgw commit`](#vgw-commit) | Put the candidate in force | at once |
| [`vgw discard`](#vgw-discard) | Drop the candidate | at once |
| [`vgw confirm`](#vgw-confirm) | Keep a commit that waits for a confirmation | at once |
| [`vgw show ports`](#vgw-show-ports) | The Ethernet interfaces and their labels | reads |
| [`vgw label set`](#vgw-label-set) | Give an interface its label | candidate |
| [`vgw label clear`](#vgw-label-clear) | Take a label off | at once |
| [`vgw vlan add`](#vgw-vlan-add) | Make a VLAN sub-interface | at once |
| [`vgw vlan delete`](#vgw-vlan-delete) | Remove a VLAN sub-interface | at once |
| [`vgw pki list`](#vgw-pki-list) | All CAs and certificates | reads |
| [`vgw pki ca create`](#vgw-pki-ca-create) | Make a CA of this gateway | at once |
| [`vgw pki cert issue`](#vgw-pki-cert-issue) | Make a certificate for this gateway | at once |
| [`vgw pki cert import`](#vgw-pki-cert-import) | Import this gateway's certificate from another CA | at once |
| [`vgw pki cert show`](#vgw-pki-cert-show) | Print a certificate | reads |
| [`vgw pki peer import`](#vgw-pki-peer-import) | Import a peer's own certificate | at once |
| [`vgw pki trust import`](#vgw-pki-trust-import) | Trust a CA | at once |
| [`vgw pki sign`](#vgw-pki-sign) | Sign a peer's certificate request | at once |
| [`vgw pki signed`](#vgw-pki-signed) | Print a signed certificate again | reads |
| [`vgw pki revoke`](#vgw-pki-revoke) | Revoke a certificate | at once |
| [`vgw pki crl import`](#vgw-pki-crl-import) | Import another CA's revocation list | at once |
| [`vgw pki crl renew`](#vgw-pki-crl-renew) | Sign a CA's revocation list again | at once |
| [`vgw pki cert delete`](#vgw-pki-cert-delete-vgw-pki-peer-delete-vgw-pki-ca-delete-vgw-pki-trust-delete) | Remove a certificate of this gateway | at once |
| [`vgw pki peer delete`](#vgw-pki-cert-delete-vgw-pki-peer-delete-vgw-pki-ca-delete-vgw-pki-trust-delete) | Remove a peer's certificate | at once |
| [`vgw pki ca delete`](#vgw-pki-cert-delete-vgw-pki-peer-delete-vgw-pki-ca-delete-vgw-pki-trust-delete) | Remove a CA of this gateway | at once |
| [`vgw pki trust delete`](#vgw-pki-cert-delete-vgw-pki-peer-delete-vgw-pki-ca-delete-vgw-pki-trust-delete) | Stop trusting a CA | at once |
| [`vgw web certificate`](#vgw-web-certificate) | The certificates the web interface uses | reads |
| [`vgw web certificate set`](#vgw-web-certificate-set) | Choose them | candidate |
| [`vgw admin list`](#vgw-admin-list) | The admin accounts | reads |
| [`vgw admin create`](#vgw-admin-create) | Add an account | at once |
| [`vgw admin password`](#vgw-admin-password) | Set a new password | at once |
| [`vgw admin reset-mfa`](#vgw-admin-reset-mfa) | Forget the second factor | at once |
| [`vgw admin delete`](#vgw-admin-delete) | Remove an account | at once |
| [`vgw admin allow`](#vgw-admin-allow) | Allow a second name at a RADIUS or TACACS+ server | at once |
| [`vgw admin key list`](#vgw-admin-key-list) | The SSH keys of the superusers | reads |
| [`vgw admin key add`](#vgw-admin-key-add) | Let a superuser log in over SSH with a key | at once |
| [`vgw admin key delete`](#vgw-admin-key-delete) | Take a key away | at once |
| [`vgw admin key check`](#vgw-admin-key-check) | Which superusers have no key | reads |
| [`vgw cluster`](#vgw-cluster) | This gateway's part in a cluster | reads |
| [`vgw cluster establish`](#vgw-cluster-establish) | Wait for a second gateway to join | at once |
| [`vgw cluster join`](#vgw-cluster-join) | Join the first gateway | at once |
| [`vgw cluster leave`](#vgw-cluster-leave) | Leave the cluster | at once |
| [`vgw cluster resolve`](#vgw-cluster-resolve) | Choose which member's data stays | at once |
| [`vgw rehome`](#vgw-rehome) | Find the other member after its address changed | at once |
| [`vgw show failover`](#vgw-show-failover) | The cluster addresses | reads |
| [`vgw failover release`](#vgw-failover-release) | Hand the cluster addresses over | at once |
| [`vgw backup status`](#vgw-backup-status) | The last scheduled backup, and the key | reads |
| [`vgw backup test`](#vgw-backup-test) | Test the backup server | reads |
| [`vgw backup run`](#vgw-backup-run) | Make a backup now | at once |
| [`vgw bundle export`](#vgw-bundle-export) | Write the whole gateway to an encrypted file | at once |
| [`vgw bundle show`](#vgw-bundle-show) | What a bundle holds | reads |
| [`vgw bundle import`](#vgw-bundle-import) | Become the gateway of a bundle | at once |
| [`vgw show status`](#vgw-show-status-vgw-show-status-other) | The VPN tunnels | reads |
| [`vgw show status other`](#vgw-show-status-vgw-show-status-other) | The same on the other cluster member | reads |
| [`vgw show bgp`](#vgw-show-bgp) | BGP neighbors, and the routes exchanged with one | reads |
| [`vgw show ospf`](#vgw-show-ospf) | OSPF neighbors | reads |
| [`vgw show bfd`](#vgw-show-bfd) | BFD sessions | reads |
| [`vgw show routes`](#vgw-show-routes) | The routing tables | reads |
| [`vgw show filter`](#vgw-show-filter) | The packet filter | reads |
| [`vgw show watchdog`](#vgw-show-watchdog) | What the watchdog restarted | reads |
| [`vgw show updates`](#vgw-show-updates) | Updates of the operating system | reads |
| [`vgw restart ike`](#vgw-restart-ike) | Restart IKE daemons | at once |
| [`vgw ping`](#vgw-ping) | Ping | reads |
| [`vgw traceroute`](#vgw-traceroute) | Trace the path to an address | reads |
| [`vgw route-lookup`](#vgw-route-lookup) | Which way a packet would go | reads |
| [`vgw show arp`](#vgw-show-arp) | Neighboring devices | reads |
| [`vgw show counters`](#vgw-show-counters) | Packet counters per interface | reads |
| [`vgw show ike-log`](#vgw-show-ike-log) | The IKE log | reads |
| [`vgw show audit-log`](#vgw-show-audit-log) | Logins and what admins did | reads |
| [`vgw show system-log`](#vgw-show-system-log) | The log of the gateway's services | reads |
| [`vgw capture`](#vgw-capture) | Capture packets | reads |
| [`vgw version`](#vgw-version), [`vgw help`](#vgw-help) | Release, help | reads |
| [`vgw-init check`](#vgw-init-check) | Can this machine become a gateway? | reads |
| [`vgw-init apply`](#vgw-init-apply) | Convert it | at once |
| [`vgw-init confirm`](#vgw-init-confirm) | Keep the setup | at once |
| [`vgw-init unit`](#vgw-init-unit) | Write the service files again (used by upgrades) | at once |
| [`vgw-init version`](#vgw-init-version) | Release | reads |
| [`vgw-setup`](#15-vgw-setup-the-setup-wizard) | The setup wizard | when you choose Apply |

---

## 3. Configuration

### `vgw show candidate`, `vgw show running`

Print the configuration being prepared, or the one in force, as text (YAML). The output can be saved, changed and given to `vgw load`.

```
vgw show candidate [--secrets]
vgw show running [--secrets]
```

| Option | Meaning |
|---|---|
| `--secrets` | Show pre-shared keys, passwords and other secrets in clear text. Without it, each is shown as `********`. |

**Changes:** nothing.

```
# vgw show running
schema_version: 2
interfaces:
  - label: OUT-0001
  - label: IN-0001
    virtual_router: VR-01
...
vpn_connections:
  - name: branch
    peer_address: 203.0.113.7
    auth:
      local:
        method: psk
      peer:
        method: psk
      psk: '********'
...
gateways:
  - uuid: 3f0c1a52-0000-4000-8000-000000000001
    name: gw1
    interfaces:
      - label: OUT-0001
        addresses:
          - 198.51.100.1/24
...
    vpn_connections:
      - name: branch
        outside_interface: OUT-0001
        local_address: 198.51.100.1
...
(the candidate differs from the running configuration; "vgw commit" applies it)
```

The text has two parts. What is common to a whole cluster comes first. Under `gateways:` each gateway has a section with what only it has: the addresses of its interfaces, its routes, BGP and OSPF, and its own end of each VPN Connection (Outside interface, Local Address, Local ID, certificate). A gateway by itself has one section.

The last line appears only while uncommitted changes wait. It goes to standard error, so it does not end up in a file made with `>`.

Output with `--secrets` is as sensitive as the keys themselves. Do not send it by e-mail, and delete files made from it.

**Errors:** `this configuration cannot be read by this release, so its secrets cannot be hidden`: the stored text was made by another release. `--secrets` shows it as it is stored.

**See also:** [`vgw edit`](#vgw-edit), [`vgw load`](#vgw-load)

### `vgw show revisions`

Lists the running configuration and the ones that ran before it, newest first. Up to 50 earlier ones are kept.

```
vgw show revisions
```

**Changes:** nothing.

```
# vgw show revisions
Revision  Since             By           ID
12        2026-01-15 10:20  alice (vgw)  (running)
11        2026-01-14 16:02  bob          20260115T102031.420466514Z
10        2026-01-10 09:11  carol        20260114T160207.565623874Z
```

- **Since**: when it became the running configuration, in the gateway's time zone.
- **By**: who made it so. `(vgw)` means on the command line. In a cluster, a configuration that came from the other member says so, and one that came back because a commit was not confirmed says `undone: ...`.
- **ID**: the name to use with `vgw show revision` and `vgw load revision`. It is the moment the configuration was *replaced*, in UTC, so it does not match "Since".

A dash means that the value was not recorded.

**See also:** [`vgw load revision`](#vgw-load-revision)

### `vgw show revision`

Prints one earlier configuration.

```
vgw show revision <id> [--secrets]
```

| Argument | Meaning |
|---|---|
| `<id>` | The ID from `vgw show revisions`. |
| `--secrets` | Show secrets in clear text, as they were then. |

**Changes:** nothing.

```
vgw show revision 20260115T102031.420466514Z > before.yaml
```

**Errors:** `no revision "..."`: the ID is wrong, or the revision was dropped because more than 50 newer ones exist.

### `vgw load`

Replaces the whole candidate with the configuration in a file.

```
vgw load <file>
vgw load -
```

| Argument | Meaning |
|---|---|
| `<file>` | A configuration as `vgw show` prints it. `-` reads it from standard input. |

**Changes:** the candidate only. The gateway keeps running as before until `vgw commit`. A candidate that was already waiting is overwritten.

**The file must be complete.** What is not in it is gone from the candidate. Start from `vgw show candidate` rather than from an empty file.

**Secrets:** where the file has `********`, the gateway puts in the secret it already has for the object of the same name. So you can save, change and load a configuration without ever seeing its secrets. For a new or renamed object you must write the secret itself.

The pre-shared key of a VPN Connection is put in only for the peer it was entered for: the same peer addresses (or some of them) and the same peer ID and Local ID. If you change one of these, write the key too, also when you take this gateway's end out and put it back with another Local ID. The value of an address object counts as an address.

**Somebody else's changes:** `vgw load` replaces whatever candidate there is, also one that another admin changed after you saved your file. `vgw edit` does not.

```
# vgw show candidate > new.yaml
# nano new.yaml
# vgw load new.yaml
Loaded as the candidate and valid. "vgw commit" applies it.
```

With problems, the candidate is saved all the same, and the exit status is 1:

```
# vgw load new.yaml
Loaded as the candidate, but it has problems and cannot be committed yet:
problem: VPN Connection branch: certificate "gw1" is not in the PKI
```

**Errors**

| Message | Meaning |
|---|---|
| `the configuration cannot be read: ...` | Not valid YAML, or a setting is misspelled. Nothing was loaded. |
| `... the configuration has no anchors (&) and aliases (*)` | These YAML shortcuts are not accepted. Write the value where it is used. Nothing was loaded. |
| `... enter its pre-shared key again: the one that is kept is for another peer address, or another identity` | The peer address or an ID of this VPN Connection changed. Write its key in the file. Nothing was loaded. |
| `the configuration is larger than 4 MB as text` | Nothing was loaded. |
| `problem: ... the two pre-shared keys are the same; give one key` | `psk` and `peer_psk` have the same value. Leave `peer_psk` out: one key then serves both directions. |
| `problem: SNMP user ...: the authentication and the privacy passphrase must differ` | Give the user two different passphrases. |
| `******** stands for a value kept on the gateway, and none is kept for: ...` | No secret is known for the object named. Write the secret in the file. Nothing was loaded. |
| `this file is in the format of before ...` | The file has no section per gateway, and loading it would drop the other cluster member's values. Start from `vgw show candidate`. |

**See also:** [`vgw validate`](#vgw-validate), [`vgw commit`](#vgw-commit)

### `vgw load revision`

Makes an earlier configuration the candidate: the way back to how things were.

```
vgw load revision <id>
```

**Changes:** the candidate only; a waiting candidate is replaced. `vgw commit` puts it in force.

```
# vgw load revision 20260115T102031.420466514Z
Revision 20260115T102031.420466514Z is the candidate now. Look at it with "vgw show candidate", then "vgw commit" or "vgw discard".
```

Certificates and admin accounts are not part of the configuration, so they do not go back with it.

**Errors:** `no revision "..."`, or `revision ... cannot be read as a configuration of this release`.

**See also:** [`vgw show revisions`](#vgw-show-revisions)

### `vgw edit`

Opens the candidate in a text editor. When you save and leave the editor, the result becomes the candidate, as with `vgw load`.

```
vgw edit
```

The editor is the one named in the environment variable `EDITOR`, and `nano` if it is not set. `EDITOR` must be the name of a program without options. `sudo` does not pass the variable on; use:

```
sudo env EDITOR=vim vgw edit
```

**Changes:** the candidate only. Without a change, `vgw edit` says `No change.` and does nothing. Secrets are shown as `********`; leave them so to keep them.

If somebody changes the candidate while your editor is open, in the web interface for example, your text is not loaded: it would undo that change. `vgw` says so, with the name of who it was, and keeps your text in a file. Run `vgw edit` again and make your change there.

**Errors:** as for [`vgw load`](#vgw-load). If the text cannot be read, for example because of a wrong indentation, `vgw` says what is wrong and asks whether to edit it again. If you do not, your text is **kept** in a file that only root can read, and its name is printed:

```
Nothing was loaded. Your text is kept in /tmp/vgw-candidate-1234567890.yaml: correct it there and run "vgw load /tmp/vgw-candidate-1234567890.yaml". Delete the file afterwards; it holds any secret you typed.
```

### `vgw validate`

Checks the candidate without applying it.

```
vgw validate
```

**Changes:** nothing. Every problem is listed, not only the first. The exit status is 1 when there is one.

```
# vgw validate
problem: management: admin network 192.0.2.5/24 has host bits set; did you mean 192.0.2.0/24?
problem: label IN-0002 ...
```

| Problem | What to do |
|---|---|
| `label ...` | The configuration uses a label that no interface of this gateway has: [`vgw label set`](#vgw-label-set). |
| `... is not in the PKI` | Import or make the certificate or CA first: [section 5](#5-certificates). |
| `the local ID ... is not in certificate ...` | The VPN Connection's Local ID must be one of the names in its certificate. The message lists them. |
| `this configuration holds values for ... and none for this gateway` | The configuration belongs to other hardware. Resolve it in the web interface under System, Configuration Mismatch. |
| `... a member's management addresses cannot be changed while it is one` | Leave the cluster on both gateways, change the addresses, form the cluster again. |

### `vgw commit`

Puts the candidate in force. It checks the candidate first; with a problem, nothing is changed.

```
vgw commit
```

**Changes:** at once. The replaced configuration is kept as a revision.

**Interrupts:**

- Tunnels whose VPN Connection did not change stay up.
- A tunnel is closed when its VPN Connection was removed or disabled, or got another peer, local address or Outside interface. The peer is told.
- An IKE daemon is restarted when its own settings change, for example the interfaces it uses. All tunnels of that Outside interface are then negotiated again. The report says `IKE daemon for OUT-0001 restarted`.
- Choosing another web certificate restarts the web server for a moment.

The command waits until everything is done, up to 4 minutes.

```
# vgw commit
  interface OUT-0001 is enp2s0 in VR-OUT-0001
  interface IN-0001 is enp3s0 in VR-01
  Tunnel Interface TUN-0001 is in VR-01, for VPN Connection branch on OUT-0001
  routing configuration applied
  packet filter applied
  OUT-0001: 1 VPN Connection(s) loaded: branch
Committed.
```

In a cluster, the last line of the report says what the other member did: `The other member of the cluster: applied on gw2.`

**When a confirmation is needed.** If the commit changes the admin networks (who may reach the web interface and SSH) or the management addresses, default gateways or static routes, it is **on trial**:

```
  The admin networks or the management addresses and routes changed. CONFIRM before 10:25:31 that you can still reach the gateway, over a new connection, or the change is undone.
Committed.
```

Keep your session open, log in again in a second one, and run [`vgw confirm`](#vgw-confirm) there within 5 minutes. Otherwise the gateway goes back to the configuration before, and keeps yours as the candidate so that you can correct it. A restart of the gateway during that time also undoes the commit. Removing all admin networks, which lets any address in, needs no confirmation.

**Errors**

| Message | Meaning |
|---|---|
| `the candidate has problems; nothing was changed` | The problems are listed above it. |
| `the last commit still waits to be confirmed` | Run `vgw confirm`, or wait until the last commit is undone. |
| `the other member of the cluster committed after this candidate was begun` | Your candidate is based on an old configuration. Run `vgw discard` and make your change again. |
| `problem: ... (gw2, of release 1.11.3, would refuse it, and the two members would differ)` | Two secrets that must differ are the same, and the other member's release does not accept that. Change one of them, or upgrade the other member first. `of release that is not known now`: the other member has not answered since this gateway's service started. |
| `commit failed: ...; the running configuration was applied again` | Something could not be applied. The gateway went back to the configuration before. |
| `THE OTHER MEMBER OF THE CLUSTER DID NOT TAKE THIS CONFIGURATION` | It is in force here but not there. The reason follows. Often a label has no interface on the other member. |

**See also:** [`vgw confirm`](#vgw-confirm), [Commit a configuration safely](#172-commit-a-configuration-safely)

### `vgw discard`

Drops the candidate. The running configuration is not touched.

```
vgw discard
```

**Changes:** the candidate is gone at once, without a question and for good, including what others prepared in the web interface.

```
# vgw discard
Candidate dropped.
```

### `vgw confirm`

Keeps a commit that is on trial.

```
vgw confirm
```

Run it **from a new session**, opened after the commit, or on the gateway's console. A session that was already open proves nothing: the packet filter lets open connections continue even if new ones are refused. The gateway refuses a confirmation from an old session, with `sudo` too. It also refuses one from inside `tmux` or `screen`, where it cannot tell how old the connection is: run the command directly in the new session.

**Changes:** ends the 5-minute wait. In a cluster, the other member gets the configuration now.

```
# vgw confirm
Confirmed. The change stays.
```

When no commit waits, it says `Nothing waits to be confirmed.`

**Errors:** `this connection was open before the commit ...`: log in again in a new session and repeat the command.

With `sudo`, this is `sudo vgw confirm`.

This command is for commits. The first setup of a gateway is confirmed with [`vgw-init confirm`](#vgw-init-confirm).

---

## 4. Interfaces

The configuration never names a network card. It names **labels**, such as `OUT-0001`. Each gateway knows by itself which card carries which label. That is why the same configuration works on two gateways, and on replacement hardware.

### `vgw show ports`

Lists the Ethernet interfaces and VLAN sub-interfaces.

```
vgw show ports
```

**Changes:** nothing in the configuration. A network card that was added while the gateway runs is put with the unused interfaces when it is first seen.

```
# vgw show ports
INTERFACE  MAC                LINK     LABEL      INSTANCE     ADDRESSES
enp1s0     00:00:5e:00:53:01  up       Mgmt       default      192.0.2.11/24
enp2s0     00:00:5e:00:53:02  up       OUT-0001   VR-OUT-0001  198.51.100.1/24
enp3s0     00:00:5e:00:53:03  up       IN-0001    VR-01        192.0.2.129/26
enp4s0     00:00:5e:00:53:04  down     -          VR-HOLD
```

- **INTERFACE**: the operating system's name, which `vgw label set` and `vgw vlan add` take.
- **INSTANCE**: where the interface is. `default` is management, `VR-OUT-...` an Outside interface's own routing instance, `VR-01` and so on a Virtual Router, and `VR-HOLD` the place of unused interfaces, which carry no traffic.

A line `label without an interface: OUT-0002 (was enp5s0, 00:00:5e:00:53:05)` means that the card with that label is gone. Give the label to another card.

### `vgw label set`

Gives a label to an interface.

```
vgw label set <label> <device>
```

| Argument | Meaning |
|---|---|
| `<label>` | `OUT-0001` to `OUT-0998` for an Outside interface, `IN-0001` to `IN-9999` for an Inside one. Always four digits, capital letters. `Mgmt-02` to `Mgmt-99` is a further management interface. |
| `<device>` | The interface's name from `vgw show ports`. |

**Changes:** the label is remembered at once; the interface is put to use by the next `vgw commit` of a configuration that uses the label. Exception: a label `Mgmt-02` to `Mgmt-99` takes effect at once. In a cluster, the other member gives the same label to its own interface of the same name, if that one has no label yet.

```
# vgw label set OUT-0001 enp2s0
enp2s0 is now OUT-0001. It takes effect at the next commit.
# vgw label set Mgmt-02 enp4s0
enp4s0 is now Mgmt-02, in the management network from now on.
```

While a commit waits to be confirmed, a label `Mgmt-02` to `Mgmt-99` waits too, and the answer says so.

**Errors**

| Message | Meaning |
|---|---|
| `"..." is not a label that can be assigned` | Wrong form. Write `OUT-0001`, not `OUT-1` or `out-0001`. |
| `no Ethernet interface named ...` | See `vgw show ports`. |
| `... already carries the label ...` | One interface has one label. Clear the other first. |
| `... is the label of ...; clear it there first` | The label is on another interface that is still there. |
| `that is the management interface; it cannot carry another label` | Choose another interface. |

### `vgw label clear`

Takes a label off its interface.

```
vgw label clear <label>
```

**Changes:** at once. It is only possible when the running configuration does not use the label, so no traffic is affected. An additional management interface (`Mgmt-02` and up) is taken out of the management network at once; the first management interface cannot be cleared.

```
# vgw label clear IN-0003
IN-0003 cleared.
```

**Errors:** `the running configuration uses IN-0003; remove it there and commit first`. For an additional management interface: `the running configuration has addresses for Mgmt-02; ...`.

### `vgw vlan add`

Makes a VLAN sub-interface on an Ethernet interface. It is then an interface of its own and takes a label like any other.

```
vgw vlan add <device> <number>
```

| Argument | Meaning |
|---|---|
| `<device>` | An Ethernet interface, not a management interface and not another VLAN. |
| `<number>` | The VLAN number, 1 to 4094. |

**Changes:** at once, but the new interface carries no traffic until it has a label and a commit uses it. Other interfaces are not disturbed.

```
# vgw vlan add enp3s0 110
enp3s0.110 is VLAN 110 on enp3s0. Give it a label with "vgw label set".
# vgw label set IN-0002 enp3s0.110
enp3s0.110 is now IN-0002. It takes effect at the next commit.
```

**Errors:** `the VLAN number must be 1 to 4094`, `no Ethernet interface named ...`, `... is a management interface; a VLAN is made on a data interface`, `VLAN 110 on enp3s0 is there already, as enp3s0.110`.

### `vgw vlan delete`

Removes a VLAN sub-interface.

```
vgw vlan delete <device>
```

`<device>` is the VLAN's own name, for example `enp3s0.110`.

**Changes:** at once. It must have no label, so it is not in use.

```
# vgw vlan delete enp3s0.110
enp3s0.110 removed.
```

**Errors:** `... carries the label IN-0002; remove the label first` ([`vgw label clear`](#vgw-label-clear)); `... is not a VLAN made on this gateway`.

---

## 5. Certificates

These commands manage the certificates for VPN Connections. The gateway keeps four kinds:

| Kind | What it is | In `vgw pki list` |
|---|---|---|
| **CA** | A certificate authority of this gateway. It can issue and revoke certificates. | `CA` |
| **Certificate** | One of this gateway's own, with its private key | `certificate` |
| **Peer certificate** | A peer's certificate, without a key, to accept exactly that one | `peer cert` |
| **Trusted CA** | A CA whose certificates are accepted from peers. Each CA of this gateway is also one. | `trusted CA` |

Common to all of them:

- **Names** are yours to choose. They start with a letter, hold letters, digits, `-` and `_`, and have at most 32 characters; another one is refused with `the name "..." will not do`. A name is used once across all four kinds.
- **They take effect at once** and need no commit. A new certificate is used only when a VPN Connection names it and that is committed.
- **They do not interrupt tunnels.** After a change of a revocation list, the IKE daemons load the new data without a restart.
- **In a cluster**, the change is sent to the other member, private keys included.
- Files are read by `vgw` and may be anywhere. PEM files work; a private key must not have a passphrase.
- If a file cannot be read, `vgw` says why (`open ...: no such file or directory`) and ends with status 1.
- An option that a command does not have is refused (`"vgw pki ca create" has no option --san; it has --cn, --key`), with status 2. Nothing is made.

### `vgw pki list`

Lists everything in the certificate store.

```
vgw pki list
```

**Changes:** nothing.

```
# vgw pki list
CA           site-ca              CN=site-ca                         until 2036-01-10  ECDSA P-384, 3 issued, CRL until 2026-04-12
  issued 2      gw1                  CN=gw1                             until 2028-01-12  this gateway's
  issued 3      branch-fw            CN=branch.example.net              until 2028-01-12  signed for a peer
  issued 4      old-fw               CN=old.example.net                 until 2028-01-12  signed for a peer  REVOKED
trusted CA   peer-ca              O=Example, CN=Example VPN CA       until 2034-06-30  RSA 3072, CRL until 2026-02-01
trusted CA   site-ca              CN=site-ca                         until 2036-01-10  ECDSA P-384, CRL until 2026-04-12
certificate  gw1                  CN=gw1                             until 2028-01-12  ECDSA P-256, 198.51.100.1, gw1.example.net
peer cert    partner              CN=partner.example.net             until 2027-03-31  ECDSA P-256, partner.example.net
```

- The number after `issued` is the **serial**, which `vgw pki signed` and `vgw pki revoke` take.
- `CRL until` is the date the revocation list must be renewed by.
- The names and addresses at the end of a certificate's line are the ones a VPN Connection can use as its Local ID.
- A line `Web interface of ...` follows when a gateway was given certificates of its own choice for the web interface.
- `unreadable: ...` names a file in the store that is damaged.

### `vgw pki ca create`

Makes a CA on this gateway. Certificates it issues are accepted from peers.

```
vgw pki ca create <name> [--cn <common name>] [--key <type>]
```

| Argument | Default | Meaning |
|---|---|---|
| `<name>` | | The CA's name on the gateway. |
| `--cn` | the name | The name written into the CA's certificate. |
| `--key` | `ecdsa-p384` | `ecdsa-p384`, `ecdsa-p256`, `mldsa65` or `mldsa87`. The last two are post-quantum keys (ML-DSA). Use them only if every peer supports them. |

The CA is valid for 10 years. Its revocation list is made with it and renewed automatically.

```
# vgw pki ca create site-ca --cn "Example VPN CA"
CA site-ca created. Certificates it issues are trusted.
```

The peers need the CA's certificate: `vgw pki cert show site-ca`.

**Errors:** `a certificate or CA named "site-ca" already exists`; `there is no key type "..."`.

### `vgw pki cert issue`

Makes a key and a certificate for this gateway, signed by one of its CAs.

```
vgw pki cert issue <name> --ca <ca> [--cn <cn>] [--san <a,b,...>] [--key <type>]
```

| Argument | Default | Meaning |
|---|---|---|
| `<name>` | | The certificate's name on the gateway. |
| `--ca` | required | A CA of this gateway. |
| `--cn` | the name | The common name in the certificate. |
| `--san` | none | Names and addresses the certificate stands for, separated by commas, without spaces: IP addresses, host names or e-mail addresses. **Give the VPN Connection's Local ID here**, which is the Local Address unless you set another. |
| `--key` | the CA's kind | `ecdsa-p256`, `ecdsa-p384`, `mldsa65` or `mldsa87`. Without it: `ecdsa-p256` from a CA with an ECDSA key; from an ML-DSA CA, the CA's own level. A CA signs only keys of its own kind. |

The certificate is valid for 2 years. It is not renewed automatically: make a new one under another name, choose it in the VPN Connection, commit, then delete the old one.

```
# vgw pki cert issue gw1 --ca site-ca --san 198.51.100.1,gw1.example.net
Certificate gw1 issued.
```

A VPN Connection whose own certificate is ML-DSA accepts only a peer that signs with ML-DSA too.

In the web interface, only a superuser can issue or sign a certificate for a name or address of the gateways' web interface. This command may, as it is run by root.

**Errors:** `CA ...: no ca.pem` or similar: there is no CA of that name on this gateway (a trusted CA cannot issue). `this CA has a post-quantum key (...): it signs only ML-DSA keys`: leave `--key` out.

### `vgw pki cert import`

Imports a certificate for this gateway that another CA issued, with its private key.

```
vgw pki cert import <name> <cert.pem> <key.pem>
```

The certificate file may also hold the CA certificates above it, after the gateway's own. These are stored as trusted CAs named `<name>-chain1`, `<name>-chain2` and so on.

```
# vgw pki cert import gw1 gw1.pem gw1-key.pem
Certificate gw1 imported with its key.
```

Afterwards delete the key file; the gateway has its own copy.

**Errors**

| Message | Meaning |
|---|---|
| `the key does not belong to the certificate` | The two files do not match. |
| `encrypted private keys are not supported; remove the passphrase first` | Write the key without a passphrase. |
| `..., in the chain, is not a CA certificate` | The file holds a certificate that does not belong there. |
| `..., in the chain, would be stored as ...: ... already exists` | Another object has that name. Choose another `<name>`. |

### `vgw pki cert show`

Prints a certificate as PEM text, to give to a peer. It never prints a private key.

```
vgw pki cert show <name>
```

`<name>` may also be a peer certificate, a CA of this gateway or a trusted CA.

**Changes:** nothing.

```
# vgw pki cert show site-ca > site-ca.pem
```

**Errors:** `no certificate or CA named ...`.

### `vgw pki peer import`

Imports the certificate of one peer, to accept that certificate and no other ("pinning"). Use it when the peer has a self-signed certificate, or when you do not want to trust its whole CA.

```
vgw pki peer import <name> <cert.pem>
```

Only the first certificate in the file is used.

```
# vgw pki peer import partner partner.pem
Peer certificate partner imported.
```

When the peer renews its certificate, import the new one and choose it in the VPN Connection; until then the tunnel cannot be set up.

### `vgw pki trust import`

Trusts a CA: peers with a certificate from it can be accepted.

```
vgw pki trust import <name> <ca.pem>
```

If the file holds several CA certificates, the first is stored as `<name>` and the others as `<name>-2`, `<name>-3` and so on.

```
# vgw pki trust import peer-ca example-ca.pem
CA peer-ca is now trusted.
```

A trusted CA is used only where the configuration names it, so importing one does not open the gateway to anybody by itself.

**Errors:** `... is not a CA certificate; import it as a peer certificate instead`: use [`vgw pki peer import`](#vgw-pki-peer-import).

### `vgw pki sign`

Signs a certificate request (CSR) of a peer with a CA of this gateway, and prints the certificate. The peer keeps its private key.

```
vgw pki sign <name> <request.pem> --ca <ca> [--san <a,b,...>]
```

| Argument | Default | Meaning |
|---|---|---|
| `<name>` | | Your name for this certificate in the CA's list. |
| `<request.pem>` | | The peer's request. |
| `--ca` | required | A CA of this gateway. |
| `--san` | from the request | Names and addresses to write into the certificate. They **replace** those of the request. |

The certificate is valid for 2 years. The CA keeps a copy.

```
# vgw pki sign branch-fw branch.csr --ca site-ca --san 203.0.113.7 > branch.pem
```

Check that the request really comes from the peer before you sign it: whoever holds the certificate can be accepted as that peer.

**Errors**

| Message | Meaning |
|---|---|
| `not a certificate request, or its signature does not hold` | Wrong or damaged file. |
| `the request names nothing` | Add `--san`. |
| `CA site-ca has a certificate named branch-fw already` | Choose another name. Names of revoked certificates are not free either. |
| `the request's RSA key has ... bits: at least 2048 are needed` | The peer must make a stronger key. |
| `this CA has a post-quantum key ...` | A CA signs only keys of its own kind. |

### `vgw pki signed`

Prints a certificate again that `vgw pki sign` made.

```
vgw pki signed <ca> <serial>
```

`<serial>` is the number after `issued` in `vgw pki list`, hexadecimal, in capital or small letters.

**Changes:** nothing.

```
# vgw pki signed site-ca 3 > branch.pem
```

**Errors:** `CA site-ca keeps no signed certificate with the serial 2`: wrong number, or a certificate of this gateway's own; print those with `vgw pki cert show`.

### `vgw pki revoke`

Revokes a certificate that a CA of this gateway issued, for example because a device was lost. **This cannot be undone.**

```
vgw pki revoke <ca> <serial>
```

**Changes:** at once, without a question. The CA's revocation list is signed again and loaded.

**Interrupts:** the tunnel of the peer with that certificate, if it is up, on both members of a cluster. The answer names what was closed. A tunnel whose peer uses an identity the gateway does not know from this CA is closed too; if its certificate is good, it comes back by itself. Other tunnels are not touched.

```
# vgw pki revoke site-ca 4
  VPN Connection branch-fw: IKE SA #12 with 203.0.113.7 closed (a certificate of its peer's is revoked); the peer confirmed the delete
Certificate 4 of CA site-ca is revoked: a peer that shows it is refused from now on.
```

Revoking a certificate again closes a tunnel that is up with it, for instance one from before release 1.12. If a VPN Connection names this very certificate as its peer's, it goes on accepting it: the answer says so. Change or disable that VPN Connection.

The revocation list works on this gateway and the other member of its cluster. Other devices that trust the same CA do not learn of it.

**Errors:** `CA site-ca did not issue serial 9`; `revoked, but the VPN Connections could not be loaded again: ...`: the certificate is on the list, and the next commit loads it.

### `vgw pki crl import`

Imports a revocation list (CRL) of a trusted CA. Use it for CAs that are not on this gateway.

```
vgw pki crl import <trusted ca> <crl file>
```

| Argument | Meaning |
|---|---|
| `<trusted ca>` | The name of the trusted CA that signed the list. |
| `<crl file>` | The list. |

**Changes:** at once; the list is loaded.

**Interrupts:** nothing when the list has no new entry. A list names serial numbers, not peers, so when it has a new one, the tunnels of **every** VPN Connection that trusts this CA are closed. Peers that are still accepted come back by themselves. The answer names the tunnels.

```
# vgw pki crl import peer-ca example.crl
Revocation list for peer-ca imported: a peer whose certificate is on it is refused from now on.
```

The gateway does not fetch new lists by itself. Import a new one before the date `CRL until` in `vgw pki list`. `vgw show status` warns 30 days before.

**Errors**

| Message | Meaning |
|---|---|
| `no trusted CA named ...` | Check the name with `vgw pki list`. |
| `this CRL was not signed by ...` | The list is another CA's. |
| `this CRL (...) is older than the one stored (...)` | You have a newer one already. An old list would let revoked certificates in again. |
| `this CRL is out of date: the next one was due on ...` | Get the present list from the CA. |
| `this is a delta CRL ...` | Get the full list. |
| `... is a CA of this gateway: the gateway signs its revocation list itself` | Use [`vgw pki revoke`](#vgw-pki-revoke). |

### `vgw pki crl renew`

Signs the revocation list of a CA of this gateway again. You rarely need it: a list is valid for 90 days, and the gateway renews it by itself when 35 days are left.

```
vgw pki crl renew <ca>
```

```
# vgw pki crl renew site-ca
Revocation list of CA site-ca signed again: number 5, valid until 2026-04-15.
```

**Errors:** `there is no CA ... on this gateway`: for a CA that is only trusted, use `vgw pki crl import`.

### `vgw pki cert delete`, `vgw pki peer delete`, `vgw pki ca delete`, `vgw pki trust delete`

Remove a certificate of this gateway, a peer's certificate, a CA of this gateway, or a trusted CA.

```
vgw pki cert delete <name>
vgw pki peer delete <name>
vgw pki ca delete <name>
vgw pki trust delete <name>
```

**Changes:** at once, without a question. A deleted private key cannot be brought back, except from a bundle.

What a VPN Connection, LDAP authentication, remote syslog or a web interface uses cannot be deleted, whether in the running configuration or in the candidate, on either member of a cluster. So no tunnel is interrupted. LDAP authentication and remote syslog count while they are switched off as well.

```
# vgw pki cert delete gw1-old
Certificate gw1-old deleted.
```

Deleting a certificate does not revoke it. If somebody else may have the key, run `vgw pki revoke` first.

**Errors**

| Message | Meaning |
|---|---|
| `... is in use by VPN Connection branch` | Choose another in the VPN Connection and commit. With `in the candidate`, the waiting changes use it. |
| `... is in use by LDAP authentication`, `... by remote syslog (server ...)` | Choose another in those settings, under System, and commit. |
| `... is in use by ...: choose another under Management, Web Certificate` | The web interface uses it: [`vgw web certificate set`](#vgw-web-certificate-set). |
| `site-ca issued gw1, still on this gateway; delete those first` | Delete the CA's certificates first. A CA that is gone can no longer revoke what it signed for peers. |
| `... is a CA of this gateway; delete it under Certificate Authorities` | Use `vgw pki ca delete`. This removes the trusted copy too. |

---

## 6. Certificates of the web interface

Each gateway makes its own certificate for the web interface at setup. You can replace it with one from the certificate store. The choice belongs to the gateway you are on, not to the whole cluster.

### `vgw web certificate`

Shows which certificates the web interface uses.

```
vgw web certificate
```

**Changes:** nothing.

```
# vgw web certificate
Classical certificate:      web-gw1
Post-quantum (ML-DSA):      none
Browsers that offer ML-DSA get the ML-DSA certificate; every other browser gets the classical one.
...
```

A line `In the candidate, to commit: ...` follows when another choice waits for a commit. `Warning: certificate ...` tells you of a problem browsers may have with it.

### `vgw web certificate set`

Chooses them.

```
vgw web certificate set [--classical <name>] [--mldsa <name>]
```

| Option | Meaning |
|---|---|
| `--classical` | A certificate with an ECDSA or RSA key, for all usual browsers. `own` goes back to the gateway's own certificate. |
| `--mldsa` | A certificate with an ML-DSA (post-quantum) key, shown only to browsers and programs that offer ML-DSA. `none` removes it. |

At least one option is needed. What you leave out stays as it is.

**Changes:** the candidate. At the commit, the web server restarts with the new certificates, which takes a moment. VPN tunnels are not affected.

```
# vgw pki cert issue web-gw1 --ca site-ca --san gw1.example.net,192.0.2.11
Certificate web-gw1 issued.
# vgw web certificate set --classical web-gw1
Saved in the candidate. "vgw commit" applies it: the web server then starts again with the new certificates.
# vgw commit
```

Install the CA's certificate on the admins' computers first, or their browsers warn. This matters most for `--mldsa`: a program that offers ML-DSA gets that certificate even if it does not trust its CA. Recent versions of `curl` do so by default.

If somebody else changes the candidate at the same moment, nothing is saved, and the message says so: run the command again.

**Errors:** `there is no certificate "..." in the PKI`; `certificate "..." has an ... key, not an ML-DSA one`; `certificate "..." has no private key here`.

**If the web interface can no longer be used:** `vgw web certificate set --classical own --mldsa none`, then `vgw commit`.

---

## 7. Admin accounts

These accounts are for the web interface. Superusers can also log in over SSH, with a key that the gateway holds for the account ([`vgw admin key`](#vgw-admin-key-add)). The commands work at once and need no commit. In a cluster, the other member gets the change.

| Role | May |
|---|---|
| `superuser` | Everything, including accounts and SSH. |
| `admin` | Change and commit the configuration. |
| `operator` | See everything and act on tunnels, but not change the configuration. |
| `read-only` | See the configuration and the status. |
| `auditor` | See the logs only. |

**Failed logins close the way they came, not the account.** After 5 failed logins to an account from one address, logins to that account from that address are refused for 15 minutes. From other addresses it can still log in. When failed logins come from several addresses, logins from addresses the account has not logged in from in the last 30 days wait as well, for 1 minute at first and 30 minutes at most. An address you log in from is refused for wrong passwords from that address only, whatever its neighbours in the network do. `sudo` on the gateway is counted by itself: 5 wrong passwords there refuse `sudo` for that account for 15 minutes, and nothing else. A right password ends that count.

### `vgw admin list`

Lists the accounts.

```
vgw admin list
```

**Changes:** nothing.

```
# vgw admin list
NAME                 SOURCE  ROLE         SECOND FACTOR  STATE
admin                local   superuser    set up         ok
alice                local   admin        not set up     ok
bob                  LDAP    operator     set up         logins from 198.51.100.7 refused until 10:15
```

**STATE** is `ok`, or from where logins to the account are refused after failed ones, and until when: an address (or an IPv6 network, `/64`, whose addresses failed very often together; those the account logs in from still work), `the gateway itself (sudo)`, or `new addresses`, those the account has not logged in from in the last 30 days. In a cluster, each member counts for itself.

`no password: vgw admin password admin` stands for an account nobody has chosen a password for. Releases before 1.12 made the first account with a password that was the same on every gateway; if it was never changed, it stopped working with the upgrade. Set one with that command.

**SOURCE** is `local` for an account of the gateway itself, or `LDAP`, `RADIUS` or `TACACS` for an admin that such a server knows. These appear after the admin's first login; their password and role are set on that server.

### `vgw admin create`

Adds a local account. It asks for the password.

```
vgw admin create <name> [--role <role>]
```

| Argument | Default | Meaning |
|---|---|---|
| `<name>` | | Starts with a small letter; small letters, digits, `.`, `-` and `_`; at most 32 characters. |
| `--role` | **`superuser`** | `superuser`, `admin`, `operator`, `read-only` or `auditor`. Must come after the name. |

Without `--role` the account can do everything. Give each person the smallest role that is enough.

The password needs at least 12 characters.

```
# vgw admin create alice --role admin
New password (12 characters at least):
Again:
Account alice created with the role admin. The first login sets the second factor up.
```

At the first login in the web interface, alice connects an authenticator app on her phone. Until then, whoever has the password can do this, so do not leave a new account unused.

For SSH, a superuser needs a key ([`vgw admin key add`](#vgw-admin-key-add)), and the name must not contain a dot.

On a gateway that has no account yet, this command makes the first one: `vgw admin create admin`.

**Errors:** `an account with that name exists already`; `the password must have at least 12 characters`; `the two entries differ`; `unknown role "..."`.

### `vgw admin password`

Sets a new password for a local account. Logins that were refused after failed ones are let in again.

```
vgw admin password <name>
```

**Changes:** at once. All sessions of that account in the web interface end.

```
# vgw admin password alice
New password (12 characters at least):
Again:
Password set. The account's sessions were ended.
```

This changes the gateway's account. The operating system's account `admin`, used to log in on the console, has a password of its own: change that with `sudo passwd admin`.

**Errors:** `no account with that name`; `this admin is known to a server outside the gateway: the password and the role are set there`.

### `vgw admin reset-mfa`

Makes the gateway forget an account's second factor, for example after a phone was lost. At the next login the admin sets up a new one. The password stays.

```
vgw admin reset-mfa <name>
```

**Changes:** at once, without a question. The account's sessions end. It works for LDAP, RADIUS and TACACS+ admins too.

The account of an LDAP admin belongs to one entry of the directory. If the directory was replaced by another, or the entry was made again, its admins are refused, and the log says `bound to another entry of the directory`. This command lets the account belong to the entry that logs in next.

```
# vgw admin reset-mfa alice
Done.
```

Be sure who is asking. Until the new second factor is set up, the password alone is enough to log in and to set one up.

### `vgw admin delete`

Removes an account.

```
vgw admin delete <name>
```

**Changes:** at once, without a question. The account's sessions end. The account's SSH keys are gone too, at once and for good: an account of the same name made later does not have them. Its open SSH sessions are ended, with everything that runs under the login the gateway made; files in the home directory stay. The operating system's account `admin` that the wizard made keeps its login on the console and its `sudo`, but SSH no longer lets it in. (`gpasswd -d admin roswell-logins` gives its SSH back to the machine, with the keys in its `~/.ssh`.)

The same happens to a superuser who gets another role.

An LDAP, RADIUS or TACACS+ admin who is deleted here comes back at the next successful login. Remove such an admin on that server.

**Errors:** `this is the last superuser account; it cannot be removed`: only local accounts count, so that you can always get in when an outside server is down.

### `vgw admin key list`

Shows the SSH keys of the superusers, or of one account.

```
vgw admin key list [<name>]
```

**Changes:** nothing.

```
# vgw admin key list
admin: no key, so no SSH
alice:
  1  alice's laptop, Ed25519, added 2026-01-15
     SHA256:a96xwy/1mxCkzh3a8nYle8f7Mg1H4L0hTxRb+1xta8I
```

The line that begins with `SHA256:` is the key's fingerprint. `ssh-keygen -l -f id_ed25519.pub` shows the same on alice's computer, and [`vgw show audit-log`](#vgw-show-audit-log) has it for each login.

### `vgw admin key add`

Lets a superuser log in over SSH with a key. SSH takes nothing else: no password, for nobody.

```
vgw admin key add <name> [<file>]
```

| Argument | Meaning |
|---|---|
| `<name>` | A superuser's account. |
| `<file>` | The file with the **public** key. Without it, `vgw` asks for the key: paste the line. The key itself may also follow the name. |

A key is a pair of files on the admin's own computer, made there with `ssh-keygen -t ed25519`. The **public** key is the one line in the file whose name ends in `.pub`. It is no secret. The other file is the private key: it stays on that computer, and the gateway refuses it.

**Changes:** at once. In a cluster, the other member gets the key too, as soon as both run release 1.12 or later. If keys were added or removed on both members while they could not reach each other, both changes count: the keys are put together, and you do not have to choose.

```
# vgw admin key add alice /root/alice.pub
Key added: alice logs in over SSH with it (Ed25519, SHA256:a96xwy/1mxCkzh3a8nYle8f7Mg1H4L0hTxRb+1xta8I).
# vgw admin key add alice ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIc6a50JF5e8LG5NEUhO3AbC5DHlq1rXV7xkgDnShrxw "alice's laptop"
```

Then alice logs in with `ssh alice@192.0.2.11`. She gets a command line as an ordinary user; `sudo` asks for her gateway password.

Taken are Ed25519, ECDSA, RSA of at least 3072 bits, and keys on a security key (FIDO). An account has 20 keys at most. The same is in the web interface on the Accounts page (your own name at the foot of the menu); there a superuser types the own password again to add a key.

**Which keys count.** For the superusers of the gateway, only the keys listed here. A file `~/.ssh/authorized_keys` in the home directory of such an account is not used, not even for the account `admin` the wizard made. Other users of the machine, and root where it may log in, keep their own keys in their own files: the gateway does not manage them.

**A directory's admins.** For a superuser known to an LDAP directory, the gateway asks the directory at each login whether the account is still good. If the entry was renamed in the directory, log in to the web interface once with the new name; SSH and `sudo` then go on with the name of the gateway's account, as before. It cannot ask a RADIUS or TACACS+ server that without the password: remove the key here too when such an admin leaves.

**Errors**

| Message | Meaning |
|---|---|
| `this is a private key ...` | You gave the wrong file. Take the one that ends in `.pub`. If the private key was sent around to get here, make a new pair. |
| `options before the key are not taken ...` | Give the line from `ssh-ed25519` (or the other type) on. |
| `the key is not whole ...` | Something was lost in copying. Copy the whole line again. |
| `an RSA key of 2048 bits is too weak ...`, `DSA keys are too weak ...` | Make a new key with `ssh-keygen -t ed25519`. |
| `only a superuser logs in over SSH ...` | Other roles have no SSH. |
| `the account has that key already` | Nothing to do. |

### `vgw admin key delete`

Takes a key away, for example after a computer was lost.

```
vgw admin key delete <name> <key>
```

`<key>` is the number in [`vgw admin key list`](#vgw-admin-key-list), or the fingerprint.

**Changes:** at once, without a question. **All open SSH sessions of the account are ended**, also those of its other keys: the gateway does not know which key a session came with. If it is your own account, your session ends too; log in again with a key that is left.

```
# vgw admin key delete alice 1
Key removed. The open SSH sessions of alice are ended now.
```

### `vgw admin key check`

Says which superusers have no key, so cannot log in over SSH, and what to do. The package runs it at each upgrade. It waits up to a minute for the gateway's services.

```
vgw admin key check
```

**Changes:** nothing.

```
# vgw admin key check
SSH takes a public key and no password. Without a key, so without SSH: admin.
  Add one in the web interface (your own name at the foot of the menu, then SSH keys), or here on the gateway:
    vgw admin key add admin
  The web interface, the console and sudo take the same password as before.
```

**Errors:** `Nobody can log in over SSH with a key of the gateway's accounts now: sshd takes no keys from /etc/ssh/roswell-keys, as others than root may write to / (its mode is 0775): chmod go-w /`. For safety, the SSH server ignores all keys when somebody other than root could replace them: when `/`, `/etc`, `/etc/ssh`, `/etc/ssh/roswell-keys` or a file in it belongs to another user, or others may write to it. Run the command at the end of the message, as root. SSH works again at once. The Accounts page and the log of the gateway's service say the same. The exit status is 1.

### `vgw admin allow`

Lets an admin of a RADIUS or TACACS+ server log in whose name is another admin's too, but for the domain: `rita@branch.example` beside `rita`.

```
vgw admin allow <name>
```

Such a server does not say whether the two names are one person. If they were, whoever knows the password could set up a second factor of their own with the second name. So the gateway refuses the second name, and the log says `whether ... is somebody else cannot be told`, until you allow it.

**Changes:** at once. The account appears in the list; its first login sets the second factor up and gives it its role.

```
# vgw admin allow rita@branch.example
Done.
```

Use it only when the two are different people. An LDAP directory needs none of this: there the gateway knows the entry, and two names of one entry are one account.

**Errors:** `an account with that name exists already`; `no server outside the gateway is asked about admins`.

---

## 8. Cluster

Two gateways can form a cluster. Before you start:

- Both management interfaces must be in the same subnet.
- Both must run the same release.
- **The second gateway gives up its own configuration, certificates and admin accounts** and takes those of the first.

The members talk to each other over TCP port 12001 on the management network. The port is closed on a gateway that is not in a cluster.

### `vgw cluster`

Shows this gateway's part in a cluster. `vgw cluster status` is the same.

```
vgw cluster
```

**Changes:** nothing.

```
# vgw cluster
This gateway:   gw1 (3f0c1a52-0000-4000-8000-000000000001)
Cluster mode:   Clustered
Other member:   gw2 (3f0c1a52-0000-4000-8000-000000000002)
                at 192.0.2.12
                answers, release 1.12.0 (asked 8s ago)
Configuration:  revision 12 here, 12 on the other member
                the same on both
Certificates:   PKI revision 4 here, 4 on the other member
                the same on both
Admin accounts: revision 7 here, 7 on the other member
                the same on both
```

| Text | What to do |
|---|---|
| `DOES NOT ANSWER: ...` | Check that the other gateway runs and that the management network works. |
| `DIFFERENT RELEASES` | Normal during an upgrade. Install the same release on both. |
| `NOT TAKEN by the other member: ...` | The reason follows, for example a label that no interface has there. |
| `BOTH MEMBERS WERE CHANGED` | Choose one: [`vgw cluster resolve`](#vgw-cluster-resolve). |
| `the other member is newer; ...` | Wait a few seconds. |
| `Last join: ...` | Why the last attempt to join did not work. |

### `vgw cluster establish`

Run it on the **first** gateway, whose configuration stays. It waits 15 minutes for the second gateway to join.

```
vgw cluster establish
```

It asks for a one-time password of 8 to 32 characters. Make one up; you type the same one on the second gateway. It is good for this one join.

**Changes:** at once. Opens the cluster port to the management network until the join is done, the 15 minutes are over, or 100 attempts were made with a wrong password. An address that tried a wrong password 5 times is refused until you run the command again: if it is your second gateway, do that. So is an IPv6 network (`/64`) after 25 wrong ones from its addresses together; the second gateway can still join by the IPv4 address. The gateway makes itself a new cluster CA first, so the fingerprint is another one each time. Tunnels are not affected.

```
# vgw cluster establish
The one-time password is typed on both gateways. It is good for this one join and gone when the join is over.
One-time password (8 to 32 characters):
Again:
This gateway:   gw1 (3f0c1a52-0000-4000-8000-000000000001)
Cluster mode:   Establish: awaiting a new member until 10:35:12
  Fingerprint:  1A2B-3C4D-5E6F-7081-92A3
  On the other gateway run:  vgw cluster join 192.0.2.11 1A2B-3C4D-5E6F-7081-92A3
```

To stop waiting, run `vgw cluster leave`.

**Errors:** `the cluster mode is clustered; a join starts from Disabled`: this gateway is already in a cluster or waits for one. `the one-time password must have 8 to 32 characters`.

### `vgw cluster join`

Run it on the **second** gateway, whose own data is replaced.

```
vgw cluster join <address> <fingerprint>
```

| Argument | Meaning |
|---|---|
| `<address>` | The first gateway's management address. |
| `<fingerprint>` | What `vgw cluster establish` shows there: 20 digits. Dashes, colons and small letters do not matter. It makes sure that you join the right gateway. |

The easiest way is to copy the whole line that `vgw cluster establish` prints.

**Changes:** at once. **This gateway's configuration, certificates and admin accounts are replaced by the first gateway's.** The configuration it had is kept as a revision. Make a bundle first if you may need the rest: [`vgw bundle export`](#vgw-bundle-export).

**Interrupts:** tunnels of this gateway that are not in the first gateway's configuration go down. Afterwards log in with an account of the first gateway.

```
# vgw cluster join 192.0.2.11 1A2B-3C4D-5E6F-7081-92A3
The one-time password is typed on both gateways. It is good for this one join and gone when the join is over.
One-time password (8 to 32 characters):
Again:
Joining....
This gateway:   gw2 (3f0c1a52-0000-4000-8000-000000000002)
Cluster mode:   Clustered
...
```

The command waits up to one minute. On failure it ends with status 1, and `Last join:` gives the reason.

**Errors**

| Message | Meaning |
|---|---|
| `give the first gateway's fingerprint after its address` | The fingerprint is missing. |
| `... is not another address in this gateway's management network` | The two management interfaces must be in the same subnet. |
| `the fingerprint has 20 digits ...; this one has ...` | Mistyped. |
| `the two gateways run different software releases` | Upgrade one of them first. |
| `the join did not come to an end` | Look at `vgw cluster` and `vgw show system-log` on both. |

### `vgw cluster leave`

Makes this gateway stand by itself again, or stops a join.

```
vgw cluster leave
```

**Changes:** at once, without a question. The gateway keeps its configuration, certificates and accounts, but they are no longer kept the same on both. It gets a new cluster CA and a new gateway certificate, so that it no longer trusts anything the other gateway holds. The other member is not told: **run the command there too**, or that gateway goes on trusting what this one held.

**Interrupts:** nothing. Tunnels stay up.

The configuration still holds the other gateway's section and any **cluster addresses**. If the two gateways are to go separate ways, remove the cluster addresses on both and commit; otherwise they go on sharing them.

```
# vgw cluster leave
This gateway is by itself again, with a new cluster CA. The other member is not told: run the same there, or it goes on trusting what this one held.
```

**Errors:** `this gateway left the cluster, but a new ClusterCA could not be made: ...`: the gateway is out of the cluster, and only the new CA is missing. Put right what the message names, a full disk for example, and run `vgw cluster leave` again. The gateway's service also tries it whenever it starts.

### `vgw cluster resolve`

Settles a conflict: both members were changed while they could not reach each other. Until you choose, nothing is sent between them.

```
vgw cluster resolve mine
vgw cluster resolve theirs
```

| Argument | Meaning |
|---|---|
| `mine` | What the gateway you are on holds stays and replaces the other member's. |
| `theirs` | What the other member holds stays and replaces this gateway's. |

**Changes:** within seconds. The choice covers everything that is in conflict: configuration, certificates and accounts. What is not in conflict is left alone. SSH keys alone are never in conflict; when the accounts are, the keys of the side you choose come with them, if both members run release 1.12 or later. Nothing is merged; the changes of the other side must be made again. A replaced configuration is kept as a revision on its gateway.

**Interrupts:** as a commit does, on the gateway whose configuration is replaced.

```
# vgw cluster resolve mine
What this gateway holds stays. It is sent to the other member now; "vgw cluster" shows the result.
```

**Errors:** `there is nothing to choose ...`: there is no conflict, or the other member does not answer. `this gateway is not in a cluster`.

**See also:** [Settle a conflict between the members](#179-settle-a-conflict-between-the-members)

### `vgw rehome`

Helps the members find each other after a management address changed outside the gateway's own configuration, for example because a DHCP server gave another one.

```
vgw rehome [<address>]
```

| Form | Meaning |
|---|---|
| `vgw rehome` | Accept the other member from any address of the management network. It still needs the cluster's certificate. This ends by itself when the other member was reached. |
| `vgw rehome <address>` | The other member is at this address now. |

**Changes:** at once. Tunnels are not affected.

If only gw2's address changed, run this on gw1:

```
# vgw rehome 192.0.2.22
The other member is now looked for at 192.0.2.22 only. Once it is reached, the two exchange all their addresses.
```

If both changed, run it on both, each with the other's new address.

**Errors:** `... is this gateway's own address; give the other member's`; `... is not in this gateway's management network`; `this gateway is not in a cluster`.

### `vgw show failover`

Shows the **cluster addresses**. These belong to the cluster and move to the other member when the one that holds them fails.

```
vgw show failover
```

**Changes:** nothing.

```
# vgw show failover
This member is active: it holds the cluster addresses.

INTERFACE  CLUSTER ADDRESS
OUT-0001   198.51.100.10/24
IN-0001    192.0.2.190/26

Failover VPN Connections: branch
```

The other states are `on standby` and `not using the cluster addresses`. The VPN Connections named end on a cluster address and run only on the active member. Without a cluster address, it says `No cluster address is configured.`

### `vgw failover release`

Hands the cluster addresses to the other member, for example before maintenance. Run it on the active member.

```
vgw failover release
```

**Changes:** at once. **Interrupts:** the Failover tunnels go down here and are set up again by the other member. Other tunnels stay up.

```
# vgw failover release
Handed over. The other member takes the cluster addresses and starts the Failover tunnels.
```

**Errors**

| Message | Meaning |
|---|---|
| `this member does not hold the cluster addresses` | Run it on the other member. |
| `this member is the preferred one: it would take the cluster addresses back within a minute` | Choose the other member, or none, as the preferred one (web interface: Network, Interfaces, Cluster Addresses), commit, and try again. |

---

## 9. Backups and replacement hardware

A **gateway bundle** is one encrypted file with everything that makes this gateway what it is: configuration, admin accounts, certificates with their private keys, and the gateway's identity. A backup is a bundle, and restoring is importing one.

There are two ways to make one: by hand with `vgw bundle export`, or on a schedule. The schedule uploads a bundle to your server by SFTP. It is set up in the web interface under System, Backups, or in the `backups:` part of the configuration. Each member of a cluster makes its own.

Without its passphrase a bundle cannot be read by anyone, including you. Keep the passphrase somewhere else than the bundle.

### `vgw backup status`

Shows the key with which this gateway logs in to the backup server, and the last scheduled backups.

```
vgw backup status
```

**Changes:** nothing. The key is made the first time it is needed.

```
# vgw backup status
Key:          ssh-ed25519 AAAAC3Nz...example roswell@gw1
Last try:     2026-01-15 02:00
Last success: 2026-01-15 02:00, gw1-20260115-0200.bundle
```

Add the `Key` line to the file `authorized_keys` of the user on the backup server. It is a public key and not a secret. After a failure, a line `Failed:` gives the reason; the gateway tries again every 30 minutes.

### `vgw backup test`

Logs in to the backup server and lists the directory. It uploads nothing.

```
vgw backup test
```

It uses the settings in the **candidate**, so you can test them before you commit.

```
# vgw backup test
The gateway logged in and read the directory.
```

It does not prove that the gateway may write there; `vgw backup run` does.

**Errors:** `set the server up and pin its key first`: the server's address or host key is missing in the settings. `the server answered: ...`: the rest is the server's message; `Permission denied` mostly means that the gateway's key is not in the server's `authorized_keys`.

### `vgw backup run`

Makes a backup now and uploads it.

```
vgw backup run
```

It uses the settings of the **running** configuration. They must be complete, but the schedule need not be switched on. Nothing on the gateway is interrupted. It prints what `vgw backup status` prints.

**Errors:** `the backups are not set up in the running configuration`: commit the settings first. `a backup is being made already`. `the backup could not be uploaded: ...`.

### `vgw bundle export`

Writes this gateway to an encrypted file.

```
vgw bundle export <file>
```

`<file>` must not exist yet. It must be below `/root`, `/home`, `/tmp`, `/var/tmp`, `/var/backups`, `/media` or `/mnt`; the service may not write elsewhere. Only root can read it.

The passphrase needs at least 12 characters.

**Changes:** nothing but the new file. It holds the **running** configuration; a waiting candidate is not in it.

```
# vgw bundle export /root/gw1.bundle
Passphrase for the new bundle (12 characters at least):
Again:
  Gateway bundle of gw1 (3f0c1a52-0000-4000-8000-000000000001) written to /root/gw1.bundle, 48211 bytes.
  It holds the configuration (revision 12), the admin accounts, 9 files of certificates and keys, and the ClusterCA with its key.
  It is encrypted with the passphrase. Without the passphrase it cannot be read; keep both, apart.
```

Copy the file off the gateway.

**Errors:** `... is there already; give the name of a new file`; `the passphrase must have at least 12 characters`; `permission denied` for a place not in the list above; `the admin accounts could not be read: ...; try again in a few seconds`: the service has just started.

### `vgw bundle show`

Says what a bundle holds. Use it to check a backup and its passphrase.

```
vgw bundle show <file>
```

It asks for the passphrase twice, like the other commands.

**Changes:** nothing.

```
# vgw bundle show /root/gw1.bundle
Passphrase of the bundle:
Again:
  Gateway bundle of gw1 (3f0c1a52-0000-4000-8000-000000000001), made 2026-01-15T10:20:30Z by release 1.12.0.
  Configuration: revision 12, with 2 interfaces, 1 Tunnel Interfaces, 1 Virtual Routers and 1 VPN Connections.
  Certificates and keys: 9 files. Admin accounts and the ClusterCA with its key: included.
  It is a bundle of this gateway.
```

**Errors:** `the bundle does not open: the passphrase is wrong, or the file was changed or is damaged`; `the file is not a gateway bundle`.

### `vgw bundle import`

Makes this machine the gateway of the bundle: to restore a backup, or to replace broken hardware.

```
vgw bundle import <file> [--yes]
```

`--yes` asks no question. A script needs it: without a terminal there is nobody to ask, and nothing is done.

**Changes:** at once, after you answered `y` and gave the passphrase. These are replaced:

- the admin accounts, with their SSH keys. A bundle of a release before 1.12 has no keys: add them afterwards,
- all certificates and keys; those before are kept once, in the directory `pki.before` of the gateway's state,
- the gateway's identity,
- the running configuration; the one before is kept as a revision.

**Interrupts:** the gateway's service restarts and applies the new configuration. Sessions in the web interface end; tunnels can go down and are negotiated again. Use the console, or be ready for the management address to change: the bundle's configuration may contain management settings.

```
# vgw bundle import /root/gw1.bundle
This machine takes over the identity, configuration, certificates and admin accounts of the gateway the bundle was made on, in place of its own. Its VPN tunnels go down.
Import it now? [y/N] y
Passphrase of the bundle:
Again:
  Gateway bundle of gw1 (3f0c1a52-0000-4000-8000-000000000001), made 2026-01-15T10:20:30Z by release 1.12.0.
  The admin accounts are those of the bundle: log in with one of them.
  9 files of certificates and keys replaced; those before are kept once in pki.before.
  This machine is now gateway 3f0c1a52-0000-4000-8000-000000000001, with a new gateway certificate from the bundle's ClusterCA.
  The configuration is that of the bundle (revision 12); the one before is kept as a revision.
  The gateway service restarts now and applies the configuration. Labels that are on no interface of this machine are given to its interfaces under Network, Interfaces, Ethernet; then commit.
  The gateway the bundle was made on must not run beside this one: retire it or reset it.
```

On other hardware, give the labels to the new machine's interfaces afterwards (`vgw show ports`, `vgw label set`) and run `vgw commit`.

Everything is checked before anything is changed.

**Errors**

| Message | Meaning |
|---|---|
| `this gateway is a member of a cluster ...` | Run `vgw cluster leave` first. |
| `a commit waits to be confirmed` | Confirm it, or wait until it is undone. |
| `the bundle's configuration is not read by this release` | Install the release that made the bundle, or a newer one. |
| `the web service on this gateway does not answer ...` | Try again in a few seconds. |
| `the bundle does not open ...` | Wrong passphrase or a damaged file. |

---

## 10. Status

None of these commands changes anything.

### `vgw show status`, `vgw show status other`

Shows the VPN tunnels, per Outside interface.

```
vgw show status
vgw show status other
```

With `other`, it shows the other member of the cluster, and how old the answer is.

```
# vgw show status
== OUT-0001: 2 VPN Connection(s)
branch: #184, ESTABLISHED, IKEv2, c026f29ba14c8119_i 35abb8f4e3ce3473_r*
  local  '198.51.100.1' @ 198.51.100.1[500]
  remote '203.0.113.7' @ 203.0.113.7[500]
  AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384
  established 6031s ago, rekeying in 19952s
  branch: #1096, reqid 2, INSTALLED, TUNNEL, ESP:AES_GCM_16-256/ECP_384
    installed 3150s ago, rekeying in 147s, expires in 810s
    in  c3051891 (-|0x00000001), 1577038 bytes, 25244 packets,     0s ago
    out c454e98b (-|0x00000001), 1614322 bytes, 25826 packets,     0s ago
    local  192.0.2.128/26
    remote 203.0.113.128/25
partner: #190, CONNECTING, IKEv2, 8fb5e44bb66411a5_i* 0000000000000000_r
  local  '%any' @ 198.51.100.1[500]
  remote '%any' @ 203.0.113.99[500]

Expiring:
  certificate gw1: expires on 2026-02-03, in 18 day(s)
```

How to read it:

| What you see | Meaning |
|---|---|
| `ESTABLISHED` and, below it, `INSTALLED` | The tunnel is up. |
| `ESTABLISHED` without an `INSTALLED` part | The peers know each other, but the networks or encryption of the tunnel itself were not agreed on. |
| `CONNECTING` | Being negotiated. If it stays so, the peer does not answer. |
| The VPN Connection is not listed | Nothing is being negotiated: it starts only on demand, the peer is to start it, or the last attempt failed. |
| `no tunnel is up` | No VPN Connection of this interface is up or being negotiated. |
| `... waiting for its peer's host name to resolve` | The peer's host name has no address yet. Check the name and the gateway's name servers. |
| `in` grows but `out` does not, or the other way round | Traffic goes one way only. Check the routes on the side that does not send. |
| `[4500]` instead of `[500]` | There is address translation (NAT) between the peers. This is normal. |

The number after the interface counts the VPN Connections loaded there. Disabled ones are not counted.

**Expiring** lists what expires within 30 days: certificates, CAs and revocation lists.

`CONFIGURATION MISMATCH` at the top means that the configuration belongs to another gateway and is not applied. Resolve it in the web interface under System, Configuration Mismatch.

**Errors with `other`:** `this gateway is not in a cluster`; `... has not given its status yet; the cluster channel may be down`.

**See also:** [`vgw show ike-log`](#vgw-show-ike-log), [Why is a tunnel down?](#173-why-is-a-tunnel-down)

### `vgw show bgp`

Shows the BGP neighbors, or the routes exchanged with one of them.

```
vgw show bgp
vgw show bgp <VR-nn> <neighbor>
```

| Argument | Meaning |
|---|---|
| `<VR-nn>` | The Virtual Router the neighbor is in. |
| `<neighbor>` | The neighbor's address. |

```
# vgw show bgp
ROUTER     NEIGHBOR                   REMOTE AS   STATE       FOR        PFXRCD PFXSNT
VR-01      192.0.2.202                64501       up          2d03h10m        3      2
VR-01      192.0.2.206                64502       down                        0      0
```

**STATE** is `up`, `connecting`, `down` or `disabled`. **FOR** is how long. **PFXRCD** and **PFXSNT** count the networks received and sent.

```
# vgw show bgp VR-01 192.0.2.202
Received from 192.0.2.202 (route map FROM-BRANCH):
  NETWORK                      NEXT HOP                     LOCPREF  METRIC   RESULT     AS PATH
  203.0.113.0/26               192.0.2.202                  -        0        used       64501
  203.0.113.64/26              192.0.2.202                  -        0        received   64501 64510
Sent to 192.0.2.202 (no route map):
  NETWORK                      METRIC   AS PATH
  192.0.2.128/26               0        64500
```

**RESULT**: `used` is the best path to that network; `accepted` is known, but another path is better; `received` was received but not accepted, for example because the route map refused it.

**Errors:** `Virtual Router VR-02 has no BGP`; `... is not a BGP neighbor of VR-01`.

### `vgw show ospf`

Shows the OSPF neighbors, per interface.

```
vgw show ospf
```

```
# vgw show ospf
ROUTER     INTERFACE    FOR   NEIGHBOR         STATE       DETAIL     SINCE
VR-01      TUN-0001     IPv4  192.0.2.202      up          Full       2d03h10m
VR-01      IN-0001      IPv4  -                down
```

**NEIGHBOR** is the neighbor's router ID; `-` means that no neighbor was found on that interface. If a neighbor stays `connecting`, compare the area, the timers, the MTU and the authentication on both ends.

### `vgw show bfd`

Shows the BFD sessions. BFD notices within a moment that a neighbor is gone.

```
vgw show bfd
```

```
# vgw show bfd
ROUTER     PEER                         INTERFACE    STATE    FOR        SINCE
VR-01      192.0.2.202                  TUN-0001     up       BGP,OSPF   2d03h10m
```

**FOR** names the protocols that use the session. A session that is `down` while the neighbor is up mostly means that the neighbor has BFD switched off.

### `vgw show routes`

Shows the routing tables as they are now.

```
vgw show routes [<VR-nn>|<OUT-nnnn>]
```

Without an argument, it shows every Virtual Router and every Outside interface. The management network's routes are not shown.

```
# vgw show routes VR-01
TABLE      DESTINATION                  FROM               NEXT HOP                             PREF      AGE
VR-01      192.0.2.128/26               connected          on IN-0001                           0/0       2d03h10m
VR-01      203.0.113.128/25             static             on TUN-0001                          1/0       2d03h10m
VR-01      203.0.113.128/25             bgp (unused)       192.0.2.202 TUN-0002                 20/0      04:12:40
```

**FROM** says where the route comes from; `(unused)` means that a better route to the same network is used. **PREF** is the preference (lower wins) and the metric. `discard` as next hop means that the traffic is dropped.

At most 2000 routes are shown per table; a last line tells how many are missing. `No route.` also appears when the name does not exist.

**See also:** [`vgw route-lookup`](#vgw-route-lookup), which answers for one address.

### `vgw show filter`

Shows the packet filter that protects the gateway, with its counters, in the notation of `nft`.

```
vgw show filter
```

The gateway writes the filter itself from the configuration: management only from the admin networks (from anywhere, when none are set), and IKE and ESP only from the peers. You do not edit it. A growing counter on a `drop` rule shows that something is being refused. The web interface shows the same, rule by rule, under System, Packet filter.

### `vgw show watchdog`

Shows what the watchdog did. `vgw show watch` is the same. It starts or restarts a service of the gateway that stopped or hangs, at most three times an hour each.

```
vgw show watchdog
```

```
# vgw show watchdog
Left to an admin:
  2026-01-15 10:31  roswell-ike-VR-OUT-0001.service: restarted 3 times in the last hour; left to an admin (vgw restart ike OUT-0001). Last reason: it did not answer for 45 seconds (...)
Done in the last day, the newest first:
  2026-01-15 10:12  roswell-ike-VR-OUT-0001.service restarted: it did not answer for 45 seconds (...)
```

Normally both parts say `nothing`. What is left to an admin needs you: the text in brackets is the command to try. At most the last 10 actions are shown.

`The watchdog is not running` means that nothing restarts a failed service. Look at `journalctl -u roswell-watchdog.service`.

### `vgw show updates`

Shows which updates of the operating system wait.

```
vgw show updates
```

```
# vgw show updates
Package lists refreshed: 2026-01-15 03:12
Waiting:                 3 package(s), 2 of them security updates
                         libc6 libssl3t64 tzdata
Install them with: apt upgrade
```

The gateway looks once a day and installs nothing by itself. `An installed update needs a restart of the gateway.` appears when a restart is due. `Problem:` tells why the lists could not be refreshed.

An upgrade of the IKE software or of OpenSSL restarts the IKE daemons that use it, so tunnels are negotiated again. Choose a quiet time, and upgrade the members of a cluster one after the other.

---

## 11. Restarting the IKE daemons

### `vgw restart ike`

Restarts the processes that negotiate the tunnels. Use it when the watchdog left one to you, or to end all tunnels of an Outside interface. It is not needed after a commit.

```
vgw restart ike [<OUT-nnnn> ...] [--replaced] [--yes]
```

| Argument | Meaning |
|---|---|
| `<OUT-nnnn> ...` | One or more Outside interfaces. Without one: **all** of them. |
| `--replaced` | Only the daemons that still run a program or library that an upgrade changed on the disk. |
| `--yes`, `-y` | Do not ask. |

**Changes:** at once. **Interrupts:** all tunnels of these Outside interfaces go down and are negotiated again. Traffic through them stops meanwhile, mostly for some seconds. The question names the VPN Connections:

```
# vgw restart ike OUT-0001
This restarts the IKE daemon of OUT-0001. Its VPN Connections (2: branch, partner) go down and are negotiated again; vgwd loads them into the new daemon. Restart now? [y/N] y
  IKE daemon for OUT-0001 restarted on request
  OUT-0001: 2 VPN Connection(s) loaded: branch, partner
Restarted. The tunnels are being negotiated again: see vgw show status.
```

Any answer but `y` or `yes` leaves everything as it is, with `Nothing restarted.` and exit status 1.

With `--replaced` and nothing to do, it says `No IKE daemon runs a file an upgrade replaced: nothing to restart.` Upgrades run this command by themselves.

**Errors:** `... is not an Outside interface (OUT-0001, ...) nor --replaced or --yes`; `OUT-0003 has no IKE daemon: no VPN Connection uses it`; `no IKE daemon runs: no Outside interface has a VPN Connection`.

---

## 12. Troubleshooting

These commands only look. Nothing in the configuration changes and no tunnel is interrupted. At most four of the tools run at the same time.

**On the other member.** Every command in this section takes `--other`, which runs it on the other member of the cluster:

```
vgw ping --other --instance VR-01 203.0.113.130
```

**Where it runs.** `vgw ping`, `vgw traceroute` and `vgw route-lookup` take `--instance`, because the gateway has several separate routing tables. The same address can be reachable in one and unknown in another.

| `--instance` | Use it to reach |
|---|---|
| `Management` (the default) | Admins' computers, name servers, time servers |
| an Outside interface, such as `OUT-0001` | A peer's outside address |
| a Virtual Router, such as `VR-01` | Your own networks, and networks behind a tunnel |

Small letters will do as well.

**Host names** are looked up with the gateway's own name servers; the answer is printed, for example `vpn.example.net is 203.0.113.7`.

Each command takes only its own options; another one's is refused (`ping has no option --filter`).

Common errors:

| Message | Meaning |
|---|---|
| `there is no Virtual Router or Outside interface "..."` | Wrong name, or not in the running configuration. |
| `the name ... was not found by the gateway's name servers` | Use the address instead, or check the name servers. |
| `the source address and the destination must both be IPv4 or both IPv6` | Choose a matching source address. |
| `... needs a value` | The option's value is missing, or is not a number above zero. |
| `too many troubleshooting tools are running` | Wait for one to end. |

### `vgw ping`

Sends pings and shows the answers.

```
vgw ping [--instance <name>] [--source <address>] [--count <n>] [--size <n>] [--df] <address or name>
```

| Option | Default | Limits | Meaning |
|---|---|---|---|
| `--instance` | `Management` | | Where to send from, see above. |
| `--source` | chosen by the system | an address of the gateway there | The sender's address. |
| `--count` | 5 | 1 to 20 | How many pings. |
| `--size` | 56 | 1 to 65507 | Bytes of data in each. |
| `--df` | off | | Do not allow the packet to be split. Use it with `--size` to find the largest packet that fits. |

**To test a tunnel, always give `--source`.** Most tunnels carry only traffic from the networks agreed with the peer, so the ping must come from an address in one of them: usually the gateway's address on the Inside interface.

```
# vgw ping --instance VR-01 --source 192.0.2.129 --count 3 203.0.113.130
PING 203.0.113.130 (203.0.113.130) from 192.0.2.129 : 56(84) bytes of data.
64 bytes from 203.0.113.130: icmp_seq=1 ttl=63 time=12.1 ms
64 bytes from 203.0.113.130: icmp_seq=2 ttl=63 time=11.9 ms
64 bytes from 203.0.113.130: icmp_seq=3 ttl=63 time=12.0 ms

--- 203.0.113.130 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2003ms
```

No answer does not always mean no connection: the other end may not answer pings. The exit status is 0 in both cases.

### `vgw traceroute`

Shows the routers on the way to an address.

```
vgw traceroute [--instance <name>] [--source <address>] [--icmp] <address or name>
```

| Option | Default | Meaning |
|---|---|---|
| `--instance` | `Management` | Where to send from, see above. |
| `--source` | chosen by the system | The sender's address. |
| `--icmp` | off (UDP) | Use ICMP packets. Try it when firewalls on the way stop UDP. |

It asks each router once and waits 2 seconds, for at most 30 routers. `*` means no answer from that one. It can take about a minute.

```
# vgw traceroute --instance OUT-0001 203.0.113.7
traceroute to 203.0.113.7 (203.0.113.7), 30 hops max, 60 byte packets
 1  198.51.100.254  0.612 ms
 2  *
 3  203.0.113.7  11.874 ms
```

### `vgw route-lookup`

Asks the gateway which way it would send a packet. It sends nothing.

```
vgw route-lookup [--instance <name>] [--source <address>] <address or name>
```

```
# vgw route-lookup --instance VR-01 203.0.113.130
203.0.113.130 in VR-01: next hop on the link, interface TUN-0001, source address 192.0.2.201
```

A word in brackets at the end, such as `(local)`, marks a special route.

Without a route, it says `No route to 203.0.113.130 in VR-01: ...` and ends with status 1. Add a route in that Virtual Router, or look at why BGP or OSPF does not bring one.

### `vgw show arp`

Shows the devices the gateway sees on its networks: the ARP table for IPv4 and the neighbor table for IPv6.

```
vgw show arp
```

```
# vgw show arp
ADDRESS                                  MAC                INTERFACE    INSTANCE       STATE
192.0.2.140                              00:00:5e:00:53:21  IN-0001      VR-01          reachable
198.51.100.254                           00:00:5e:00:53:fe  OUT-0001     OUT-0001       stale
```

`reachable`, `stale` and `delay` are normal. `failed` or `incomplete` without a MAC address means that the device does not answer: check its address, the cable and the VLAN.

### `vgw show counters`

Shows every labelled interface with its packet, error and drop counters.

```
vgw show counters
```

```
# vgw show counters
INTERFACE  DEVICE     STATE      MTU   RX PACKETS       RX BYTES   RX ERR  RX DROP   TX PACKETS       TX BYTES   TX ERR  TX DROP
IN-0001    enp3s0     UP        1500        12166         997636        0        0        11015        1090659        0        0
TUN-0001   TUN-0001   UNKNOWN   1400        38012        3192008        0        0        38011        3191924        0        0
```

`RX` is received, `TX` is sent. `UNKNOWN` is the normal state of tunnel and loopback interfaces. Run it twice: growing errors point to a bad cable or a wrong setting on the switch. A growing `TX ERR` on a tunnel mostly means that traffic is sent into it while the tunnel is down.

### `vgw show ike-log`

Shows the log of the tunnel negotiation. This is the place to look when a tunnel does not come up.

```
vgw show ike-log <vpn> [--all] [--lines <n>] [--contains <text>]
vgw show ike-log --interface <OUT-nnnn> [--lines <n>] [--contains <text>]
```

| Argument | Default | Limits | Meaning |
|---|---|---|---|
| `<vpn>` | | | The name of a VPN Connection. Shows only its own lines. |
| `--all` | off | | All lines of the Outside interface that VPN Connection uses. |
| `--interface` | | | All lines of an Outside interface, without naming a VPN Connection. |
| `--lines` | 200 | 1 to 2000 | How many lines, the newest at the end. |
| `--contains` | | 100 characters | Only lines with this text. Capital and small letters are the same. |

When a peer calls and the gateway does not recognize it, the lines belong to no VPN Connection. Use `--interface` to see them.

```
# vgw show ike-log branch --lines 2
2026-01-15T10:20:31+00:00 gw1 charon-systemd[812]: 09[IKE] <branch|190> received AUTHENTICATION_FAILED notify error
2026-01-15T10:20:31+00:00 gw1 charon-systemd[812]: 09[IKE] <branch|190> IKE_SA branch[190] state change: CONNECTING => DESTROYING
```

What the messages mean is in [Why is a tunnel down?](#173-why-is-a-tunnel-down)

**Errors:** `there is no VPN Connection "..."`; `the IKE daemon of ... is not running`; `name one VPN Connection, or an Outside interface with --interface`.

### `vgw show audit-log`

Shows who logged in and what admins changed, on the command line and in the web interface.

```
vgw show audit-log [--lines <n>] [--contains <text>]
```

The options are those of [`vgw show ike-log`](#vgw-show-ike-log): 200 lines by default, at most 2000.

```
# vgw show audit-log --lines 4
2026-01-15T10:14:02+00:00  alice from 192.0.2.50: login done, role admin
2026-01-15T10:20:31+00:00  alice: commit: done
2026-01-15T10:22:10+00:00  bob (vgw): pki revoke 4, CA site-ca: done
2026-01-15T10:25:44+00:00  root from the gateway: account carol: created, role operator
```

Each member of a cluster has its own record; use `--other` for the other one. Edits of the candidate are not recorded, but each commit is.

### `vgw show system-log`

Shows the log of the gateway's own services, the routing daemon and the cluster address daemon.

```
vgw show system-log [--lines <n>] [--contains <text>]
```

The options are the same as above. The lines of the audit log and of the IKE daemons are left out; they have commands of their own. The passwords and keys of BGP and OSPF, which the routing daemon repeats in its messages, are shown as `********`.

```
vgw show system-log --contains cluster --lines 50
```

### `vgw capture`

Captures packets on one interface and shows them.

```
vgw capture --interface <label> [--filter <text>] [--packets <n>] [--seconds <n>] [--write <file>]
```

| Option | Default | Limits | Meaning |
|---|---|---|---|
| `--interface` | required | | A label: `OUT-0001`, `IN-0001`, `TUN-0001`, a loopback such as `LO-0001`, or `Mgmt`. |
| `--filter` | all packets | 200 characters | Which packets, in the notation of `tcpdump`. Put it in quotation marks. |
| `--packets` | 100 | 1 to 1000 | Stop after so many packets. |
| `--seconds` | 10 | 1 to 60 | Stop after so many seconds. |
| `--write` | | | Also save the packets to a file, for example for Wireshark. An existing file is overwritten. |

It ends at whichever limit comes first. The screen shows at most the first 200 packets; the file has them all. Of each packet, at most 2048 bytes are kept.

```
# vgw capture --interface OUT-0001 --filter "host 203.0.113.7 and (udp port 500 or udp port 4500)" --seconds 30 --write /root/ike.pcap
2026-01-15 10:30:02.114502 IP 198.51.100.1.500 > 203.0.113.7.500: isakmp: parent_sa ikev2_init[I]
2026-01-15 10:30:06.118113 IP 198.51.100.1.500 > 203.0.113.7.500: isakmp: parent_sa ikev2_init[I]
2 packets captured, 2 packets received by filter, 0 packets dropped by kernel
written to /root/ike.pcap (756 bytes)
```

This example shows a peer that does not answer.

Useful filters: `host 203.0.113.7`, `icmp`, `tcp port 443`, `udp port 500 or udp port 4500`, `esp`.

On `IN-...` and `TUN-...` interfaces you see traffic outside the encryption, in clear text. Treat the file accordingly, and delete it when you are done. With `--other`, the capture runs on the other member and the file is saved here.

A management interface (`Mgmt`, `Mgmt-02` and up) carries the logins of the admins at RADIUS and TACACS+ servers. In the web interface only a superuser can capture there. Keep such a file to yourself.

**Errors:** `there is no interface "..." on this gateway`; `a packet capture is running; wait for it to end`; `the filter may hold letters, numbers, spaces and ... only`; other messages about the filter come from `tcpdump`.

---

## 13. Other `vgw` commands

### `vgw version`

Prints the installed release, for example `1.12.0`.

```
vgw version
```

### `vgw help`

Prints all commands with a short explanation. `vgw -h` and `vgw --help` are the same.

```
vgw help
```

---

## 14. `vgw-init`: examine and convert a machine

`vgw-init` turns a Debian 13 machine into a gateway. Most people use the wizard, [`vgw-setup`](#15-vgw-setup-the-setup-wizard), which does the same steps and also sets the name, the time and the administrator. It also asks for the password of the first account. From this program you mostly need `vgw-init confirm`.

Run it as root. Without a command, or with one it does not know, it prints its help and ends with status 2.

### `vgw-init check`

Examines the machine and says whether it can become a gateway.

```
vgw-init check
```

**Changes:** nothing. The exit status is 1 when a check failed.

```
# vgw-init check
[ok  ] Run as root            needed to change the system's settings
[ok  ] Operating system       found debian 13, required Debian 13
[ok  ] Architecture           found amd64, supported: amd64
[ok  ] Memory                 found 1.9 GB usable; required 2 GB installed, which shows as 1.8 GB usable or more
[ok  ] Disk space             found 7.2 GB free, required 2 GB
[ok  ] SSH server             its settings are in order; the setup makes it take keys alone
[ok  ] Ethernet interfaces    found 3, required at least 3: enp1s0 (UP), enp2s0 (DOWN), enp3s0 (DOWN)
[ok  ] Management interface   enp1s0, the one interface with link up
[ok  ] Default route          through enp1s0: IPv4 gateway 192.0.2.1
```

`[FAIL]` must be fixed. `[warn]` is only for you to know.

The most common failure is `A maximum of one interface with link up is allowed`. The one interface that is up becomes the management interface, so there must be no doubt which one it is. Take the others down or remove their configuration, and check again.

If `SSH server` fails, the setup could not make SSH take keys alone. Either `/etc/pam.d/sshd` was changed and lacks one of the lines `@include common-account` and `@include common-session`: put them back. Or `sshd` refuses its own settings: run `sshd -t`, which names the file and the line. Or `/`, `/etc` or `/etc/ssh` does not belong to root, or others may write to it: `sshd` then takes no keys that are kept there. The message names the command that puts it right, for example `chmod go-w /`.

### `vgw-init apply`

Converts the machine: examines it, shows the plan, asks, and carries it out.

```
vgw-init apply [--yes] [--confirm-timeout <duration>]
```

| Option | Default | Meaning |
|---|---|---|
| `--yes` | off | Do not ask anything, and make no account. Needed when there is no terminal. |
| `--confirm-timeout` | `10m` | The time you have to confirm. At least 30 seconds. Write `90s`, `15m` or `1h`. |

**Changes:** at once, after you typed `yes` and chose the password of the first account:

- The management interface stays exactly as it is, so your session continues.
- **All other Ethernet interfaces lose their addresses** and are put aside, unused.
- The gateway gets its identity and its certificates.
- Swap space is encrypted. Hibernation no longer works.
- **SSH takes a public key and no password any more**, for every user of the machine. The console stays as it is.
- The gateway's services start, now and at every boot.

Then you must **confirm within the time shown** that the gateway can still be reached: log in to the web interface, or run `vgw-init confirm` in a new session (over SSH with a key). If you do not, everything is undone and the machine restarts; SSH then takes passwords again as before.

```
# vgw-init apply
[ok  ] ...

Management interface: enp1s0 (00:00:5e:00:53:01), kept exactly as it is
  addresses: 192.0.2.11/24

Plan:
  - create routing instance VR-HOLD
  - create routing instance VR-OUT-0001
  - create routing instance VR-01
  - move port enp2s0 (00:00:5e:00:53:02) to VR-HOLD: IPv6 off, addresses removed, link up
  - move port enp3s0 (00:00:5e:00:53:03) to VR-HOLD: IPv6 off, addresses removed, link up

Proceed? Type yes: yes

The gateway's first account is admin, a superuser. Choose its password: you
log in with it in the web browser. At least 12 characters; a few words with
spaces between them are easy to remember and hard to guess.
Password of admin:
The same again:
...
Web UI certificate, SHA-256 fingerprint (check it at first login):
  ...

The web interface: https://192.0.2.11/
  Log in as admin with the password you chose.

IMPORTANT: confirm within 10 minutes (before 10:35:12).
...
Done.
```

Note the fingerprint and compare it with the one the browser shows at the first login.

**The first account** is `admin`, a superuser, with the password you typed. With `--yes`, or where there is no terminal, no account is made, and nobody can log in to the web interface yet. Make the first one yourself, as root, within the time you have to confirm:

```
vgw admin create admin
```

Unlike the wizard, `vgw-init apply` does not make an operating system account and does not lock root. If the machine has a Linux user named `admin`, the keys in its `~/.ssh/authorized_keys` become SSH keys of the gateway's account.

**On a gateway it changes nothing** and says `this machine is a Roswell VPN Gateway already; nothing was changed`.

**Errors:** `the checks above failed; nothing was changed`; `no password was chosen; nothing was changed`: three tries were not enough; `not confirmed; nothing was changed`: you did not type the whole word `yes`; `No terminal to ask on; run again with --yes to proceed.`; `the confirm timeout cannot be under 30 seconds`.

### `vgw-init confirm`

Keeps a new setup, made by `vgw-init apply` or by the wizard.

```
vgw-init confirm
```

Run it in a **new** session through the management interface: that proves that the gateway can be reached. A login to the web interface confirms the setup as well.

**Changes:** ends the waiting time. Nothing else.

```
# vgw-init confirm
Confirmed. The setup stays.
```

| Message | Meaning |
|---|---|
| `no setup is waiting for confirmation` | It is confirmed already. |
| `Too late: the time ran out and the setup is being undone.` | The machine restarts as it was before. Find out why the gateway could not be reached, and start again. |
| `this needs root: sudo vgw-init confirm` | You forgot `sudo`. |

To confirm a commit, use [`vgw confirm`](#vgw-confirm).

### `vgw-init unit`

Writes the service files of `vgwd` and of the watchdog again, the settings of SSH, and the entries for encrypted swap. The package runs it at each upgrade; you do not need it.

```
vgw-init unit
```

**Changes:** only files that differ from what this release writes. It restarts nothing; SSH reads its settings again. If a part fails, the others are still done, and the exit status is 1. If the settings of SSH cannot be changed (`sshd` does not accept a file of yours in `/etc/ssh/sshd_config.d`, or others than root may write to `/`, for example), SSH stays as it was, as a whole: after an upgrade from a release before 1.12, superusers then still log in with password and code. Put right what it names, and run the command again. On a machine that is not a gateway, it does nothing.

### `vgw-init version`

Prints the release.

```
vgw-init version
```

---

## 15. `vgw-setup`: the setup wizard

Sets up a new gateway with a series of screens.

```
vgw-setup [--console] [--version]
```

| Option | Meaning |
|---|---|
| `--console` | For the first start from the install disc: the wizard also asks for the management port and its address. The system adds this option by itself at boot. Do not use it over SSH: it can change the address you are connected to. |
| `--version` | Print the release. |

**When it runs**

- After an install from the disc, it starts by itself on the screen and on a serial console, at every boot, until the gateway is set up.
- The install script for an existing Debian starts it in your terminal.
- You can start it yourself with `sudo vgw-setup` if you left it earlier.

It needs root and a terminal. Only one person can run it at a time; a second one waits.

**The screens**

| Step | Screen | What you enter |
|---|---|---|
| 1 | Checking this machine | Nothing. The checks of [`vgw-init check`](#vgw-init-check). |
| 2 | Management port | The port you manage the gateway through. "Blink" makes its light flash. Over SSH, the port you came in through is kept. |
| 3 | Management address | A fixed address or DHCP, gateway, up to three DNS servers, IPv6. Over SSH, the present settings are kept. |
| 4 | Gateway name | Host name and, optionally, the domain. |
| 5 | Date and time | Time zone and up to two time servers. The clock must be right, because certificates are dated from it. |
| 6 | Administrator | The password of `admin`, at least 12 characters, and, if you use SSH, your public key. It may stay empty: the web interface and the console work without it, and a key can be added later. |
| 7 | Summary | Nothing. Read it, then choose Apply. |
| 8 | Applying | Nothing. |
| 9 | Ready | Nothing. It shows the web address and the certificate's fingerprint, and waits for your confirmation. |

Use Tab and the arrow keys to move, Enter to choose, Esc to go back.

**Changes:** nothing until you choose **Apply**. Then it does what [`vgw-init apply`](#vgw-init-apply) does, and also

- sets the name, the time zone and the time servers,
- makes `admin`, both as the first account of the web interface and as an account of the operating system that may use `sudo`, with the password you chose, and
- locks root: root can log in neither on a console nor over SSH.

`admin` logs in over SSH with the key you gave, never with the password.

**Confirm within 10 minutes:** log in once in the web interface at the address shown, or, if you gave a key, connect over SSH and run `sudo vgw-init confirm`. Otherwise the setup is undone and the machine restarts; after an install from the disc, the wizard then comes back with your answers filled in, except the password.

**On a gateway that is set up already** it changes nothing and says so: `This gateway is set up already. Its settings are changed in the web interface.` While a setup waits for its confirmation, it says that instead.

**Errors:** `vgw-setup must run as root.`; `vgw-setup needs a terminal`. If a step of Apply fails, the screen names it and lets you go back to the summary.

---

## 16. Service programs

These run by themselves. You do not start them by hand; most refuse it. To see whether the gateway's two services run:

```
systemctl status roswell-vgwd.service roswell-watchdog.service
```

| Program | What it does | Options for you |
|---|---|---|
| `vgwd` | The main service, as root. Applies the configuration and starts the programs below. Service: `roswell-vgwd.service`. | `--version` |
| `vgw-watchdog` | Restarts services that stopped or hang. Service: `roswell-watchdog.service`. See [`vgw show watchdog`](#vgw-show-watchdog). | none |
| `vgw-api` | Accounts, logins and sessions. Started by `vgwd`. | `--version` |
| `vgw-web` | The web interface. Started by `vgwd`. | `--version` |
| `vgw-cluster` | Talks to the other member. Runs only on a gateway that is in a cluster or forming one. Started by `vgwd`. | `--version` |
| `vgw-auth` | Asks the gateway about logins over SSH (the account's role and the key) and about passwords for `sudo`. Called by the operating system each time. | none |

The programs that have `--version` also have `--help`. Their other options are used by `vgwd` when it starts them. `vgwd` itself has two more, for support cases: `--once` (apply the running configuration and end) and `--resolve-interval` (how often peers' host names are looked up again). Do not use them while the service runs.

Restarting `roswell-vgwd.service` interrupts the web interface for a moment. The IKE daemons and the routing daemon are separate services and keep running.

---

## 17. Common tasks

### 17.1 First set-up

1. Install from the disc, or run the install script on a minimal Debian 13 with at least three Ethernet interfaces, of which only the management interface is configured.
2. Follow the wizard ([section 15](#15-vgw-setup-the-setup-wizard)). Write down the web address and the fingerprint from the last screen.
3. Within 10 minutes, open the web address, compare the fingerprint, and log in as `admin`. This confirms the setup. Set up the second factor.
4. Find out which interface is which. Plug in one cable at a time and watch the `LINK` column:

   ```
   vgw show ports
   ```

5. Give the labels:

   ```
   vgw label set OUT-0001 enp2s0
   vgw label set IN-0001 enp3s0
   ```

6. Describe the interfaces, the Virtual Router and the first VPN Connection, in the web interface or in a file. For a new gateway by itself, a file may be written in a short form without sections per gateway. It must then begin with `schema_version: 1`:

   ```yaml
   schema_version: 1
   interfaces:
     - label: OUT-0001
       addresses: [198.51.100.1/24]
       gateways: [198.51.100.254]
     - label: IN-0001
       virtual_router: VR-01
       addresses: [192.0.2.129/26]
   virtual_routers:
     - name: VR-01
       static_routes:
         - {destination: 203.0.113.128/25, next_hop: interface, interface: TUN-0001}
   tunnel_interfaces:
     - {id: 1, virtual_router: VR-01, addresses: [192.0.2.201/30]}
   vpn_connections:
     - name: branch
       outside_interface: OUT-0001
       local_address: 198.51.100.1
       peer_address: 203.0.113.7
       auth: {local: {method: psk}, peer: {method: psk}, psk: "a long random key"}
       ike_profile: p1-Roswell-Default
       ipsec_profile: p2-Roswell-Default
       tunnel_interface: TUN-0001
   ```

   The file replaces the whole candidate, so use this form only on a gateway that has no configuration yet. Afterwards `vgw show` prints the configuration with its section per gateway; make later changes in that form.
7. Load it, commit, and look at the result:

   ```
   vgw load first.yaml
   vgw commit
   vgw show status
   ```

8. Limit who may reach the web interface and SSH. Add this with `vgw edit`, at the left margin, and confirm the commit as described in the next section:

   ```yaml
   management:
     admin_networks: [192.0.2.0/25]
   ```

9. If you use SSH and gave no key in the wizard, add one: `vgw admin key add admin`.
10. Make a first backup ([17.6](#176-back-up-and-restore)).

### 17.2 Commit a configuration safely

1. Keep a copy of what runs now, if you like: the gateway keeps it as a revision anyway.

   ```
   vgw show running > before.yaml
   ```

2. Change the candidate and check it:

   ```
   vgw edit
   vgw validate
   ```

3. Commit:

   ```
   vgw commit
   ```

4. If the report says `CONFIRM before ...`: **leave this session open**, log in again from a second window, and run there:

   ```
   vgw confirm
   ```

   If you cannot log in, do nothing: the change is undone after 5 minutes. Correct the candidate and try again.

5. Check the tunnels and routes: `vgw show status`, `vgw show routes`.

6. To go back to an earlier configuration:

   ```
   vgw show revisions
   vgw load revision 20260115T102031.420466514Z
   vgw commit
   ```

### 17.3 Why is a tunnel down?

Go from the outside to the inside. The example is the VPN Connection `branch` on `OUT-0001`, from 198.51.100.1 to the peer 203.0.113.7.

1. **What does the gateway say?**

   ```
   vgw show status
   ```

   [How to read it](#vgw-show-status-vgw-show-status-other).

2. **What does the log say?**

   ```
   vgw show ike-log branch --lines 100
   ```

   | In the log | Mostly means |
   |---|---|
   | `retransmit ... of request`, `giving up` | The peer does not answer. Go on with step 3. |
   | `NO_PROPOSAL_CHOSEN` | The two ends have no common encryption settings. Compare the IKE and IPSec Crypto Profiles with the peer's. |
   | `AUTHENTICATION_FAILED` | The pre-shared key, the certificate or the ID (Local ID, Peer ID) does not match. |
   | `TS_UNACCEPTABLE` | The networks (Proxy IDs) differ between the two ends. |
   | `certificate invalid`, `certificate was revoked`, `no trusted ... public key found` | Expired or not valid yet, revoked, or from a CA that is not trusted. Compare with `vgw pki list`, and check the clock. |

   If the peer starts the tunnel and nothing shows up, look at the whole interface: `vgw show ike-log --interface OUT-0001`.

3. **Can the peer be reached?**

   ```
   vgw route-lookup --instance OUT-0001 203.0.113.7
   vgw ping --instance OUT-0001 --source 198.51.100.1 203.0.113.7
   ```

   Many firewalls do not answer pings, so a missing answer proves little.

4. **Do the packets go out, and does anything come back?**

   ```
   vgw capture --interface OUT-0001 --filter "host 203.0.113.7" --seconds 30
   ```

   Only outgoing packets: the peer or something on the way blocks UDP ports 500 and 4500. No packets at all: the gateway does not try; check that the VPN Connection is enabled and committed.

5. **The tunnel is up, but no traffic passes.** Ping from an Inside address to a host behind the peer, and look at the route:

   ```
   vgw route-lookup --instance VR-01 203.0.113.130
   vgw ping --instance VR-01 --source 192.0.2.129 203.0.113.130
   ```

   The route must lead to the VPN Connection's Tunnel Interface. If it does, and the counter `out` in `vgw show status` grows but `in` does not, the peer lacks the route back, or a firewall there refuses the traffic.

6. **As a last resort**, restart the negotiation. This takes down all tunnels of that interface:

   ```
   vgw restart ike OUT-0001
   ```

### 17.4 Certificates from request to use

**With a CA on this gateway** (the simplest way when you run both ends):

1. Make the CA and a certificate for this gateway. Put the Local Address, or the Local ID if you use another, into `--san`:

   ```
   vgw pki ca create site-ca
   vgw pki cert issue gw1 --ca site-ca --san 198.51.100.1,gw1.example.net
   ```

2. On the peer, make a key and a certificate request. Copy the request to the gateway, and sign it:

   ```
   vgw pki sign branch-fw branch.csr --ca site-ca --san 203.0.113.7 > branch.pem
   vgw pki cert show site-ca > site-ca.pem
   ```

3. Import `branch.pem` and `site-ca.pem` on the peer.
4. Change the VPN Connection's authentication: in the web interface on the tab Authentication, or with `vgw edit` in two places. In the common part:

   ```yaml
   vpn_connections:
     - name: branch
       auth: {local: {method: certificate}, peer: {method: certificate, ca: site-ca}}
   ```

   and in this gateway's section, where the certificate is named:

   ```yaml
   gateways:
     - uuid: ...
       vpn_connections:
         - name: branch
           local_cert: gw1
   ```

   Leave the other lines of the VPN Connection as they are.

5. Check and commit: `vgw validate`, `vgw commit`, `vgw show status`.

**With a certificate from another CA:**

`vgw` has no command that makes a request for the gateway itself. Make the key and the request with OpenSSL, on any computer you trust:

```
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -noenc \
  -keyout gw1-key.pem -out gw1.csr -subj "/CN=gw1.example.net" \
  -addext "subjectAltName=DNS:gw1.example.net,IP:198.51.100.1"
```

Send `gw1.csr` to the CA. When the certificate comes back:

```
vgw pki cert import gw1 gw1.pem gw1-key.pem
vgw pki trust import peer-ca ca.pem
shred -u gw1-key.pem
```

`peer-ca` is the CA that issued the **peer's** certificate. Give the gateway's CA certificate to the peer in the same way. Then go on with step 4 above, with `ca: peer-ca`. If that CA publishes a revocation list, import it too: `vgw pki crl import peer-ca ca.crl`.

### 17.5 Revoke a certificate

1. Find the CA and the serial, the number after `issued`:

   ```
   vgw pki list
   ```

2. Revoke it:

   ```
   vgw pki revoke site-ca 3
   ```

3. End the tunnel that is up with it. Disable or remove the VPN Connection and commit, or:

   ```
   vgw restart ike OUT-0001
   ```

4. If the device is to come back, let it make a **new** key and request, and sign that under a new name.

If the certificate is from a CA that is not on this gateway, that CA must revoke it. Then import its new list with `vgw pki crl import`.

### 17.6 Back up and restore

**By hand**

```
vgw bundle export /root/gw1-2026-01-15.bundle
vgw bundle show /root/gw1-2026-01-15.bundle
```

Copy the file to another machine. Keep the passphrase in a different place.

**On a schedule**

1. `vgw backup status` shows the gateway's key. Add it to `authorized_keys` of a user on your SFTP server.
2. Enter the server, its host key, the schedule and a passphrase in the web interface under System, Backups.
3. `vgw backup test`, then `vgw commit`, then `vgw backup run`.
4. Download one of the files now and then and open it with `vgw bundle show`. A backup that was never opened is only a hope.

**Restore, on the same or on new hardware**

1. Install a gateway of the same release or a newer one, and set it up with the wizard. Any password will do; it is replaced.
2. Switch off the old gateway. The two must never run at the same time.
3. Copy the bundle to `/root`, then, best on the console:

   ```
   vgw bundle import /root/gw1-2026-01-15.bundle
   ```

4. On new hardware, give the labels to the interfaces and commit:

   ```
   vgw show ports
   vgw label set OUT-0001 enp2s0
   vgw label set IN-0001 enp3s0
   vgw commit
   ```

5. Log in with an account from the bundle.

To go back only to an earlier configuration, you need no bundle: use a revision ([17.2](#172-commit-a-configuration-safely)).

### 17.7 Add an admin, and reset a second factor

Add alice, who may configure the gateway but not manage accounts:

```
vgw admin create alice --role admin
```

Give her the password in a safe way. At her first login in the web interface she connects her authenticator app.

When she has lost her phone, make sure that it is really her who asks, then:

```
vgw admin reset-mfa alice
```

At her next login she sets up a new one. If the password may be known to somebody else too, set a new one first: `vgw admin password alice`. The same command lets her in again when logins to her account are refused after too many failed ones.

**Nobody can log in any more?** Log in at the gateway's console with the operating system's account, and use the same commands for `admin`, with `sudo`.

**A superuser's computer is lost, or the superuser leaves.** Take the key away, or the whole account. Both end the open SSH sessions at once, and in a cluster on the other member too:

```
vgw admin key list alice
vgw admin key delete alice 1
vgw admin delete alice
```

### 17.8 Form a cluster

1. Set up both gateways with the same release and their management interfaces in the same subnet. The **first** one keeps its configuration, certificates and accounts; the **second** one loses its own. If in doubt, run `vgw bundle export` on the second.
2. On the first gateway:

   ```
   vgw cluster establish
   ```

   Make up a one-time password. Copy the line that begins with `vgw cluster join`.
3. On the second gateway, within 15 minutes, run that line and type the same password:

   ```
   vgw cluster join 192.0.2.11 1A2B-3C4D-5E6F-7081-92A3
   ```

4. On either one, check that everything is `the same on both`:

   ```
   vgw cluster
   ```

5. If it says `NOT TAKEN`, a label is mostly missing on the second gateway. There, run `vgw show ports` and `vgw label set`. The configuration is then offered again by itself.
6. From now on, log in to the second gateway with an account of the first. Enter the second gateway's own addresses: in the web interface, choose it in the Gateway bar.

### 17.9 Settle a conflict between the members

`vgw cluster` says `BOTH MEMBERS WERE CHANGED`: both were changed while they could not reach each other.

1. Compare. Run this on both and look at the differences:

   ```
   vgw show revisions
   vgw show running
   ```

2. Decide whose changes are more important. The other ones must be made again by hand, so save them: `vgw show running > mine.yaml`.
3. On the gateway whose data is to stay:

   ```
   vgw cluster resolve mine
   ```

   or, on the other one, `vgw cluster resolve theirs`. Do only one of the two.
4. Check with `vgw cluster`, and make the lost changes again.

**A configuration mismatch is something else.** It means that the configuration holds values for another machine and none for this one, for example after a card or a whole machine was replaced. `vgw show status` then begins with `CONFIGURATION MISMATCH`. It can only be resolved in the web interface, under System, Configuration Mismatch, where you say which gateway of the configuration this machine is.
