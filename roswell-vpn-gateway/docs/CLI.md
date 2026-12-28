# Roswell VPN Gateway: command line reference

This document describes all the commands that an admin can type on a gateway. It was written for release 1.12.0.

- [1. Introduction](#1-introduction)
- [2. All commands at a glance](#2-all-commands-at-a-glance)
- [3. Configuration](#3-configuration)
- [4. Interfaces](#4-interfaces)
- [5. Certificates](#5-certificates)
- [6. Certificates of the web interface](#6-certificates-of-the-web-interface)
- [7. Admin accounts](#7-admin-accounts)
- [8. Cluster](#8-cluster)
- [9. Backups and replacement hardware](#9-backups-and-replacement-hardware)
- [10. Status and monitoring](#10-status-and-monitoring)
- [11. Maintenance](#11-maintenance)
- [12. Troubleshooting](#12-troubleshooting)
- [13. Other `vgw` commands](#13-other-vgw-commands)
- [14. `vgw-init`: examine and convert a machine](#14-vgw-init-examine-and-convert-a-machine)
- [15. `vgw-setup`: the setup wizard](#15-vgw-setup-the-setup-wizard)
- [16. Service programs](#16-service-programs)
- [17. Common tasks](#17-common-tasks)

The addresses, names and keys in the examples are not real. Long output is shortened.

---

## 1. Introduction

### 1.1 The programs

| Program | Use it to |
|---|---|
| `vgw` | Operate a gateway: configuration, certificates, accounts, cluster, status and troubleshooting. You use this program every day. |
| `vgw-setup` | Set up a new gateway with a wizard. The wizard asks for all the data that it must have. |
| `vgw-init` | Examine a machine. Convert it into a gateway without the wizard, or keep a setup (`vgw-init confirm`). |
| `vgwd` and others | The services of the gateway. They start automatically. Refer to [section 16](#16-service-programs). |

`vgw` does not change anything itself. It sends each request to the service `vgwd`. `vgwd` does the work and answers. If `vgwd` does not run, `vgw` can show only its help and its version.

### 1.2 Who can run them

All commands must run as root. On a gateway that the wizard set up, root cannot log in. Log in as an admin and put `sudo` before the command.

```
$ sudo vgw show status
```

You can log in in two ways:

- At the console of the gateway, with the account of the operating system (`admin` if the wizard made it).
- With SSH through the management interface, with a **superuser** account of the gateway and one of its SSH keys: [`vgw admin key add`](#vgw-admin-key-add). SSH accepts only a public key, never a password, for all accounts. Accounts with other roles cannot log in with SSH.

The programs are in `/usr/sbin`. The package adds that directory to the `PATH` of login shells. If a shell still shows "command not found", use the full path. For example: `sudo /usr/sbin/vgw show status`.

The examples below do not show `sudo`.

### 1.3 How changes work

The gateway keeps two configurations:

- The **running** configuration. The gateway uses this configuration now.
- The **candidate** configuration. You prepare changes in the candidate. Before you change something, the candidate is the same as the running configuration.

The steps are always the same:

1. **Change the candidate**: use `vgw edit`, `vgw load`, `vgw web certificate set` or the web interface. The gateway does not change yet. There is only one candidate. The changes that you prepare on the command line also show in the web interface. The changes that you prepare in the web interface also show on the command line.
2. **Examine the candidate**: use `vgw validate`.
3. **Commit the candidate**: use `vgw commit`. To remove your changes, use `vgw discard`.
4. **Confirm, if the gateway asks**: a commit can change who or what can reach the management interface. After such a commit, run `vgw confirm` from a new session in 5 minutes. If you do not, the gateway undoes the commit. Thus you cannot lock yourself out by mistake.

When you commit, the gateway keeps the configuration that it replaces as a **revision**. The gateway keeps the last 50 revisions. You can load each of them again.

Some commands do not use the candidate and **take effect immediately**: accounts, certificates, cluster, VLAN sub-interfaces, the label of one more management interface, updates, backups, alerts, restarts and bundles. Each section below tells which type of command it is, and each group of `vgw help` tells it in its heading.

A command that changed something tells you which type it is, in its last line:

| Last line | Meaning |
|---|---|
| `This change is in the candidate. To use it: vgw commit` | The gateway does not use the change yet. |
| `The label is set. The gateway uses it at the next commit: vgw commit` | `vgw label set` for a data interface. The label is recorded immediately, and the gateway moves the interface at the next commit. |
| `This change occurred immediately. It is not part of a commit.` | The gateway uses the change now. `vgw discard` does not undo it. |

A command that starts something that continues (an update, a restart, a join) tells you how to see the result.

### 1.4 In a cluster

Two gateways in a cluster share one configuration, one set of certificates and one set of admin accounts. When you commit, change a certificate or change an account on one member, that member sends the change to the other member. Work on only one member at a time.

Status commands show the gateway that you are logged in to. [`vgw show status other`](#vgw-show-status-vgw-show-status-other) and the option `--other` of the [troubleshooting commands](#12-troubleshooting) ask the other member.

### 1.5 Help and completion

- `vgw help` (also `vgw -h` and `vgw --help`) shows all commands, in groups: Configuration, Interfaces, Certificates, Users, Cluster, Status, Monitoring, Maintenance and Troubleshooting.
- `vgw help <word>` shows only the commands that start with that word. For example, `vgw help pki` shows the commands for certificates. `vgw pki --help` does the same.
- If you type `vgw` with a command that it does not know, it tells you so in one line. Then it shows the commands that start with the same word, and the line `For all commands: vgw help`. The exit status is 2.
- In bash, the Tab key completes commands and options, also after `sudo`. The Debian package `bash-completion` is necessary for this. For root (for example after `sudo -i`), Tab also completes the names that the gateway has: VPN Connections, Virtual Routers, interfaces, BGP neighbors, revisions, certificates and accounts.

### 1.6 Exit status

For scripts:

| Status | Meaning |
|---|---|
| 0 | The command was successful. |
| 1 | The command was not successful, or it was successful with problems. The causes: the gateway refused, an examination found problems, a question did not get the answer yes, or `vgwd` does not answer. The reason is on standard error. |
| 2 | `vgw` did not understand the command: a wrong word, an argument that is missing or an unknown option. |

Know these two cases:

- `vgw load`, `vgw edit` and `vgw web certificate set` stop with status 1 if the new candidate has problems. **But the candidate is saved.**
- `vgw ping` and `vgw traceroute` stop with status 0 also if no answer came. Read their output.

### 1.7 Passwords in scripts

Some commands must have a password or a passphrase. They ask for it two times and do not show it. If standard input is not a terminal, they do not ask. They read it one time from standard input:

```
vgw admin password alice < /root/new-password
```

Do not put a password on the command line. Other users of the machine can see it, and the shell keeps it in its history.

### 1.8 Messages that all `vgw` commands can give

| Message | Meaning |
|---|---|
| `cannot connect to vgwd. Make sure that vgwd runs and that you are root` | You did not type `sudo`, or the service does not run. Examine the service with `systemctl status roswell-vgwd.service`. |
| `cannot connect to the API server. Make sure that vgwd runs and that you are root` | The same, for `vgw admin`. |
| `vgwd did not answer` | `vgwd` did not answer in time, or it stopped during the work. Look at `vgw show system-log`. |
| `problem: ...` | Something in the configuration is wrong. The text gives the object and what to change. |

### 1.9 What only one of the two can do

The web interface and the command line do the same things, with these exceptions:

| Only in the web interface | Only on the command line |
|---|---|
| The test of an LDAP, RADIUS or TACACS+ server (Users, Authentication, Test) | [`vgw restart ike`](#vgw-restart-ike): only root on the gateway can restart the IKE daemons. The watchdog's note in the web interface shows the command. |
| The forms for each object: on the command line, an object is a part of the configuration text ([`vgw edit`](#vgw-edit), [`vgw load`](#vgw-load)) | [`vgw cluster rehome`](#vgw-rehome), [`vgw bundle import`](#vgw-bundle-import), [`vgw-init`](#14-vgw-init-examine-and-convert-a-machine) and [`vgw-setup`](#15-vgw-setup-the-setup-wizard) |
| The BGP and OSPF status in full: the BGP table, the detail of one neighbor, the OSPF interfaces, routes and database | |

### 1.10 Names used in this document

| Word | Meaning |
|---|---|
| **Management** | The network that admins use to control the gateway. Its interface has the label `Mgmt`. Other management interfaces have the labels `Mgmt-02`, `Mgmt-03` and so on. |
| **Outside interface** | An interface that faces the internet or the peers. VPN tunnels end here. Labels `OUT-0001` to `OUT-0998`. |
| **Inside interface** | An interface that faces your own networks. Labels `IN-0001` to `IN-9999`. |
| **Tunnel Interface** | The point where the traffic of a VPN Connection goes into and out of the tunnel: `TUN-0001` and so on. |
| **Virtual Router** | A separate routing table for Inside and Tunnel Interfaces: `VR-01` and so on. |
| **VPN Connection** | One tunnel to one peer, with its addresses, authentication and encryption settings. |
| **IKE daemon** | The process that negotiates tunnels. Each Outside interface with a VPN Connection has its own IKE daemon. |

---

## 2. All commands at a glance

The column "Takes effect" has three values:

- **reads**: nothing changes.
- **candidate**: the change takes effect at the next `vgw commit`.
- **immediately**: the change takes effect when the command is complete.

| Command | What it does | Takes effect |
|---|---|---|
| [`vgw show candidate`](#vgw-show-candidate-vgw-show-running) | The configuration that you prepare | reads |
| [`vgw show running`](#vgw-show-candidate-vgw-show-running) | The configuration that the gateway uses now | reads |
| [`vgw show revisions`](#vgw-show-revisions) | The configurations that ran before | reads |
| [`vgw show revision`](#vgw-show-revision) | One of them | reads |
| [`vgw show changes`](#vgw-show-changes) | What a commit will change | reads |
| [`vgw load`](#vgw-load) | Replace the candidate with a file | candidate |
| [`vgw load revision`](#vgw-load-revision) | Replace the candidate with an earlier configuration | candidate |
| [`vgw edit`](#vgw-edit) | Change the candidate in an editor | candidate |
| [`vgw validate`](#vgw-validate) | Examine the candidate | reads |
| [`vgw commit`](#vgw-commit) | Commit the candidate | immediately |
| [`vgw discard`](#vgw-discard) | Discard the candidate | immediately |
| [`vgw confirm`](#vgw-confirm) | Keep a commit that waits for a confirmation | immediately |
| [`vgw mismatch`](#vgw-mismatch-vgw-mismatch-take-over) | Does the configuration belong to another gateway? | reads |
| [`vgw mismatch take-over`](#vgw-mismatch-vgw-mismatch-take-over) | Make this gateway a gateway of the configuration | immediately |
| [`vgw show ports`](#vgw-show-ports) | The Ethernet interfaces and their labels | reads |
| [`vgw label set`](#vgw-label-set) | Give an interface its label | immediately (used at the next commit) |
| [`vgw label clear`](#vgw-label-clear) | Remove a label | immediately |
| [`vgw vlan add`](#vgw-vlan-add) | Make a VLAN sub-interface | immediately |
| [`vgw vlan delete`](#vgw-vlan-delete) | Remove a VLAN sub-interface | immediately |
| [`vgw pki list`](#vgw-pki-list) | All CAs and certificates | reads |
| [`vgw pki ca create`](#vgw-pki-ca-create) | Make a CA of this gateway | immediately |
| [`vgw pki cert issue`](#vgw-pki-cert-issue) | Make a certificate for this gateway | immediately |
| [`vgw pki cert import`](#vgw-pki-cert-import) | Import this gateway's certificate from another CA | immediately |
| [`vgw pki cert show`](#vgw-pki-cert-show) | Show a certificate | reads |
| [`vgw pki peer import`](#vgw-pki-peer-import) | Import a peer's own certificate | immediately |
| [`vgw pki trust import`](#vgw-pki-trust-import) | Trust a CA | immediately |
| [`vgw pki sign`](#vgw-pki-sign) | Sign a peer's certificate request | immediately |
| [`vgw pki signed`](#vgw-pki-signed) | Show a signed certificate again | reads |
| [`vgw pki revoke`](#vgw-pki-revoke) | Revoke a certificate | immediately |
| [`vgw pki crl import`](#vgw-pki-crl-import) | Import another CA's revocation list | immediately |
| [`vgw pki crl renew`](#vgw-pki-crl-renew) | Sign a CA's revocation list again | immediately |
| [`vgw pki cert delete`](#vgw-pki-cert-delete-vgw-pki-peer-delete-vgw-pki-ca-delete-vgw-pki-trust-delete) | Remove a certificate of this gateway | immediately |
| [`vgw pki peer delete`](#vgw-pki-cert-delete-vgw-pki-peer-delete-vgw-pki-ca-delete-vgw-pki-trust-delete) | Remove a peer's certificate | immediately |
| [`vgw pki ca delete`](#vgw-pki-cert-delete-vgw-pki-peer-delete-vgw-pki-ca-delete-vgw-pki-trust-delete) | Remove a CA of this gateway | immediately |
| [`vgw pki trust delete`](#vgw-pki-cert-delete-vgw-pki-peer-delete-vgw-pki-ca-delete-vgw-pki-trust-delete) | Remove a trusted CA | immediately |
| [`vgw web certificate`](#vgw-web-certificate) | The certificates the web interface uses | reads |
| [`vgw web certificate set`](#vgw-web-certificate-set) | Select them | candidate |
| [`vgw admin list`](#vgw-admin-list) | The admin accounts | reads |
| [`vgw admin create`](#vgw-admin-create) | Add an account | immediately |
| [`vgw admin password`](#vgw-admin-password) | Set a new password | immediately |
| [`vgw admin role`](#vgw-admin-role) | Give an account another role | immediately |
| [`vgw admin reset-mfa`](#vgw-admin-reset-mfa) | Forget the second factor | immediately |
| [`vgw admin delete`](#vgw-admin-delete) | Remove an account | immediately |
| [`vgw admin allow`](#vgw-admin-allow) | Let a second name of a RADIUS or TACACS+ server log in | immediately |
| [`vgw admin key list`](#vgw-admin-key-list) | The SSH keys of the superusers | reads |
| [`vgw admin key add`](#vgw-admin-key-add) | Let a superuser log in with SSH with a key | immediately |
| [`vgw admin key delete`](#vgw-admin-key-delete) | Remove a key | immediately |
| [`vgw admin key check`](#vgw-admin-key-check) | Which superusers have no key | reads |
| [`vgw cluster`](#vgw-cluster) | This gateway's part in a cluster | reads |
| [`vgw cluster establish`](#vgw-cluster-establish) | Wait for a second gateway to join | immediately |
| [`vgw cluster join`](#vgw-cluster-join) | Join the first gateway | immediately |
| [`vgw cluster leave`](#vgw-cluster-leave) | Leave the cluster | immediately |
| [`vgw cluster resolve`](#vgw-cluster-resolve) | Select the member whose data stays | immediately |
| [`vgw cluster rehome`](#vgw-rehome) (also `vgw rehome`) | Find the other member after its address changes | immediately |
| [`vgw show cluster-addresses`](#vgw-show-failover) (also `vgw show failover`) | The cluster addresses | reads |
| [`vgw cluster release`](#vgw-failover-release) (also `vgw failover release`) | Give the cluster addresses to the other member | immediately |
| [`vgw backup status`](#vgw-backup-status) | The last scheduled backup, and the key | reads |
| [`vgw backup test`](#vgw-backup-test) | Test the backup server | reads |
| [`vgw backup run`](#vgw-backup-run) | Make a backup now | immediately |
| [`vgw bundle export`](#vgw-bundle-export) | Write the whole gateway to an encrypted file | immediately |
| [`vgw bundle show`](#vgw-bundle-show) | What a bundle contains | reads |
| [`vgw bundle import`](#vgw-bundle-import) | Become the gateway of a bundle | immediately |
| [`vgw show status`](#vgw-show-status-vgw-show-status-other) | The VPN tunnels | reads |
| [`vgw show status --other`](#vgw-show-status-vgw-show-status-other) | The same on the other cluster member | reads |
| [`vgw show bgp`](#vgw-show-bgp) | BGP neighbors, and the routes exchanged with one | reads |
| [`vgw show ospf`](#vgw-show-ospf) | OSPF neighbors | reads |
| [`vgw show bfd`](#vgw-show-bfd) | BFD sessions | reads |
| [`vgw show routes`](#vgw-show-routes) | The routing tables | reads |
| [`vgw show lldp`](#vgw-show-lldp) | The devices heard over LLDP | reads |
| [`vgw show filter`](#vgw-show-filter) | The packet filter | reads |
| [`vgw alerts status`](#vgw-alerts-status) | The last alerts that this gateway sent | reads |
| [`vgw alerts test`](#vgw-alerts-test) | Send a test alert | immediately |
| [`vgw show watchdog`](#vgw-show-watchdog) | What the watchdog restarted | reads |
| [`vgw show updates`](#vgw-show-updates) | Updates of the operating system | reads |
| `vgw show admins`, `certificates`, `cluster`, `backup`, `alerts`, `web-certificate` | The same as `vgw admin list`, `vgw pki list`, `vgw cluster`, `vgw backup status`, `vgw alerts status` and `vgw web certificate`: you can read each subject with `vgw show` | reads |
| [`vgw update`](#vgw-update) | Install all waiting updates now | immediately |
| [`vgw update check`](#vgw-update-check) | Refresh the package lists now | immediately |
| [`vgw system restart`](#vgw-system-restart) | Restart the gateway | immediately |
| [`vgw system shutdown`](#vgw-system-shutdown) | Shut down the gateway | immediately |
| [`vgw bgp refresh`, `resend`, `reset`](#vgw-bgp-refresh-vgw-bgp-resend-vgw-bgp-reset) | Ask a BGP neighbor for its routes again, send ours again, reset the session | immediately |
| [`vgw restart ike`](#vgw-restart-ike) | Restart IKE daemons | immediately |
| [`vgw ping`](#vgw-ping) | Ping | reads |
| [`vgw traceroute`](#vgw-traceroute) | Trace the path to an address | reads |
| [`vgw route-lookup`](#vgw-route-lookup) | The path that a packet will take | reads |
| [`vgw show arp`](#vgw-show-arp) | The devices on the connected networks | reads |
| [`vgw show counters`](#vgw-show-counters) | Packet counters per interface | reads |
| [`vgw show ike-log`](#vgw-show-ike-log) | The IKE log | reads |
| [`vgw show audit-log`](#vgw-show-audit-log) | Logins and the actions of admins | reads |
| [`vgw show system-log`](#vgw-show-system-log) | The log of the gateway's services | reads |
| [`vgw capture`](#vgw-capture) | Capture packets | reads |
| [`vgw version`](#vgw-version), [`vgw help`](#vgw-help) | Release, help | reads |
| [`vgw-init check`](#vgw-init-check) | Can this machine become a gateway? | reads |
| [`vgw-init apply`](#vgw-init-apply) | Convert it | immediately |
| [`vgw-init confirm`](#vgw-init-confirm) | Keep the setup | immediately |
| [`vgw-init unit`](#vgw-init-unit) | Write the service files again (used by upgrades) | immediately |
| [`vgw-init update`](#vgw-init-update) | Install the updates that vgwd asked for (used by the update service) | immediately |
| [`vgw-init version`](#vgw-init-version) | Release | reads |
| [`vgw-setup`](#15-vgw-setup-the-setup-wizard) | The setup wizard | when you select Apply |

---

## 3. Configuration

### `vgw show candidate`, `vgw show running`

Shows the configuration that you prepare (the candidate) or the running configuration as text (YAML). You can save the output, change it and give it to `vgw load`.

```
vgw show candidate [--secrets]
vgw show running [--secrets]
```

| Option | Meaning |
|---|---|
| `--secrets` | Show pre-shared keys, passwords and other secrets in clear text. Without this option, each secret shows as `********`. |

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
(the candidate is not the same as the running configuration. "vgw commit" makes it the running configuration)
```

The text has two parts. The first part has the data that is common to the whole cluster. Under `gateways:`, each gateway has a section with its own data:

- the addresses of its interfaces
- its routes, BGP and OSPF
- its own end of each VPN Connection (Outside interface, Local Address, Local ID, certificate).

A gateway that is not in a cluster has one section.

The last line shows only when there are changes that are not committed. It goes to standard error. Thus it does not go into a file that you make with `>`.

Do not send the output of `--secrets` by e-mail. This output is as sensitive as the keys themselves. Delete the files that you make from it.

**Errors:** `this release cannot read this configuration, so it cannot hide its secrets`: another release made the stored text. `--secrets` shows the text as it is stored.

**See also:** [`vgw edit`](#vgw-edit), [`vgw load`](#vgw-load)

### `vgw show revisions`

Shows the running configuration and the configurations that ran before it. The newest is first. The gateway keeps up to 50 earlier configurations.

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

- **Since**: the time when the configuration became the running configuration, in the time zone of the gateway.
- **By**: the person who made it the running configuration. `(vgw)` means that the change came from the command line. In a cluster, this column shows if a configuration came from the other member. If a configuration came back because nobody confirmed a commit, the column shows `undone: ...`.
- **ID**: the name to use with `vgw show revision` and `vgw load revision`. The ID is the time when the gateway *replaced* the configuration, in UTC. Thus the ID is not the same as "Since".

A dash means that the gateway did not record the value.

**See also:** [`vgw load revision`](#vgw-load-revision)

### `vgw show revision`

Shows one earlier configuration.

```
vgw show revision <id> [--secrets]
```

| Argument | Meaning |
|---|---|
| `<id>` | The ID from `vgw show revisions`. |
| `--secrets` | Show secrets in clear text, with the values of that time. |

**Changes:** nothing.

```
vgw show revision 20260115T102031.420466514Z > before.yaml
```

**Errors:** `no revision "..."`: the ID is wrong, or the gateway deleted the revision because more than 50 newer revisions exist.

### `vgw show changes`

Shows what the candidate changes: the lines that a commit adds to the running configuration and the lines that it removes. Keys, passwords and secrets show as `********`.

```
vgw show changes [<id>]
```

| Argument | Meaning |
|---|---|
| `<id>` | The ID of a revision from `vgw show revisions`. The command then shows what is different in the running configuration since that revision. |

```
# vgw show changes
      tunnel_interface: TUN-0001
      ike_crypto: default
-     peer_address: 192.0.2.3
+     peer_address: 192.0.2.33
      psk: '********'
      proxy_ids:
...
1 line(s) added, 1 removed. To use the candidate: vgw commit. To drop the changes: vgw discard.
```

A line that starts with `-` is in the running configuration only. A line that starts with `+` is in the candidate only. Two lines before and after each change show where it is, and `...` is in the place of lines that are the same. If there is no change, the command shows `The candidate is the same as the running configuration.`

There is only one candidate, and the web interface changes the same one. Thus this command also shows the changes that another admin made and did not commit. In the web interface: Changes.

### `vgw load`

Replaces the whole candidate with the configuration in a file.

```
vgw load <file>
vgw load -
```

| Argument | Meaning |
|---|---|
| `<file>` | A configuration in the format that `vgw show` gives. `-` reads it from standard input. |

**Changes:** only the candidate. The gateway continues to operate as before until `vgw commit`. If a candidate was already there, `vgw load` overwrites it.

**The file must be complete.** All that is not in the file is removed from the candidate. Start from `vgw show candidate`, not from an empty file.

**Secrets:** where the file has `********`, the gateway puts in the secret that it already has for the object with the same name. Thus you can save, change and load a configuration, and you do not see its secrets. For a new object or an object with a new name, you must write the secret itself.

The gateway puts in the pre-shared key of a VPN Connection only for the peer that the key is for. This peer has the same peer addresses (or some of them), the same peer ID and the same Local ID. If you change one of these, write the key too. This is also necessary when you remove the end of this gateway and put it back with another Local ID. The value of an address object counts as an address.

**Changes of other admins:** `vgw load` replaces the candidate that is there. It also replaces a candidate that another admin changed after you saved your file. `vgw edit` does not do this.

```
# vgw show candidate > new.yaml
# nano new.yaml
# vgw load new.yaml
The text is loaded as the candidate and is valid. To commit it, use "vgw commit".
```

If there are problems, the gateway also saves the candidate, and the exit status is 1:

```
# vgw load new.yaml
The text is loaded as the candidate. It has problems, so you cannot commit it yet:
problem: VPN Connection branch: certificate "gw1" is not in the PKI
```

**Errors**

| Message | Meaning |
|---|---|
| `the configuration cannot be read: ...` | The text is not valid YAML, or the name of a setting is wrong. The gateway did not load the file. |
| `... The configuration has no anchors (&) and aliases (*)` | The gateway does not accept these YAML shortcuts. Write the value at each place where it is used. The gateway did not load the file. |
| `... type its pre-shared key again. The key that the gateway kept is for a different peer address or a different identity` | The peer address or an ID of this VPN Connection changed. Write its key in the file. The gateway did not load the file. |
| `the configuration is larger than 4 MB as text` | The gateway did not load the file. |
| `problem: ... the two pre-shared keys are the same. Give only one key` | `psk` and `peer_psk` have the same value. Remove `peer_psk`. Then the gateway uses one key in the two directions. |
| `problem: SNMP user ...: the authentication passphrase and the privacy passphrase must be different` | Give the user two different passphrases. |
| `******** is a placeholder for a value that the gateway keeps, but the gateway keeps no value for: ...` | The gateway has no secret for the object with that name. Write the secret in the file. The gateway did not load the file. |
| `this file is in the old format, with no sections for each gateway ...` | The file does not have a section for each gateway. If the gateway loads it, the values of the other cluster member are lost. Start from `vgw show candidate`. |

**See also:** [`vgw validate`](#vgw-validate), [`vgw commit`](#vgw-commit)

### `vgw load revision`

Makes an earlier configuration the candidate. Use this command to go back to an earlier configuration.

```
vgw load revision <id>
```

**Changes:** only the candidate. If a candidate waits, this command replaces it. `vgw commit` makes it the running configuration.

```
# vgw load revision 20260115T102031.420466514Z
Revision 20260115T102031.420466514Z is now the candidate. Examine it with "vgw show candidate". Then use "vgw commit" or "vgw discard".
```

Certificates and admin accounts are not part of the configuration. Thus they do not go back with it.

**Errors:** `no revision "..."`, or `revision ... cannot be read as a configuration of this release`.

**See also:** [`vgw show revisions`](#vgw-show-revisions)

### `vgw edit`

Opens the candidate in a text editor. When you save and close the editor, the result becomes the candidate, as with `vgw load`.

```
vgw edit
```

The editor is the program in the environment variable `EDITOR`. If `EDITOR` is not set, the editor is `nano`. `EDITOR` must be the name of a program without options. `sudo` does not give the variable to the command. Use this command:

```
sudo env EDITOR=vim vgw edit
```

**Changes:** only the candidate. If you do not change anything, `vgw edit` shows `There is no change.` and does nothing. Secrets show as `********`. To keep a secret, do not change its `********`.

Another person can change the candidate while your editor is open, for example in the web interface. In that case, `vgw` does not load your text, because your text will undo that change. `vgw` tells you this, with the name of that person. It keeps your text in a file. Run `vgw edit` again and make your change there.

**Errors:** the same as for [`vgw load`](#vgw-load). If `vgw` cannot read the text (for example, because the indentation is wrong), it tells you what is wrong. Then it asks if you want to change the text again. If you do not, `vgw` **keeps** your text in a file that only root can read. It shows the name of the file:

```
Nothing was loaded. Your text is kept in /tmp/vgw-candidate-1234567890.yaml. Correct it there, then run "vgw load /tmp/vgw-candidate-1234567890.yaml". After this, delete the file. It contains all secrets that you typed.
```

### `vgw validate`

Examines the candidate. It does not commit the candidate.

```
vgw validate
```

**Changes:** nothing. The command shows all problems, not only the first. If there is a problem, the exit status is 1.

```
# vgw validate
problem: management: admin network 192.0.2.5/24 has host bits set; did you mean 192.0.2.0/24?
problem: label IN-0002 ...
```

| Problem | What to do |
|---|---|
| `label ...` | The configuration uses a label that no interface of this gateway has. Use [`vgw label set`](#vgw-label-set). |
| `... is not in the PKI` | First, import or make the certificate or the CA. Refer to [section 5](#5-certificates). |
| `the local ID ... is not in certificate ...` | The Local ID of the VPN Connection must be one of the names in its certificate. The message shows these names. |
| `this configuration has values for ... and no values for this gateway` | The configuration is for other hardware. Correct this with [`vgw mismatch`](#vgw-mismatch-vgw-mismatch-take-over), or in the web interface, on System, Configuration Mismatch. |
| `... You cannot change the management addresses of a member` | Leave the cluster on the two gateways. Change the addresses. Then form the cluster again. |

### `vgw commit`

Makes the candidate the running configuration. First, the command examines the candidate. If there is a problem, the command does not change anything.

```
vgw commit
```

**Changes:** immediately. The gateway keeps the replaced configuration as a revision.

**Interrupts:**

- If the VPN Connection of a tunnel did not change, the tunnel stays up.
- The gateway closes a tunnel if its VPN Connection was removed or disabled. It also closes the tunnel if the VPN Connection got another peer, local address or Outside interface. The gateway tells the peer.
- If the settings of an IKE daemon change (for example, the interfaces that it uses), the gateway restarts the daemon. Then all tunnels of that Outside interface are negotiated again. The report shows `IKE daemon for OUT-0001 restarted`.
- If you select another web certificate, the web server restarts and stops for a short time.

The command waits until all the work is complete, for a maximum of 4 minutes.

```
# vgw commit
  interface OUT-0001 is enp2s0 in VR-OUT-0001
  interface IN-0001 is enp3s0 in VR-01
  Tunnel Interface TUN-0001 is in VR-01, for VPN Connection branch on OUT-0001
  routing configuration applied
  packet filter applied
  OUT-0001: 1 VPN Connection(s) loaded: branch
The commit is complete.
```

In a cluster, the last line of the report shows what the other member did: `The other member of the cluster: applied on gw2.`

**When a confirmation is necessary.** A commit can change the admin networks (who can reach the web interface and SSH). It can also change the management addresses, default gateways or static routes. Such a commit is **on trial**:

```
  The admin networks or the management addresses and routes changed. Before 10:25:31, open a new connection and CONFIRM that you can still reach the gateway. If you do not, the gateway undoes the change.
The commit is complete.
```

To keep the commit, do these steps:

1. Keep your session open.
2. Log in again in a second session.
3. In the second session, run [`vgw confirm`](#vgw-confirm) in 5 minutes.

If you do not, the gateway goes back to the configuration before. It keeps your configuration as the candidate, so that you can correct it. If the gateway restarts during that time, it also undoes the commit. If you remove all admin networks, all addresses can come in. A confirmation is not necessary for this change.

**Errors**

| Message | Meaning |
|---|---|
| `the candidate configuration has problems. Nothing changed` | The problems show above this message. |
| `the last commit is not confirmed yet` | Run `vgw confirm`, or wait until the gateway undoes the last commit. |
| `the other member of the cluster committed after this candidate was started ...` | Your candidate starts from an old configuration. Run `vgw discard` and make your change again. |
| `problem: ... (gw2, of release 1.11.3, will refuse it, and the two members will be different)` | Two secrets that must be different are the same. The release of the other member does not accept this. Change one of the secrets, or upgrade the other member first. If the message shows `of release that is not known now`, the other member did not answer after the service of this gateway started. |
| `commit failed: .... The running configuration was applied again` | The gateway could not put a part of the configuration into effect. The gateway went back to the configuration before. |
| `THE OTHER MEMBER OF THE CLUSTER DID NOT TAKE THIS CONFIGURATION` | The configuration is in effect on this member, but not on the other member. The reason shows after the message. Frequently, a label has no interface on the other member. |

**See also:** [`vgw confirm`](#vgw-confirm), [Commit a configuration safely](#172-commit-a-configuration-safely)

### `vgw discard`

Discards the candidate. The running configuration does not change.

```
vgw discard
```

**Changes:** the gateway deletes the candidate immediately and permanently. It also deletes the changes that other admins prepared in the web interface. If there are changes, the command asks first. The command says what it will do and asks `Continue? [y/N]`. With `--yes` or `-y`, in any place of the command, it does not ask. A script must use this option: without an answer, the command changes nothing and its exit status is 1.

```
# vgw discard
The changes that were not committed are discarded.
```

### `vgw confirm`

Keeps a commit that is on trial.

```
vgw confirm
```

Run it **from a new session** that you opened after the commit, or on the console of the gateway. A session that was already open does not prove anything. The packet filter lets open connections continue, also if it refuses new connections. The gateway refuses a confirmation from an old session, also with `sudo`. It also refuses a confirmation from inside `tmux` or `screen`, because there it cannot know the age of the connection. Run the command directly in the new session.

**Changes:** stops the 5-minute wait. In a cluster, the other member gets the configuration now.

```
# vgw confirm
The change is confirmed. It stays.
```

If no commit waits, the command shows `There is nothing to confirm.`

**Errors:** `this connection was open before the commit ...`: log in again in a new session and do the command again.

With `sudo`, the command is `sudo vgw confirm`.

This command is for commits. To confirm the first setup of a gateway, use [`vgw-init confirm`](#vgw-init-confirm).

### `vgw mismatch`, `vgw mismatch take-over`

Shows if the configuration belongs to another gateway, and makes this gateway a gateway of the configuration. This is necessary after you put a configuration on other hardware without a bundle.

```
vgw mismatch
vgw mismatch take-over <uuid> [--yes]
```

| Argument | Meaning |
|---|---|
| `<uuid>` | The UUID or the name of a gateway that `vgw mismatch` shows. |
| `--yes`, `-y` | Do not ask before the change. |

`vgw mismatch` shows `There is no configuration mismatch: the configuration belongs to this gateway.`, or each gateway of the configuration that is not a member, with its management addresses, interfaces and VPN Connections, and the command to take it over.

**`take-over` changes:** immediately, after a question. All values of that gateway in the configuration become the values of this gateway. In a cluster, the other member gets them too. The gateway uses them when each interface label of the configuration is on an interface: see [`vgw label set`](#vgw-label-set).

In the web interface: System, Configuration Mismatch.

---

## 4. Interfaces

The configuration never gives the name of a network interface of the operating system. It uses **labels**, for example `OUT-0001`. Each gateway knows which of its interfaces has which label. Thus the same configuration works on two gateways and on replacement hardware.

### `vgw show ports`

Lists the Ethernet interfaces and VLAN sub-interfaces.

```
vgw show ports
```

**Changes:** nothing in the configuration. If you add a network interface while the gateway runs, the gateway puts it with the unused interfaces when it first sees it.

```
# vgw show ports
INTERFACE  MAC                LINK     LABEL      INSTANCE     ADDRESSES
enp1s0     00:00:5e:00:53:01  up       Mgmt       default      192.0.2.11/24
enp2s0     00:00:5e:00:53:02  up       OUT-0001   VR-OUT-0001  198.51.100.1/24
enp3s0     00:00:5e:00:53:03  up       IN-0001    VR-01        192.0.2.129/26
enp4s0     00:00:5e:00:53:04  down     -          VR-HOLD
```

- **INTERFACE**: the name in the operating system. `vgw label set` and `vgw vlan add` use this name.
- **INSTANCE**: the location of the interface:
  - `default`: management.
  - `VR-OUT-...`: the routing instance of an Outside interface.
  - `VR-01` and so on: a Virtual Router.
  - `VR-HOLD`: the location of unused interfaces. These interfaces do not carry traffic.

A line `label without an interface: OUT-0002 (was enp5s0, 00:00:5e:00:53:05)` means that the interface with that label is not there now. Give the label to another interface.

### `vgw label set`

Gives a label to an interface.

```
vgw label set <label> <device>
```

| Argument | Meaning |
|---|---|
| `<label>` | `OUT-0001` to `OUT-0998` for an Outside interface, `IN-0001` to `IN-9999` for an Inside interface. Always use four digits and capital letters. `Mgmt-02` to `Mgmt-99` is for one more management interface. |
| `<device>` | The name of the interface from `vgw show ports`. |

**Changes:** the gateway records the label immediately. The gateway starts to use the interface at the next `vgw commit` of a configuration that uses the label. Exception: a label `Mgmt-02` to `Mgmt-99` takes effect immediately. In a cluster, the other member gives the same label to its interface with the same name, if that interface has no label yet.

```
# vgw label set OUT-0001 enp2s0
enp2s0 is now OUT-0001. It takes effect at the next commit.
# vgw label set Mgmt-02 enp4s0
enp4s0 is now Mgmt-02, in the management network from now on.
```

While a commit waits for a confirmation, a label `Mgmt-02` to `Mgmt-99` also waits. The answer tells you this.

**Errors**

| Message | Meaning |
|---|---|
| `"..." is not a label that can be assigned` | The format is wrong. Write `OUT-0001`, not `OUT-1` or `out-0001`. |
| `there is no Ethernet interface with the name ...` | Refer to `vgw show ports`. |
| `... already has the label ...` | One interface has only one label. First, clear the other label. |
| `... is the label of .... Clear it there first` | The label is on another interface that is still there. |
| `that is the management interface. It cannot have a different label` | Select another interface. |

### `vgw label clear`

Removes a label from its interface.

```
vgw label clear <label>
```

**Changes:** immediately. You can do this only if the running configuration does not use the label. Thus the command has no effect on traffic. The gateway removes one more management interface (`Mgmt-02` and higher) from the management network immediately. You cannot clear the first management interface.

```
# vgw label clear IN-0003
IN-0003 cleared.
```

**Errors:** `the running configuration uses IN-0003. Remove it there and commit first`. For one more management interface: `the running configuration has addresses for Mgmt-02. Remove them on the IP Address tab and commit first`.

### `vgw vlan add`

Makes a VLAN sub-interface on an Ethernet interface. The sub-interface is then a separate interface. You can give it a label, as for all other interfaces.

```
vgw vlan add <device> <number>
```

| Argument | Meaning |
|---|---|
| `<device>` | An Ethernet interface. It cannot be a management interface or another VLAN. |
| `<number>` | The VLAN number, 1 to 4094. |

**Changes:** immediately. But the new interface does not carry traffic until it has a label and a commit uses it. The command has no effect on other interfaces.

```
# vgw vlan add enp3s0 110
enp3s0.110 is VLAN 110 on enp3s0. Give it a label with "vgw label set".
# vgw label set IN-0002 enp3s0.110
enp3s0.110 is now IN-0002. It takes effect at the next commit.
```

**Errors:** `the VLAN number must be 1 to 4094`, `there is no Ethernet interface with the name ...`, `... is a management interface. Make a VLAN on a data interface`, `VLAN 110 on enp3s0 already exists, as enp3s0.110`.

### `vgw vlan delete`

Removes a VLAN sub-interface.

```
vgw vlan delete <device>
```

`<device>` is the name of the VLAN, for example `enp3s0.110`.

**Changes:** immediately. The VLAN must not have a label. Thus it is not in use.

```
# vgw vlan delete enp3s0.110
enp3s0.110 removed.
```

**Errors:** `... has the label IN-0002. Remove the label first` ([`vgw label clear`](#vgw-label-clear)); `... is not a VLAN made on this gateway`.

---

## 5. Certificates

These commands are for the certificates of VPN Connections. The gateway keeps four types:

| Type | What it is | In `vgw pki list` |
|---|---|---|
| **CA** | A certificate authority of this gateway. It can issue and revoke certificates. | `CA` |
| **Certificate** | A certificate of this gateway, with its private key. | `certificate` |
| **Peer certificate** | The certificate of a peer, without a key. The gateway accepts only that certificate. | `peer cert` |
| **Trusted CA** | A CA. The gateway accepts certificates from peers that this CA issued. Each CA of this gateway is also a trusted CA. | `trusted CA` |

These rules are the same for the four types:

- **Names**: you select the names. A name starts with a letter. It contains letters, digits, `-` and `_`. It has a maximum of 32 characters. The gateway refuses other names with `the name "..." is not valid`. You can use a name only one time in the four types.
- **They take effect immediately.** A commit is not necessary. The gateway uses a new certificate only when a VPN Connection gives its name and you commit that change.
- **They do not interrupt tunnels.** After a revocation list changes, the IKE daemons load the new data without a restart.
- **In a cluster**, the gateway sends the change to the other member, with the private keys.
- `vgw` reads the files. The files can be in all directories. PEM files are correct. A private key must not have a passphrase.
- If `vgw` cannot read a file, it tells you why (`open ...: no such file or directory`). Then it stops with status 1.
- If you give an option that a command does not have, the command refuses it with status 2 (`"vgw pki ca create" has no option --san. Its options are --cn, --key`). The command does not make anything.

### `vgw pki list`

Shows all items in the certificate store.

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

- The number after `issued` is the **serial**. `vgw pki signed` and `vgw pki revoke` use this number.
- `CRL until` is the last date on which you can renew the revocation list.
- A VPN Connection can use the names and addresses at the end of the line of a certificate as its Local ID.
- A line `Web interface of ...` shows after the list if an admin selected other certificates for the web interface of a gateway.
- `unreadable: ...` gives a file in the store that is damaged.

### `vgw pki ca create`

Makes a CA on this gateway. The gateway accepts certificates from peers that this CA issued.

```
vgw pki ca create <name> [--cn <common name>] [--key <type>]
```

| Argument | Default | Meaning |
|---|---|---|
| `<name>` | | The name of the CA on the gateway. |
| `--cn` | the name | The name that the gateway writes into the certificate of the CA. |
| `--key` | `ecdsa-p384` | `ecdsa-p384`, `ecdsa-p256`, `mldsa65` or `mldsa87`. The last two are post-quantum keys (ML-DSA). Use them only if all peers support them. |

The CA is valid for 10 years. The gateway makes its revocation list at the same time and renews the list automatically.

```
# vgw pki ca create site-ca --cn "Example VPN CA"
CA site-ca is created. The certificates that it issues are trusted.
```

The peers must have the certificate of the CA. To get it, use `vgw pki cert show site-ca`.

**Errors:** `a certificate or CA named "site-ca" already exists`; `there is no key type "..."`.

### `vgw pki cert issue`

Makes a key and a certificate for this gateway, signed by one of its CAs.

```
vgw pki cert issue <name> --ca <ca> [--cn <cn>] [--san <a,b,...>] [--key <type>]
```

| Argument | Default | Meaning |
|---|---|---|
| `<name>` | | The name of the certificate on the gateway. |
| `--ca` | necessary | A CA of this gateway. |
| `--cn` | the name | The common name in the certificate. |
| `--san` | none | The names and addresses of the certificate: IP addresses, host names or e-mail addresses. Put commas between them and no spaces. **Give the Local ID of the VPN Connection here.** If you did not set another Local ID, it is the Local Address. |
| `--key` | the type of the CA | `ecdsa-p256`, `ecdsa-p384`, `mldsa65` or `mldsa87`. Without this option, a CA with an ECDSA key uses `ecdsa-p256`, and an ML-DSA CA uses its own level. A CA signs only keys of its own type. |

The certificate is valid for 2 years. The gateway does not renew it automatically. To renew it, do these steps:

1. Make a new certificate with another name.
2. Select the new certificate in the VPN Connection.
3. Commit.
4. Delete the old certificate.

```
# vgw pki cert issue gw1 --ca site-ca --san 198.51.100.1,gw1.example.net
Certificate gw1 issued.
```

If the certificate of a VPN Connection is ML-DSA, the VPN Connection accepts only a peer that also signs with ML-DSA.

In the web interface, only a superuser can issue or sign a certificate for a name or an address of the web interface of the gateways. This command can do it, because root runs it.

**Errors:** `CA ...: no ca.pem` or a similar message: there is no CA with that name on this gateway (a trusted CA cannot issue certificates). `this CA has a post-quantum key (...). It signs only ML-DSA keys`: do not use `--key`.

### `vgw pki cert import`

Imports a certificate for this gateway that another CA issued, with its private key.

```
vgw pki cert import <name> <cert.pem> <key.pem>
```

After the certificate of the gateway, the certificate file can also contain the CA certificates above it. The gateway keeps these as trusted CAs with the names `<name>-chain1`, `<name>-chain2` and so on.

```
# vgw pki cert import gw1 gw1.pem gw1-key.pem
Certificate gw1 imported with its key.
```

After the import, delete the key file. The gateway has its own copy.

**Errors**

| Message | Meaning |
|---|---|
| `the key does not belong to the certificate` | The two files do not match. |
| `encrypted private keys are not supported. Remove the passphrase first` | Write the key without a passphrase. |
| `..., in the chain, is not a CA certificate` | The file contains a certificate that must not be there. |
| `..., in the chain, cannot be stored as ...: ... already exists` | Another object has that name. Select another `<name>`. |

### `vgw pki cert show`

Shows a certificate as PEM text, so that you can give it to a peer. It never shows a private key.

```
vgw pki cert show <name>
```

`<name>` can also be a peer certificate, a CA of this gateway or a trusted CA.

**Changes:** nothing.

```
# vgw pki cert show site-ca > site-ca.pem
```

**Errors:** `there is no certificate or CA with the name ...`.

### `vgw pki peer import`

Imports the certificate of one peer. The gateway then accepts that certificate and no other certificate ("pinning"). Use it if the peer has a self-signed certificate, or if you do not want to trust its full CA.

```
vgw pki peer import <name> <cert.pem>
```

The gateway uses only the first certificate in the file.

```
# vgw pki peer import partner partner.pem
Peer certificate partner imported.
```

When the peer renews its certificate, import the new certificate and select it in the VPN Connection. Until you do this, the tunnel cannot start.

### `vgw pki trust import`

Trusts a CA. The gateway can then accept peers that have a certificate from this CA.

```
vgw pki trust import <name> <ca.pem>
```

If the file contains more than one CA certificate, the gateway keeps the first as `<name>`. It keeps the others as `<name>-2`, `<name>-3` and so on.

```
# vgw pki trust import peer-ca example-ca.pem
CA peer-ca is now trusted.
```

The gateway uses a trusted CA only where the configuration gives its name. Thus the import alone does not let other persons or devices connect to the gateway.

**Errors:** `... is not a CA certificate. Import it as a peer certificate`: use [`vgw pki peer import`](#vgw-pki-peer-import).

### `vgw pki sign`

Signs a certificate request (CSR) of a peer with a CA of this gateway. Then it shows the certificate. The peer keeps its private key.

```
vgw pki sign <name> <request.pem> --ca <ca> [--san <a,b,...>]
```

| Argument | Default | Meaning |
|---|---|---|
| `<name>` | | Your name for this certificate in the list of the CA. |
| `<request.pem>` | | The request of the peer. |
| `--ca` | necessary | A CA of this gateway. |
| `--san` | from the request | The names and addresses that the gateway writes into the certificate. They **replace** the names and addresses of the request. |

The certificate is valid for 2 years. The CA keeps a copy.

```
# vgw pki sign branch-fw branch.csr --ca site-ca --san 203.0.113.7 > branch.pem
```

Before you sign the request, make sure that it comes from the peer. The gateway can accept all persons who have the certificate as that peer.

**Errors**

| Message | Meaning |
|---|---|
| `the file is not a certificate request, or its signature is not valid` | The file is wrong or damaged. |
| `the request names nothing` | Add `--san`. |
| `CA site-ca has a certificate named branch-fw already` | Select another name. You also cannot use the names of revoked certificates again. |
| `the RSA key of the request has ... bits. At least 2048 bits are necessary` | The peer must make a stronger key. |
| `this CA has a post-quantum key ...` | A CA signs only keys of its own type. |

### `vgw pki signed`

Shows again a certificate that `vgw pki sign` made.

```
vgw pki signed <ca> <serial>
```

`<serial>` is the number after `issued` in `vgw pki list`. It is hexadecimal, in capital or small letters.

**Changes:** nothing.

```
# vgw pki signed site-ca 3 > branch.pem
```

**Errors:** `CA site-ca keeps no signed certificate with the serial 2`: the number is wrong, or it is a certificate of this gateway. To show the certificates of this gateway, use `vgw pki cert show`.

### `vgw pki revoke`

Revokes a certificate that a CA of this gateway issued, for example because a device is lost. **You cannot undo this.**

```
vgw pki revoke <ca> <serial>
```

**Changes:** immediately, after a question. The command says what it will do and asks `Continue? [y/N]`. With `--yes` or `-y`, in any place of the command, it does not ask. A script must use this option: without an answer, the command changes nothing and its exit status is 1. The gateway signs the revocation list of the CA again and loads it.

**Interrupts:** the tunnel of the peer with that certificate, if it is up, on the two members of a cluster. The answer gives the tunnels that the gateway closed. The gateway also closes a tunnel if its peer uses an identity that the gateway does not know from this CA. If the certificate of that peer is good, the tunnel comes back automatically. Other tunnels do not change.

```
# vgw pki revoke site-ca 4
  VPN Connection branch-fw: IKE SA #12 with 203.0.113.7 closed (a certificate of its peer's is revoked). The peer confirmed the delete
Certificate 4 of CA site-ca is revoked. From now on, the gateway refuses a peer that shows it.
```

If you revoke a certificate again, the gateway closes a tunnel that is up with it (for example, a tunnel from before release 1.12). A VPN Connection can give this certificate as the certificate of its peer. Such a VPN Connection continues to accept it, and the answer tells you this. Change or disable that VPN Connection.

The revocation list works on this gateway and on the other member of its cluster. Other devices that trust the same CA do not get this information.

**Errors:** `CA site-ca did not issue serial 9`. `revoked, but the VPN Connections could not be loaded again: ...`: the certificate is on the list, and the next commit loads it.

### `vgw pki crl import`

Imports a revocation list (CRL) of a trusted CA. Use this command for CAs that are not on this gateway.

```
vgw pki crl import <trusted ca> <crl file>
```

| Argument | Meaning |
|---|---|
| `<trusted ca>` | The name of the trusted CA that signed the list. |
| `<crl file>` | The list. |

**Changes:** immediately. The gateway loads the list.

**Interrupts:** nothing if the list has no new entry. A list gives serial numbers, not peers. Thus, if the list has a new entry, the gateway closes the tunnels of **all** VPN Connections that trust this CA. The peers that the gateway still accepts come back automatically. The answer gives the tunnels.

```
# vgw pki crl import peer-ca example.crl
The revocation list for peer-ca is imported. From now on, the gateway refuses a peer whose certificate is on the list.
```

The gateway does not get new lists automatically. Import a new list before the date `CRL until` in `vgw pki list`. `vgw show status` gives a warning 30 days before that date.

**Errors**

| Message | Meaning |
|---|---|
| `there is no trusted CA with the name ...` | Examine the name with `vgw pki list`. |
| `this CRL was not signed by ...` | The list is from another CA. |
| `this CRL (...) is older than the stored CRL (...) ...` | You already have a newer list. An old list lets revoked certificates in again. |
| `this CRL is out of date. The next CRL was due on ...` | Get the current list from the CA. |
| `this is a delta CRL ...` | Get the full list. |
| `... is a CA of this gateway. The gateway signs its revocation list itself` | Use [`vgw pki revoke`](#vgw-pki-revoke). |

### `vgw pki crl renew`

Signs the revocation list of a CA of this gateway again. This command is almost never necessary. A list is valid for 90 days, and the gateway renews it automatically when 35 days are left.

```
vgw pki crl renew <ca>
```

```
# vgw pki crl renew site-ca
Revocation list of CA site-ca signed again: number 5, valid until 2026-04-15.
```

**Errors:** `there is no CA ... on this gateway`: for a CA that is only trusted, use `vgw pki crl import`.

### `vgw pki cert delete`, `vgw pki peer delete`, `vgw pki ca delete`, `vgw pki trust delete`

These commands remove a certificate of this gateway, the certificate of a peer, a CA of this gateway or a trusted CA.

```
vgw pki cert delete <name>
vgw pki peer delete <name>
vgw pki ca delete <name>
vgw pki trust delete <name>
```

**Changes:** immediately, after a question. The command says what it will do and asks `Continue? [y/N]`. With `--yes` or `-y`, in any place of the command, it does not ask. A script must use this option: without an answer, the command changes nothing and its exit status is 1. You cannot get a deleted private key back, except from a bundle.

You cannot delete an item that a VPN Connection, LDAP authentication, remote syslog or a web interface uses. This rule is for the running configuration and for the candidate, on the two members of a cluster. Thus no tunnel is interrupted. The rule is also for LDAP authentication and remote syslog when they are disabled.

```
# vgw pki cert delete gw1-old
Certificate gw1-old deleted.
```

When you delete a certificate, the gateway does not revoke it. If it is possible that another person has the key, run `vgw pki revoke` first.

**Errors**

| Message | Meaning |
|---|---|
| `... is in use by VPN Connection branch` | Select another item in the VPN Connection and commit. If the message has `in the candidate`, the changes that are not committed use it. |
| `... is in use by LDAP authentication`, `... by remote syslog (server ...)` | Select another item in those settings, on System, and commit. |
| `... is in use by .... Select a different certificate under Management, Web Certificate` | The web interface uses it. Use [`vgw web certificate set`](#vgw-web-certificate-set). |
| `site-ca issued gw1, which are still on this gateway. Delete them first` | First, delete the certificates of the CA. A CA that is deleted cannot revoke the certificates that it signed for peers. |
| `... is a CA of this gateway. Delete it under Certificate Authorities` | Use `vgw pki ca delete`. This command also removes the trusted copy. |

---

## 6. Certificates of the web interface

Each gateway makes its own certificate for the web interface during the setup. You can replace it with a certificate from the certificate store. This selection is for the gateway that you are on, not for the full cluster.

### `vgw web certificate`

Shows the certificates that the web interface uses.

```
vgw web certificate
```

**Changes:** nothing.

```
# vgw web certificate
Classical certificate:      web-gw1
Post-quantum (ML-DSA):      none
Browsers that offer ML-DSA get the ML-DSA certificate. All other browsers get the classical certificate.
...
```

A line `In the candidate, not committed: ...` shows after this if another selection waits for a commit. `Warning: certificate ...` tells you about a problem that browsers can have with the certificate.

### `vgw web certificate set`

Selects the certificates of the web interface.

```
vgw web certificate set [--classical <name>] [--mldsa <name>]
```

| Option | Meaning |
|---|---|
| `--classical` | A certificate with an ECDSA or RSA key, for all usual browsers. `own` selects the own certificate of the gateway again. |
| `--mldsa` | A certificate with an ML-DSA (post-quantum) key. The gateway shows it only to browsers and programs that offer ML-DSA. `none` removes it. |

You must give at least one option. The settings that you do not give do not change.

**Changes:** the candidate. At the commit, the web server restarts with the new certificates. This takes a short time. There is no effect on VPN tunnels.

```
# vgw pki cert issue web-gw1 --ca site-ca --san gw1.example.net,192.0.2.11
Certificate web-gw1 issued.
# vgw web certificate set --classical web-gw1
The change is saved in the candidate. To commit it, use "vgw commit". The web server then restarts with the new certificates.
# vgw commit
```

First, install the certificate of the CA on the computers of the admins. If you do not, their browsers show a warning. This is most important for `--mldsa`. A program that offers ML-DSA gets that certificate, also if it does not trust its CA. Recent versions of `curl` do this by default.

If another person changes the candidate at the same time, the command does not save anything, and the message tells you this. Run the command again.

**Errors:** `there is no certificate "..." in the PKI`; `certificate "..." has an ... key, not an ML-DSA key`; `certificate "..." has no private key here`.

**If you cannot use the web interface after this change:** run `vgw web certificate set --classical own --mldsa none`, then `vgw commit`.

---

## 7. Admin accounts

These accounts are for the web interface. Superusers can also log in with SSH, with a key that the gateway keeps for the account ([`vgw admin key`](#vgw-admin-key-add)). The commands take effect immediately. A commit is not necessary. In a cluster, the other member gets the change.

| Role | Can |
|---|---|
| `superuser` | Do all actions, also on accounts and SSH. |
| `admin` | Change and commit the configuration. |
| `operator` | See all data and do actions on tunnels. An operator cannot change the configuration. |
| `read-only` | See the configuration and the status. |
| `auditor` | See only the logs. |

**Failed logins lock the path that they came from, not the account.**

- After 5 failed logins to an account from one address, the gateway refuses logins to that account from that address for 15 minutes. The account can still log in from other addresses.
- If failed logins come from more than one address, logins from new addresses must also wait. A new address is an address that the account did not log in from in the last 30 days. The first wait is 1 minute. The maximum wait is 30 minutes.
- The gateway refuses an address that you log in from only for wrong passwords from that address. Wrong passwords from its neighbors in the network have no effect on it.
- The gateway counts the passwords for `sudo` on the gateway separately. After 5 wrong passwords there, the gateway refuses `sudo` for that account for 15 minutes. It does not refuse other logins. A correct password resets that count.

### `vgw admin list`

Shows the accounts.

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

**STATE** is `ok`. Or it shows the source from which the gateway refuses logins to the account after failed logins, and until when. The source can be:

- an address
- an IPv6 network (`/64`) whose addresses failed very frequently together. The addresses that the account logs in from still work.
- `the gateway itself (sudo)`
- `new addresses`: the addresses that the account did not log in from in the last 30 days.

In a cluster, each member counts its own failed logins.

`no password: vgw admin password admin` shows an account that has no password. Releases before 1.12 made the first account with a password that was the same on all gateways. If nobody changed that password, it does not work after the upgrade. Set a password with that command.

**SOURCE** is `local` for an account of the gateway. It is `LDAP`, `RADIUS` or `TACACS` for an admin that such a server knows. These accounts show after the first login of the admin. Their password and role are set on that server.

### `vgw admin create`

Adds a local account. The command asks for the password.

```
vgw admin create <name> [--role <role>]
```

| Argument | Default | Meaning |
|---|---|---|
| `<name>` | | It starts with a small letter. It contains small letters, digits, `.`, `-` and `_`. It has a maximum of 32 characters. |
| `--role` | **`superuser`** | `superuser`, `admin`, `operator`, `read-only` or `auditor`. It must come after the name. |

If you do not give `--role`, the account can do all actions. Give each person the smallest role that is sufficient.

The password must have at least 12 characters.

```
# vgw admin create alice --role admin
New password (at least 12 characters):
Again:
Account alice is created with the role admin. At the first login, the account sets up its second factor.
```

At the first login in the web interface, alice connects an authenticator app on her phone. Do not leave a new account unused. Until the first login, all persons who have the password can connect their authenticator app.

For SSH, a superuser must have a key ([`vgw admin key add`](#vgw-admin-key-add)), and the name must not contain a dot.

If a gateway has no account yet, this command makes the first account: `vgw admin create admin`.

**Errors:** `an account with that name exists already`; `the password must have at least 12 characters`; `the two entries are not the same`; `unknown role "..."`.

### `vgw admin password`

Sets a new password for a local account. The gateway accepts logins again that it refused after failed logins.

```
vgw admin password <name>
```

**Changes:** immediately. All sessions of that account in the web interface stop.

```
# vgw admin password alice
New password (at least 12 characters):
Again:
The password is set. The sessions of the account are stopped.
```

This command changes the account of the gateway. The operating system account `admin` (for the login on the console) has a separate password. To change that password, use `sudo passwd admin`.

**Errors:** `an account with that name does not exist`; `a server outside the gateway knows this admin. The password and the role are set on that server`.

### `vgw admin role`

Gives an account another role.

```
vgw admin role <name> <role>
```

| Argument | Meaning |
|---|---|
| `<name>` | The account. |
| `<role>` | `superuser`, `admin`, `operator`, `read-only` or `auditor`. |

**Changes:** immediately. The sessions of the account stop, because they had the role of before. An account that becomes a superuser needs an SSH key to use SSH: see [`vgw admin key add`](#vgw-admin-key-add). In the web interface: Users, the name, Set the role.

### `vgw admin reset-mfa`

Makes the gateway forget the second factor of an account, for example if a person lost a phone. At the next login, the admin sets up a new second factor. The password does not change.

```
vgw admin reset-mfa <name>
```

**Changes:** immediately, without a question. The sessions of the account stop. The command also works for LDAP, RADIUS and TACACS+ admins.

The account of an LDAP admin is linked to one entry of the directory. If another directory replaced the directory, or if somebody made the entry again, the gateway refuses its admins. The log shows `bound to another entry of the directory`. This command links the account to the entry that logs in next.

```
# vgw admin reset-mfa alice
The operation is complete.
```

Make sure that you know who asks for the reset. Until the admin sets up the new second factor, the password alone is sufficient to log in and to set up a second factor.

### `vgw admin delete`

Removes an account.

```
vgw admin delete <name>
```

**Changes:** immediately, after a question. The command says what it will do and asks `Continue? [y/N]`. With `--yes` or `-y`, in any place of the command, it does not ask. A script must use this option: without an answer, the command changes nothing and its exit status is 1. The sessions of the account stop. The gateway also deletes the SSH keys of the account, immediately and permanently. If you make an account with the same name later, it does not have these keys. The gateway stops the open SSH sessions of the account and all the processes that run under the login that the gateway made. The files in the home directory stay. The operating system account `admin` that the wizard made keeps its login on the console and its `sudo`. But SSH does not let it in after this. (`gpasswd -d admin roswell-logins` gives its SSH back to the machine, with the keys in its `~/.ssh`.)

The same occurs when a superuser gets another role.

If you delete an LDAP, RADIUS or TACACS+ admin here, the admin comes back at the next successful login. Remove such an admin on that server.

**Errors:** `this is the last superuser account. It cannot be removed`: only local accounts count. Thus you can always log in when a server outside the gateway is not available.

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

The line that starts with `SHA256:` is the fingerprint of the key. On the computer of alice, `ssh-keygen -l -f id_ed25519.pub` shows the same fingerprint. [`vgw show audit-log`](#vgw-show-audit-log) shows it for each login.

### `vgw admin key add`

Lets a superuser log in with SSH with a key. SSH accepts only keys. It does not accept a password from any person.

```
vgw admin key add <name> [<file>]
```

| Argument | Meaning |
|---|---|
| `<name>` | The account of a superuser. |
| `<file>` | The file with the **public** key. If you do not give the file, `vgw` asks for the key: paste the line. You can also type the key itself after the name. |

A key is a pair of files on the computer of the admin. The admin makes them there with `ssh-keygen -t ed25519`. The **public** key is the one line in the file whose name ends in `.pub`. It is not a secret. The other file is the private key. It stays on that computer, and the gateway refuses it.

**Changes:** immediately. In a cluster, the other member also gets the key when the two members run release 1.12 or later. Admins can add or remove keys on the two members while the members cannot reach each other. In that case, the gateway keeps the two changes. It merges the keys, and you do not have to select.

```
# vgw admin key add alice /root/alice.pub
The key is added. alice can log in over SSH with it (Ed25519, SHA256:a96xwy/1mxCkzh3a8nYle8f7Mg1H4L0hTxRb+1xta8I).
# vgw admin key add alice ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIc6a50JF5e8LG5NEUhO3AbC5DHlq1rXV7xkgDnShrxw "alice's laptop"
```

Then alice logs in with `ssh alice@192.0.2.11`. She gets a command line as a usual user. `sudo` asks for her gateway password.

The gateway accepts Ed25519, ECDSA, RSA of at least 3072 bits, and keys on a security key (FIDO). An account has a maximum of 20 keys. The web interface has the same function on the page of each user: go to *System › Users*, select the name, then select the tab *SSH Keys*. To add a key there, superusers must type their own password again.

**Which keys count.** For the superusers of the gateway, only the keys in this list count. The gateway does not use a file `~/.ssh/authorized_keys` in the home directory of such an account. This is also true for the account `admin` that the wizard made. Other users of the machine, and root where it can log in, keep their own keys in their own files. The gateway does not control these keys.

**Admins of a directory.** For a superuser that an LDAP directory knows, the gateway asks the directory at each login if the account is still valid. If the entry got a new name in the directory, log in to the web interface one time with the new name. Then SSH and `sudo` continue with the name of the account of the gateway, as before. The gateway cannot ask a RADIUS or TACACS+ server this question without the password. When such an admin leaves, also remove the key here.

**Errors**

| Message | Meaning |
|---|---|
| `this is a private key ...` | You gave the wrong file. Use the file whose name ends in `.pub`. If the private key went through other computers to get here, make a new pair. |
| `options before the key are not taken ...` | Give the line from `ssh-ed25519` (or the other type) to the end. |
| `the key is not whole ...` | A part of the key was lost when you copied it. Copy the full line again. |
| `an RSA key of 2048 bits is too weak ...`, `DSA keys are too weak ...` | Make a new key with `ssh-keygen -t ed25519`. |
| `only a superuser logs in over SSH ...` | Other roles cannot use SSH. |
| `the account has that key already` | You do not have to do anything. |

### `vgw admin key delete`

Removes a key, for example if a computer is lost.

```
vgw admin key delete <name> <key>
```

`<key>` is the number in [`vgw admin key list`](#vgw-admin-key-list), or the fingerprint.

**Changes:** immediately, without a question. **The gateway stops all open SSH sessions of the account**, also the sessions of its other keys. The gateway does not know which key a session used. If it is your own account, your session also stops. Log in again with a key that is left.

```
# vgw admin key delete alice 1
The key is deleted. The open SSH sessions of alice are stopped now.
```

### `vgw admin key check`

Shows the superusers that have no key and thus cannot log in with SSH. It also tells you what to do. The package runs this command at each upgrade. The command waits up to 1 minute for the services of the gateway.

```
vgw admin key check
```

**Changes:** nothing.

```
# vgw admin key check
SSH accepts a public key and no password. These superusers have no key, so they cannot use SSH: admin.
  Add a key in the web interface (System, Users, select the name, then the tab SSH Keys), or here on the gateway:
    vgw admin key add admin
  The web interface, the console and sudo accept the same password as before.
```

**Errors:** `Nobody can log in over SSH with a key of the gateway's accounts now: sshd does not use keys from /etc/ssh/roswell-keys, because users other than root can write to / (its mode is 0775). Use: chmod go-w /`. For safety, the SSH server ignores all keys if a person other than root can replace them. This occurs if `/`, `/etc`, `/etc/ssh`, `/etc/ssh/roswell-keys` or a file in it belongs to another user, or if other users can write to it. Run the command at the end of the message, as root. SSH works again immediately. The *Users* page, the tab *SSH Keys* of each user and the log of the gateway service show the same message. The exit status is 1.

### `vgw admin allow`

Lets an admin of a RADIUS or TACACS+ server log in with a name that is the name of another admin plus a domain. For example: `rita@branch.example` and `rita`.

```
vgw admin allow <name>
```

Such a server does not tell if the two names are the same person. If they are, a person who knows the password can set up his or her own second factor with the second name. Thus the gateway refuses the second name until you run this command. The log shows `whether ... is somebody else cannot be told`.

**Changes:** immediately. The account shows in the list. At its first login, the account sets up its second factor and gets its role.

```
# vgw admin allow rita@branch.example
The operation is complete.
```

Use this command only if the two names are different persons. This command is not necessary for an LDAP directory. There, the gateway knows the entry, and two names of one entry are one account.

**Errors:** `an account with that name exists already`; `no server outside the gateway is asked about admins`.

---

## 8. Cluster

Two gateways can form a cluster. Before you start, know these conditions:

- The two management interfaces must be in the same subnet.
- The two gateways must run the same release.
- **The second gateway loses its own configuration, certificates and admin accounts.** It gets the configuration, certificates and admin accounts of the first gateway.

The members communicate through TCP port 12001 on the management network. On a gateway that is not in a cluster, this port is closed.

### `vgw cluster`

Shows the part of this gateway in a cluster. `vgw cluster status` is the same command.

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
| `DOES NOT ANSWER: ...` | Make sure that the other gateway runs and that the management network works. |
| `DIFFERENT RELEASES` | This is usual during an upgrade. Install the same release on the two members. |
| `NOT TAKEN by the other member: ...` | The reason shows after the message, for example a label that no interface has on that member. |
| `BOTH MEMBERS WERE CHANGED` | Select one member: [`vgw cluster resolve`](#vgw-cluster-resolve). |
| `the other member is newer; ...` | Wait some seconds. |
| `Last join: ...` | The reason why the last try to join did not work. |

### `vgw cluster establish`

Run this command on the **first** gateway. The configuration of the first gateway stays. The command waits 15 minutes for the second gateway to join.

```
vgw cluster establish
```

The command asks for a one-time password of 8 to 32 characters. Make a new password. You type the same password on the second gateway. The password is valid only for this join.

**Changes:** immediately. The command opens the cluster port to the management network. The port stays open until one of these occurs:

- The join is complete.
- The 15 minutes are over.
- There were 100 tries with a wrong password.

If an address tried a wrong password 5 times, the gateway refuses it until you run the command again. If that address is your second gateway, run the command again. The gateway also refuses an IPv6 network (`/64`) after 25 wrong passwords from all its addresses. The second gateway can still join through its IPv4 address. First, the gateway makes a new cluster CA for itself. Thus the fingerprint is different each time. There is no effect on tunnels.

```
# vgw cluster establish
Type the same one-time password on both gateways. It is valid for this join only. After the join, it is not valid.
One-time password (8 to 32 characters):
Again:
This gateway:   gw1 (3f0c1a52-0000-4000-8000-000000000001)
Cluster mode:   Establish: waits for a new member until 10:35:12
  Fingerprint:  1A2B-3C4D-5E6F-7081-92A3
  On the other gateway, run:  vgw cluster join 192.0.2.11 1A2B-3C4D-5E6F-7081-92A3
```

To stop the wait, run `vgw cluster leave`.

**Errors:** `the cluster mode is Clustered. A join starts from Disabled. ...`: this gateway is already in a cluster or waits for a cluster. `the one-time password must have 8 to 32 characters`.

### `vgw cluster join`

Run this command on the **second** gateway. The command replaces the data of the second gateway.

```
vgw cluster join <address> <fingerprint>
```

| Argument | Meaning |
|---|---|
| `<address>` | The management address of the first gateway. |
| `<fingerprint>` | The 20 digits that `vgw cluster establish` shows on the first gateway. Dashes, colons and small letters have no effect. The fingerprint makes sure that you join the correct gateway. |

The easiest procedure is to copy the full line that `vgw cluster establish` shows.

**Changes:** immediately. **The configuration, certificates and admin accounts of the first gateway replace those of this gateway.** The gateway keeps its old configuration as a revision. If it is possible that the other data will be necessary for you, make a bundle first: [`vgw bundle export`](#vgw-bundle-export).

**Interrupts:** the tunnels of this gateway that are not in the configuration of the first gateway go down. After the join, log in with an account of the first gateway.

```
# vgw cluster join 192.0.2.11 1A2B-3C4D-5E6F-7081-92A3
Type the same one-time password on both gateways. It is valid for this join only. After the join, it is not valid.
One-time password (8 to 32 characters):
Again:
The join is in progress....
This gateway:   gw2 (3f0c1a52-0000-4000-8000-000000000002)
Cluster mode:   Clustered
...
```

The command waits up to 1 minute. If the join is not successful, the command stops with status 1, and `Last join:` gives the reason.

**Errors**

| Message | Meaning |
|---|---|
| `give the fingerprint of the first gateway after its address` | The fingerprint is missing. |
| `... is not a different address in the management network of this gateway` | The two management interfaces must be in the same subnet. |
| `the fingerprint must have 20 digits ... This fingerprint has ...` | You typed the fingerprint incorrectly. |
| `the two gateways run different software releases` | First, upgrade one of the gateways. |
| `the join is not complete yet` | Look at `vgw cluster` and `vgw show system-log` on the two gateways. |

### `vgw cluster leave`

Makes this gateway a gateway that is not in a cluster again, or stops a join.

```
vgw cluster leave
```

**Changes:** immediately, after a question. The command says what it will do and asks `Continue? [y/N]`. With `--yes` or `-y`, in any place of the command, it does not ask. A script must use this option: without an answer, the command changes nothing and its exit status is 1. The gateway keeps its configuration, certificates and accounts. But the two gateways do not keep them the same after this. The gateway gets a new cluster CA and a new gateway certificate. Thus it does not trust the data of the other gateway after this. The gateway does not tell the other member. **Run the command on the other member too.** If you do not, that gateway continues to trust the data of this gateway.

**Interrupts:** nothing. Tunnels stay up.

The configuration still contains the section of the other gateway and all **cluster addresses**. If the two gateways will operate separately, remove the cluster addresses on the two gateways and commit. If you do not, the two gateways continue to share them.

```
# vgw cluster leave
This gateway is not in a cluster now, and it has a new cluster CA. The other member does not get this information. Run the same command on the other member. If you do not, it continues to trust what this gateway had.
```

**Errors:** `this gateway left the cluster, but a new ClusterCA could not be made: ...`: the gateway is not in the cluster, and only the new CA is missing. Correct the problem that the message gives (for example, a full disk). Then run `vgw cluster leave` again. The gateway service also tries this each time it starts.

### `vgw cluster resolve`

Solves a conflict. A conflict occurs when admins changed the two members while the members could not reach each other. Until you select a member, the members do not send data to each other.

```
vgw cluster resolve mine
vgw cluster resolve theirs
```

| Argument | Meaning |
|---|---|
| `mine` | The data of the gateway that you are on stays. It replaces the data of the other member. |
| `theirs` | The data of the other member stays. It replaces the data of this gateway. |

**Changes:** in some seconds, after a question. The command says what it will do and asks `Continue? [y/N]`. With `--yes` or `-y`, in any place of the command, it does not ask. A script must use this option. The selection is for all the data that is in conflict: configuration, certificates and accounts. The data that is not in conflict does not change. SSH keys alone are never in conflict. If the accounts are in conflict, the keys of the member that you select come with them, if the two members run release 1.12 or later. The command does not merge data. You must make the changes of the other member again. Each gateway keeps its replaced configuration as a revision.

**Interrupts:** the same as a commit, on the gateway whose configuration is replaced.

```
# vgw cluster resolve mine
What this gateway has stays. The gateway sends it to the other member now. "vgw cluster" shows the result.
```

**Errors:** `there is nothing to select ...`: there is no conflict, or the other member does not answer. `this gateway is not in a cluster`.

**See also:** [Solve a conflict between the members](#179-solve-a-conflict-between-the-members)

### `vgw rehome`

`vgw cluster rehome` is the same command, and the help shows it with that name. `vgw rehome` continues to work.

Helps the members find each other after a management address changed outside the configuration of the gateway. For example, a DHCP server gave another address.

```
vgw rehome [<address>]
```

| Form | Meaning |
|---|---|
| `vgw rehome` | Accept the other member from all addresses of the management network. The other member must still have the certificate of the cluster. This stops automatically when the gateway reaches the other member. |
| `vgw rehome <address>` | The other member is at this address now. |

**Changes:** immediately. There is no effect on tunnels.

If only the address of gw2 changed, run this command on gw1:

```
# vgw rehome 192.0.2.22
This gateway now looks for the other member only at 192.0.2.22. When it reaches the other member, the two members exchange all their addresses.
```

If the two addresses changed, run the command on the two members. On each member, give the new address of the other member.

**Errors:** `... is the own address of this gateway. Give the address of the other member`. `... is not in the management network of this gateway`. `this gateway is not in a cluster`.

### `vgw show failover`

`vgw show cluster-addresses` is the same command, and the help shows it with that name: the web interface and the configuration call these addresses cluster addresses. `vgw show failover` continues to work.

Shows the **cluster addresses**. These addresses are for the cluster. If the member that has them fails, they move to the other member.

```
vgw show failover
```

**Changes:** nothing.

```
# vgw show failover
This member is active. It holds the cluster addresses.

INTERFACE  CLUSTER ADDRESS
OUT-0001   198.51.100.10/24
IN-0001    192.0.2.190/26

Failover VPN Connections: branch
```

The other states are `This member is on standby.` and `This member does not use the cluster addresses.` The VPN Connections in the last line end on a cluster address. They run only on the active member. If there is no cluster address, the command shows `No cluster address is configured.`

### `vgw failover release`

`vgw cluster release` is the same command, and the help shows it with that name. `vgw failover release` continues to work.

Gives the cluster addresses to the other member, for example before maintenance. Run this command on the active member.

```
vgw failover release
```

**Changes:** immediately, after a question. The command says what it will do and asks `Continue? [y/N]`. With `--yes` or `-y`, in any place of the command, it does not ask. A script must use this option: without an answer, the command changes nothing and its exit status is 1. **Interrupts:** the Failover tunnels go down on this member. The other member starts them again. Other tunnels stay up.

```
# vgw failover release
The cluster addresses are released. The other member takes them and starts the Failover tunnels.
```

**Errors**

| Message | Meaning |
|---|---|
| `this member does not hold the cluster addresses. Only the member that holds them can move them to the other member` | Run the command on the other member. |
| `this member is the preferred member. It will take the cluster addresses back in less than one minute` | Select the other member, or no member, as the preferred member (web interface: Network, Interfaces, Cluster Addresses). Commit and try again. |

---

## 9. Backups and replacement hardware

A **gateway bundle** is one encrypted file with all the data that makes this gateway: configuration, admin accounts, certificates with their private keys, and the identity of the gateway. A backup is a bundle. To restore a backup, you import a bundle.

You can make a bundle in two ways: manually with `vgw bundle export`, or on a schedule. The schedule uploads a bundle to your server with SFTP. You set up the schedule in the web interface on System, Maintenance, Backups, or in the `backups:` part of the configuration. Each member of a cluster makes its own bundle.

Without its passphrase, no person can read a bundle. This is also true for you. Do not keep the passphrase at the same location as the bundle.

### `vgw backup status`

Shows the key that this gateway uses to log in to the backup server. It also shows the last scheduled backups.

```
vgw backup status
```

**Changes:** nothing. The gateway makes the key the first time that it is necessary.

```
# vgw backup status
Key:          ssh-ed25519 AAAAC3Nz...example roswell@gw1
Last try:     2026-01-15 02:00
Last success: 2026-01-15 02:00, gw1-20260115-0200.bundle
```

Add the `Key` line to the file `authorized_keys` of the user on the backup server. It is a public key and not a secret. After a failure, a line `Failed:` gives the reason. The gateway tries again each 30 minutes.

### `vgw backup test`

Logs in to the backup server and shows the directory. It does not upload anything.

```
vgw backup test
```

It uses the settings in the **candidate**. Thus you can test them before you commit.

```
# vgw backup test
The gateway logged in and read the directory.
```

It does not prove that the gateway can write there. `vgw backup run` proves this.

**Errors:** `first, set up the server and pin its key`: the address or the host key of the server is missing in the settings. `the server answered: ...`: the remaining text is the message of the server. `Permission denied` usually means that the key of the gateway is not in the `authorized_keys` of the server.

### `vgw backup run`

Makes a backup now and uploads it.

```
vgw backup run
```

It uses the settings of the **running** configuration. The settings must be complete, but the schedule does not have to be enabled. The command does not interrupt the gateway. It shows the same output as `vgw backup status`.

**Errors:** `the backups are not set up in the running configuration`: commit the settings first. `the gateway already makes a backup now`. `the backup could not be uploaded: ...`.

### `vgw bundle export`

Writes all the data of this gateway to an encrypted file.

```
vgw bundle export <file>
```

`<file>` must not exist yet. It must be below `/root`, `/home`, `/tmp`, `/var/tmp`, `/var/backups`, `/media` or `/mnt`. The service cannot write to other directories. Only root can read the file.

The passphrase must have at least 12 characters.

**Changes:** only the new file. The file contains the **running** configuration. It does not contain a candidate that waits.

```
# vgw bundle export /root/gw1.bundle
Passphrase for the new bundle (at least 12 characters):
Again:
  Gateway bundle of gw1 (3f0c1a52-0000-4000-8000-000000000001) written to /root/gw1.bundle, 48211 bytes.
  It contains the configuration (revision 12), the admin accounts, 9 files of certificates and keys, and the ClusterCA with its key.
  It is encrypted with the passphrase. Without the passphrase, nobody can read it. Keep the bundle and the passphrase in different places.
```

Copy the file from the gateway to a different location.

**Errors:**

- `... already exists. Give the name of a new file`.
- `the passphrase must have at least 12 characters`.
- `permission denied`: the directory is not in the list above.
- `the admin accounts could not be read: .... Try again in a few seconds`: the service started a short time before.

### `vgw bundle show`

Shows the contents of a bundle. Use it to examine a backup and its passphrase.

```
vgw bundle show <file>
```

It asks for the passphrase two times, as the other commands do.

**Changes:** nothing.

```
# vgw bundle show /root/gw1.bundle
Passphrase of the bundle:
Again:
  Gateway bundle of gw1 (3f0c1a52-0000-4000-8000-000000000001), made 2026-01-15T10:20:30Z by release 1.12.0.
  Configuration: revision 12, with 2 interfaces, 1 Tunnel Interfaces, 1 Virtual Routers and 1 VPN Connections.
  Certificates and keys: 9 files. The admin accounts and the ClusterCA with its key are included.
  It is a bundle of this gateway.
```

**Errors:** `the bundle does not open. The passphrase is wrong, or the file was changed or is damaged`. `the file is not a gateway bundle`.

### `vgw bundle import`

Makes this machine the gateway of the bundle. Use it to restore a backup or to replace broken hardware.

```
vgw bundle import <file> [--yes]
```

With `--yes`, the command does not ask a question. A script must use this option. Without a terminal, the command cannot ask, and it does nothing.

**Changes:** immediately, after you answer `y` and give the passphrase. The command replaces these items:

- The admin accounts, with their SSH keys. A bundle of a release before 1.12 has no keys. Add them after the import.
- All certificates and keys. The gateway keeps the old certificates and keys one time, in the directory `pki.before` of the gateway state.
- The identity of the gateway.
- The running configuration. The gateway keeps the old configuration as a revision.

**Interrupts:** the gateway service restarts and puts the new configuration into effect. Sessions in the web interface stop. Tunnels can go down, and the gateway negotiates them again. Use the console, or be ready for a change of the management address. The configuration of the bundle can contain management settings.

```
# vgw bundle import /root/gw1.bundle
This machine replaces its identity, configuration, certificates and admin accounts with those of the gateway that made the bundle. Its VPN tunnels go down.
Import the bundle now? [y/N] y
Passphrase of the bundle:
Again:
  Gateway bundle of gw1 (3f0c1a52-0000-4000-8000-000000000001), made 2026-01-15T10:20:30Z by release 1.12.0.
  The admin accounts are now the accounts of the bundle. Log in with one of them.
  9 files of certificates and keys are replaced. The gateway keeps one copy of the files from before in pki.before.
  This machine is now gateway 3f0c1a52-0000-4000-8000-000000000001, with a new gateway certificate from the ClusterCA of the bundle.
  The configuration is now the configuration of the bundle (revision 12). The configuration from before is kept as a revision.
  The gateway service restarts now and applies the configuration. If a label is on no interface of this machine, give it to an interface under Network, Interfaces, Ethernet. Then commit.
  The gateway that made the bundle must not run together with this gateway. Retire it or reset it.
```

On other hardware, after the import, give the labels to the interfaces of the new machine (`vgw show ports`, `vgw label set`). Then run `vgw commit`.

The command examines all the data before it changes anything.

**Errors**

| Message | Meaning |
|---|---|
| `this gateway is a member of a cluster ...` | First, run `vgw cluster leave`. |
| `a commit is not confirmed yet ...` | Confirm the commit, or wait until the gateway undoes it. |
| `this release cannot read the configuration of the bundle` | Install the release that made the bundle, or a newer release. |
| `the web service on this gateway does not answer ...` | Try again in some seconds. |
| `the bundle does not open ...` | The passphrase is wrong or the file is damaged. |

---

## 10. Status and monitoring

These commands show the state of the gateway. They do not change anything. The one exception is `vgw alerts test`, which sends a test alert.

### `vgw show status`, `vgw show status other`

Shows the VPN tunnels for each Outside interface.

```
vgw show status [--other]
```

With `--other`, it shows the other member of the cluster and the age of the answer. `vgw show status other`, the form of earlier releases, does the same.

`--other` has this meaning in `vgw show status`, `vgw show bgp`, `vgw show ospf` and `vgw show bfd`, and in the tools and the logs of [section 12](#12-troubleshooting).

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

How to read the output:

| What you see | Meaning |
|---|---|
| `ESTABLISHED` and, below it, `INSTALLED` | The tunnel is up. |
| `ESTABLISHED` without an `INSTALLED` part | The peers know each other. But they did not agree on the networks or the encryption of the tunnel itself. |
| `CONNECTING` | The gateway negotiates the tunnel. If this state does not change, the peer does not answer. |
| The VPN Connection is not in the list | The gateway does not negotiate the tunnel. It starts only on demand, or the peer must start it, or the last try failed. |
| `no tunnel is up` | No VPN Connection of this interface is up or in negotiation. |
| `...: the host name of its peer does not resolve yet` | The host name of the peer has no address yet. Examine the name and the DNS servers of the gateway. |
| `in` increases but `out` does not, or `out` increases but `in` does not | Traffic goes in only one direction. Examine the routes on the side that does not send. |
| `[4500]` instead of `[500]` | There is address translation (NAT) between the peers. This is usual. |

The number after the interface is the number of VPN Connections that are loaded there. The gateway does not count disabled VPN Connections.

**Expiring** shows the items that expire in 30 days or less: certificates, CAs and revocation lists.

`CONFIGURATION MISMATCH: the configuration is for a different gateway ...` at the top means that the configuration is for another gateway, and the gateway does not use it. Correct this with [`vgw mismatch`](#vgw-mismatch-vgw-mismatch-take-over), or in the web interface, on System, Configuration Mismatch.

**Errors with `other`:** `this gateway is not in a cluster`. `... did not give its status yet. It is possible that the cluster channel is down`.

**See also:** [`vgw show ike-log`](#vgw-show-ike-log), [Why is a tunnel down?](#173-why-is-a-tunnel-down)

### `vgw show bgp`

Shows the BGP neighbors, or the routes that the gateway exchanges with one of them.

```
vgw show bgp [--instance <VR-nn>] [--other]
vgw show bgp <VR-nn> <neighbor>
```

| Argument | Meaning |
|---|---|
| `--instance <VR-nn>` | Only the neighbors of this Virtual Router. `vgw show ospf` and `vgw show bfd` have the same option. |
| `--other` | The neighbors of the other member of the cluster, with the age of the answer. |
| `<VR-nn>` | The Virtual Router of the neighbor. |
| `<neighbor>` | The address of the neighbor. |

```
# vgw show bgp
INSTANCE   NEIGHBOR                   REMOTE AS   STATE       DETAIL        FOR        PFXRCD PFXSNT
VR-01      192.0.2.202                64501       up          Established   2d03h10m        3      2
VR-01      192.0.2.206                64502       down        Idle (PfxCt)  00:12:40        0      0
```

**STATE** is `up`, `connecting`, `down` or `disabled`. **DETAIL** is the state of the BGP session as the protocol names it: `Idle`, `Connect`, `Active`, `OpenSent`, `OpenConfirm` or `Established`. `Idle (Admin)` is a neighbor that is shut down, and `Idle (PfxCt)` is a neighbor that sent more prefixes than the maximum. **FOR** is the time in that state. **PFXRCD** and **PFXSNT** are the numbers of networks that the gateway received and sent.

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

**RESULT**:

- `used`: the best path to that network.
- `accepted`: the gateway knows this path, but another path is better.
- `received`: the gateway received the path but did not accept it, for example because the route map refused it.

**Errors:** `Virtual Router VR-02 has no BGP`. `... is not a BGP neighbor of VR-01`.

### `vgw show ospf`

Shows the OSPF neighbors for each interface.

```
vgw show ospf [--instance <VR-nn>] [--other]
```

```
# vgw show ospf
INSTANCE   INTERFACE    FOR   NEIGHBOR         STATE       DETAIL     SINCE
VR-01      TUN-0001     IPv4  192.0.2.202      up          Full       2d03h10m
VR-01      IN-0001      IPv4  -                down
```

**NEIGHBOR** is the router ID of the neighbor. `-` means that the gateway found no neighbor on that interface. If a neighbor stays `connecting`, compare the area, the timers, the MTU and the authentication on the two ends.

### `vgw show bfd`

Shows the BFD sessions. If a neighbor is not available, BFD finds this in a very short time.

```
vgw show bfd [--instance <VR-nn>] [--other]
```

```
# vgw show bfd
INSTANCE   PEER                         INTERFACE    STATE    FOR        SINCE
VR-01      192.0.2.202                  TUN-0001     up       BGP,OSPF   2d03h10m
```

**FOR** gives the protocols that use the session. If a session is `down` and the neighbor is up, usually BFD is disabled on the neighbor.

### `vgw show routes`

Shows the routing tables as they are now.

```
vgw show routes [--instance <name>]
```

Without the option, it shows all Virtual Routers and all Outside interfaces. It does not show the routes of the management network. `--instance` takes the name of a Virtual Router (`VR-01`), of an Outside interface (`OUT-0001`) or `Management`. It also takes the names that [`vgw show ports`](#vgw-show-ports) shows in its column INSTANCE: `VR-OUT-0001` and `default`. The tools `vgw ping`, `vgw traceroute` and `vgw route-lookup` take the same names. `vgw show routes VR-01`, the form of earlier releases, does the same. The column of the routing instance is INSTANCE in each list.

```
# vgw show routes VR-01
INSTANCE   DESTINATION                  FROM               NEXT HOP                             PREF      AGE
VR-01      192.0.2.128/26               connected          on IN-0001                           0/0       2d03h10m
VR-01      203.0.113.128/25             static             on TUN-0001                          1/0       2d03h10m
VR-01      203.0.113.128/25             bgp (unused)       192.0.2.202 TUN-0002                 20/0      04:12:40
```

**FROM** shows the source of the route. `(unused)` means that the gateway uses a better route to the same network. **PREF** is the preference (the lower value wins) and the metric. `discard` as next hop means that the gateway discards the traffic.

The command shows a maximum of 2000 routes for each table. A last line tells how many routes are missing. `There is no route.` also shows if the name does not exist.

**See also:** [`vgw route-lookup`](#vgw-route-lookup). This command gives the answer for one address.

### `vgw show lldp`

Shows the devices that the gateway hears over LLDP on its interfaces: usually the switch port that each interface is connected to.

```
vgw show lldp
```

```
# vgw show lldp
DEVICE       LABEL      NEIGHBOR                 PORT               VLAN   MANAGEMENT
enp2s0       OUT-0001   core-sw1                 Gi1/0/12           3104   192.0.2.2
enp3s0       -          access-2                 Eth7               -      -
```

`No LLDP neighbor is heard.` shows if LLDP is not enabled (Management, LLDP in the web interface), or if no neighbor sends LLDP.

### `vgw show filter`

Shows the packet filter that protects the gateway, with its counters. The output uses the notation of `nft`.

```
vgw show filter
```

The gateway writes the filter itself from the configuration:

- It accepts management traffic only from the admin networks. If there are no admin networks, it accepts management traffic from all addresses.
- It accepts IKE and ESP only from the peers.

Do not change the filter. If a counter on a `drop` rule increases, the filter refuses some traffic. The web interface shows the same data for each rule, on Troubleshooting, Active Filter Rules.

### `vgw alerts status`

Shows the last alerts that this gateway sent, the newest first, and what each way (email, webhook) did with each alert. To set up the alerts, see [17.12](#1712-set-up-alerts).

```
vgw alerts status
```

```
# vgw alerts status
Alerts that this gateway sent, the newest first:
  2026-01-15 14:05  vpn site-b down: email sent; webhook failed after 3 tries: the server answered 503 Service Unavailable
                    VPN Connection site-b is down on gw1. It has no IKE SA with its peer. It is down since 2026-01-15 14:04:02 EST. Look at Status, VPN Tunnels.
```

The gateway keeps the last 50 alerts. Each member of a cluster shows only its own alerts. `being sent` means that the gateway still tries to send the alert. If no alert was sent, the command shows `This gateway sent no alert yet.`

### `vgw alerts test`

Sends a test alert now, by email and to the webhook, with the settings of the **candidate**. Thus you can test the settings before you commit them. The alerts do not have to be enabled.

```
vgw alerts test
```

```
# vgw alerts test
email:   sent
webhook: not sent: x509: certificate signed by unknown authority
```

The gateway tries each way one time. The exit status is 1 if one way failed. The test alert is also in the list of `vgw alerts status`.

**Errors:** `there is no email server and no webhook in the settings`. A problem of the settings, for example `the sender "..." is not one email address (name@example.com)`: correct the candidate, then test again. `x509: certificate signed by unknown authority`: no trusted CA of the settings (or no public CA) issued the certificate of the server. Select the correct trusted CA.

### `vgw show watchdog`

Shows what the watchdog did. `vgw show watch` is the same command. The watchdog starts or restarts a service of the gateway that stopped or does not respond. It does this a maximum of three times in one hour for each service.

```
vgw show watchdog
```

```
# vgw show watchdog
Tasks for an admin:
  2026-01-15 10:31  roswell-ike-VR-OUT-0001.service: restarted 3 times in the last hour. An admin must do the next action (vgw restart ike OUT-0001). Last reason: it did not answer for 45 seconds (...)
Actions of the watchdog in the last day, the newest first:
  2026-01-15 10:12  roswell-ike-VR-OUT-0001.service restarted: it did not answer for 45 seconds (...)
```

Usually, the two parts show `nothing`. If a service is left to an admin, you must do an action. The text in brackets is the command to try. The command shows a maximum of the last 10 actions.

`The watchdog does not run.` means that no program restarts a failed service. Look at `journalctl -u roswell-watchdog.service`.

### `vgw show updates`

Shows the updates of the operating system that wait, the last update that the gateway installed, the schedule, and in a cluster the order of the members.

```
vgw show updates
```

```
# vgw show updates
Package lists refreshed: 2026-01-15 03:12
Not installed:           3 package(s), 2 of them security updates
                         libc6 libssl3t64 tzdata
To install them, use: vgw update
Last update:             done (security updates, the schedule), 2026-01-14 03:30
                         started 2026-01-14 03:30, ended 2026-01-14 03:36
Installed:               2 package(s)
                         frr 10.7.1-0~~roswell13+3 -> 10.7.1-0~~roswell13+4
                         tzdata 2026a-0+deb13u1 -> 2026b-0+deb13u1
Next scheduled update:   2026-01-16 03:30
In the cluster:          This gateway installs updates first. gw2 installs its updates when this gateway is back and its tunnels are up.
gw2: 3 update(s) wait, 2 of them security updates. Last update: done (security updates, the schedule), 2026-01-14 03:30.
```

The gateway looks for updates one time each day. The count includes the new packages that an update needs, for example the package of a new kernel. Security updates are the updates from Debian's security repository and from the product's own repository. The releases of the product contain its security fixes.

- `Restart the gateway. An installed update makes a restart necessary.`: a package said so, or a new kernel is installed and does not run yet. Restart the gateway with [`vgw system restart`](#vgw-system-restart) at a time of your choice.
- `Problem:` tells why the gateway could not refresh the lists.
- `Last update:` the state of the last update: `starts`, `installs now`, `restarts the gateway`, `done`, `done, waits for the tunnels` or `failed`, what it installed and who started it. If it failed, the command shows the error and the last lines of apt.
- `Removed:` the packages of old kernels that this update removed. After each update, the gateway removes the kernels that are not necessary. apt keeps the kernel that runs and the two newest kernels. The gateway removes no other package. Then it empties the package cache of apt. Thus `/boot` does not become full.
- `Restarted:` the time when the gateway restarted itself in the update window after this update.
- `Not up again yet:` the VPN Connections that were up before the update and are not up again yet. A Failover tunnel and a VPN Connection that starts on demand do not count: the other member can have the Failover tunnel, and a VPN Connection on demand waits for traffic.
- `Scheduled updates: off`, or the next set time of the schedule. Under it, what the schedule did last, or why it waits.

An update of strongSwan, OpenSSL or the routing daemon restarts it: tunnels and routing sessions can stop for a short time. Install updates at a time with little traffic.

---

## 11. Maintenance

These commands change the gateway immediately: they install updates, restart the IKE daemons, and restart or shut down the gateway. The backups and the gateway bundle are in [section 9](#9-backups-and-replacement-hardware).

### `vgw update`

Installs all waiting updates of the operating system on this gateway now. The gateway refreshes the package lists first.

```
vgw update [--yes]
```

| Argument | Meaning |
|---|---|
| `--yes`, `-y` | Do not ask a question. |

**Changes:** immediately. The service `roswell-update.service` installs the updates with apt. The command does not wait until the update is done. To see its progress, use [`vgw show updates`](#vgw-show-updates). The gateway does not restart itself after this update. If a restart is necessary, `vgw show updates` and the Overview tell you.

**In a cluster:** this gateway installs its updates first. The other member installs its updates when this gateway is back and the VPN Connections that were up before the update are up again. If this does not occur in 2 hours, or if the update fails, the other member does not install updates. The command is refused while a member installs updates, or is not back with its tunnels up.

```
# vgw update
Install 3 update(s) on this gateway now? The gateway refreshes the package lists first and then installs all waiting updates.
An update of strongSwan, OpenSSL or the routing daemon restarts them: tunnels and routing sessions can go down for a short time.
gw2 installs its updates after this gateway is back and its tunnels are up.
Continue? [y/N] y
The update started. To see its progress, use "vgw show updates".
```

If the answer is not `y` or `yes`, the command does not change anything. It shows `Nothing was installed.` and the exit status is 1.

**Errors:** `the gateway installs updates now. Wait until the update is done`. `gw2 installs updates now, or is not back with its tunnels up yet. Wait until it is back. In a cluster, only one member installs updates at a time`. `the update service could not start: ...`: look at `journalctl -u roswell-update.service`.

In the web interface: Maintenance, Updates, Install Updates. A superuser must select Yes to confirm and type the password of the account.

### `vgw update check`

Refreshes the package lists now. The gateway does this in the background, and installs nothing.

```
vgw update check
```

```
# vgw update check
The gateway refreshes the package lists now. This can take a few minutes.

To see the result, use "vgw show updates" in a few minutes.
```

**Errors:** `the gateway installs updates now. It refreshes the package lists itself`.

### `vgw bgp refresh`, `vgw bgp resend`, `vgw bgp reset`

Three actions on the BGP session with one neighbor.

```
vgw bgp refresh <VR-nn> <neighbor>
vgw bgp resend <VR-nn> <neighbor>
vgw bgp reset <VR-nn> <neighbor> [--yes]
```

| Command | What it does |
|---|---|
| `refresh` | Asks the neighbor for its routes again. Use it after you change an inbound route map or prefix list. The session stays up. |
| `resend` | Sends the routes of this gateway to the neighbor again. Use it after you change an outbound route map or prefix list. The session stays up. |
| `reset` | Closes the session and makes it again. The routes of the neighbor go and come back. The command asks first; `--yes` or `-y` answers the question. |

**Changes:** immediately. These commands do not change the configuration. In the web interface: Virtual Routers, the Virtual Router, BGP, Status, the neighbor.

### `vgw restart ike`

Restarts the processes that negotiate the tunnels. Use it if the watchdog left a daemon to you, or to stop all tunnels of an Outside interface. It is not necessary after a commit.

```
vgw restart ike [<OUT-nnnn> ...] [--replaced] [--yes]
```

| Argument | Meaning |
|---|---|
| `<OUT-nnnn> ...` | One or more Outside interfaces. If you do not give an interface, the command restarts the daemons of **all** Outside interfaces. |
| `--replaced` | Only the daemons that still run a program or library that an upgrade changed on the disk. |
| `--yes`, `-y` | Do not ask a question. |

**Changes:** immediately. **Interrupts:** all tunnels of these Outside interfaces go down, and the gateway negotiates them again. During this time, the traffic through these tunnels stops, usually for some seconds. The question gives the VPN Connections:

```
# vgw restart ike OUT-0001
This restarts the IKE daemon of OUT-0001. Its VPN Connections (2: branch, partner) go down and are negotiated again. vgwd loads them into the new daemon. Restart now? [y/N] y
  IKE daemon for OUT-0001 restarted on request
  OUT-0001: 2 VPN Connection(s) loaded: branch, partner
The IKE daemons are restarted. They negotiate the tunnels again now. To see the tunnels, use "vgw show status".
```

If the answer is not `y` or `yes`, the command does not change anything. It shows `Nothing was restarted.` and the exit status is 1.

If you give `--replaced` and no daemon must restart, the command shows `No IKE daemon runs a file that an upgrade replaced. There is nothing to restart.` Upgrades run this command automatically.

**Errors:** `... is not an Outside interface (for example, OUT-0001), --replaced or --yes`. `OUT-0003 has no IKE daemon, because no VPN Connection uses it`. `no IKE daemon runs, because no Outside interface has a VPN Connection`.

### `vgw system restart`

Restarts this gateway.

```
vgw system restart [--yes]
```

| Argument | Meaning |
|---|---|
| `--yes`, `-y` | Do not ask a question. |

**Changes:** immediately. The gateway restarts 3 seconds after it answers. **Interrupts:** all tunnels and routing sessions of this gateway stop until the gateway is on again. In a cluster, the other member takes the cluster addresses. The command acts only on the gateway where you run it.

```
# vgw system restart
Restart this gateway now? All tunnels of this gateway stop. In a cluster, the other member takes the cluster addresses.
Continue? [y/N] y
The gateway restarts in a few seconds.
```

If the answer is not `y` or `yes`, the command does not change anything. It shows `Nothing was done.` and the exit status is 1.

**Errors:** `the gateway installs updates now. Wait until the update is done`.

In the web interface: Maintenance, Restart and Shut Down. A superuser must select Yes to confirm and type the password of the account. The audit record gets each restart and shut down.

### `vgw system shutdown`

Shuts down this gateway.

```
vgw system shutdown [--yes]
```

The same as [`vgw system restart`](#vgw-system-restart), but the gateway stays off. To start it again, you must have access to its power or to its virtual machine.

---

## 12. Troubleshooting

These commands only look at data. They do not change the configuration, and they do not interrupt tunnels. A maximum of four of these tools can run at the same time.

**On the other member.** All commands in this section accept `--other`. This option runs the command on the other member of the cluster:

```
vgw ping --other --instance VR-01 203.0.113.130
```

**Where it runs.** `vgw ping`, `vgw traceroute` and `vgw route-lookup` accept `--instance`, because the gateway has more than one separate routing table. The same address can be reachable in one table and unknown in another table.

| `--instance` | Use it to reach |
|---|---|
| `Management` (the default) | The computers of the admins, DNS servers, time servers |
| an Outside interface, for example `OUT-0001` | The outside address of a peer |
| a Virtual Router, for example `VR-01` | Your own networks, and networks behind a tunnel |

You can also use small letters.

**Host names**: the gateway finds their addresses with its own DNS servers. It shows the answer, for example `vpn.example.net is 203.0.113.7`.

Each command accepts only its own options. It refuses the options of other commands (`ping has no option --filter`).

Frequent errors:

| Message | Meaning |
|---|---|
| `there is no Virtual Router or Outside interface "..."` | The name is wrong, or it is not in the running configuration. |
| `the name servers of the gateway did not find the name ...` | Use the address, or examine the DNS servers. |
| `the source address and the destination must both be IPv4 or both IPv6` | Select a source address of the same type. |
| `... must have a value` | The value of the option is missing, or it is not a number more than zero. |
| `too many troubleshooting tools are running` | Wait until one of them stops. |

### `vgw ping`

Sends pings and shows the answers.

```
vgw ping [--instance <name>] [--source <address>] [--count <n>] [--size <n>] [--df] <address or name>
```

| Option | Default | Limits | Meaning |
|---|---|---|---|
| `--instance` | `Management` | | The location to send from. Refer to the table above. |
| `--source` | selected by the system | an address of the gateway there | The address of the sender. |
| `--count` | 5 | 1 to 20 | The number of pings. |
| `--size` | 56 | 1 to 65507 | The bytes of data in each ping. |
| `--df` | off | | Do not let the network divide the packet. Use it with `--size` to find the largest packet that can go through. |

**To test a tunnel, always give `--source`.** Most tunnels carry only traffic from the networks that the gateway agreed with the peer. Thus the ping must come from an address in one of these networks. Usually this is the address of the gateway on the Inside interface.

```
# vgw ping --instance VR-01 --source 192.0.2.129 --count 3 203.0.113.130
PING 203.0.113.130 (203.0.113.130) from 192.0.2.129 : 56(84) bytes of data.
64 bytes from 203.0.113.130: icmp_seq=1 ttl=63 time=12.1 ms
64 bytes from 203.0.113.130: icmp_seq=2 ttl=63 time=11.9 ms
64 bytes from 203.0.113.130: icmp_seq=3 ttl=63 time=12.0 ms

--- 203.0.113.130 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2003ms
```

If there is no answer, it is possible that the connection is good. It is possible that the other end does not answer pings. The exit status is 0 in the two cases.

### `vgw traceroute`

Shows the routers on the path to an address.

```
vgw traceroute [--instance <name>] [--source <address>] [--icmp] <address or name>
```

| Option | Default | Meaning |
|---|---|---|
| `--instance` | `Management` | The location to send from. Refer to the table above. |
| `--source` | selected by the system | The address of the sender. |
| `--icmp` | off (UDP) | Use ICMP packets. Try this option if firewalls on the path stop UDP. |

The command asks each router one time and waits 2 seconds, for a maximum of 30 routers. `*` means that there was no answer from that router. The command can take up to 1 minute.

```
# vgw traceroute --instance OUT-0001 203.0.113.7
traceroute to 203.0.113.7 (203.0.113.7), 30 hops max, 60 byte packets
 1  198.51.100.254  0.612 ms
 2  *
 3  203.0.113.7  11.874 ms
```

### `vgw route-lookup`

Asks the gateway the path that it will use for a packet. It does not send a packet.

```
vgw route-lookup [--instance <name>] [--source <address>] <address or name>
```

```
# vgw route-lookup --instance VR-01 203.0.113.130
203.0.113.130 in VR-01: next hop on the link, interface TUN-0001, source address 192.0.2.201
```

A word in brackets at the end, for example `(local)`, shows a special route.

If there is no route, the command shows `No route to 203.0.113.130 in VR-01: ...` and stops with status 1. Add a route in that Virtual Router, or find out why BGP or OSPF does not give a route.

### `vgw show arp`

Shows the devices that the gateway sees on its networks: the ARP table for IPv4 and the neighbor table for IPv6.

```
vgw show arp
```

```
# vgw show arp
ADDRESS                                  MAC                INTERFACE    INSTANCE       STATE
192.0.2.140                              00:00:5e:00:53:21  IN-0001      VR-01          reachable
198.51.100.254                           00:00:5e:00:53:fe  OUT-0001     OUT-0001       stale
```

`reachable`, `stale` and `delay` are usual. `failed` or `incomplete` without a MAC address means that the device does not answer. Examine its address, the cable and the VLAN.

### `vgw show counters`

Shows all interfaces that have a label, with their counters of packets, errors and dropped packets.

```
vgw show counters
```

```
# vgw show counters
INTERFACE  DEVICE     STATE      MTU   RX PACKETS       RX BYTES   RX ERR  RX DROP   TX PACKETS       TX BYTES   TX ERR  TX DROP
IN-0001    enp3s0     UP        1500        12166         997636        0        0        11015        1090659        0        0
TUN-0001   TUN-0001   UNKNOWN   1400        38012        3192008        0        0        38011        3191924        0        0
```

`RX` is received, `TX` is sent. `UNKNOWN` is the usual state of tunnel and loopback interfaces. Run the command two times. If the errors increase, a cable is bad or a setting on the switch is wrong. If `TX ERR` increases on a tunnel, usually traffic goes into the tunnel while the tunnel is down.

### `vgw show ike-log`

Shows the log of the tunnel negotiation. If a tunnel does not come up, look here.

```
vgw show ike-log <vpn> [--all] [--lines <n>] [--contains <text>]
vgw show ike-log --interface <OUT-nnnn> [--lines <n>] [--contains <text>]
```

| Argument | Default | Limits | Meaning |
|---|---|---|---|
| `<vpn>` | | | The name of a VPN Connection. The command shows only the lines of this VPN Connection. |
| `--all` | off | | All lines of the Outside interface that the VPN Connection uses. |
| `--interface` | | | All lines of an Outside interface. You do not give a VPN Connection. |
| `--lines` | 200 | 1 to 2000 | The number of lines. The newest line is at the end. |
| `--contains` | | 100 characters | Only the lines with this text. Capital and small letters are the same. |

If a peer connects and the gateway does not know the peer, the lines are not for a VPN Connection. To see these lines, use `--interface`.

```
# vgw show ike-log branch --lines 2
2026-01-15T10:20:31+00:00 gw1 charon-systemd[812]: 09[IKE] <branch|190> received AUTHENTICATION_FAILED notify error
2026-01-15T10:20:31+00:00 gw1 charon-systemd[812]: 09[IKE] <branch|190> IKE_SA branch[190] state change: CONNECTING => DESTROYING
```

For the meaning of the messages, refer to [Why is a tunnel down?](#173-why-is-a-tunnel-down)

**Errors:** `there is no VPN Connection "..."`. `the IKE daemon of ... is not running`. `give one VPN Connection, or an Outside interface with --interface`.

### `vgw show audit-log`

Shows who logged in and what admins changed, on the command line and in the web interface.

```
vgw show audit-log [--lines <n>] [--contains <text>]
```

The options are the same as for [`vgw show ike-log`](#vgw-show-ike-log): 200 lines by default, a maximum of 2000.

```
# vgw show audit-log --lines 4
2026-01-15T10:14:02+00:00  alice from 192.0.2.50: login done, role admin
2026-01-15T10:20:31+00:00  alice: commit: done
2026-01-15T10:22:10+00:00  bob (vgw): pki revoke 4, CA site-ca: done
2026-01-15T10:25:44+00:00  root from the gateway: account carol: created, role operator
```

Each member of a cluster has its own record. For the record of the other member, use `--other`. The gateway does not record changes to the candidate, but it records each commit.

### `vgw show system-log`

Shows the log of the services of the gateway, the routing daemon and the cluster address daemon.

```
vgw show system-log [--lines <n>] [--contains <text>]
```

The options are the same as above. The command does not show the lines of the audit log and of the IKE daemons. They have their own commands. The routing daemon writes the passwords and keys of BGP and OSPF in its messages. The command shows them as `********`.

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
| `--interface` | necessary | | A label: `OUT-0001`, `IN-0001`, `TUN-0001`, a loopback (for example `LO-0001`) or `Mgmt`. |
| `--filter` | all packets | 200 characters | The packets to capture, in the notation of `tcpdump`. Put the filter in quotation marks. |
| `--packets` | 100 | 1 to 1000 | Stop after this number of packets. |
| `--seconds` | 10 | 1 to 60 | Stop after this number of seconds. |
| `--write` | | | Also save the packets to a file, for example for Wireshark. If the file exists, the command overwrites it. |

The command stops at the first limit that it reaches. The screen shows a maximum of the first 200 packets. The file has all the packets. The command keeps a maximum of 2048 bytes of each packet.

```
# vgw capture --interface OUT-0001 --filter "host 203.0.113.7 and (udp port 500 or udp port 4500)" --seconds 30 --write /root/ike.pcap
2026-01-15 10:30:02.114502 IP 198.51.100.1.500 > 203.0.113.7.500: isakmp: parent_sa ikev2_init[I]
2026-01-15 10:30:06.118113 IP 198.51.100.1.500 > 203.0.113.7.500: isakmp: parent_sa ikev2_init[I]
2 packets captured, 2 packets received by filter, 0 packets dropped by kernel
written to /root/ike.pcap (756 bytes)
```

This example shows a peer that does not answer.

Useful filters: `host 203.0.113.7`, `icmp`, `tcp port 443`, `udp port 500 or udp port 4500`, `esp`.

On `IN-...` and `TUN-...` interfaces, you see the traffic before encryption or after decryption, in clear text. Keep the file safe. When you complete the work, delete it. With `--other`, the capture runs on the other member, and the file is saved on this member.

A management interface (`Mgmt`, `Mgmt-02` and higher) carries the logins of the admins at RADIUS and TACACS+ servers. In the web interface, only a superuser can capture there. Do not give such a file to other persons.

**Errors:**

- `there is no interface "..." on this gateway`.
- `a packet capture is running. Wait until it stops`.
- `the filter can have only letters, numbers, spaces and ...`.
- Other messages about the filter come from `tcpdump`.

---

## 13. Other `vgw` commands

### `vgw version`

Shows the installed release, for example `1.12.0`.

```
vgw version
```

### `vgw help`

Shows all commands with a short description. `vgw -h` and `vgw --help` are the same. With a word, it shows only the commands that start with that word.

```
vgw help [<word>]
```

```
# vgw help label
  vgw label set <label> <device>  gives an interface its label. OUT-nnnn or IN-nnnn: the label takes
                                  effect at the next commit. Mgmt-nn (one more management interface):
                                  the label takes effect immediately
  vgw label clear <label>         removes a label from its interface immediately, if the running
                                  configuration does not use the label
```

`vgw <word> --help` gives the same result. If no command starts with the word, the command tells you so, and the exit status is 2.

---

## 14. `vgw-init`: examine and convert a machine

`vgw-init` converts a Debian 13 machine into a gateway. Most admins use the wizard, [`vgw-setup`](#15-vgw-setup-the-setup-wizard). The wizard does the same steps. It also sets the name, the time and the admin account, and it asks for the password of the first account. From this program, usually only `vgw-init confirm` is necessary for you.

Run it as root. If you do not give a command, or if you give a command that it does not know, it shows its help and stops with status 2.

### `vgw-init check`

Examines the machine and tells you if it can become a gateway.

```
vgw-init check
```

**Changes:** nothing. If an examination failed, the exit status is 1.

```
# vgw-init check
[ok  ] Run as root            necessary to change the settings of the system
[ok  ] Operating system       found Debian 13
[ok  ] Architecture           found amd64
[ok  ] Memory                 found 1.9 GB usable. 2 GB of installed memory is necessary, which shows as 1.8 GB usable or more
[ok  ] Disk space             found 7.2 GB free. 2 GB is necessary
[ok  ] SSH server             its settings are correct. The setup configures it to accept only keys
[ok  ] Ethernet interfaces    found 3 (at least 3 are necessary): enp1s0 (UP), enp2s0 (DOWN), enp3s0 (DOWN)
[ok  ] Management interface   enp1s0, the one interface with link up
[ok  ] Default route          through enp1s0: IPv4 gateway 192.0.2.1
```

You must correct each `[FAIL]`. `[warn]` is only information for you.

The most frequent failure is `A maximum of one interface with link up is allowed`. The one interface that is up becomes the management interface. Thus there must be no doubt which interface it is. Set the other interfaces down or remove their configuration. Then do the examination again.

If `SSH server` fails, the setup could not make SSH accept only keys. There are three possible causes:

- Somebody changed `/etc/pam.d/sshd`, and it does not have one of the lines `@include common-account` and `@include common-session`. Put the lines back.
- `sshd` refuses its own settings. Run `sshd -t`. It gives the file and the line.
- `/`, `/etc` or `/etc/ssh` does not belong to root, or other users can write to it. Then `sshd` does not accept keys that are kept there. The message gives the command that corrects this, for example `chmod go-w /`.

### `vgw-init apply`

Converts the machine. It examines the machine, shows the plan, asks you, and then does the plan.

```
vgw-init apply [--yes] [--confirm-timeout <duration>]
```

| Option | Default | Meaning |
|---|---|---|
| `--yes` | off | Do not ask anything, and do not make an account. This option is necessary when there is no terminal. |
| `--confirm-timeout` | `10m` | The time that you have to confirm. The minimum is 30 seconds. Write `90s`, `15m` or `1h`. |

**Changes:** immediately, after you type `yes` and select the password of the first account:

- The management interface does not change. Thus your session continues.
- **All other Ethernet interfaces lose their addresses.** The gateway puts them aside, unused.
- The gateway gets its identity and its certificates.
- The gateway encrypts the swap space. Hibernation does not work after this.
- **SSH accepts only a public key and no password**, for all users of the machine. The console does not change.
- The services of the gateway start now and at each boot.

Then you must **confirm in the time shown** that you can still reach the gateway. Log in to the web interface, or run `vgw-init confirm` in a new session (with SSH and a key). If you do not, the gateway undoes all changes and the machine restarts. Then SSH accepts passwords again, as before.

```
# vgw-init apply
[ok  ] ...

Management interface: enp1s0 (00:00:5e:00:53:01), kept with no change
  addresses: 192.0.2.11/24

Plan:
  - create routing instance VR-HOLD
  - create routing instance VR-OUT-0001
  - create routing instance VR-01
  - move port enp2s0 (00:00:5e:00:53:02) to VR-HOLD: IPv6 off, addresses removed, link up
  - move port enp3s0 (00:00:5e:00:53:03) to VR-HOLD: IPv6 off, addresses removed, link up

Proceed? Type yes: yes

The first account of the gateway is admin, a superuser. Select its password.
You use it to log in with the web browser. Use at least 12 characters. Some
words with spaces between them are easy to remember and hard to guess.
Password of admin:
Type it again:
...
Web interface certificate, SHA-256 fingerprint (compare it at the first login):
  ...

The web interface: https://192.0.2.11/
  Log in as admin with the password that you selected.

IMPORTANT: confirm within 10 minutes (before 10:35:12).
...
The conversion is complete.
```

Write down the fingerprint. At the first login, compare it with the fingerprint that the browser shows.

**The first account** is `admin`, a superuser, with the password that you typed. With `--yes`, or if there is no terminal, the command does not make an account. Then nobody can log in to the web interface yet. Make the first account yourself, as root, in the time that you have to confirm:

```
vgw admin create admin
```

Different from the wizard, `vgw-init apply` does not make an operating system account and does not lock root. If the machine has a Linux user with the name `admin`, the keys in its `~/.ssh/authorized_keys` become SSH keys of the gateway account.

**On a gateway, the command does not change anything.** It shows `this machine is a Roswell VPN Gateway already. Nothing was changed`.

**Errors:**

- `the checks above failed. Nothing was changed`.
- `no password was selected. Nothing was changed`: three tries were not sufficient.
- `not confirmed. Nothing was changed`: you did not type the full word `yes`.
- `There is no terminal for the question. To continue, run the command again with --yes.`
- `the confirm timeout must be 30 seconds or more`.

### `vgw-init confirm`

Keeps a new setup that `vgw-init apply` or the wizard made.

```
vgw-init confirm
```

Run it in a **new** session through the management interface. This proves that the gateway is reachable. A login to the web interface also confirms the setup.

**Changes:** stops the wait time. The command does not change other things.

```
# vgw-init confirm
Confirmed. The setup stays.
```

| Message | Meaning |
|---|---|
| `no setup is waiting for confirmation` | The setup is already confirmed. |
| `Too late: the time limit is past, and the gateway now undoes the setup.` | The machine restarts with its earlier configuration. Find out why the gateway was not reachable, and start again. |
| `you must be root: sudo vgw-init confirm` | You did not type `sudo`. |

To confirm a commit, use [`vgw confirm`](#vgw-confirm).

### `vgw-init unit`

Writes again the service files of `vgwd` and of the watchdog, the settings of SSH and the entries for encrypted swap. The package runs this command at each upgrade. You do not have to run it.

```
vgw-init unit
```

**Changes:** only the files that are different from the files that this release writes. The command does not restart a service. SSH reads its settings again. If one part fails, the command still does the other parts, and the exit status is 1.

Sometimes the command cannot change the settings of SSH. For example, `sshd` does not accept one of your files in `/etc/ssh/sshd_config.d`, or users other than root can write to `/`. Then all the SSH settings stay as they were. After an upgrade from a release before 1.12, superusers then still log in with a password and a code. Correct the problem that the command gives, and run the command again. On a machine that is not a gateway, the command does nothing.

### `vgw-init update`

Installs the updates of the operating system that `vgwd` asked for. The service `roswell-update.service` runs this command when an admin uses [`vgw update`](#vgw-update) or Install Updates, or at the time of the schedule. You do not have to run it. Without a request of `vgwd`, it does nothing. Root only.

```
vgw-init update
```

**Changes:** it runs `apt-get update`, then `apt-get upgrade --with-new-pkgs` without questions. It keeps the configuration files that you changed. After the upgrade, also when no update was waiting, it removes the packages of old kernels (`linux-image-` and `linux-headers-`) that `apt-get autoremove` would remove, with `apt-get purge`: apt keeps the kernel that runs and the two newest kernels. It removes no other package. Then it runs `apt-get clean`. If apt cannot remove the old kernels, the update is done all the same, and `vgw show updates` tells you. After an upgrade that failed, it removes nothing. For security updates only, apt uses only Debian's security repository and the product's own repository, with the preferences in `/usr/share/roswell-vpn-gateway/apt-security`. Packages that you hold with `apt-mark hold` stay as they are. If another program has the lock of the package lists, the command tries again every 30 seconds, for a maximum of 5 minutes. The command does not stop apt during an installation. If the installation takes more than 90 minutes, `vgw show updates` tells you. The output of apt is in `/var/lib/roswell/update/output.log`, and in `journalctl -u roswell-update.service`. The output of the update before is in `output.log.1`.

### `vgw-init version`

Shows the release.

```
vgw-init version
```

---

## 15. `vgw-setup`: the setup wizard

Sets up a new gateway with a sequence of screens.

```
vgw-setup [--console] [--version]
```

| Option | Meaning |
|---|---|
| `--console` | For the first start from the install disc. The wizard also asks for the management port and its address. The system adds this option automatically at boot. Do not use it with SSH. It can change the address that you are connected to. |
| `--version` | Show the release. |

**When it runs**

- After an install from the disc, it starts automatically on the screen and on a serial console, at each boot, until the gateway is set up.
- On an installed Debian, the install script starts it in your terminal.
- If you stopped it before, you can start it yourself with `sudo vgw-setup`.

It must run as root and in a terminal. Only one person can run it at a time. A second person must wait.

**The screens**

| Step | Screen | What you enter |
|---|---|---|
| 1 | Examine this machine | Nothing. The examinations of [`vgw-init check`](#vgw-init-check). |
| 2 | Management port | The port through which you control the gateway. "Blink" makes its light flash. With SSH, the wizard keeps the port that you came in through. |
| 3 | Management address | A fixed address or DHCP, gateway, up to three DNS servers, IPv6. With SSH, the wizard keeps the current settings. |
| 4 | Gateway name | The host name and, if you want, the domain. Together they make the full name, for example `vpn1.example.com`. To change them later, see [17.11](#1711-set-the-name-and-the-domain-of-the-gateway). |
| 5 | Date and time | The time zone and the time servers: ntp.org (`pool.ntp.org`), which is the default, up to three time servers that you type, or Off. The gateway uses only the time servers that you select. It does not use the time servers that DHCP gives. The clock must be correct, because certificates get their dates from it. If a time server answers, the wizard sets the clock from it. |
| 6 | Administrator | The password of `admin` (at least 12 characters) and, if you use SSH, your public key. The key can stay empty. The web interface and the console work without it, and you can add a key later. |
| 7 | Summary | Nothing. Read it, then select Apply. |
| 8 | Apply the settings | Nothing. |
| 9 | Ready | Nothing. It shows the web address and the fingerprint of the certificate, and waits for your confirmation. |

Use Tab and the arrow keys to move, Enter to select and Esc to go back.

**Changes:** nothing until you select **Apply**. Then the wizard does the same as [`vgw-init apply`](#vgw-init-apply). It also does these steps:

- It sets the name, the time zone and the time servers.
- It makes `admin` as the first account of the web interface and as an account of the operating system that can use `sudo`. It uses the password that you selected.
- It locks root. Root cannot log in on a console or with SSH.

`admin` logs in with SSH with the key that you gave, never with the password.

**Confirm in 10 minutes:** log in one time to the web interface at the address shown. Or, if you gave a key, connect with SSH and run `sudo vgw-init confirm`. If you do not, the gateway undoes the setup and the machine restarts. After an install from the disc, the wizard then comes back with your answers in it, except the password.

**On a gateway that is already set up**, the wizard does not change anything, and it tells you this: `This gateway is set up already. Use the web interface to change its settings.` While a setup waits for its confirmation, the wizard tells you that.

**Errors:** `vgw-setup must run as root.` `vgw-setup must run in a terminal: ...`. If a step of Apply fails, the screen shows the step and lets you go back to the summary.

---

## 16. Service programs

These programs run automatically. Do not start them manually. Most of them refuse this. To see if the two services of the gateway run, use this command:

```
systemctl status roswell-vgwd.service roswell-watchdog.service
```

| Program | What it does | Options for you |
|---|---|---|
| `vgwd` | The main service. It runs as root. It puts the configuration into effect and starts the programs below. Service: `roswell-vgwd.service`. | `--version` |
| `vgw-watchdog` | Restarts services that stopped or do not respond. Service: `roswell-watchdog.service`. Refer to [`vgw show watchdog`](#vgw-show-watchdog). | none |
| `vgw-api` | Accounts, logins and sessions. `vgwd` starts it. | `--version` |
| `vgw-web` | The web interface. `vgwd` starts it. | `--version` |
| `vgw-cluster` | Communicates with the other member. It runs only on a gateway that is in a cluster or that forms a cluster. `vgwd` starts it. | `--version` |
| `vgw-auth` | Asks the gateway about logins with SSH (the role of the account and the key) and about passwords for `sudo`. The operating system calls it each time. | none |

The programs that have `--version` also have `--help`. `vgwd` uses their other options when it starts them. `vgwd` itself has two more options for support cases: `--once` (put the running configuration into effect and stop) and `--resolve-interval` (how frequently the gateway finds the addresses of the host names of peers again). Do not use them while the service runs.

When you restart `roswell-vgwd.service`, the web interface stops for a short time. The IKE daemons and the routing daemon are separate services and continue to run.

---

## 17. Common tasks

### 17.1 First setup

1. Install from the disc. Or run the install script on a minimal Debian 13 with at least three Ethernet interfaces. On that machine, only the management interface must have a configuration.
2. Do the steps of the wizard ([section 15](#15-vgw-setup-the-setup-wizard)). Write down the web address and the fingerprint from the last screen.
3. In 10 minutes, open the web address.
4. Compare the fingerprint.
5. Log in as `admin`. This login confirms the setup.
6. Set up the second factor.
7. Find which interface is which. Connect one cable at a time and look at the `LINK` column:

   ```
   vgw show ports
   ```

8. Give the labels:

   ```
   vgw label set OUT-0001 enp2s0
   vgw label set IN-0001 enp3s0
   ```

9. Describe the interfaces, the Virtual Router and the first VPN Connection, in the web interface or in a file. For a new gateway that is not in a cluster, you can write a file in a short form, without a section for each gateway. The file must then start with `schema_version: 1`:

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

   The file replaces the full candidate. Thus use this form only on a gateway that has no configuration yet. After this, `vgw show` shows the configuration with a section for each gateway. Make all later changes in that form.
10. Load the file:

    ```
    vgw load first.yaml
    ```

11. Commit:

    ```
    vgw commit
    ```

12. Look at the result:

    ```
    vgw show status
    ```

13. Limit who can reach the web interface and SSH. Add these lines with `vgw edit`, at the left margin:

    ```yaml
    management:
      admin_networks: [192.0.2.0/25]
    ```

14. Commit, and confirm the commit as the next section shows.
15. If you use SSH and did not give a key in the wizard, add a key: `vgw admin key add admin`.
16. Make a first backup ([17.6](#176-back-up-and-restore)).

### 17.2 Commit a configuration safely

1. If you want, keep a copy of the running configuration. The gateway also keeps it as a revision.

   ```
   vgw show running > before.yaml
   ```

2. Change the candidate:

   ```
   vgw edit
   ```

3. Look at what the commit will change. The candidate can also hold changes that another admin made in the web interface:

   ```
   vgw show changes
   ```

   Then examine the candidate:

   ```
   vgw validate
   ```

4. Commit:

   ```
   vgw commit
   ```

5. If the report shows `CONFIRM before ...`, **keep this session open**. Log in again from a second window.
6. In the second window, run this command:

   ```
   vgw confirm
   ```

   If you cannot log in, do nothing. The gateway undoes the change after 5 minutes. Correct the candidate and try again.

7. Examine the tunnels and routes: `vgw show status`, `vgw show routes`.

To go back to an earlier configuration, do these steps:

1. Find the ID of the revision:

   ```
   vgw show revisions
   ```

2. Load the revision:

   ```
   vgw load revision 20260115T102031.420466514Z
   ```

3. Commit:

   ```
   vgw commit
   ```

### 17.3 Why is a tunnel down?

Start at the outside and go to the inside. The example is the VPN Connection `branch` on `OUT-0001`, from 198.51.100.1 to the peer 203.0.113.7.

1. **Look at the status on the gateway:**

   ```
   vgw show status
   ```

   Refer to [How to read the output](#vgw-show-status-vgw-show-status-other).

2. **Look at the log:**

   ```
   vgw show ike-log branch --lines 100
   ```

   | In the log | Usual meaning |
   |---|---|
   | `retransmit ... of request`, `giving up` | The peer does not answer. Continue with step 3. |
   | `NO_PROPOSAL_CHOSEN` | The two ends have no common encryption settings. Compare the IKE and IPSec Crypto Profiles with the profiles of the peer. |
   | `AUTHENTICATION_FAILED` | The pre-shared key, the certificate or the ID (Local ID, Peer ID) is not the same on the two ends. |
   | `TS_UNACCEPTABLE` | The networks (Proxy IDs) are different on the two ends. |
   | `certificate invalid`, `certificate was revoked`, `no trusted ... public key found` | The certificate is expired, not valid yet or revoked, or it is from a CA that is not trusted. Compare with `vgw pki list`, and examine the clock. |

   If the peer starts the tunnel and the log shows nothing, look at the log of the full interface: `vgw show ike-log --interface OUT-0001`.

3. **Find the route to the peer:**

   ```
   vgw route-lookup --instance OUT-0001 203.0.113.7
   ```

4. **Send a ping to the peer:**

   ```
   vgw ping --instance OUT-0001 --source 198.51.100.1 203.0.113.7
   ```

   Many firewalls do not answer pings. Thus, if there is no answer, this does not prove much.

5. **Find out if the packets go out and if packets come back:**

   ```
   vgw capture --interface OUT-0001 --filter "host 203.0.113.7" --seconds 30
   ```

   - If packets go out but no packets come back, the peer or a device on the path blocks UDP ports 500 and 4500.
   - If there are no packets, the gateway does not try. Make sure that the VPN Connection is enabled and committed.

6. **If the tunnel is up but no traffic goes through it**, look at the route to a host behind the peer:

   ```
   vgw route-lookup --instance VR-01 203.0.113.130
   ```

   The route must go to the Tunnel Interface of the VPN Connection.

7. Send a ping from an Inside address to that host:

   ```
   vgw ping --instance VR-01 --source 192.0.2.129 203.0.113.130
   ```

   If the route is correct and the counter `out` in `vgw show status` increases but `in` does not, the peer does not have the route back. Or a firewall at the peer refuses the traffic.

8. **If all other steps did not help**, restart the negotiation. This stops all tunnels of that interface:

   ```
   vgw restart ike OUT-0001
   ```

### 17.4 Certificates from request to use

**With a CA on this gateway** (the easiest procedure if you operate the two ends):

1. Make the CA:

   ```
   vgw pki ca create site-ca
   ```

2. Make a certificate for this gateway. Put the Local Address into `--san`. If you use another Local ID, put the Local ID into `--san`.

   ```
   vgw pki cert issue gw1 --ca site-ca --san 198.51.100.1,gw1.example.net
   ```

3. On the peer, make a key and a certificate request.
4. Copy the request to the gateway.
5. Sign the request:

   ```
   vgw pki sign branch-fw branch.csr --ca site-ca --san 203.0.113.7 > branch.pem
   ```

6. Write the certificate of the CA to a file:

   ```
   vgw pki cert show site-ca > site-ca.pem
   ```

7. Import `branch.pem` and `site-ca.pem` on the peer.
8. Change the authentication of the VPN Connection. In the web interface, use the tab Authentication. With `vgw edit`, change two places. In the common part:

   ```yaml
   vpn_connections:
     - name: branch
       auth: {local: {method: certificate}, peer: {method: certificate, ca: site-ca}}
   ```

   And in the section of this gateway, where the certificate name is:

   ```yaml
   gateways:
     - uuid: ...
       vpn_connections:
         - name: branch
           local_cert: gw1
   ```

   Do not change the other lines of the VPN Connection.

9. Examine and commit: `vgw validate`, `vgw commit`, `vgw show status`.

**With a certificate from another CA:**

`vgw` has no command that makes a request for the gateway itself. Make the key and the request with OpenSSL, on a computer that you trust:

```
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -noenc \
  -keyout gw1-key.pem -out gw1.csr -subj "/CN=gw1.example.net" \
  -addext "subjectAltName=DNS:gw1.example.net,IP:198.51.100.1"
```

Send `gw1.csr` to the CA. When you get the certificate, do these steps:

1. Import the certificate and its key:

   ```
   vgw pki cert import gw1 gw1.pem gw1-key.pem
   ```

2. Import the CA of the peer:

   ```
   vgw pki trust import peer-ca ca.pem
   ```

3. Delete the key file:

   ```
   shred -u gw1-key.pem
   ```

`peer-ca` is the CA that issued the certificate of the **peer**. Give the CA certificate of the gateway to the peer in the same way. Then continue with step 8 above, with `ca: peer-ca`. If that CA publishes a revocation list, also import it: `vgw pki crl import peer-ca ca.crl`.

### 17.5 Revoke a certificate

1. Find the CA and the serial (the number after `issued`):

   ```
   vgw pki list
   ```

2. Revoke the certificate:

   ```
   vgw pki revoke site-ca 3
   ```

3. Stop the tunnel that is up with the certificate. Disable or remove the VPN Connection and commit. Or use this command:

   ```
   vgw restart ike OUT-0001
   ```

4. If the device will come back, tell its admin to make a **new** key and request. Sign the new request with a new name.

If the certificate is from a CA that is not on this gateway, that CA must revoke it. Then import its new list with `vgw pki crl import`.

### 17.6 Back up and restore

**Manually**

1. Make the bundle:

   ```
   vgw bundle export /root/gw1-2026-01-15.bundle
   ```

2. Examine the bundle:

   ```
   vgw bundle show /root/gw1-2026-01-15.bundle
   ```

3. Copy the file to another machine. Keep the passphrase at a different location.

**On a schedule**

1. Run `vgw backup status`. It shows the key of the gateway.
2. Add the key to `authorized_keys` of a user on your SFTP server.
3. In the web interface, on System, Backups, type the server, its host key, the schedule and a passphrase.
4. Run `vgw backup test`.
5. Run `vgw commit`.
6. Run `vgw backup run`.
7. From time to time, download one of the files and open it with `vgw bundle show`. If you never opened a backup, you do not know that it works.

**Restore, on the same or on new hardware**

1. Install a gateway of the same release or a newer release. Set it up with the wizard. You can use any password, because the bundle replaces it.
2. Switch off the old gateway. The two gateways must never run at the same time.
3. Copy the bundle to `/root`.
4. Import the bundle. It is best to do this on the console:

   ```
   vgw bundle import /root/gw1-2026-01-15.bundle
   ```

5. If the hardware is new, find the interfaces:

   ```
   vgw show ports
   ```

6. On new hardware, give the labels to the interfaces:

   ```
   vgw label set OUT-0001 enp2s0
   vgw label set IN-0001 enp3s0
   ```

7. On new hardware, commit:

   ```
   vgw commit
   ```

8. Log in with an account from the bundle.

To go back only to an earlier configuration, a bundle is not necessary. Use a revision ([17.2](#172-commit-a-configuration-safely)).

### 17.7 Add an admin, and reset a second factor

To add alice, who can configure the gateway but cannot control accounts, do these steps:

1. Make the account:

   ```
   vgw admin create alice --role admin
   ```

2. Give her the password in a safe way. At her first login in the web interface, she connects her authenticator app.

If she lost her phone, do these steps:

1. Make sure that it is really alice who asks.
2. If it is possible that another person knows the password, first set a new password: `vgw admin password alice`.
3. Reset the second factor:

   ```
   vgw admin reset-mfa alice
   ```

At her next login, she sets up a new second factor. If the gateway refuses logins to her account after too many failed logins, `vgw admin password alice` also lets her log in again.

**Nobody can log in?** Log in at the console of the gateway with the account of the operating system. Use the same commands for `admin`, with `sudo`.

**The computer of a superuser is lost, or the superuser leaves.** Remove the key, or the full account. The two commands stop the open SSH sessions immediately, in a cluster also on the other member.

1. Find the number of the key:

   ```
   vgw admin key list alice
   ```

2. Remove the key:

   ```
   vgw admin key delete alice 1
   ```

3. To remove the full account, use this command:

   ```
   vgw admin delete alice
   ```

### 17.8 Form a cluster

1. Set up the two gateways with the same release. Their management interfaces must be in the same subnet. The **first** gateway keeps its configuration, certificates and accounts. The **second** gateway loses its own. If you are not sure, run `vgw bundle export` on the second gateway.
2. On the first gateway, run this command:

   ```
   vgw cluster establish
   ```

3. Make a one-time password.
4. Copy the line that starts with `vgw cluster join`.
5. On the second gateway, in 15 minutes, run that line and type the same password:

   ```
   vgw cluster join 192.0.2.11 1A2B-3C4D-5E6F-7081-92A3
   ```

6. On one of the gateways, make sure that all items show `the same on both`:

   ```
   vgw cluster
   ```

7. If the output shows `NOT TAKEN`, usually a label is missing on the second gateway. On that gateway, run `vgw show ports` and `vgw label set`. Then the gateway automatically sends the configuration again.
8. From now on, log in to the second gateway with an account of the first gateway. To enter the addresses of the second gateway, select it in the Gateway bar of the web interface.

### 17.9 Solve a conflict between the members

`vgw cluster` shows `BOTH MEMBERS WERE CHANGED`. Admins changed the two members while the members could not reach each other.

1. On the two members, run these commands and compare the output:

   ```
   vgw show revisions
   vgw show running
   ```

2. Decide which changes are more important. You must make the other changes again manually. Thus save them: `vgw show running > mine.yaml`.
3. On the gateway whose data must stay, run this command:

   ```
   vgw cluster resolve mine
   ```

   Or, on the other gateway, run `vgw cluster resolve theirs`. Do only one of the two.
4. Examine the result with `vgw cluster`.
5. Make the lost changes again.

**A configuration mismatch is a different problem.** It means that the configuration has values for another machine and no values for this machine. For example, this occurs after an admin replaced a network card or a full machine. Then `vgw show status` starts with `CONFIGURATION MISMATCH`. You can correct this only in the web interface, on System, Configuration Mismatch. There, you tell which gateway of the configuration this machine is.

### 17.10 Set the time servers

Each gateway has its own time servers, also in a cluster. The gateway uses only these time servers. It does not use the time servers that DHCP gives. There are three choices:

| Choice | In the section of the gateway | What the gateway uses |
|---|---|---|
| ntp.org (the default) | no time setting | The public time servers of the NTP Pool Project, `pool.ntp.org`. The gateway must have access to the internet. |
| These time servers | `time_servers`, with one to three servers | Only these servers, and not ntp.org. Each server is an IP address or a full host name in lower case. |
| Off | `no_time_servers: true` | No time server. The clock can then become incorrect. |

In the web interface, use Management, Date and Time. That page also shows the time server that the clock follows now.

With the command line, do these steps:

1. Open the candidate:

   ```
   vgw edit
   ```

2. Find the section of the gateway (`gateways:`, the entry with its `name`). In its `management:` part, add the time servers. For example:

   ```yaml
   gateways:
     - uuid: cf61d42d-5d44-4c47-9bd8-63845817669d
       name: gw1
       management:
         time_servers: [ntp1.example.com, 192.0.2.123]
   ```

   To turn the time servers off, write `no_time_servers: true` in place of `time_servers`. To use ntp.org again, remove the two keys. Do not use the two keys together.

3. Commit, as in [17.2](#172-commit-a-configuration-safely).

**Errors:** `vgw validate` and `vgw commit` show these problems:

| Message | Cause |
|---|---|
| `the gateway uses a maximum of three time servers` | The list has more than three servers. |
| `time server "..." is not an IP address or a full host name in lower case` | The value is not an address, or it is a name without a domain or with capital letters. |
| `time server ... is in the list two times` | Remove the second one. |
| `time zone "..." is not a name of the time zone database` | The gateway does not know a time zone with that name. Use a name such as `Europe/London`, `America/New_York` or `UTC`. |

**The time zone:** each gateway has its own time zone, also in a cluster. The schedules of the updates and the backups use it, and the web interface shows times in it. The setup wizard sets the time zone. To change it later, use Management, Date and Time in the web interface. With the command line, add `time_zone` to the same `management:` part:

```yaml
gateways:
  - uuid: cf61d42d-5d44-4c47-9bd8-63845817669d
    name: gw1
    management:
      time_zone: Europe/London
```

Use a name of the time zone database. The change takes effect at the commit. If you remove the key, the gateway keeps the time zone that it has.
| `time_servers and no_time_servers cannot be set together` | Remove one of the two keys. |

**After an upgrade from a release before 1.12.3:** if the setup wizard of that release had time servers, the gateway keeps them. At its first start after the upgrade, the gateway writes them into its section as `time_servers`. In a cluster, the gateway does not change the configuration. It uses the servers until you set the time servers of that gateway. The page Management, Time Servers then shows them. A gateway without such servers uses ntp.org after the upgrade.

### 17.11 Set the name and the domain of the gateway

Each gateway has its own host name and domain name, also in a cluster. Together they make the full name of the gateway, for example `vpn1.example.com`. The setup wizard asks for both. The gateway writes the full name into `/etc/hosts`, on the line of `127.0.1.1`, before the host name. Then `hostname -f` shows the full name.

| State | In the `management:` part of the section of the gateway | What the gateway does |
|---|---|---|
| As the system has it (the default) | no domain key | The gateway does not change the domain. It keeps the domain of the setup wizard or of `/etc/hosts`. |
| A domain | `domain: example.com` | The full name is the host name, a dot and `example.com`. |
| No domain | `no_domain: true` | The full name is the host name alone. |

The domain name does not change the search domains (`dns_search`). To look up names without a domain in this domain, add it to the search domains also.

In the web interface, use Management, Host Name and DNS. The field Domain name is under the field Host name. If no domain is set, the field shows the domain that the gateway uses now. To remove the domain, clear the field and click Save.

With the command line, do these steps:

1. Open the candidate:

   ```
   vgw edit
   ```

2. Find the section of the gateway (`gateways:`, the entry with its `name`). In its `management:` part, add the domain. For example:

   ```yaml
   gateways:
     - uuid: cf61d42d-5d44-4c47-9bd8-63845817669d
       name: gw1
       management:
         hostname: vpn1
         domain: example.com
   ```

   To remove the domain, write `no_domain: true` in place of `domain`. To keep the domain that the system has, remove the two keys. Do not use the two keys together.

3. Commit, as in [17.2](#172-commit-a-configuration-safely).

**The web certificate:** the own certificate of the gateway (made at install) contains the host name and the full name. Not more than one minute after the commit, the gateway makes this certificate again with the same key and the new name. Browsers then ask again if they can trust it. The log of `vgwd` gives the new fingerprint. The gateway does not change a certificate of your CA that you selected on Management, Web Certificate. If that certificate does not contain the new full name, the tabs Host Name and DNS and Web Certificate show a note. Then get a certificate with the new name from your CA, add it on Certificates, and select it on Web Certificate.

**Errors:** `vgw validate` and `vgw commit` show these problems:

| Message | Cause |
|---|---|
| `domain name "...": use parts of lower-case letters, digits and dashes, ...` | The value has a capital letter, a character that is not a letter, a digit, a dash or a dot, an empty part, or a dot at the end. |
| `the full name ... is longer than 253 characters` | Use a shorter domain name. |
| `domain and no_domain cannot be set together` | Remove one of the two keys. |

**After an upgrade from a release before 1.13.0:** the section of the gateway has no domain key. The gateway keeps the domain that it has. Nothing changes.

### 17.12 Set up alerts

The gateway can send an alert by email, to a webhook, or both, when an event needs an admin. The settings are common to the cluster. Each member sends the alerts of its own events.

In the web interface, use Monitoring, Alerts (in System). With the command line, use `vgw edit` and the `alerts:` part of the configuration, then commit, as in [17.2](#172-commit-a-configuration-safely). For example:

```yaml
alerts:
  enabled: true
  email:
    server: smtp.example.com
    user: vpn-alerts
    password: the-password-of-the-mail-account
    from: vpn-alerts@example.com
    to: [noc@example.com, oncall@example.com]
  webhook:
    url: https://hooks.example.com/roswell
    secret: a-long-random-secret
  events_off: [updates]
```

| Key | What it does |
|---|---|
| `enabled` | `true` sends the alerts. |
| `email.server`, `email.port` | The SMTP server: an IP address or a host name. The port is 587 for STARTTLS, 465 for TLS and 25 without TLS, if you do not give one. |
| `email.security` | `starttls` (the default), `tls` or `none`. With STARTTLS and TLS, the gateway makes sure that the certificate of the server is correct. If the server does not offer STARTTLS, the gateway sends nothing. With `none`, the gateway sends no login. |
| `email.trusted_ca` | A trusted CA of Certificates that issued the certificate of the server. If you do not give one, the gateway uses the public CAs of the operating system. |
| `email.user`, `email.password` | The login of the mail account, if the server asks for one (AUTH PLAIN, or AUTH LOGIN). The password shows as `********`. |
| `email.from`, `email.to` | The sender address, and one to five recipients. Each is one address, without a name. |
| `webhook.url` | An `https://` URL. The gateway sends each alert as JSON in a POST. It does not follow a redirect. An answer other than 2xx is a failure. |
| `webhook.trusted_ca` | As `email.trusted_ca`, for the webhook server. |
| `webhook.secret` | Optional, at least 16 characters. It shows as `********`. With a secret, each request has the header `X-Roswell-Signature-256: sha256=<hex>`: the HMAC-SHA256 of the body with the secret. |
| `events_off` | The events that send no alert. If you do not give the key, all events send an alert. |
| `all_updates` | `true`: updates that wait send an alert also when no security update waits. |

The events:

| Event | Sends an alert when | How often |
|---|---|---|
| `vpn` | A VPN Connection with `monitored: true` is down for more than 60 seconds (no IKE SA, or no CHILD SA installed), and when it comes up again. The member that has the tunnel sends it. | When the state changes, with 5 minutes or more between two alerts of the same VPN Connection. |
| `cluster` | The other member of the cluster does not answer for more than 60 seconds, and when it answers again. | As `vpn`. |
| `expiry` | A certificate, a CA or a CRL expires in 30 days or less, or has expired. In a cluster, one member sends the alerts of the shared certificates. | One time each day. |
| `updates` | Security updates of the operating system wait (all updates with `all_updates`). | One time each day. |
| `restart` | An installed update makes a restart necessary. | One time each day. |
| `update_failed` | A scheduled update failed. | One time for each update. |
| `watchdog` | The watchdog left a task for an admin. | One time for each task. |

In the first 3 minutes after the gateway starts, no tunnel and no member counts as down. The gateway sends a maximum of 20 alerts in 10 minutes. It sends the other alerts later. It tries each alert three times (after 10 seconds, then after 1 minute). Then it writes the failure in its log and in the list of `vgw alerts status`. If the gateway program stops before it sent an alert (for example, an update of the product restarts it), it sends the alerts of the last hour when it starts again. Thus an alert can come two times.

The alert of a VPN Connection that is up again tells how long it was down, for example `It was down for 6 minutes, from 2026-01-15 19:04:00 UTC to 2026-01-15 19:10:00 UTC.` The alert of a member that answers again tells how long it did not answer.

To monitor a VPN Connection, select Monitored on its Alerting tab, or add `monitored: true` to the VPN Connection. A VPN Connection that starts on demand (`negotiation: on_demand`) cannot be monitored, because it is down while no traffic goes through it.

The JSON of the webhook has these fields:

```json
{"event":"vpn","gateway":"gw1","object":"site-b","state":"down","time":"2026-01-15T19:05:00Z","text":"VPN Connection site-b is down on gw1. ..."}
```

`state` is `down`, `up`, `expires`, `expired`, `waiting`, `necessary`, `failed`, `task` or `test`. The header `X-Roswell-Event` gives the event. To make sure that the gateway sent a request, calculate the HMAC-SHA256 of the body with the secret, and compare it with the header.

The email is plain text. Its subject is `[Roswell <gateway>] <what happened>`.

The gateway sends the alerts from its management interface. Thus the management network must reach the SMTP server and the webhook server.

To test the settings, use Send a Test Alert on the page, or [`vgw alerts test`](#vgw-alerts-test).

**Errors:** `vgw validate` and `vgw commit` show these problems:

| Message | Cause |
|---|---|
| `they are enabled, but there is no email server and no webhook to send them to` | Add `email` or `webhook`. |
| `the gateway does not send a password without TLS` | Use `starttls` or `tls`, or remove the login. |
| `the sender "..." is not one email address` | Type only the address, for example `vpn@example.com`, without a name. |
| `the maximum is five recipients` | Remove recipients. |
| `the webhook URL must start with https://` | The gateway sends alerts only with TLS. |
| `the webhook secret must have at least 16 characters` | Use a longer secret. |
| `"..." is not an event` | See the table of events. |
| `Alerts: trusted CA "..." of the email server is not in the PKI` | Add the CA on Certificates, Trusted CAs, or select another CA. |
| `a VPN Connection that starts on demand cannot be monitored` | Remove `monitored`, or change the negotiation. |

**After an upgrade from a release before 1.13.0:** the configuration has no `alerts` part, and no VPN Connection is monitored. The gateway sends no alert until you set up the alerts.

### 17.13 Install updates, on a schedule or now

The gateway installs the updates of the operating system with apt. To install all waiting updates now, use Maintenance, Updates, Install Updates in the web interface, or [`vgw update`](#vgw-update).

To install updates on a schedule, use Maintenance, Updates, Schedule. With the command line, use `vgw edit` and the `updates:` part of the configuration, then commit, as in [17.2](#172-commit-a-configuration-safely). For example:

```yaml
updates:
  enabled: true
  schedule: weekly
  weekday: sunday
  time: "03:30"
  install: all
  restart: when-necessary
```

| Key | What it does |
|---|---|
| `enabled` | `true` installs updates on the schedule. |
| `schedule`, `weekday`, `time` | `daily`, or `weekly` on a `weekday` (`monday` to `sunday`), at `time` (HH:MM, in the time of the gateway). The update window starts at this time and stops 4 hours later. |
| `install` | If you do not give it, or with `security`: the security updates only, from Debian's security repository and from the product's own repository. `all`: all waiting updates. |
| `restart` | If you do not give it, or with `no`: the gateway does not restart. `when-necessary`: after an update that makes a restart necessary (a new kernel, or a library that programs use, for example the C library), the gateway restarts itself in the update window. |

The schedule is common to the cluster. Each member installs its own updates:

1. At the set time, the member with the lower gateway UUID installs its updates. `vgw show updates` tells which member is first.
2. The other member waits until the first member is back after its update, and the VPN Connections that were up before its update are up again. A Failover tunnel and a VPN Connection that starts on demand do not count. The members tell each other this on the cluster channel.
3. Then the other member installs its updates.
4. If the first member does not tell this in 2 hours, or if its update fails, the other member does not install updates at this set time. `vgw show updates` and the Updates tab tell why.

Each member uses its own time zone for the set time. If the set times of the two members are less than 12 hours apart, the members follow the order. If the other member runs a release before 1.13.0, this member installs its updates at the set time without the order. A gateway that is off during the whole update window installs nothing until the next set time.

**Errors:** `vgw validate` and `vgw commit` show these problems:

| Message | Cause |
|---|---|
| `Updates: the schedule must be daily or weekly` | Correct `schedule`. |
| `Updates: a weekly update must have a day of the week, monday to sunday` | Add `weekday`. |
| `Updates: the time must be HH:MM, 00:00 to 23:59` | Correct `time`. |
| `Updates: install must be security or all` | Correct `install`. |
| `Updates: restart must be no or when-necessary` | Correct `restart`. |

**After an upgrade from a release before 1.13.0:** the configuration has no `updates` part. The gateway installs no update until you install updates or set a schedule.
