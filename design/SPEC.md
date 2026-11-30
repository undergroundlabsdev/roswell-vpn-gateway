# Roswell VPN Gateway — Product & Design Specification (draft 0.2)

An **add-on** that turns a **minimal Debian 13 install** into an **enterprise-grade VPN gateway appliance**: route-based IPsec (strongSwan), Virtual Routers (VRF), BGP and OSPF, clusters of gateways administered as one (shared configuration, one admin database, cluster-wide status), and a hardened web admin interface. All configuration goes through the product; the Debian underneath is an implementation detail, as PAN-OS is for a Palo Alto firewall.

> **Audience:** Claude Code or any developer. **[DECISION]** = made; **[OPEN]** = default chosen, needs confirmation; **[VERIFY]** = check in the lab before building on it. Builds on swanctl-tui (baseline snapshot in `base/`; "swanctl-tui SPEC §n" below means `base/SPEC.md` §n), which already solved IPsec modelling, VRFs, XFRM interfaces, PKI and commit on Debian 13.

---

## 1. Goals and non-goals

### Goals
1. **Conversion**: the user installs a minimal Debian 13 (netinst, "SSH server" only), then runs **one piped bootstrap command** (`curl … | sh`, §3) that converts it into the appliance, idempotently, with console fallback if anything fails.
2. **Interfaces**: at least **3 ports**. The **management interface stays in the default routing instance** (main table); everything management uses (web admin, SSH, DNS, AAA, NTP, syslog, updates) uses its default route and no other. **Every other port is in a VRF**: the first outside interface in `VR-OUT-0001`, the rest in `VR-HOLD` until configured (D8, §4).
3. **Site-to-site IPsec** with everything swanctl-tui has (PAN-OS vocabulary, profiles, standards built-ins incl. CNSA 2.0 with ML-KEM, PSK and certificate, route-based XFRM Tunnel Interfaces, IPv4/IPv6).
4. **Virtual Routers** (Linux VRF) for the data plane, as swanctl-tui D35. The data plane is VRFs only; the main table belongs to management.
5. **Routing**: static routes, **BGP** and **OSPF** (with BFD) per Virtual Router, over tunnel interfaces (AWS, Azure, Check Point, Palo Alto peers) and physical ports.
6. **Stateless forwarding** (§7): no stateful firewall. Packet filtering only protects the gateway itself, on the outside interfaces and the management interface.
7. **Cluster** (§8): gateways administered as one. **Shared configuration components** and the **admin user database** are synchronised, and any member shows the **status of all members** (tunnels, BGP, OSPF) in one web session. No failover for strongSwan: redundancy comes from routing.
8. **Web admin** that is secure by design (§9) and **administers every aspect of the gateway**; it includes every feature of the swanctl-tui TUI. Plus an SSH CLI and a TUI with full parity (D48, D54).
9. Commit model with **commit-confirmed** (automatic rollback unless confirmed), revisions, audit log.
10. **FIPS mode** (§10.1): everything is built the FIPS-compliant way where one exists, and one setting switches off every feature that is not; no certification is sought or claimed.
11. A **limited VPN spec sheet**, as swanctl-tui has: a fixed, documented set of supported VPN functions (§5), not everything strongSwan can do.

### Non-goals (first release)
- **Reading swanctl-tui configuration files (D107).** This product supersedes swanctl-tui, which is separate and legacy. There is no import, no conversion and no compatibility of file formats, in this or any later release; code copied from it (§12) is owned here and free to change.
- Remote-access VPN, SSL VPN, WireGuard (later candidates).
- Layer-7 inspection, IPS, URL filtering, user-ID.
- High availability with failover: floating addresses, synchronised tunnel state (D23, §8.1).
- Stateful firewall, zones, security policies, and any filtering of traffic passing through the tunnels (D25): the upstream firewall's job.
- A stateful firewall remains a non-goal even though NAT with port translation keeps connection state for its own traffic (§7, D45).
- Tunnel failover on a cluster address (§8.5): built (D248). Cluster addresses move between the members by VRRP; a VPN Connection whose Local Address is a cluster address is a Failover tunnel.
- External authentication for admins is built: LDAP and Active Directory through LDAP (D279, D280), RADIUS (D281) and TACACS+ with accounting (D299). SAML 2.0 single sign-on was built (D282) and removed (D299). Not built: RADIUS over TLS, TACACS+ over TLS (RFC 9887), a RADIUS challenge, login over SSH for these admins.
- Dynamic site-to-site (a peer whose address is not known in advance): version 3 (D69, D250).
- LLDP (D247): a tab of Management. Enabled, the gateway listens on the management interfaces and every Ethernet interface with a label and shows which switch and port each is connected to; it says who it is only on the interfaces ticked for Transmit. Speed and duplex of each Ethernet interface are shown, as the card reports them, on that tab and on the Ethernet list; a duplex other than full is shown in red. The gateway does not set speed, duplex or auto negotiation (D247, in place of D186's plan).
- SNMP: built (D244): version 3 only, read only, authentication and encryption required; Management › SNMP (D245). The routing daemon's own SNMP module is loaded as it is (D246): its BGP neighbor tables, and little of OSPF; the gateway adds no tables of its own (user, D246). Traps and informs: version 3 (D260).
- Troubleshooting: built (D261): Ping, Traceroute, ARP Table, Route Lookup, Interface Counters, IKE Log and Packet Capture, on a menu entry of their own, through the API and with `vgw`; they run on the gateway chosen with Gateway, the other member of a cluster included (D264).
- Link aggregation with LACP (two or more Ethernet interfaces joined as one, for an Outside or Inside interface): version 3 (D187, D249).
- Running other workloads on the box; it is an appliance.

---

## 2. Platform

| Area | Choice | Notes |
|---|---|---|
| Base | Debian 13 "trixie", amd64 only (D310: no ARM), minimal | Lab: Debian 13, kernel 6.12 |
| IPsec | strongSwan **6.1.0**, compiled, for development (D10) (the plain `charon` daemon with `swanctl`, not `charon-systemd`), VICI | Debian 13 ships 6.0.1. ML-KEM from the `openssl` plugin with OpenSSL ≥ 3.5 (confirmed in the lab, D78), not the `ml` plugin rebuild (swanctl-tui I42). Shipping form: §14.6; built with `--enable-ikev1` (D44) |
| Kernel networking | netlink: XFRM interfaces, VRF, VLAN, bonds, dummy | As swanctl-tui `internal/xfrm` |
| Network config | **The product itself**: `vgwd` creates and configures data-plane interfaces directly in the kernel (netlink) at start and at each commit **[DECISION proposed, D14]** | No systemd-networkd, no ifupdown stanzas for data ports. The management interface stays under the operating system's own network configuration and is not touched (D8), so it comes up even if the product does not start. Cost: `vgwd` must run before charon and FRR at boot **[VERIFY]** |
| Routing | **FRR** (zebra, staticd, bgpd, ospfd, ospf6d, bfdd), VRF-aware | FRR owns all routes, including tunnel "Add routes" and static routes (replaces swanctl-tui's protocol-222 routes) |
| Packet filter | **nftables**, stateless, rendered as one atomic ruleset per commit | Outside and management interfaces only; data-plane traffic untracked (§7) |
| Cluster | The product's own cluster channel: unicast TCP, mutual TLS | §8. No keepalived, conntrackd or strongSwan `ha` plugin (D23) |
| Time, DNS | chrony; resolver from plain `resolv.conf` or unbound; in the default routing instance (management) | |
| Portability (D14, D15) | **Linux first; designed for maximum portability later.** The daemons do not depend on systemd, a distribution or a C library. Rules in §2.1 | First release: Debian 13 only. Planned later: RPM-based and pacman-based Linux distributions (D16, §2.1). Other operating systems are out of scope for now |
| Language | **Go** for all compiled code (D11; `stacks/go.md`) | The product writes no cryptographic code: its own processes use Go's standard library crypto in FIPS mode; the VPN uses strongSwan and the kernel (§10.1). Reuses swanctl-tui packages (§12) |

### 2.1 Portability rules (D15)

Only Linux is built and tested now. These rules are followed from the first line of code so that another distribution, or later another operating system, is an added backend and not a rewrite.

1. **One platform layer.** Everything specific to an operating system, distribution or init system is behind the interfaces of one package (`internal/platform`): interfaces and routing instances, firewall, service control, package updates, file locations, peer credentials, sandboxing, mandatory access control. No other package imports an OS-specific library or uses build tags.
2. **The model is operating-system neutral.** The model, the API and the UI speak of Virtual Routers, Tunnel Interfaces and interface roles. Linux terms (VRF table numbers, `xfrm`, nftables syntax, device naming limits) are chosen by the Linux backend and never stored in the model or shown as required input.
3. **Render and apply are separate.** Renderers are pure functions from the model to a service's configuration text; applying it goes through the platform layer. Renderers are tested without a system.
4. **No init-system dependency.** The init system starts the critical processes and the watch, and nothing else (§9, D315): `vgwd`; the IKE daemons, the routing daemon and the daemon of the cluster addresses, as services that `vgwd` starts and stops but never enables or disables; and the watch, `vgw-watch`, which runs the minor daemons (SNMP, LLDP) as its children and watches the critical ones. Services are driven through their own control interfaces (VICI, `vtysh`, `nft`); starting and stopping them is a platform-layer call.
5. **No fixed paths, users or package manager in the code.** One table per platform holds file locations, service and user names, and the update command.
6. **Plain interfaces between processes.** Unix sockets, syslog, signals; nothing that exists on one distribution only.
7. **The installer keeps detection apart from action.** `INSTALL.md` steps are written distribution-neutral; the Debian 13 specifics (apt, package names) are one backend of it.
8. **A platform contract test suite.** Each platform-layer interface has tests any backend must pass; the Linux backend is the first to pass them.
9. **Where a feature has no portable form**, the model states the intent and the backend reports "not supported here" at validation, rather than the feature leaking into the model.

**Planned distribution families (D16)** — not built now; listed so the platform table (rule 5) and the installer (rule 7) have a place for each difference from the start:

| Difference | Debian family (first) | RPM family (RHEL, Fedora, SUSE) | pacman family (Arch) |
|---|---|---|---|
| Package format and repository | `.deb`, apt | `.rpm`, dnf / zypper | `.pkg.tar.zst`, pacman |
| Detection | `/etc/os-release` (`ID`, `ID_LIKE`, `VERSION_ID`) on all three | | |
| Who configures the management interface (left alone, D8) | ifupdown | NetworkManager | systemd-networkd or other |
| Default firewall service to stand down | none | firewalld | none |
| Mandatory access control (D17) | **AppArmor**: the product ships profiles | **SELinux enforcing**: the product needs its own policy module | none: the self-applied sandbox only |
| strongSwan configuration path | `/etc/swanctl` | `/etc/strongswan/swanctl` | `/etc/swanctl` |
| Automatic updates | unattended-upgrades | dnf-automatic | none (rolling release) |
| System FIPS mode | none provided | provided by the distribution | none provided |

The product ships its own strongSwan build (D10) on every family, so the path and service name are the product's choice where its package installs them. One build tool (`nfpm`) produces all three package formats from the same binaries.

---

## 3. Conversion (Debian 13 → appliance)

**Install methods.** Two ways, both ending in `vgw-init` (below): the **install ISO** (D302), which installs Debian 13 and the product from one disc with no network at all; and the piped command onto an existing minimal Debian 13 (D6). The ISO is described after the steps of `vgw-init`.

**Piped command [DECISION D6]**: (1) the user installs a minimal Debian 13; (2) the user runs one piped command as root, `wget -qO- https://undergroundlabs.dev/roswell-vpn-gateway/install.sh | sh` (D292). The bootstrap script is small and does only this:

- checks Debian 13, architecture and root;
- installs the product's apt signing key (embedded in the script) and the signed apt repo, over HTTPS only;
- `apt install`s the product package, then starts `vgw-init` (below), which does everything else.

Rules for the script: the whole body is inside a function called on the last line (a truncated download runs nothing); prompts read from `/dev/tty`, since stdin is the pipe; no downloads other than through apt after the key is installed; a documented alternative for cautious admins (download, check the published SHA-256 / signature, run). A minimal Debian 13 may have neither `curl` nor `wget` **[VERIFY]**; the documented command must work on it (e.g. `apt install -y curl` first). Install host / URL: §14.8. **`INSTALL.md` is the detailed, step-by-step definition of the installer** (D7); the list below is the summary.

`vgw-init` (from the product package) on the console or over SSH:

1. **Pre-flight**: Debian 13, supported arch, **≥ 3 Ethernet ports**, **exactly one interface with link up, which is the management interface** (D56), ≥ 2 GB RAM, root, disk space. That one addressed interface is **Port 1 (management)**; its name, addresses and default route are recorded. A default route is not required (D302): with none, a warning says the gateway is reachable only from its own subnet. The date and time are confirmed or corrected on the setup wizard's Date and time screen, before the certificates of step 6 are dated from the clock (D302, D306); `vgw-init` by itself does not ask. The installer asks only which remaining port is the **first outside interface**.
2. **Plan screen**: every package added and removed, every file and service changed, the management addressing to be kept, the lockout risk. Nothing happens until confirmed.
3. **Packages**: add the product's signed apt repo; install strongSwan, FRR, nftables, chrony; remove unneeded services; pin versions. Whatever configures the management interface today (ifupdown, NetworkManager, systemd-networkd) keeps it and is told to ignore every other port; it is not removed.
4. **Interface placement (D8)**: the management interface is left in the default routing instance with its addresses and default route; VRF **`VR-OUT-0001`** is created empty for the first outside interface, which the admin assigns in the web UI (D57); every other port goes into VRF **`VR-HOLD`** with IPv6 autoconfiguration off. Each VRF has its own table and an isolation route (swanctl-tui D35). Created by `vgwd` in the kernel at every start (§2), not written to any network configuration file.
5. **Management plane**: sshd, web admin, chrony, resolver, syslog forwarder, AAA clients and apt run in the default routing instance with no per-service binding. `net.ipv4.tcp_l3mdev_accept=0`, `udp_l3mdev_accept=0` and `raw_l3mdev_accept=0` (checked in the lab, D85), so ports in VRFs cannot reach them **[VERIFY]**.
6. **Certificates (D27)**: `vgwd` creates the Certificate Authority `ClusterCA` (20 years) and the gateway certificate `default-<serial>`, used for the cluster channel (§8.3); the processes on one gateway do not use it among themselves (§9, D295). Then **hardening** (§10) and first admin account (password + MFA enrolment on first web login).
   - **The first account (D253)**: a gateway that never had an account starts with one, `admin` (superuser), with the initial password `Roswell-1947`. The first login with it can do one thing: choose a new password (at least 12 characters, not the initial one); the set-up of the second factor follows as for any first login. It is made once in the life of the account database: not on a gateway that has accounts, and not again after the accounts are gone, so the known password never comes back. A reset to factory state (§8.7) makes a new database and with it the first account again. Until the first login the gateway can be taken by anyone who reaches its management interface: log in at once after the install.
7. **Commit-confirmed**: the conversion is applied with a 10-minute confirm timer; if the admin cannot reach SSH/web through Port 1 and confirm, the box reverts to its pre-conversion network configuration and reboots into it. Console output says exactly this.
8. Idempotent: re-running checks and repairs; `vgw-init --uninstall` is not offered: to remove the product the user reloads the box (D69).

**Install ISO (D302, D303, D311; built: `make iso`).** A Debian 13 installer disc, `roswell-vpn-gateway-<version>-amd64.iso` (about 510 MB), that installs a complete gateway and fetches nothing from the internet, even where the network is there (no network is set up during the install).
- **On the disc:** Debian's installer, kernel and signed boot loader, unchanged (Secure Boot works: tested with it on); a minimal Debian 13 with the SSH server and sudo; `roswell-vpn-gateway` and all it depends on; the packages the installer adds by itself (the amd64 part of debian-cd's `debian-installer+kernel` task: zstd for the initramfs, the boot loaders, console set-up, ...); network-card firmware (Realtek, Broadcom, Intel, QLogic, Netronome, and the free set) and CPU microcode.
- **Built** on the build VM with Debian's `simple-cdd` (`iso/make-iso.sh`, profile in `iso/profiles/`), after `make package` (and so after `make vulncheck`). Debian's installer and its firmware metadata are taken from Debian's mirror and verified against Debian's signed Release file. Beside the image: `SHA256SUMS`, signed with the repository signing key (`SHA256SUMS.asc`). Published at `https://downloads.undergroundlabs.dev/roswell-vpn-gateway/iso/` by `packaging/publish.sh` (D324).
- **Boot menu:** under the product's name ("Roswell VPN Gateway <version>", "Installer, built on Debian GNU/Linux 13"), over the product's picture. The default, after 60 seconds, is **Boot the installed gateway (hard disk)**: a disc left in a drive or a stick left in a port never installs over a gateway by itself. **Install** must be chosen. The graphical installer is not offered.
- **The installer asks nothing:** English and the American English keyboard are given on its command line; the disk is the first one that is not the install medium, used whole as LVM (EFI partition, `/boot`, volume group `roswell` with root and swap), written without asking; no network; root's password locked; no user. Install is the only choice made.
- **The installed system:** GRUB named "Roswell VPN Gateway", 5 seconds, over the same picture on the screen, plain text on the first serial port; the kernel writes to the screen and to `ttyS0`; the console's login screen shows the picture and "Log in as admin" (`/etc/issue.d/roswell.issue`, from the package).
- **The setup wizard converts it at first boot (D305, §3.1):** `vgw-setup` runs on every console until the gateway is converted, and uses `vgw-init` for the conversion.
- **Accounts (D311):** root cannot log in (locked, and `PermitRootLogin no` for SSH); the wizard makes the administrator `admin`, in the `sudo` group, with the password chosen on its Administrator screen, which is also the password of the product's `admin` in the web interface.
- **Further repositories (D307):** one beyond Debian's own is used only where it improves the security posture, and is always configured on the gateway under `/etc/apt/` (a deb822 file in `sources.list.d`, its key in `/usr/share/keyrings/` by `Signed-By`), so that it is updated like the rest. None is needed today.
- **Updates as on any Debian install (D303):** the install ends by writing the sources a network install of Debian 13 has (`deb.debian.org`, `trixie-updates`, `trixie-security`) and the product's repository with its signing key, without contacting them, and removes the disc as a source. The admin runs `apt update` and `apt upgrade`; the Overview's update check (D287) works as on a gateway installed by the piped command.

### 3.1 Setup wizard (D305, D306; built)

`vgw-setup` is a text-mode wizard. It introduces the product, asks for the initial settings, says what it does by itself, runs the conversion through `vgw-init` and leads the admin to the web UI. **From the ISO** it runs at every boot until the gateway is converted, on every console the kernel writes to, in place of that console's login prompt: the screen's first console, and a serial console named by `console=` on the kernel's command line (D308); other consoles keep a login prompt for root. Only one console runs setup at a time: the first to choose Start has it, another says on which console setup is being run, waits, and closes when setup is finished there. Esc leaves it, and it comes back at the next boot. **From the piped command** `install.sh` starts it in the same terminal; it shows the management settings Debian has without changing them (D8) and asks the rest. On a converted gateway it says so and exits. It runs as root, listens on nothing, fits 80 by 24 characters, works with the keyboard alone and on a serial console (plain ASCII, an 80 by 24 screen when the terminal does not say its size; D308), and never uses colour as the only sign (D21). Each value has its own labelled field in plain words (D176). Every screen shows its keys at the foot: Tab and arrows move, Enter chooses, Esc goes back.

Screens, in order (the wording is a draft to be read on the console):

1. **Welcome.** "Welcome to the Roswell VPN Gateway. This machine is about to become a site-to-site VPN gateway: it connects your networks to other sites through encrypted IPsec tunnels, keeps each network in a Virtual Router of its own, routes with BGP and OSPF, and can work as a pair with a second gateway that shares its configuration. You manage it from a web browser. Setup takes a few minutes. It asks only what it cannot know: how this gateway is reached on your network, its name, the time, and the administrator's password. Then it does the rest by itself and shows you what it did. Nothing is changed until you choose Apply." Version shown. Start, or Esc for the login prompt.
2. **Checking this machine.** The pre-flight of `vgw-init` (§3 step 1): operating system, memory, disk, at least three network ports. A failure says what was found, what is needed and how to fix it, and offers only Power off and the login prompt.
3. **Management port.** "Which port do you use to manage this gateway? Plug a cable into it. The other ports are kept for your outside and inside networks, which you set up later in the web browser." One line per port: name, MAC address, model, Cable connected / No cable (read by switching each port on and off again, for the wizard only, D305). "Blink" makes the chosen port's light flash where the driver can.
4. **Management address.** "Get an address automatically (DHCP)" or "Use this address": IP address, Subnet mask (a list), Default gateway, Primary, Secondary and Third DNS server; the gateway and DNS may be left empty for a network with no way out (a warning says what is then not reachable). IPv6 under More: off, automatic, or an address with its prefix length and gateway. Refused: an address that is the subnet's network or broadcast address, a gateway outside the subnet or the address itself. Written into the operating system's own network configuration (D8) and brought up at Apply, not before; the Ready screen says whether the default gateway answers a ping. DNS servers left empty mean none: `resolv.conf` is written with exactly what was given (D306). Not built: refusing an address another machine already answers for.
5. **Gateway name.** Host name and, optional, domain. Letters, digits and hyphens. Used in the gateway's certificates.
6. **Date and time.** Time zone (a list, UTC chosen); Primary and Secondary time server, optional. If a server answers, the clock is set from it; if not, the date and time are shown to confirm or correct, since the certificates take their dates from the clock.
7. **Administrator.** "Choose the password for the administrator, admin. You log in with it in the web browser, and on this console and over SSH, where admin does the system's own tasks with sudo; root cannot log in." Password and Repeat password, at least 12 characters, not `Roswell-1947`. At Apply the product's `admin` gets it (the initial password of D253 is then never in force; the second factor is set up at the first login in the browser), and so does the operating system's user `admin`, made in the `sudo` group; root is locked and SSH refuses it (D311). On a console where nobody can log in yet, the Welcome offers Power off and Start, not Leave setup.
8. **Summary.** What was entered, each with Change. **What setup does by itself:** keeps the management port as you set it; makes an empty outside instance, `VR-OUT-0001`, for your first internet connection; sets every other port aside, with no network, until you configure it; makes the first Virtual Router, `VR-01`, empty; gives the gateway its identity: a unique ID, its own certificate authority (`ClusterCA`), its gateway certificate and its web certificate; encrypts the swap space with a new key at every start; hardens the system (no core dumps, no debugging of other processes, sandboxed services, AppArmor profiles); opens only the web UI and SSH on the management port; starts the gateway's services now and at every start. **What you do afterwards in the browser:** connect the first internet port, add VPN Connections, set up routing, and, if you have two gateways, form a cluster. Apply, or Back.
9. **Applying.** Each step of the summary with a mark as it finishes. On a failure: what failed, nothing after it is done, the management settings are kept, the log can be read, and Back returns to the summary.
10. **Ready.** "Your gateway is ready. From another computer, open https://<address>/ and log in as admin with the password you chose. Your browser will warn that it does not know the certificate: check that it shows this fingerprint: <SHA-256>." Then the confirmation: "Within 10 minutes, log in once in the browser, or over SSH run vgw-init confirm. This proves the gateway can be reached. If neither happens, setup is undone, the machine restarts, and this setup comes back with your answers filled in." A countdown, then "Confirmed." Enter gives the login prompt; the wizard does not run again.

Built as its own program, `cmd/vgw-setup`, on the package that carries out the conversion (`internal/initflow`), which `vgw-init apply` uses as well and which asks nothing more. Its text interface is the product's own (`internal/tui`, on `golang.org/x/term`), not a library (D306). The answers, without the password, are kept in `/var/lib/roswell/setup-answers.json` (root only) for a setup that is run again. The host name goes into `/etc/hosts` as Debian's installer writes it (`127.0.1.1`). The service is `roswell-setup@<console>.service`, a one-shot unit ordered before that console's login prompt and run only while vgwd is not enabled at boot (D306); a systemd generator, `roswell-setup-generator`, starts one for each console the kernel writes to (D308). `ethtool` is a dependency, for Blink.

---

## 4. Interfaces

- **Ports**: the management port (default routing instance, management services only). All other ports = data, always in a VRF: Ethernet, VLAN sub-interfaces, bonds (LACP), loopbacks, Tunnel Interfaces — swanctl-tui §7.1 objects, but the product owns every port (no "adopted port" rules).
- **The management interface can be set from the product (D174).** Its addresses, default routes and static routes, the host name and the name servers are set under System, Management, committed on trial, applied at once and written to the operating system's own network configuration (ifupdown) for the next start. Until something is set there, the operating system's configuration is left alone, as D8 had it.
- **Roles, not zones** (D25): an interface is management, **outside** (VPN termination; swanctl-tui's Outside Interfaces, D13 / D36), or inside / tunnel. The role decides which generated filter rules apply (§7). There are no zones.
- **Three kinds of routing instance (D93).** The product presents exactly three:

  | Kind | Name | Holds |
  |---|---|---|
  | Default | the default routing instance | `Mgmt` only |
  | Outside | `VR-OUT-nn` | Outside interfaces |
  | VPN | `VR-<n>` | Tunnel Interfaces, Inside interfaces and loopbacks |

  A Tunnel Interface belongs to a VPN Virtual Router and to nothing else; it is never a member of, shown under, or configured against an Outside VRF. `VR-HOLD` is not a fourth kind: it is the internal parking place for ports that have no role yet. An unused Tunnel Interface is in no routing instance at all (D100, D101, §5).
- **Several IP addresses per interface (D103).** Every interface the product configures (Outside, Inside, their VLANs, Tunnel Interfaces and loopbacks) may carry any number of IPv4 and IPv6 addresses; each address field on an interface form is a list. In a cluster each member has its own list under a label (D61). `Mgmt` is configured by the operating system (§2); the product shows whatever addresses it has. An address that a VPN Connection uses as its Local Address cannot be removed from its Outside interface: the commit is refused, naming the VPN Connection.
- **Virtual Routers** (D8): each is a Linux VRF. **`VR-OUT-0001`** is created at install, empty, and holds the first outside (VPN termination) interface once the admin assigns `OUT-0001` (D57); more outside ones are `VR-OUT-0002`, …; user-created ones (`VR-<n>`) hold inside interfaces and Tunnel Interfaces (D41). Two fixed instances are not Virtual Routers: the **default routing instance** (management only: no data interfaces, no routes from FRR) and **`VR-HOLD`** (unconfigured ports: IPv6 autoconfiguration off, no routes, all traffic dropped; a port leaves it when configured and returns when its configuration is removed).

**Interface labels (D38).** The operating system's interface names (`ens18`, `enp3s0`, …) are **not changed**. Each interface the product uses gets a **label**, and the configuration refers only to labels, never to device names (the approach OPNsense takes with its interface assignments).
- **Labels are standardised (D39)**, not free text. A label is a role prefix and a number:

  | Label | Meaning |
  |---|---|
  | `Mgmt` | The management interface (one per gateway) |
  | `OUT-0001` … `OUT-0998` | Outside interfaces (VPN termination) |
  | `IN-0001` … `IN-9999` | Inside (cleartext) interfaces |
  | `TUN-0001` … `TUN-9999` | Tunnel Interfaces (the routed interface of a VPN tunnel) |
  | `LO-0001` … `LO-9999` | Loopback interfaces (for example a BGP router ID or peering address) |

  - The prefix gives the **role** (§4), so the packet filter and the interface's place in a Virtual Router follow from the label.
  - **Form (D202, replacing D40 to D42)**: prefix, a hyphen, and a number that is always written with four digits (`IN-0002`, never `IN-2` or `IN-0002`), starting at 0001. Every label of a type has the same length, so labels sort as text the way they sort as numbers, and a search for `TUN-0012` finds that tunnel and no other. The numbers are decimal: they are the VLAN and tunnel numbers people and the system's own tools use. A configuration of before, with `OUT-0001`, is read as one with `OUT-0001`.
  - **In a cluster the labels follow each other (D197).** An Outside or Inside label given to an interface on one member is given to the interface of the same name on the other, and a label cleared on one is cleared on the other. Where the other member has no free interface of that name, the label is given there by hand. A VLAN made or deleted on one member is made or deleted on the other too, on the interface that carries the same label, or of the same name when it has none (D199). Management labels are each member's own.
  - **A VLAN is an interface of its own (D189).** It is made on an Ethernet interface of the gateway, with its VLAN ID (1–4094), and is then listed with the Ethernet interfaces and takes an `OUT-` or `IN-` label like one. The VLANs of one Ethernet interface may have different roles, and the Ethernet interface itself needs no label. Which VLANs a gateway has is that gateway's own, like which interface carries which label; a hardware migration makes the VLANs again and assigns the labels. A VLAN is no management interface. A label never has a VLAN ID in it (D201): the earlier form, the parent's label with a dot and the VLAN ID (`IN-04.2011`), is no longer a label, so that a label moved to another VLAN does not carry the old number.
  - **Six-digit numbers (D40)**: interfaces that carry an address and no VLAN tag and are created by the gateway itself (`TUN`, `LO`) may have a number of up to six digits, for sites with many tunnels or their own numbering plan. Physical interfaces and their VLANs keep two digits (D42). A Tunnel Interface's number is also its XFRM interface ID in the kernel, which allows 1 to 4,294,967,295 **[VERIFY]**, so every six-digit number fits.
  - `TUN` and `LO` labels are never assigned to hardware: the gateway creates the interface itself, so they cannot dangle and a hardware migration does not touch them. Numbers are unique across the cluster, since labels are shared (D61).
  - The short forms are what the configuration stores; "Outside", "Inside", "Tunnel", "Loopback" are display names. Labels are compared without regard to case.
  - The installer creates and assigns `Mgmt` only; `OUT-0001` is assigned in the web UI after install (D57). An interface in `VR-HOLD` has no label until it is configured.

**Virtual Routers for Inside and Tunnel Interfaces (D41, D46).** Inside interfaces and Tunnel Interfaces never live in an outside VRF. They are placed in **VPN Virtual Routers** named **`VR-<number>`**, written with at least two digits: `VR-01`, `VR-02`, … up to `VR-4200000` (prefix and range "for now"). The cleartext side of the gateway is therefore always separated from the encrypted side: packets cross between an outside VRF and a `VR-` only by being encrypted or decrypted.
- **A Virtual Router can hold any number of interfaces.** The product does not prescribe a layout. The two common ones:
  - **One for everything**: a single `VR-` with one Inside interface and all Tunnel Interfaces.
  - **One per VPN**: a `VR-` for each VPN, holding one Inside interface (often a VLAN) and one Tunnel Interface, which keeps customers or tenants apart.
- **Sizing guidance (D89, confirmed D96), for the documentation:** up to 500 Virtual Routers on a gateway with 2 CPUs and 4 GB; 1,000 needs more memory and a routing start-up of a minute or two; 2,000 needs at least 8 GB and more CPUs. The installer raises FRR's file limit (`MAX_FDS=65536`), without which BGP fails at about 500.
- Anything in between is allowed: two or more Tunnel Interfaces in one `VR-`, several Inside interfaces in one `VR-`, a `VR-` with none yet.
- **The installer creates the first one, `VR-01`, empty** (INSTALL §3.6). Further ones are created in the web UI.
- **Several outside VRFs** are allowed, for sites with more than one ISP and for multi-tenant gateways: `VR-OUT-0001`, `VR-OUT-0002`, …, each holding its Outside interface (D42). This needs IKE in more than one VRF (§5) **[VERIFY]**.
- **How many**: the number range is a naming range, not a capacity. The supported maximum is measured in the lab **[VERIFY]** (DECISIONS V16) and goes on the spec sheet.
- **Routing table numbers (D68)**: 1001 for `VR-OUT-0001` (1000 + n for further outside VRFs), 1999 for `VR-HOLD`, 10000 + n for `VR-<n>`; clear of the kernel's reserved 253–255.

**Comment field (D41).** Every configuration object has a free-text **comment**: interfaces, Virtual Routers, VPN Connections, routes, routing neighbours, certificates, admin accounts and the rest. Comments are stored and synchronised with the object, shown in lists, and never interpreted by the product.
- **Labels are shared across the cluster (D61).** A label such as `OUT-0001` or `IN-02.2011` is one object for the whole cluster, synchronised and carried in a gateway bundle (§8.10). Under it, **each member has its own interface and its own addresses** (each gateway owns only its own IPs, D35), stored with that member's UUID.
- **A label must have an interface from each cluster member.** `OUT-0001` means the first outside interface on both gateways, `IN-0002` the second inside interface on both, so the two gateways are built alike and a Virtual Router, a NAT rule or a routing setting written against a label applies on both. A label with no interface on one member is flagged there as dangling (below), and **a commit in that state is refused** (D67), with a message naming the label and the member. The one change that is always accepted is the assignment itself: giving a dangling label its interface, on the Interface assignment page, so that a hardware replacement or a rejoin can be completed. Until then the running configuration stays as it was.
- **The Gateway field in the web UI.** When the gateway is in a cluster, forms that hold per-member values show a field with the **name of the gateway**; when it is not, the field does not exist. On an interface form the admin picks the label once, then fills in, for each gateway, which physical interface carries it and its addresses.
- **Tunnel Interface form (D62, D91).** A Tunnel Interface is defined once for the cluster. It has **no Outside Interface field** (D91): the Outside interface and the Local Address are chosen on the VPN Connection that uses the Tunnel Interface (§5), and the Local Address decides whether the tunnel is a Dual tunnel or a Failover tunnel (D248). Fields:

  | Field | Input | Notes |
  |---|---|---|
  | **Tunnel ID** | A number | Becomes the label `TUN-<ID>` (two to six digits, §4) and the kernel's XFRM interface ID |
  | **Virtual Router** | Drop-down of the Virtual Routers, plus "create new" | The `VR-` the Tunnel Interface is placed in |
  | **Tunnel IPs** | Two text boxes, one per member | The local addresses of the Tunnel Interface on each gateway; each box takes a list (D103). Each member has its own; on a standalone gateway there is one. The Tunnel Interface of a Failover tunnel has the same addresses on both members: saving them on one writes the other (D251). Optional; required for BGP (D63) |
  | **Comment** | Free text | D41 |

  There is no Type field (D248, in place of D92): a VPN Connection whose Local Address is a cluster address (§8.5) is a Failover tunnel, any other is a Dual tunnel. What that means for the Tunnel Interface:
  - **Dual tunnel**: the Tunnel Interface exists on **both** members, each with its own tunnel IP and each terminating on its own address of the Outside interface chosen on the VPN Connection (§5). The remote site sees two tunnels, a primary and a secondary, and chooses between them by routing (BGP or static).
  - **Failover** (D248): one tunnel on the cluster address, up on whichever member holds it; the same tunnel IP on both members (D251).
  - On a **standalone** gateway there is one tunnel IP box, and a cluster address is not in use.
  - **No tunnel on one member only (D63).** In a cluster, a single VPN to a remote gateway is a **Failover** tunnel on the cluster address (§8.5).
  - **Tunnel IPs are optional (D63).** A Dual tunnel's Tunnel Interfaces may be left without addresses when routing over the tunnel is static. They are **required for BGP** over the tunnel: a commit that defines a BGP neighbour on a Tunnel Interface without a tunnel IP is refused, with a message saying why.
- **The assignment of a label to a physical interface is per member**: label → device name, with the MAC address recorded, held by that member. It does not travel to other hardware.
- **Dangling label**: a label whose interface is missing (new hardware, a removed or replaced card). Its configuration is kept and not applied; the web UI shows it as unassigned, and the admin assigns it to one of the free interfaces, listed with device name, MAC address, driver and link state. Assigning is all a hardware migration needs.
- When a device name and its recorded MAC address disagree after a card swap, the assignment is flagged and the admin confirms it (D68).
- **Method follows the network card's driver (D76).** The platform layer (§2.1) reads each interface's driver and reports how that kind of card behaves when it is disconnected; the rest of the product acts on that report, not on driver names.

  | Card kind | Drivers (Linux) | A disconnect looks like | How the product treats it |
  |---|---|---|---|
  | Physical, and virtual cards modelled as hardware | Any PCI network driver; `virtio_net`, `vmxnet3`, `e1000`, `hv_netvsc` | Loss of carrier; the interface stays | **Link down.** The label keeps its interface |
  | Xen paravirtual | `vif` (xen-netfront) | The interface is removed from the system, and created again on reconnect (D75) | **Disconnected**, shown the same way as link down. The label keeps its assignment by MAC address and takes the interface back by itself when it returns. Commits are not refused |

  - An interface of the first kind that **disappears** has been removed or has failed: its label is dangling, an alarm is raised, and the rule of D67 applies.
  - A driver the platform layer does not know is treated as the first kind. The list of drivers is data in the platform layer, so adding a hypervisor does not change the model.
  - The same report is used by the installer's link state scan (INSTALL §2.2) and by status and monitoring.

---

## 5. VPN (from swanctl-tui, unchanged unless noted)

Everything in swanctl-tui SPEC §3–§7: profiles, built-ins, gateways, tunnels, Proxy IDs, Tunnel Interfaces, PKI, validation. Changes:
- **A CA of the gateway signs a peer's request (D323).** A peer that is not a Roswell gateway (an ASA, a FortiGate, a Check Point) makes its own key and a certificate request (CSR); on the Certificate Authorities page (and `vgw pki sign`, the API's `sign` action) one of the gateway's CAs signs it: the request's subject, its names or names the admin gives in their place, two years, no key ever here. The certificate comes back with the CA's beside it, is listed under the CA with its serial, can be shown again and revoked; a revocation reaches the IKE daemons at once. Admins and superusers sign and revoke; every role sees. Not built: issuing a key and certificate for a peer (PKCS#12), other validity periods, extended key usages.
- **The gateway always sends its certificate (D171).** With certificate authentication the gateway's certificate goes into the exchange whether or not the peer asks for it. Libreswan as initiator did not ask, and without the certificate it could not check the gateway's signature.
- **One object per VPN: the VPN Connection (D91).** swanctl-tui's **IKE Gateway** and **IPSec Tunnel** objects are merged into one object, the **VPN Connection** (name confirmed, D95). Where the baseline text says IKE Gateway or IPSec Tunnel, read VPN Connection. Crypto profiles, Tunnel Interfaces, address objects and certificates stay separate objects that it refers to.

  | Group | Fields of a VPN Connection |
  |---|---|
  | General | Name, enabled, comment, tags, IKE version |
  | Cluster | No field (D248): the **Local Address** list offers the Outside interface's own addresses and its cluster addresses, marked; on a cluster address the VPN Connection is a Failover tunnel (§8.5) |
  | Local end | **Outside Interface** (drop-down of the Outside interface labels: `OUT-0001`, `OUT-02.606`, …), **Local Address**: the field directly below Outside Interface, **filled with all the IP addresses of the chosen Outside interface as soon as it is chosen** (D103), and refilled when the choice changes; the admin selects **exactly one IP address** from the drop-down (D104). With a single address it is preselected. **For a Dual tunnel the pair of fields appears twice, once per gateway (D106, below).** Local ID |
  | Peer | Peer addresses (a list box: IP addresses or host names, up to four, D300), peer ID |
  | Authentication | One choice for both sides (D301): **Pre-shared key** (one key), **Two pre-shared keys** (the key this gateway sends and the key the peer sends; IKEv2 only), or **Certificates** (this gateway's certificate, and the peer's CA or certificate). A key on one side and a certificate on the other is not offered |
  | Phase 1 | IKE Crypto Profile and its options |
  | Phase 2 | IPSec Crypto Profile, **Tunnel Interface** (drop-down of the unallocated ones), **Proxy ID address family** (radio buttons: IPv4, IPv6, Both; D105), Proxy IDs (a list box for the local networks and one for the remote, D300), negotiation mode, Add routes |

  - **One Local Address, so one address family outside (D104).** A VPN Connection runs IKE and ESP over IPv4 or over IPv6, whichever the selected Local Address is; the peer address must be of the same family, and there is no dual-stack choice and no address family field. What is carried inside the tunnel is independent and is set by the Proxy ID address family (below).
  - **Proxy ID address family (D105, confirmed D110): IPv4, IPv6 or Both, radio buttons, IPv4 preselected.** It says what the tunnel carries and answers what blank Proxy ID lists mean:

    | Choice | Blank Proxy ID lists become | Entries accepted in the lists |
    |---|---|---|
    | IPv4 | `0.0.0.0/0` to `0.0.0.0/0` | IPv4 only |
    | IPv6 | `::/0` to `::/0` | IPv6 only |
    | Both | `0.0.0.0/0, ::/0` to `0.0.0.0/0, ::/0` | Either |

    A list left blank on one side only becomes "any" of the chosen family on that side. With IKEv2 a strongSwan peer that carries one family narrows a Both proposal down to it, whichever side initiates (lab, D111); other vendors' peers are not tested and some may refuse it instead, which is why IPv4 is the preselection. When the two ends have no family in common the tunnel does not come up (`TS_UNACCEPTABLE`), and the status page shows that reason.
  - **Both works with IKEv1 too; the product splits it under the hood (D112, confirmed D115).** The choice is never hidden or greyed out for IKEv1. IKEv1 carries one pair of selectors per negotiation, and strongSwan given both in one child sends only the first and drops the other without a message (D111). So for an IKEv1 VPN Connection set to Both, the renderer writes **one swanctl connection with two children**, one IPv4 and one IPv6, both on the VPN Connection's Tunnel Interface. The admin still sees and configures one VPN Connection; the status page shows one row, up when both halves are up, with the halves visible in the detail view. Checked in the lab in both directions with IPv4 and IPv6 traffic. **Not two separate swanctl connections:** that was tested and fails, because the second negotiation reuses the first IKE SA and charon then looks for its child in the wrong connection.
  - **IKEv1 with several Proxy ID entries: one child per pair of entries (D113, confirmed D115).** The same split as for Both: given two entries in one child, strongSwan negotiated only the first and said nothing. Checked against a Check Point R82: one child per IPv4 pair came up and carried traffic.
  - **A peer may carry only the family of the outside addresses (D113, D114).** A Check Point R82 carried IPv4 Proxy IDs only over IPv4 outside addresses and IPv6 Proxy IDs only over IPv6 outside addresses, and refused the other family under IKEv1 and IKEv2. The product still offers Both; when a peer refuses one half the VPN Connection shows as partly up, naming the half and the peer's reason. For such a peer each family needs its own VPN Connection, with a Local Address of that family.
  - **With Both, the renderer lists the family of the Local Address first (D114, confirmed D115).** The Check Point decided on the first selector: with the outside family first it narrowed the proposal to that family and the tunnel came up; with the other family first it refused the whole proposal.
  - **IKEv1 over IPv6 outside addresses may not be answered at all (D114):** the Check Point supports IPv6 with IKEv2 only and stayed silent. The web UI notes this beside the IKEv1 warning (D44) when the Local Address is IPv6.
  - **Principle (D112): the configuration is made easy for the admin, and the product abstracts what lies under it.** One object in the web UI may become several pieces of strongSwan, kernel or FRR configuration; the admin is never asked to model the split.
  - **Dual tunnel: one Outside Interface and one Local Address per gateway (D106).** When the Type is Dual tunnel, the form shows the two fields once for each member, under that gateway's name:

    | Field | Lists |
    |---|---|
    | Gateway 1: Outside Interface | The Outside interfaces of gateway 1 |
    | Gateway 1: Local Address | The IP addresses of the Outside interface chosen for gateway 1 |
    | Gateway 2: Outside Interface | The Outside interfaces of gateway 2 |
    | Gateway 2: Local Address | The IP addresses of the Outside interface chosen for gateway 2 |

    Each gateway also has its own Local ID field (D109).

    The two gateways may use different Outside interfaces (for example `OUT-0001` on one and `OUT-0002` on the other). Each member's half of the VPN Connection goes to the charon instance of that member's choice, and the shared Tunnel Interface's encrypted side follows it on each member. A standalone gateway shows the pair once. A Failover tunnel (D248) has the same Outside Interface, Local Address, Local ID and certificate on both members: saving it on one member writes the other.
  - **Local ID left blank (D108):** the ID type is "IP address" and the value is the IP selected as the Local Address. For a Dual tunnel each gateway therefore announces its own selected address, and the peer sees two distinct gateways.
  - **Dual tunnel: the two gateways' local IDs cannot be the same (D109).** The form has a Local ID field per gateway, beside that gateway's Outside Interface and Local Address. Each may be left blank or typed; a commit where both gateways would announce the same ID (same type and value) is refused, naming the VPN Connection. A peer that saw one identity from two addresses could drop one tunnel whenever the other comes up.
  - **The Outside Interface field is what ties a VPN to its public interface.** It selects the charon instance and limits the Local Address drop-down. The Tunnel Interface is not associated with the Outside interface or its VRF (D93); the VPN Connection is.
  - **One VPN Connection is one IKE connection** (one swanctl `connections.<name>`, normally with one `children.<name>`; two under IKEv1 with both address families, D112), and it uses exactly one Tunnel Interface. The baseline's "several IPSec Tunnels under one IKE Gateway" no longer exists.
  - **A Dual tunnel VPN Connection has the same remote peer on both members (D95).** It is one object that renders to two pieces of configuration: member 1's charon gets the half with member 1's Local Address and tunnel IP, member 2's charon gets the half with member 2's. Each charon sees one connection to that peer, so nothing conflicts. This is what serves a remote cluster that presents one address, such as a Check Point cluster set to one tunnel per gateway pair. The two members' local IDs are always different (D108, D109), so the peer sees two distinct gateways.
  - **Validation, per member (D91, D95, confirmed D99): on one gateway, two different VPN Connections may not have the same Outside Interface, Local Address, peer address, local ID and peer ID.** That gateway's charon could not tell them apart when the peer initiates. The two halves of one Dual tunnel are never such a pair: they are on different gateways. With several peer addresses (D300), no address of one may make such a pair with an address of the other.
  - **A peer with several connections to the internet (D300): up to four peer addresses, in order.** Each is an IP address of the Local Address's family, a host name or an address object, and all go into `remote_addrs` and into the filter. The gateway starts the negotiation with the first one only, as strongSwan documents ("As an initiator, the first non-range/non-subnet is used to initiate the connection to") and as its code does (each new try takes the first entry that resolves again); it never moves on to the next. The peer may start it from any of them, so for a peer whose first connection is down the tunnel comes back only when the peer starts it. Meanwhile the attempt to the first address goes on, also while the tunnel the peer started works, and each time such a tunnel closes one more attempt joins it (`close_action = start`); a commit ends them. Checked on the lab with Debian's 6.0.1 (D300).
  - **Two pre-shared keys (D301): for peers set up with a key for each direction (RFC 7296 allows it; Cisco, Juniper, Fortinet and others offer it).** Both are write-only, like the one key. charon sends the key that matches the peer's ID best, both IDs before one, and to check the peer it tries every key that matches either ID: so this gateway's key is written with both IDs, and the peer's key with the peer's ID alone, which makes charon try it for that peer only. Because of that rule the gateway also accepts the peer when it sends this gateway's key: two keys work with a peer configured so, but are not stronger than one. In the configuration `psk` is then the key this gateway sends and `peer_psk` the key the peer sends; in the API `peer_psk` is write-only, and a request without it leaves it as it is.
  - **A peer that answers the first try with an error is not tried again (D300, also with a single address).** charon retries forever only while the peer is silent (`keyingtries = 0`): an ICMP "port unreachable" is ignored and changes nothing, but an IKE error answer (NO_PROPOSAL_CHOSEN on the lab) ends the attempt, and the VPN Connection stays down until the peer starts it or the next commit loads it again. Not yet handled by the gateway. With more than one address a peer ID is required, since the address the peer comes from no longer says who it is. A host name that has no address yet is left out until it has one; with none at all the VPN Connection waits, as before. In the configuration and the API one address is a value, as before the list, and several are a list.
  - **An unused Tunnel Interface produces nothing (D100, D101).** A Tunnel Interface is **unused** when no VPN Connection names it, or when the VPN Connection that names it is disabled. It is kept in the configuration and produces no kernel device, no membership of any VRF (`VR-HOLD` included), nothing in any charon instance's configuration, and nothing in FRR. Static routes and routing neighbours that name it are kept and not applied. The web UI lists it as **unused**; a commit is not refused because of it, since a Tunnel Interface has to be defined before the VPN Connection that uses it. When an enabled VPN Connection names it, the device is created in its VPN Virtual Router with its tunnel IPs; when that VPN Connection is disabled or deleted, the device is removed, and with it the routes and routing sessions over it.
  - Lists and status show one row per VPN Connection, with IKE and child state together.
- **IKEv1 is kept (D44)**, as in the baseline. Where IKEv1 is chosen for a VPN Connection, the web UI shows a small warning: IKEv1 is obsolete, and strongSwan no longer builds it by default and plans to remove it. The product's strongSwan build enables it. Not a FIPS matter: it is available in both modes.
- **One charon instance per outside VRF, as standard (D8, D46, D47).** strongSwan has no per-VRF sockets, and the main table here is management, so IKE cannot run there as it does in swanctl-tui (its D35). Every outside VRF has its own charon instance, started and supervised by `vgwd` and bound to that VRF; a gateway with one outside VRF simply has one instance. **Checked in the lab on strongSwan 6.0.1 (D77): IKE, NAT-T, ESP with XFRM interfaces, one and two instances all work; repeated on the compiled 6.1.0 with IKEv1 and an ML-KEM key exchange (D78).**
  - **Decided (D267, D268):** the product is a front end to the operating system's strongSwan and does not ship one. The daemon is the operating system's `charon-systemd` and the operating system's service manager runs one service per outside VRF, started by `vgwd`; a restart or an upgrade of `vgwd` leaves the daemons and their tunnels alone, and a test holds every release to giving the operating system what the releases before it gave (D273). A daemon that is stopped because no VPN Connection uses it takes its files, which hold keys, with it (D274). What follows describes the product's own build, which was a means to test CNSA 2.0 ahead of the distribution and is now a lab tool only.
  - **The plain `charon` daemon ships, not `charon-systemd` (D83).** It keeps one fixed process ID file, so each instance runs with a private runtime directory (D78).
  - **Each instance is started inside its VRF (`ip vrf exec`) and is limited to it (D77):** `interfaces_use` lists only that VRF's interfaces, `mobike = no`, `routing_table = 0`, `install_routes = no`, and the `bypass-lan` and `resolve` plugins are not loaded. Without these an instance watches every interface on the gateway and tells its peers the management address.
  - **Kernel detail, not part of the model (D88, D93, confirmed D102).** A Tunnel Interface's encrypted side is determined when a VPN Connection is enabled and has both its Tunnel Interface and its Outside Interface defined; until then there is no device (D101). A Tunnel Interface is a member of its VPN Virtual Router (`master VR-<n>`). Separately, the kernel's XFRM interface has a setting that says in which routing instance its **encrypted** packets are looked up; `vgwd` sets it from the VPN Connection's Outside Interface (`ip link add TUN-<id> type xfrm dev VR-OUT-nn if_id <id>`, then `master VR-<n>`). Naming the VRF device there rather than the port means the tunnel survives the port vanishing and returning (Xen, D76) and does not depend on which port or VLAN carries the outside. The setting is never shown or asked for. It cannot be changed on an existing interface, so changing a VPN Connection's Outside Interface (D51) deletes and recreates the Tunnel Interface.
  - **No charon runs outside a VRF (D79):** one in the default routing instance takes the IKE ports for the whole machine and the VRF instances cannot bind. `vgwd` checks after start that each instance holds its sockets.
  - **Two outside VRFs may use the same addresses (D79):** checked with identical local and peer addresses in two VRFs.
  - **XFRM interface IDs are unique across the gateway, not per instance (D77),** because every instance numbers its request IDs from 1 and the interface ID is what keeps their kernel states apart.
  - **An instance cannot reach DNS, CRL or OCSP servers through management (D77):** all its sockets are bound to the outside VRF. How peer names and revocation data reach it is open (§14).
  - **Each instance has its own** unprivileged user (D80), swanctl configuration directory, control (VICI) socket, process ID file and log name, all named after the VRF (`VR-OUT-0001`, …).
  - **The VPN configuration is split by outside interface (D47, D91).** The **Outside Interface** field of a **VPN Connection** decides the instance (D91, replacing D50's field on the Tunnel Interface): the renderer writes the VPN Connection into the configuration of that outside VRF's instance and nowhere else. Each instance is given only the secrets and certificates its own VPN Connections use. The Outside Interface of an existing VPN Connection **can be changed** (D51): it moves to the other instance at the next commit, which regenerates both instances' configuration; its Local Address is chosen again from the new Outside interface, its Tunnel Interface is recreated on the new outside VRF, and the tunnel is re-established from there.
  - **Shared by all instances**: the kernel's IPsec state, so Tunnel Interface numbers (XFRM interface IDs) are unique across the gateway, not per instance; the crypto profiles and the PKI.
  - **Kept apart**: a commit that changes tunnels on one outside VRF reloads that instance only; a restart or a fault of one instance does not touch the tunnels of another. This is what makes several ISPs or tenants independent.
  - **Status** is read from every instance and shown as one list, with the outside VRF as a column.
  - A Tunnel Interface can sit in any `VR-` (§4), whichever instance its VPN Connection belongs to.
  - **charon makes no lookups of its own (D83).** It cannot reach DNS, CRL or OCSP servers from inside the outside VRF (D77). `vgwd` resolves peer host names and fetches CRLs in the default routing instance, through management, and hands each instance addresses and files. Checked in the lab (D87): a pre-resolved address and CRLs handed over as files both work; the renderer never writes a host name into an instance's configuration (charon blocks 40 seconds on one). `vgwd` checks that a CRL carries an authority key identifier and is not older than the last one seen. **Timing (D110):** peer host names are resolved again every 5 minutes and when a tunnel fails, and the instance is reloaded only when the address changed; CRLs are fetched daily and before their next-update time. A peer whose CRL has expired and cannot be refreshed is refused, and the web UI warns before the expiry. **The first release supports CRLs only; OCSP is not supported (D87, confirmed D96).** A certificate that names only an OCSP responder cannot be checked for revocation.
- **Anti-replay window: 4096 packets by default (D86, confirmed D96)**, written as `replay_window = 4096` on every child. strongSwan's default of 32 caused sequence errors and heavy TCP retransmission at lab speeds.
- Tunnel "Add routes" become FRR static routes in the tunnel's Virtual Router; **BGP over the tunnel** is the alternative (§6).

---

## 6. Routing

Per Virtual Router: **Static Routes** (swanctl-tui §7.1 fields), **OSPF** (OSPFv2 / OSPFv3 through FRR: areas, interfaces, costs, authentication, redistribution; D23, to confirm §14.15) and **BGP**:
- BGP instance per Virtual Router: ASN, router ID, neighbors (address or interface, remote AS, password, timers, BFD, eBGP multihop), address families IPv4/IPv6, networks to announce, redistribution (connected, static) with **route maps / prefix lists** (named objects), max-prefix.
- **As built so far (D146):** AS number, router ID, announced networks, redistribution of connected and static routes; neighbors by address with remote AS, description, enable switch, BFD, password, hop count, source interface, address families, timers and max-prefix. A neighbor must be in a network of one of the Virtual Router's interfaces unless it has a hop count or a source interface. An eBGP neighbor with no route map exchanges every route. Neighbors by interface are still to come.
- **BGP as built out (D208):** the BGP tab of a Virtual Router lists its neighbors (any number, across tunnels and on Inside networks) with state, remote AS, route map in and out, and routes received and sent. BGP settings and each neighbor are pages of their own with tabs. Per instance: keepalive and hold, graceful restart (helper by default; full; off; restart time; stale path time), equal-cost multipath (1 to 64), default local preference, always-compare-MED, deterministic-MED. Per neighbor in addition: connect retry, update interval, passive, graceful restart of its own, local AS, weight, allow-AS-in, next-hop-self, remove-private-AS, default-originate, AS-override. **Every setting of the routing daemon for IPv4 and IPv6 unicast (D211):** BGP is a page of its own per Virtual Router with the tabs Neighbors, Networks (with aggregates), Redistribution and Settings (no dynamic neighbors: every neighbor is configured, D213); settings that neighbors share are a **BGP Peer Profile** and BFD timers a **BFD Profile**, both gateway-wide objects under Routing Profiles (D214); a neighbor and a peer profile are a page with the tabs General, Session, Timers, Capabilities, IPv4 and IPv6. The settings are one table in `internal/bgpopt`, from which the checks, the routing daemon's text and the fields are made. Not included: other address families, SRv6, VNC, BMP, RPKI. **BGP can be configured switched off and enabled later (D210):** the instance has an Enabled switch; while off, nothing of it runs and the AS number may still be missing.
- **OSPF as built so far (D147):** per interface: area, IPv4 and/or IPv6, cost, passive, network type, timers, BFD and a key (HMAC-SHA-256 by default, MD5 as a choice); per Virtual Router: router ID and redistribution of connected, static and BGP routes. A Tunnel Interface is point-to-point and does not check that both ends have the same packet size. Per area (D157): its kind (ordinary, stub, NSSA, each of the last two optionally with only the default route) and the ranges it is announced as to the other areas.
- **OSPF status (D232):** Virtual Routers › VR › OSPF › Status shows neighbors and areas, interfaces, the routes OSPF computed and the link-state database, OSPFv2 and OSPFv3 together. Read only.
- **BGP session actions (D228):** a peer's status page has Refresh Routes In, Resend Routes Out and Reset Session (asked about first), acting at once on the running gateway; the status tables have a filter box.
- **Routing profile objects (D227):** AS Path Lists and Community Lists (standard, large, extended) under Routing Profiles; a route map is a page, each rule a page with the tabs General, Match, Set and Flow, and about 40 further matches and sets from the settings table. Not included: access lists.
- **BGP status (D226):** Virtual Routers › VR › BGP › Status lists the peers and the whole BGP table per address family; a peer opens to its session summary and the routes received, advertised and filtered. Read only.
- **OSPF as built out (D225):** a page of its own per Virtual Router with the tabs Interfaces, Areas, Redistribution and Settings; an interface and an area are pages; OSPF can be configured switched off and enabled later; about 55 further settings of OSPFv2 and OSPFv3 from the same table as BGP's (D211). Not included: MPLS-TE, LDP sync, segment routing, virtual links, NBMA neighbors.
- **Prefix lists and route maps as built (D148):** named objects of the whole gateway. A prefix list holds IPv4 and IPv6 networks, each in the list or an exception, optionally with the networks inside it between two lengths. A route map's rules accept or refuse every route or the networks of one prefix list, and may set local preference, metric and AS numbers added to the path; a route that fits no rule is refused. A route map is chosen per BGP neighbor (received, sent) and per origin of the routes BGP or OSPF announces. It is given to the routing daemon once per address family. A rule may also be about BGP routes that carry a community, began in an AS or passed through an AS, and may put communities on the routes it accepts (D158); such a route map is for BGP only.
- Vendor patterns made easy, not wizards (D20 still holds): AWS VPN (two tunnels, inside /30, BGP 169.254.x.x, ASN 64512), Azure (APIPA), Palo Alto / Check Point route-based with BGP.
- Monitor: BGP and OSPF neighbor state, prefixes received/sent, BFD state; routing table per Virtual Router.
- **Monitor as built (D146, D147, D149):** BGP and OSPF neighbors and BFD sessions on the Overview; a Routing Table tab on each Virtual Router with a route lookup by address (D151), the Outside interfaces' tables under the list of Virtual Routers; `vgw show bgp`, `ospf`, `bfd` and `routes`. On the BGP tab, a neighbor's routes: what it sent and what became of each (used, accepted, refused by the route map, own route coming back), and what it is sent (D155).

---

## 7. Packet filtering (stateless) [DECISION D25]

**VPN traffic is forwarded statelessly.** There is no stateful firewall, no zones and no security policies. The gateway routes and encrypts; it keeps no per-connection state for traffic passing through it. A packet may arrive on one gateway and its reply leave through another: both forward it. **Stateful firewalling is the responsibility of an upstream firewall**, such as an Extranet firewall, placed between the gateway's inside interfaces and the networks it serves; the documentation says so plainly, and a deployment without one has no access control on VPN traffic.

Filtering exists in two places only, both protecting the gateway itself:

1. **Outside interfaces.** Accepted to the gateway: IKE (UDP 500 and 4500), ESP, the ICMP / ICMPv6 needed for path MTU discovery and neighbor discovery, the answers to a ping the gateway itself sends (echo reply; it still answers no ping there: D261), and BGP, OSPF and BFD from configured neighbors. Everything else addressed to the gateway is dropped. IKE and ESP are accepted **only from the addresses of configured peers** (D69); the filter is regenerated from the tunnel configuration at every commit. A remote gateway whose address is not known in advance (dynamic site-to-site) is therefore not supported in the first release; it is a candidate for version 2.
   - **The filter matches on the outside VRF, not on the port (D85).** For a port inside a VRF the kernel hands locally delivered packets to the input hook with the VRF device (`VR-OUT-nn`) as input interface; a rule naming the port there matches nothing. Checked in the lab, with no connection-tracking module loaded.
   - **Link-local traffic is the exception (D144).** IPv6 neighbour discovery, and anything else sent to a link-local or multicast address, reaches the input hook with the port itself as input interface. The filter therefore also names the ports: an Outside port leads to the same rules as its instance, and on Inside ports and Tunnel Interfaces the ICMPv6 that neighbour discovery and error reporting need is accepted, and nothing else.
2. **Management interface.** Accepted: the web UI and SSH from an allow-list of admin networks, the cluster channel from cluster members, and replies to what the gateway itself started (DNS, NTP, syslog, authentication servers, updates).
   - **A commit that changes the admin networks is on trial (D144).** It takes effect at once, and it is undone after 5 minutes unless an admin confirms that the gateway can still be reached: with the Confirm button every page then shows, or with `vgw confirm`. A confirmation counts only over a connection made after the commit (the filter lets connections that are already open continue, so those show nothing): the web server closes the connection the commit came over, and `vgw confirm` over SSH must come from a session opened after the commit; the console always counts. A restart of `vgwd` or of the machine during the wait undoes the change. What was committed stays as the candidate. A change to an empty list (any address) needs no confirmation. While a commit is on trial no other commit is accepted.

Also: everything on `VR-HOLD` interfaces is dropped (INSTALL.md §3.3). Rules the product generates are shown read-only with hit counters, each with a description in words, on the Packet filter page and by `vgw show filter` (D144).

**How "stateless" is kept true**:
- Traffic on data-plane interfaces is exempted from connection tracking (`notrack`), so no connection table is consulted or filled for it, whatever else is loaded.
- NAT rules, where configured, are stateless (below).
- Reverse-path filtering is off on data-plane interfaces; strict checking would drop exactly the asymmetric traffic this design allows.
- TCP MSS clamping on Tunnel Interfaces is done per packet on SYNs and needs no state.
**NAT (D26, D44)** is a separate matter from the firewall. The preferred place for it is still the **upstream firewall**. On the gateway it is **part of a Virtual Router's configuration page, alongside its routing** (static routes, BGP, OSPF): each `VR-` has a NAT section, and its rules apply to traffic of that Virtual Router. It is **in the first release** (D45). Two kinds, and the difference matters:
- **Where the rules are (D164, replaces "per Virtual Router" above and in §14.16):** a NAT rule belongs to a **VPN Connection** and applies on that VPN's **Tunnel Interface**, to packets coming in from it and going out through it, and nowhere else. There are no NAT rules on Inside interfaces. The Virtual Router shows the rules of its tunnels side by side and changes none.
- **Static one-to-one NAT** (an address or a whole prefix mapped to another, the usual answer to overlapping subnets between sites) can be done per packet with no connection state. With the same mapping on every cluster member, asymmetric paths keep working. This is the form that fits the design.
- **NAT with port translation (PAT)** (many addresses behind one) is offered too, and it **needs connection state**. The gateway keeps state only for traffic that matches such a rule; everything else stays stateless. A flow translated this way is pinned to the gateway that created it: its replies must return through the same gateway, and it is cut if that gateway fails. **The web UI says so in a warning** wherever a PAT rule is created or shown (D45): that the rule needs connection state, that it breaks asymmetric paths between the two gateways for the traffic it matches, and that static one-to-one NAT or NAT on the upstream firewall avoids this.
- NAT traversal for IKE, where a peer is behind someone else's NAT, is unrelated and always supported: that is strongSwan's.
- **As built (D145).** A rule belongs to a Virtual Router and names one of its Tunnel or Inside interfaces: the interface across which the translated addresses are seen. It has a real network and what that network is seen as. A static rule translates either this site's addresses as the peer sees them, or the peer's addresses as this site sees them; both networks must be the same size, IPv4 or IPv6. A port rule hides this site's network behind one address. Static rules rewrite before routing on the way in and after routing on the way out, so routes and Proxy IDs on each side of the rule are written with the addresses that side sees. A port rule's connection state is kept in a zone of its own Virtual Router, so the same addresses in two Virtual Routers stay apart; it also tracks traffic addressed to the "seen as" address itself. Not translated by a static rule: addresses carried inside ICMP error messages and inside application data.

- **Management interface [OPEN]**: its filter may use connection tracking for the gateway's own management connections only (simplest way to accept replies), or be written statelessly too. It never touches VPN traffic either way. Default: tracking on the management interface only.

---

## 8. Cluster

### 8.1 What a cluster is (D23)

A cluster is a group of gateways that are **administered as one**: they share configuration components and the admin user database, and each can show the status of all of them in a single web session.

A cluster is **not** a failover mechanism. There is no high availability for strongSwan: no floating addresses, no VRRP, no synchronised tunnel state, no active and passive roles. Every gateway is a complete, independent VPN gateway with its own addresses, its own tunnels and its own routing sessions. **Redundancy comes from routing**: a remote site builds a tunnel to two gateways and BGP or OSPF (with BFD) moves the traffic when one fails, as with any pair of independent VPN gateways.

Consequences to design for:
- **No per-connection state** (§7), except for traffic an admin has put under a port-translation NAT rule (D45), so paths may be asymmetric: packets may arrive on one member and replies leave through another, and a flow that moves to another member after a failure simply continues.
- **The inside network needs routing toward both gateways** (dynamic routing with the inside router); there is no shared inside address.
- Members' management interfaces are in the same subnet (D30).

Size: **exactly two members**, never more (D33).

### 8.2 What is synchronised

| # | Function | What it carries | Direction |
|---|---|---|---|
| 1 | **Configuration** | Common objects and every member's gateway-owned objects (below) | Every commit, to all members |
| 2 | **Admin user database** | Local admin accounts, roles, MFA enrolments, external authentication servers and role mappings, API tokens | Every change, to all members |
| 3 | **Status** | VPN tunnels, BGP and OSPF neighbors, interfaces, system health, certificate expiry, configuration revision of each member | Asked for when a web session needs it; never stored on the asking member |

**One synchronised configuration, with gateway-owned parts (D24).** The whole configuration is synchronised to every member, so it can be edited from any member's web UI. Each object is one of:

| Kind | Examples | Applied on |
|---|---|---|
| **Common** | Interface labels and Virtual Routers (D61), Tunnel Interfaces and VPN Connections (D62, D91), crypto profiles and built-ins, address objects, tags, packet-filter settings (admin networks, allowed peers), PKI (CAs, trust, revocation lists), admin accounts, roles, authentication servers, system settings (DNS, NTP, syslog, FIPS mode, update policy) | Every member |
| **Owned by one gateway** | Under each shared label: the member's interface assignment and addresses, including each member's tunnel IP. Static routes, BGP and OSPF neighbours | Only the gateway whose **UUID** is stored in the object (§8.8) |
| **Local, never synchronised** | The gateway's own UUID (§8.8), device certificate and key, cluster identity | The gateway itself |

- **Management settings are gateway-owned too (D174).** Host name, management addresses and routes, and name servers are in each gateway's section of the file (`management:`), set under System, Management in the web interface. A gateway without them is left as its operating system has it. In a cluster a member's management addresses cannot be changed (§8.6 is not built); the rest can.
- **Each gateway owns only its own addresses (D35).** An address on an outside or inside interface belongs to one gateway. The only address that belongs to no single gateway is the cluster (VRRP) address (§8.5), which exists only as a function of being in Cluster mode and arrives in version 2 (D58).
- **No tunnel moves between gateways in the first release.** In a cluster a Tunnel Interface is defined once and exists on both members as a **dual tunnel** (§4, D62): two independent tunnels, one per gateway, each with its own addresses. Nothing is handed from one gateway to the other; the remote site's routing chooses. Other per-member values are entered under a **Gateway** field naming the member; outside a cluster the field is not shown.
- The point of synchronising gateway-owned objects is easier administration: all members' tunnels, interfaces and routing are visible and editable in one web session, and common objects are defined once.
- A commit that changes objects owned by another gateway is applied there by that gateway when the revision arrives; the result (applied, or failed validation there) is reported back in the session.

**The file, as built (D164, D165).** One YAML file, `schema_version: 2`: the common objects at the top, and under `gateways:` a section per gateway (its UUID, its host name) for what only it has: per interface label its addresses, gateways and MTU; per Tunnel Interface and loopback its addresses; per Virtual Router its static routes, BGP and OSPF; per VPN Connection its Outside Interface, Local Address, Local ID, certificate, and the NAT rules that hide a network behind one address. A gateway by itself holds the same file with one section, and a file of before is converted at upgrade. Each gateway applies the common part with its own section; the program works on that view.

**The Gateway field, as built (D168).** In a cluster every page of the web interface has a Gateway bar naming the two members; the admin chooses whose own values the pages show and change, and every form then reads from and saves to that member's section. Status follows the choice as well (D173); certificates are the same on both (D169). Outside a cluster the bar is not shown.

**The members are identical hardware (D167):** every interface label is assigned to an interface on both, and a member takes a configuration only when that is so.

**Synchronising, as built (D166).** Each member counts its running configurations (the revision) and the two compare revision and content at every visit on the cluster channel, and at once after a commit. The member that committed sends the whole file; the other checks it as its own view, applies it and stores it byte for byte with the same revision number. The commit's report says what the other member did. A candidate begun before the other member's commit arrived is refused at commit. When both committed while apart, nothing is sent: a superuser chooses which configuration stays (`vgw cluster resolve mine|theirs`, or the Cluster page), and the other is replaced and kept as an earlier revision. A member that cannot apply a configuration (for example a label with no interface there) does not take it; the reason is shown on both and it is offered again at every visit.

**The PKI, as built (D169).** Both members hold the same PKI: certificates and private keys, the gateway's own CAs, Trusted CAs, revocation lists. It has a revision of its own and travels whole, by the same rules as the configuration and before it in the same visit: the member that changed sends, the other replaces its PKI and keeps the one it had, once, on disk. When both changed while apart a superuser chooses, with the same choice as for the configuration. A member whose VPN Connections use certificates loads its IKE daemons again after taking a PKI.

**The admin accounts, as built (D170).** Both members hold the same accounts: name, role, stored password and second factor. They have a revision of their own and travel whole by the same rules; a superuser chooses when both changed while apart. Failed-login counts, lockouts and the last used code stay each member's own. The API server holds and checks the accounts; `vgwd` and the channel only carry them.

**Status, as built (D173).** The Gateway bar also decides whose status is shown: the other member's tunnels, routing sessions and ports are asked for over the cluster channel when an admin looks, held in memory for a few seconds and stored nowhere. Routing tables, exchanged routes and the packet filter are still those of the gateway logged in to.

**Committing**: any member can be used to edit the configuration. Each commit has a cluster-wide revision number and must be based on the latest one; a member that is behind is told to catch up first. A member that was unreachable catches up when it returns. If two separated groups of members both committed, the cluster reports the conflict and an admin chooses which revision wins; nothing is merged automatically (D68).

**Not synchronised**: tunnel state (§8.1), web sessions, each member's audit log (all forward to syslog).

### 8.3 The cluster channel

- **Unicast TCP with mutual TLS 1.3** between members; nothing multicast, nothing in clear text (D22). Each member presents a device certificate issued by the cluster's own CA (§8.4) and accepts only certificates from that CA with a recorded member identity.
- **Runs over the management network** (default routing instance, D8), which all members share as one subnet (D30), so no dedicated interface is needed. IPv4 and IPv6; IPv6 preferred, with a "Force IPv4" option (§8.4).
- **Its own TCP port, 12001** (D30), separate from the web UI's. **Off by default**: the service is not started and the port is closed until a cluster is formed (§8.4, D29). The management-interface packet filter (§7) opens the port only to the other member's address.
- **Carries** the three functions of §8.2, plus version and mode checks.
- **Versioned** separately from the API (§9); members run different releases during an upgrade and refuse to synchronise, with a clear message, when incompatible. Built so (D276): the members of a cluster talk whatever their releases, as long as the channel's version is the same; what both releases know is kept in step, and what the older one cannot read it refuses, with the reason and the two releases named. A message field a member does not know is passed over. Forming a cluster (step 7 below) still needs the same release on both.
- **Owned by a separate unprivileged process, `vgw-cluster`** (§9). The root process `vgwd` has no network listener. `vgw-cluster` terminates TLS and passes received configuration and requests to `vgw-api` like any other client.
- **One web session, all members**: the web UI of any member lists every member and shows its status by asking it over this channel. A status request carries the admin's identity and role; the answering member applies its own role checks and writes its own audit record. Configuration of any member is edited from any session (§8.2). A session may also run **operational actions on the other member** (D60): from either gateway's web UI an admin can bring up or take down a tunnel on the opposite gateway. The request travels over the config sync channel as one of a closed set of typed messages, carrying the admin's identity and role; the other member checks the role itself, carries the action out through its own `vgw-api` and `vgwd`, writes its own audit record, and returns the result to the session. The set: tunnel up, tunnel down, and the other per-object actions the web UI offers locally (re-key a tunnel, reset a BGP or OSPF neighbour) (D68). Not offered across members: reboot, software update, factory reset, reset to standalone; those are done on the gateway itself.
- Secrets travel only inside this channel, never in exported backups unless encrypted with an admin passphrase.
- **Trust**: members trust each other as far as the channel's closed message set allows. A compromised member can read the shared configuration and admin database, and can send the operational actions above (D60); it cannot run arbitrary commands on the other member, since no message carries one.
- **Logging in on each member**: passkeys (WebAuthn) are tied to a web address. For one enrolment to work on every member, the members' names must share a parent domain that is used as the passkey's scope (for example `gw1.vpn.example.com` and `gw2.vpn.example.com` under `vpn.example.com`) **[VERIFY]**. TOTP codes work on every member as they are.

### 8.4 Forming a cluster (setup handshake) [DECISION D22, D29, D30]

A cluster is formed deliberately, from the Cluster page of the web UI on both gateways; members never discover each other.

**Cluster mode** (a setting on the Cluster page): **Disabled** (default; the config sync service is off and its port closed), **Establish**, **New Member**, and, after a successful join, **Clustered** on both gateways (D68). Establish and New Member describe the join only.

**Requirement**: the two gateways' management interfaces are in the **same subnet**. The join works over IPv4 or IPv6.

**On the establishing gateway**
1. The admin changes Cluster mode from Disabled to **Establish**, types a **one-time password**, and clicks **"Allow Connection from New Member"**.
2. The gateway starts the config sync service on **TCP 12001** in **enrolment mode**: it accepts an incoming TLS connection without a client certificate, and only from an address in its own management subnet. Enrolment mode ends after one successful join, after 15 minutes, or after 5 failed attempts (D68), whichever comes first; the service then stops again.

**On the new member**
3. The admin changes Cluster mode from Disabled to **New Member**, types the same one-time password, the **IP address of the established gateway** (IPv4 or IPv6) and its **fingerprint**, and clicks **"Join"**. The established gateway shows the fingerprint while it awaits the new member (its Cluster page, `vgw cluster establish`): the first 80 bits of the SHA-256 of its gateway certificate, as five groups of four hexadecimal digits (D294).
4. **Validation in the web UI**: the new member checks the entered address against its own management interface. The address must be inside one of the management interface's own subnets (same address family, same prefix) and must not be its own address. If not, the page shows the entered address and the management subnets, and nothing is sent.
5. The new member opens a TLS 1.3 connection to that address, port 12001. The established gateway presents its gateway certificate (`default-<serial>`); the new member checks it against the fingerprint typed in step 3 and, if it differs, ends the join **before it sends anything**: whoever answers in the established gateway's place gets no proof of the password to guess at (D294).

**Handshake**
6. **One-time password proof.** The password itself is never sent. Each side sends an HMAC-SHA-256, keyed with the password, over a value unique to this TLS session (the TLS exporter value) and the established gateway's certificate fingerprint; the new member sends its proof first, the established gateway answers with its own **[VERIFY]**. Standard library only (D11).
7. **Compatibility checks** before anything else: software release, cluster channel version, FIPS mode (must match, §10.1). A failure ends the join with a clear message on both web UIs.
8. **Certificate.** The new member generates a new private key and sends a certificate request that carries its gateway UUID (§8.8). The established gateway records that UUID as the second member and its `ClusterCA` issues the certificate (`default-<serial>`, D27, with the UUID in it, D36) and returns it with the `ClusterCA` certificate. The new member installs the certificate and trusts the CA.
9. **Restart with client authentication.** The config sync services on both gateways restart in normal mode: mutual TLS 1.3, each side requires a certificate issued by `ClusterCA`. Enrolment mode is gone.
10. **The established gateway connects to the new member** and synchronises the `ClusterCA` with its private key, the certificate database and related data. The new member's own install-time `ClusterCA` and its databases are **replaced**. The new member's local processes change over to the new gateway certificate (D28).
11. **First full configuration sync**, established gateway to new member: shared configuration and the admin database. The new member's own shared configuration is replaced; the admin confirms this in step 3.
12. **Management addresses.** As part of the sync each member tells the other **all** of its management addresses, IPv4 and IPv6. The address typed in step 3 was only the starting point.
13. Cluster mode changes to **Clustered** on both gateways.

**Addresses after the join (D30)**: the config sync service and every other service between members connect using the exchanged management addresses and **prefer IPv6**, falling back to IPv4 when no IPv6 address answers. A change of a member's management addresses is sent to the other members. The Cluster page has an option **"Force IPv4"**: members then use IPv4 addresses only. Members use each other's global and unique-local IPv6 addresses, and also record the link-local addresses as a fallback, since those survive a re-addressing of the subnet (D68).

Removing a member is the reset in §8.7. Replacing a failed member: reset the remaining gateway (§8.7), then form a new cluster with the replacement by the same handshake. A gateway in Clustered mode does not offer Establish again: there is no third member (D33).

**As built so far (D160):** the join and the channel, from the Cluster page (D162) and from the command line (`vgw cluster establish`, `join <address>`, `leave`, and `vgw cluster` for the state). Steps 1 to 10 and 12 to 13 are as above, with one difference in order: the CA's key is handed over on the first visit after the join, by the gateway the cluster was formed on. Step 11, the first configuration sync, is built for the configuration file (D166): the new member takes the cluster's configuration in place of its own on the first visit after the join; the admin database is not synchronised yet. The one-time password has 8 to 32 characters and ceases to exist when the join is over (D163).

### 8.5 Cluster addresses: tunnel failover without state sync (D58, D248)

Built as decided in D248. A cluster stays two complete gateways (§8); cluster addresses add one thing: addresses that belong to the cluster and not to either member.

- **Cluster addresses** (Interfaces, Cluster Addresses; `cluster_addresses` in the common part of the configuration): per Outside or Inside interface, addresses with their prefix length, and one VRRP Virtual Router ID (default 51). At least one Outside interface has one.
- **One member holds them all.** VRRP version 3, unicast, with `keepalived`, between the members' own addresses on each Outside interface that has a cluster address, in the address family of that interface's first cluster address; the instances form one group, so the addresses move together. The cluster addresses of Inside interfaces, and those of the other family, move with them without being announced; the link of an Inside interface with a cluster address is watched. VRRP version 3 has no authentication (keepalived ignores it there), and none is added (D298): `keepalived` sends its adverts with hop limit 255 and takes one only from the other member's address and with hop limit 255, so that it was sent on the link itself (RFC 5798 §5.1.1.3); the packet filter lets VRRP in on the same two conditions. A host on the same Outside network that forges the other member's address can still take the cluster addresses.
- **Preferred Member** (D265): None, or one of the members. With None (the default) both members start as the one that waits, with the same priority; the addresses move only when the member that holds them fails, and stay where they are when it returns. A preferred member has the higher priority and takes the addresses back 60 seconds after it returns: the Failover tunnels are then negotiated anew a second time. It cannot hand the addresses over on request.
- **Failover tunnel**: a VPN Connection whose Local Address is a cluster address of its Outside interface. There is no Type field (this replaces D92's): the Local Address list of the VPN form offers the interface's own addresses and its cluster addresses. It is one tunnel of the cluster: its Outside interface, Local Address, Local ID and certificate are the same on both members, and saving it on one member writes the other's too. The rule that two members must not give the same Local ID (D109) does not apply to it.
- **Takeover**: `vgwd` looks every second whether the cluster addresses came or left. The member that gains them loads its Failover tunnels and starts them; the member that loses them takes them out and closes them. Its state there is **standby**. No SA is synchronised: the tunnel is negotiated anew, with the same identity, so the peer replaces the old one.
- **Inside traffic**: a cluster address on an Inside interface gives the hosts behind the cluster one gateway address that is always on the member that has the tunnels; dynamic routing works as before.
- **Tunnel Interface**: a Failover tunnel's Tunnel Interface exists on both members with the same addresses; saving them on one member writes the other (D251).
- **Handing over on request** (D251): the member that holds the addresses gives them to the other, at once and not through a commit: the button on the Cluster Addresses page, `vgw failover release`, `POST /api/v1/cluster-addresses/release`. The daemon is restarted there: stopping, it tells the other member; started again, it waits.
- **Roles shown**: active, standby (the other member holds them), or not in use (a gateway with no other member to move them with).
- **Measured in the lab** (D248, D251): tunnel up again 1.1 to 1.7 s after the active member's daemon was stopped, 3.8 s after its Outside link was cut; an inside host using the Inside cluster address lost 0.8 s of traffic through the tunnel when the addresses were handed over.
- **Limits**: a short break while the tunnel is negotiated anew; BGP over it starts again. If the members lose sight of each other on the Outside network while both are up, both take the addresses and both negotiate the Failover tunnels (seen in the lab, D251); when they see each other again one gives way within seconds. They must share that network reliably. Two members only, because a cluster is two gateways (§8). VRRP has no authentication of its own (version 3): the filter's rule for the other member's address is the protection.

### 8.6 Management address change: `vgw rehome` (D31, D32)

A command for when the gateways' management addresses change, for example when the management subnet is given new addresses. It is run on **both** gateways, on the console or over SSH, or from the **Cluster page of the web UI**, which has the same two actions (D34). The management interface itself is still configured by the operating system's own tool (§3); this command makes the cluster follow the change. (Name: `vgw rehome`; `vgw migrate` was the alternative.)

Why it is needed: each member's management packet filter (§7) opens the config sync port (TCP 12001) only to the other member's recorded address, and each member connects only to that recorded address. After a re-addressing both are wrong.

The config sync service stays in **client authentication mode** throughout. No one-time password and no new certificates: the members still hold their `ClusterCA` certificates and authenticate each other as before. Only addresses and packet filter rules change.

**`vgw rehome`** (no argument): open up.
1. Reads the management interface's current addresses and subnets.
2. Changes the management packet filter to accept config sync connections from **any address in the management subnet**.
3. Nothing else changes. A connection is still accepted only with a valid `ClusterCA` certificate.

**`vgw rehome <address>`** (for example `vgw rehome 192.168.1.21`): point at the peer's new address.
1. Checks the address against the gateway's own management subnet (as §8.4 step 4).
2. Adjusts the management packet filter for that address.
3. Clears the stored address data about the cluster peer and writes the given address as the peer's **only** address.
4. Restarts the config sync service, which connects to that address.

Once the members are connected again they exchange all their management addresses as in §8.4 step 12 (IPv6 preferred unless "Force IPv4"), and the packet filter returns to the peer's addresses only: the subnet-wide opening of `vgw rehome` closes by itself after the reconnection (D68).

Typical use after a re-addressing: `vgw rehome` on one gateway and `vgw rehome <its new address>` on the other, or `vgw rehome <address>` on both.

**As built (D238):** both forms on the console and on Management › Cluster; the address given must be in this gateway's management network and not its own.

**Not designed against (D33): a cloned member.** If someone copies a member (a virtual machine clone) and runs `vgw rehome` on both the original and the copy, both hold the same certificate and key, and the cluster breaks. That is a mistake by the operator, not an attack, and the product adds no mechanism to prevent it. Recovery: shut the copy down, then `vgw rehome <address>` on the remaining pair.


### 8.7 Reset to standalone (D34, D35)

An **advanced** option, deeper in the Cluster page: **"Clear cluster data and reset to standalone"**. One function, not two (D36). It asks for confirmation and is written to the audit log.

On the gateway where it is run:
1. The **configuration is preserved**, with the admin user database, so the admin is not locked out and this gateway's tunnels are not touched.
2. The `ClusterCA` and all gateway certificate databases are **wiped**.
3. The `ClusterCA` is **re-initialised** and a new gateway certificate is issued, as at install (INSTALL §4); the local processes change over to it.
4. The configuration of the config sync service is cleared (the peer's addresses, certificate, status, sync history), the clustering services are shut down, and TCP 12001 is closed in the management packet filter.
5. Cluster mode is **Disabled**.

**What is left behind**: the preserved configuration may still hold objects of the other gateway (interfaces, routes, BGP, tunnels), now belonging to a UUID that is no cluster member. They are kept, shown as belonging to an **unknown gateway**, and applied nowhere.

**Getting back to a cluster** is done with the join of §8.4, **not** with `vgw rehome`:
1. This gateway: Cluster mode **Establish**.
2. The second gateway is **factory reset**, to the state a new install leaves it in (new UUID, new `ClusterCA`, no configuration) (§8.9), then joins as **New Member**.
3. After the successful join the second gateway has received the configuration, and its new UUID matches nothing in it: the **configuration mismatch** alert appears (§8.8). The admin associates the unknown gateway's UUID with the second gateway, which clears the errors and gives it back its interfaces, routing and tunnels.

The same reset is available on the console as **`vgw cluster reset`** (D68), for when the web UI cannot be used.

### 8.8 Gateway identity and configuration mismatch (D35)

**Gateway UUID.** At install each gateway creates a random UUID that represents itself (INSTALL §4.4). The gateway certificate carries it (D36), so on the cluster channel each member checks that the peer's certificate holds the UUID recorded for the other member, not only that `ClusterCA` issued it. It is local, never synchronised as "who I am", and survives upgrades.

**In the configuration.** Every gateway-owned object (§8.2: outside and inside interfaces, addresses, Virtual Routers, routes, BGP, OSPF, VPN Connections) stores the UUID of the gateway it belongs to. The web UI shows the gateway's node name; the configuration database stores the UUID. This applies on a standalone gateway too, where the field is not shown.

**Mismatch.** A gateway compares the UUIDs in the configuration with its own. If the configuration holds gateway-owned objects and **none** carries the gateway's own UUID, the gateway reports a **configuration mismatch**: errors in the web UI, the log and the status, and none of those objects is applied on it. An empty configuration (a new install) is not a mismatch.

**Mismatch page.** While the mismatch exists, an additional page is unhidden in the web UI. It shows:
- each gateway found in the configuration: its node name, UUID, and what it owns (interfaces with their addresses, Virtual Routers, routing, tunnels);
- this gateway itself: its UUID, hostname, management addresses, and its physical interfaces with their MAC addresses;
- a choice: **which of the gateways in the configuration is this gateway**.

After the choice, that gateway's interface labels are dangling on this hardware and are assigned to its interfaces (§4).

**Re-association.** When the admin chooses and confirms:
1. every instance of the chosen UUID in the configuration is replaced by this gateway's own UUID, as one commit (synchronised to the other member when clustered);
2. the gateway certificate, which carries the gateway UUID (D36), is regenerated;
3. the errors clear, the page is hidden again, and the objects are applied on this gateway.

When it happens: after a rejoin following a factory reset (§8.7), after a configuration is restored onto replacement hardware, and on a cloned gateway.

**As built (D237):** the other member's values do not count towards a mismatch, so a new second member is not one; the page is System › Configuration Mismatch, Take Over is a superuser's; the certificate is not regenerated, since this gateway's own UUID does not change. Take Over makes the re-associated configuration the running one without a commit's check of the labels, which are on no interface of other hardware at that moment (D240).

A UUID in the configuration that belongs to no member, while the gateway's own UUID is present (the "unknown gateway" of §8.7), is a warning, not a mismatch. Choosing a UUID that the other member already uses is refused (D68).

### 8.9 Factory reset (D37)

Returns a gateway to the state a new install leaves it in. Offered in the **web UI** (advanced, with confirmation) and on the **console** (`vgw factory-reset`).

What it does: wipes the configuration, the admin user database, all certificates and keys including the `ClusterCA`, all cluster data and logs kept by the product; creates a new gateway UUID, a new `ClusterCA` and a new gateway certificate (INSTALL §4); places the interfaces as the installer does (INSTALL §3); asks for a first admin account again. The management interface's addressing and the installed software are kept.

**Who may run it (D64)**: an admin who has logged in, in the web UI or on the console. **No one can run it without logging in.** A gateway whose admins have all lost their credentials is recovered by reinstalling. Whether a way in for that case is added (for example from the physical console) is a question for version 2.

### 8.10 Duplicating a gateway: RMA and hardware upgrades (D37)

A process to move a gateway's identity and configuration to other hardware. Two paths:

**In a cluster** (the usual RMA): install the replacement, join it as New Member (§8.4), then re-associate the old gateway's UUID with it on the mismatch page (§8.8). Nothing has to be exported from the failed gateway. This works because the `ClusterCA` and its private key are on both members, which is intended (D37).

**Standalone, or a planned hardware upgrade**: a **gateway bundle**.
1. On the old gateway (web UI or console): **Export gateway bundle**. One file holding the gateway UUID, the configuration, the admin user database, the `ClusterCA` with its private key and the certificate databases, encrypted with a passphrase the admin types (PBKDF2 and AES-256-GCM, standard library, D11).
2. On the newly installed replacement: **Import gateway bundle**. The replacement takes over the **same UUID**, so the configuration applies to it with no mismatch, and is issued a new gateway certificate carrying that UUID.
3. The old gateway must then be retired or factory reset: two running gateways with the same UUID are the cloned-member mistake of §8.6.

**Run on a machine (D240):** export on one gateway and import on another, by itself, in the lab.

**Built so far (D207, D236):** export, show and import on the console (`vgw bundle export|show|import <file>`) and in the web interface (System › Gateway Bundle; a superuser, with the password of the account typed again).

**The bundle is also the product's backup format (D65)**: a backup is an exported gateway bundle, and a restore is an import.

**Interfaces on different hardware (D38)**: the configuration refers to interface labels, not device names (§4). On the replacement every label arrives dangling, and the admin assigns each one to an interface on an **Interface assignment** page, shown next to the mismatch page when needed. No interface is renamed.

---

## 9. Web admin (security by design)

**Placement**: listens **only on the management interface** (default routing instance) on 443; never on data interfaces; optional allow-list of admin networks.

**Scope**: the web UI administers **every aspect** of the gateway (interfaces, Virtual Routers, VPN, PKI, routing, packet filter, the cluster, users, system, updates, backups, monitoring) and includes every swanctl-tui TUI feature. Nothing requires a shell.

**Menu (D143, D150)**: a left menu in groups. **VPN**: VPN Connections. **Network**: Interfaces, Virtual Routers, and the branch **Routing Profiles** (Prefix Lists, Route Maps; D161). **Objects**, a tree as in swanctl-tui, for what the rest is built from and defined before it is used: **Addresses** (hosts, networks and host names that a VPN Connection may name as its peer or in its Proxy IDs; D152), **Crypto Profiles** (IKE Crypto, IPSec Crypto), **Certificates** (Certificates, Certificate Authorities, Trusted CAs) and, last, **Tags** (D152). **System**: Cluster, Packet filter, Changes, Configuration text.

**In a list, the name opens the object (D154);** there is no separate Edit or Open button.

**Objects with several parts are one page with tabs (D151).** A Virtual Router opens as a page with the tabs General, Static Routes, BGP, OSPF, NAT and Routing Table; its routing table and its loopbacks are shown there and nowhere else. Each tab has an address of its own and is drawn by the server. A VPN Connection is one form with the tabs General, Authentication, Crypto, Proxy IDs and NAT, saved as a whole from any tab (D153). **NAT rules belong to the VPN Connection and apply on its Tunnel Interface, in and out, and nowhere else (D164);** the Virtual Router's NAT tab lists the rules on its tunnels and changes none.

**Process model (privilege separation) [DECISION D4, D13, D22, D23]** — the rule: **no process that a user interacts with runs as root.** A user talks to an unprivileged process; that process calls the unprivileged API server; only the API server may send requests to the root process, over the local channel below.

```
admin (browser / SSH CLI) ──TLS──▶ vgw-web / vgw CLI ──Unix socket──▶ vgw-api ──Unix socket──▶ vgwd
                                    unprivileged                      unprivileged              root
```

| Process | User | Faces | Role |
|---|---|---|---|
| `vgw-web` — web UI server | `vgw-web`, no capabilities. Started by `vgwd`, which opens port 443 and hands the open socket over; `vgw-web` itself never has root | The admin's browser, on the management interface | Terminates TLS, serves the embedded UI, forwards every action to `vgw-api`. Reads its TLS key; no configuration, no user database, no other secrets |
| `vgw` — CLI | The logged-in SSH account, unprivileged | The admin's terminal | A client of `vgw-api`, nothing more |
| `vgw-tui` — TUI (D48) | The logged-in SSH or console account, unprivileged | The admin's terminal | Duplicates the web UI's functionality in a terminal, with full parity (D54). A client of `vgw-api` like the CLI: the same API, the same authentication, roles, validation and audit. It never talks to strongSwan, FRR or the kernel itself |
| `vgw-api` — API server | `vgw-api`, no capabilities | `vgw-web` and the CLI only | Authentication, MFA, sessions, RBAC, the model (candidate, validation, revisions), audit. The only process allowed to connect to `vgwd`. Parses uploaded files (PKI imports) |
| `vgw-cluster` — cluster channel (§8.3), only when the gateway is in a cluster | `vgw-cluster`, no capabilities; started by `vgwd` with its listening socket handed over | Other cluster members, on the management network | Mutual TLS with members; sends and receives shared configuration and the admin database; answers and asks status. Passes everything to `vgw-api`; cannot apply anything itself |
| `vgw-mon` — status and logs (D81, D82) | `vgw-mon`, unprivileged; member of each charon instance's group (D80) and of the groups that may read FRR and the journal | `vgw-api` only, over a Unix socket. No network listener | Reads status, counters, events and logs from every charon instance, FRR, the kernel and the journal; keeps short history in memory; answers queries and feeds the live views of the web UI and TUI; answers status and log requests from the other cluster member (through `vgw-cluster` and `vgw-api`). Changes nothing. Holds no secrets |
| `vgw-watch` — the watch (D315) | **root**, with the capabilities of its own work and of its two daemons, and an AppArmor profile with one child profile per daemon | No listener; reads `vgwd`'s file of what it wants, writes its own status | Runs the SNMP and LLDP daemons when they are configured, restarted when their settings change. Watches `vgwd`, the IKE daemons, the routing daemon and the daemon of the cluster addresses: starts one that stopped, restarts one that does not answer for 45 seconds (vgwd, an IKE daemon) or still runs program files an upgrade replaced, at most three times an hour each; says what it did and what it left to an admin on the Overview and in `vgw show watch` |
| `vgwd` — apply daemon | **root**, with a reduced capability set and self-applied sandboxing (below) | `vgw-api` only. No network listener, never reads from a user | Validates each request again, configures interfaces, renders and applies swanctl, FRR and nftables configuration, reloads services. Stores the secrets (PSKs, private keys) |

**Start-up and sandboxing without systemd (D14)**: the init system starts one thing, `vgwd`. `vgwd` creates the Unix sockets, opens port 443, then starts `vgw-api` and `vgw-web` as their own users with those sockets inherited, and restarts them if they exit (the pattern OpenSSH and OpenBSD's daemons use). Each process then confines itself through the platform layer (§2.1): on Linux no-new-privileges, capability dropping, seccomp and Landlock from Go. A systemd unit, where systemd exists, is a thin start script and may add its own hardening on top, but nothing depends on it.
- **Built (D297).** `vgw-api`, `vgw-web` and `vgw-cluster` each set no-new-privileges and confine themselves with **Landlock**: they read only the system's settings and libraries (`/etc`, `/usr`) and their own entries in `/proc`, write only their own directory (`vgw-api`: its account store; the others: nothing), run no program, and cannot reach an abstract Unix socket or signal a process outside their sandbox. TCP: `vgw-web` neither connects nor listens (its socket is handed over), `vgw-cluster` connects only to the cluster port, `vgw-api` listens on no port and connects to the directories and RADIUS servers wherever they are. Landlock confines only the thread that asks, so each confines one thread and starts its own program again: every thread of the new program is in the sandbox. A **seccomp** filter, on every thread, refuses what none of them uses: loading kernel code, mounting, namespaces, tracing other processes, BPF, key rings, io_uring, the clock, the host name, and a program of another architecture or call table. It also answers a Multipath TCP socket as a kernel without it would, as Landlock (before Linux 6.13) does not limit Multipath TCP, which Go uses to listen.
- **`vgwd`** keeps 19 capabilities and drops the others, for itself and every program it runs: what it needs for the network, the daemons' files and users, the routing instance of a troubleshooting tool, encrypted swap, the package lists, and setting `kernel.yama.ptrace_scope` (SYS_PTRACE; the call `ptrace` itself is refused by seccomp, and AppArmor lets it only read other processes); not loading kernel modules, raw I/O, the clock, rebooting, changing the mandatory access control. Its seccomp filter refuses the same calls as the others' except BPF, the key rings and swap, which `ip vrf exec` and `cryptsetup` need. It has no Landlock: it writes much of `/etc`, and AppArmor bounds it (§10).
- **The services** (systemd): `vgwd`'s is bounded to the same 19 capabilities and adds protection of the clock, kernel modules and kernel log, no real-time scheduling, no set-user-ID files, no namespaces, native system calls only, and only the address families it uses; the file system stays writable, as `vgwd` writes it. Each IKE daemon's service runs it read-only except its control socket's directory, with private `/tmp` and devices, no-new-privileges, ten capabilities (`ip vrf exec` needs SYS_ADMIN and BPF; the daemon itself keeps NET_ADMIN only), memory that cannot be written and run, and AppArmor's `roswell-ike`.

**The channel between `vgw-api` and `vgwd`** (and between `vgw-web` and `vgw-api`) is a **Unix domain socket**, not a network connection:
- **Who may connect** is set by file permissions: `vgwd` creates the socket in a root-owned directory under `/run`, owner root, group `vgw-api`, mode 0660. Never a TCP port on loopback (any local process can connect to one) and never an abstract socket (no permissions).
- **Who did connect** is checked by `vgwd` on every connection with the kernel's peer credentials (`SO_PEERCRED` on Linux, behind the platform layer): the caller's user ID must be `vgw-api`. The kernel supplies this; the caller cannot forge it.
- **No TLS between the processes (D295, replacing D27 and D28 here)**: the kernel's answer to "who is calling" decides, and a certificate would add nothing a process does not already have. All three processes would share the gateway's key, so the certificate could prove only "a process of this gateway", which the socket's permissions already ensure; and `vgw-web`, which faces browsers, would hold the key that identifies the gateway to the other cluster member, so that a compromise of the web server became a stolen cluster identity. The gateway certificate and its key stay with `vgwd` and `vgw-cluster`.
- **What may be said** matters more than the channel. A small, closed set of typed, versioned, length-limited messages (commit revision, roll back, tunnel up / down, read status, start update, reboot). No shell strings, no file paths chosen by the caller, no "run this" message. `vgwd` validates the model again itself, so a compromised `vgw-api` can do what an admin could do and no more.
- **Audit**: `vgwd` writes its own record of every request to a root-owned append-only log and to syslog, neither of which `vgw-api` can alter.
- The only product channel that crosses a network is the cluster channel (§8.3), and it ends in `vgw-cluster`, not in `vgwd`.

- A compromise of `vgw-web` yields no credentials store and no configuration access beyond what the sessions passing through it can do. A compromise of `vgw-api` yields no root and no shell: only the closed message set.
- PSKs are write-only through the API except an audited "reveal".

**API versioning [DECISION D21]** — the API that `vgw-api` offers (to the web UI, the CLI and automation) carries its version in the path: **`/api/v1/…`**.
- **Within a version, only compatible changes**: new endpoints, new optional fields, new values where the client was told to expect more. Nothing is removed, renamed or given a new meaning. Clients ignore fields they do not know.
- **A breaking change means a new version** (`/api/v2/…`). The older version keeps working beside it for a stated period, served by the same process, as far as it can be mapped onto the new model.
- **A deprecated version says so** in every response (`Deprecation` and `Sunset` headers with the removal date) and in the audit log, so admins can find the scripts still using it.
- **A retired version answers with a clear error**, never a bare 404: HTTP 410 with a body such as `{"error":"api_version_unsupported","requested":"v1","supported":["v2","v3"]}`. An unknown version gets the same body with 404.
- **Discovery**: `GET /api` (no version) lists every version with its state (current, deprecated, retired) and removal date. It needs no login.
- The web UI and the CLI are clients of one specific version and ship in the same package as the server, so they always match it.
- **Other versioned interfaces, each with its own number**: the messages between `vgw-api` and `vgwd` (checked when the connection opens); the cluster channel between members, which may run different releases during an upgrade and must refuse to sync with a clear message when incompatible; and the model file's schema, which is migrated forward on upgrade. None of these is tied to the API version.

**Notes on the rule**:
- **sshd** is a root process on the management interface, but OpenSSH separates privileges the same way: the part that talks to the network before login is unprivileged. Admins get the CLI, not a root shell (§10).
- **charon** is not user-facing, but as Debian packages it, it runs as root and takes IKE packets from the Internet, which is more exposed than the web UI. The product's compiled strongSwan (D10) can run without root: checked in the lab (D79), charon starts as root inside its VRF and then runs as an unprivileged user holding only `CAP_NET_ADMIN` (build option `--with-capabilities=libcap`, settings `charon.user` and `charon.group`). **Each instance has its own user and group (D80)**, `vgw-ike-out-<nn>`, created and removed by `vgwd` with the outside VRF, so one instance cannot open another's control socket.
- No Linux accounts are created for admins; admin users exist only in `vgw-api`.

**Transport**: TLS 1.2 and above for now (D69), TLS 1.2 with AEAD suites only, HSTS, own certificate from the built-in PKI or imported; optional client certificates (mTLS) for admins.

**Authentication**:
- Local accounts with **PBKDF2-HMAC-SHA-512** (SP 800-132), in both modes, so no stored password changes when FIPS mode is turned on (D20; Argon2id is not approved and is not used); **MFA required**: WebAuthn / passkeys preferred, TOTP fallback; recovery codes.
- **External authentication (D18, D19) — version 2 (D59)**: the first release has local accounts with MFA only. The account model, role mapping and login flow are built so that external sources plug in without change to them. For version 2: **RADIUS**, **LDAP**, **Active Directory** (reached through LDAP over TLS, or through RADIUS) and **TACACS+** are required; **SAML 2.0** single sign-on was required and built (D282), and removed (D299). Candidates not yet decided: OIDC, client certificates / smart cards (§14.7).
  - **PAM is allowed (D70)**; the earlier "no Linux accounts, no PAM" was design wording, not a decision, and is withdrawn. **Local accounts are kept in one SQLite store, used by both the web UI and SSH (D71).** It holds, per admin: name, role, the password in derived form, the TOTP secret and passkeys, SSH public keys, and failed-login counters. **No raw password is ever stored**: only the PBKDF2 result with a per-account random salt (D20), from which the password cannot be recovered. `vgw-api` owns the store and is the only thing that checks a login: the web UI asks it directly, and sshd asks it through PAM (a small helper run by `pam_exec` to start with, a PAM module of the product's own if a separate prompt for the code is wanted). Lockout, the second factor and the audit record are therefore the same for web and SSH logins. `vgwd` keeps a locked Linux account for each admin, which sshd requires. Requests to the directory, RADIUS and TACACS+ servers leave by the management interface (D8).
  - **Built (D279): LDAP, and Active Directory through LDAP.** The settings are part of the configuration (`admin_authentication`, set on Management, LDAP; candidate and commit, the same on every member), not of the admin user database as §8.2 has it. A name that has an account of the gateway's own is checked there and never asked of the directory; any other name is. The directory proves the password (search with the gateway's account, then a bind as the entry found) and its groups give the role. Such an admin gets an account without a password in the store, for the role of the last login and the gateway's own second factor. Web interface and API; not SSH.
  - **Built (D280, D281, D299).** The settings of all three are on System, Authentication. A name without an account of the gateway's own is asked of the directory first, of RADIUS second and of TACACS+ third; the first that accepts it and gives a role is the one. **RADIUS**: PAP in an Access-Request with a Message-Authenticator, which the answer must carry too; the role from Filter-Id or Class; refused in FIPS mode; an Access-Challenge is not taken part in. **TACACS+** (RFC 8907): an authentication START of type PAP, then an authorization REQUEST for a service (`shell` by default); the role from the value of one attribute of its reply (`priv-lvl` by default, or any other the server sends), through the mapping table; a server that asks for more than the password, or sends the gateway to another server, is not followed; every packet's body hidden with the shared key, and an answer that is not hidden thrown away. That hiding is MD5 and gives no integrity (RFC 8907 §10): someone on the path can change an answer, so TACACS+ is for a network only the gateway and the servers are on, and the gateway's own second factor stays on unless the server asks one itself; refused in FIPS mode. **Accounting** (TACACS+, when set): a START record when an admin's login is complete, a STOP record when the session ends (logout, time, or an account change), and a STOP record with `cmd=commit`, `confirm` or `discard` for each of those; for every admin, whoever knows them; sent after the request is answered, so that a server that is down holds up nothing; a record that cannot be sent is in the log. Sessions that end when `vgw-api` restarts have no STOP record. A directory's admin who leaves it, or the groups that give a role, is logged out within about five minutes; RADIUS and TACACS+ have nothing to ask again with without the password, and their sessions end by time.
  - **Authorization**: a role comes from the server (LDAP / AD group, RADIUS attribute) through a mapping table; no match means no access.
  - **Accounting**: logins and commits go to the audit log and remote syslog; RADIUS accounting optional.
  - **Break-glass**: at least one local account always works when no server answers; server order and fallback are configurable.
  - **MFA with external servers — version 2 (D69)**: RADIUS and TACACS+ can carry the server's own second factor; LDAP and AD passwords cannot, so the product adds its own second factor for those unless the admin turns that off.
  - **FIPS mode (§10.1)**: classic RADIUS (and TACACS+) depend on MD5, so they are flagged and switched off in FIPS mode; RADIUS over TLS, TACACS+ over TLS, and LDAP over TLS remain (neither TLS variant is built).
  - **SAML 2.0**: built (D282) and removed (D299). A file of an earlier release that has its settings still reads, without them, and the accounts of its admins are deleted.
  - LDAP only over TLS (LDAPS or StartTLS) with the server certificate verified; RADIUS requires the Message-Authenticator attribute.
- Lockout and rate limiting per account and per source (D133, D296): an account is locked for 15 minutes after 5 failed logins; the web server allows a source address 10 login attempts a minute; `vgw-api`, told the browser's address by the web server, locks a source out for 15 minutes after 30 failed logins whatever the names, so that a few guesses at every name are not free; an IPv6 source is counted by its /64; the tables that count are bounded and forget what is over first, then what was seen longest ago, never all at once; at most half the processors hash passwords at a time, and a login that waits 5 seconds for one is told the gateway is busy. Session cookies `Secure; HttpOnly; SameSite=Strict`, idle timeout 15 min, absolute 8 h, re-authentication for sensitive actions (commit, reveal secret, user changes, PKI key export).

**Authorization**: roles **superuser**, **admin** (configure + commit), **operator** (tunnel actions, no config), **read-only**, **auditor** (logs only); per-role API scopes; API tokens for automation, scoped and expiring (not built: the user took them out, D317 to D321).

**Web hardening**: strict CSP (no inline script, no external origins; all assets embedded in the binary), CSRF tokens on every mutation, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, input validated on the server against the model's rules (the same validators as the commit), output encoding by the template engine, no file uploads except PKI imports (size limits, parsed in `vgw-api`, which has no privileges).

**Frontend (decided, D110)**: server-rendered Go templates (`html/template`, auto-escaping) with a small amount of the product's own JavaScript (progressive enhancement); no framework and no build step; nothing loaded from the internet.

**Audit**: every login, failed login, commit, revert, reveal, user/role change and PKI action to an append-only log, forwarded to remote syslog (TLS) if configured. **Built (D319):** audit lines in the system journal, written by vgw-api (logins, accounts) and vgwd (what changes the gateway, with who asked); the Logs page (Audit, IKE, System) for every role, the auditor's included; remote syslog to up to two servers over TLS, TCP or UDP. Configuration revisions are listed, compared and loaded back into the candidate (D318).

---

## 10. Appliance hardening
- Only the product's services listen; management services on the management interface only; the outside interfaces accept only IKE/ESP/BGP/OSPF/BFD as configured (§7).
- SSH (D69): management interface only. **Built (D321), with the user's choice of a normal shell over the CLI-only login planned below:** superusers log in with the gateway's password and then the 6-digit code (directory superusers with their directory's password), through a PAM module of the product's own, into bash with sudo, which asks the gateway's password again; other roles, admins included, are refused (D322: a shell with sudo is root, which an admin is not); the console keeps the operating system's password. What bash and sudo then do is not checked by role. SSH keys on an account are not built. The plan as first written: It supports **the same authentication methods as the web UI, plus SSH keys**. In the first release that is the local account's password with its second factor (a TOTP code, asked for after the password), or an SSH public key registered on the admin's account; external authentication follows in version 2 (D59). Passkeys do not work over SSH; a hardware security key can be used as an SSH key instead. The admin's shell is the product CLI (`bash` for superuser only, audited). sshd authenticates through PAM against the local account store (D70, §9).
- **Mandatory access control (D17)**: the product uses the system each distribution ships and never installs a different one. On Debian that is **AppArmor**; SELinux is not installed there. The package ships AppArmor profiles for `vgwd`, `vgw-api`, `vgw-web` and the product's strongSwan build: files each may read and write, programs each may run, capabilities, network access. The `vgwd` profile matters most, as it bounds the root process. Profiles run in complain mode during development and are enforced from G8; the installer checks AppArmor is installed and active and enables it if not **[VERIFY]** on a minimal Debian 13.
  - **Built and enforced (D297).** The package ships six profiles and loads them in enforce mode: `roswell-vgwd`, `roswell-vgw-api`, `roswell-vgw-web`, `roswell-vgw-cluster`, `roswell-vgw-watch` (with child profiles for the SNMP and LLDP daemons, D315), and `roswell-ike` for the IKE daemon, which its service starts in (strongSwan is the operating system's, D267, and Debian's own profile for it is in complain mode). `roswell-vgwd` lets vgwd write its state, the daemons' files and services and the management interface's settings, and a bundle where root names it; read the rest of `/etc` but never the password database; run the programs it needs and no shell or interpreter; and hands apt, `useradd` and the routing daemon's reload to profiles of their own, and swanctl, tcpdump and the PAM helper to Debian's. Site additions go in `/etc/apparmor.d/local/<profile>`. They were made from what each process did under complain mode on the lab, every function exercised, and checked with no denial in enforce mode. Not yet: the installer's check that AppArmor is active. This is in addition to the self-applied sandbox (§9), which is the baseline on every distribution.
- Kernel/sysctl baseline (reverse-path filtering off on data-plane interfaces, §7; no source routing, ICMP redirects off, IPv6 RA ignored on data ports unless configured).
- **Process memory stays private (D98), in both modes.** Each process holds its own keys and crypto state; three ordinary ways of leaking them are closed at install:
  - **No core dumps** from the product's daemons or charon: `vgwd` starts each with a core size limit of zero and marks it not dumpable; system-wide `fs.suid_dumpable = 0` and no core dump handler.
  - **Debugging another process is for root only**: `kernel.yama.ptrace_scope = 2`.
  - **Swap is encrypted**: any swap area is set up through dm-crypt with AES-XTS and a random key made at each boot, so nothing written to it can be read after a restart. The installer converts existing swap and creates none where there is none; a swap area it cannot convert is switched off, with a message. Hibernation is not available.
- Unattended security updates from Debian and the product repo in a maintenance window, with a pre-update config snapshot; Secure Boot compatible; optional TPM-sealed key for encrypting secrets at rest (D72: offered as an option, off by default, unavailable where the machine has no TPM).
- Backups: encrypted export/import of the whole configuration (shared + device parts). **Scheduled backups built (D320):** each gateway uploads an encrypted gateway bundle of itself by SFTP, daily or weekly, with a key of its own and the server's key pinned; a superuser's settings.

### 10.1 FIPS mode (no certification) [DECISION D5, D20]

**Lab, first pass (D90):** Debian 13 provides both halves. The kernel boots with `fips=1` and then refuses non-approved ESP algorithms; charon runs on Debian's OpenSSL FIPS provider through its own `OPENSSL_CONF`, with `charon.plugins.openssl.load_legacy = no` (without it strongSwan loads the default provider and nothing is restricted). Both are needed: the provider alone lets a non-approved ESP cipher through. BGP and OSPF MD5 authentication stop working with the kernel in FIPS mode and are on the switched-off list (D96).

**What the mode promises (D97).** Compliance with the standard, not certification: only approved algorithms are used, and every layer that does cryptography runs in its own FIPS mode. **The kernel is part of that promise, not an option:** FIPS mode always boots the kernel with `fips=1`, so the deeper requirements are met by the kernel itself and not only by the product's settings. With `fips=1` the kernel tests each algorithm before first use and halts on a failed test, refuses non-approved algorithms to every caller (ESP included), and takes random numbers from its approved generator. Debian has no separately built FIPS kernel; the stock Debian 13 kernel carries this mode (lab, D90). Separation of processes and their memory is not something `fips=1` adds: it comes from the product's own design (one user per daemon, sandboxing, secrets held only by `vgwd`, §9). **To verify (V6):** whether Debian's kernel checks its own integrity at boot in this mode, and what it does with key material on release.

**Two rules.**
1. **Everything is built the FIPS-compliant way first.** Where an approved method exists, it is the only one the product uses in either mode (password storage, web TLS, PKI, config sync, backups, LDAP over TLS).
2. **One setting, "FIPS mode", off by default.** Features with no approved form (classic RADIUS, legacy VPN algorithms, …) exist for ordinary corporate installs and each carries a "not FIPS-compliant" flag. Turning FIPS mode on switches off every flagged feature.

**Not claimed**: "FIPS 140-3 validated" or "certified". Debian ships no validated modules. UI and documentation say what the mode does (approved algorithms only, crypto modules in their FIPS mode) and never more. The setting's label is **"FIPS mode"** (D68); "FIPS compliant" would read as a claim.

**Turning it on**:
- A **pre-check** lists every configured item that FIPS mode would switch off (a tunnel using a non-approved algorithm, a RADIUS server, an imported key of a non-approved type). The mode cannot be enabled until the list is empty; nothing is silently removed.
- It takes effect with a **reboot**: the kernel and each crypto module enter their FIPS mode at start, not while running.
- In a cluster, every member must be in the same mode; members refuse to synchronise otherwise.
- While on, validation rejects any flagged feature, and the UI shows flagged options as unavailable with the reason.

**What each layer does**:

| Layer | Always | Additionally in FIPS mode |
|---|---|---|
| Product processes (web TLS, PKI, password hashing, tokens, config sync, backups) | **No crypto code of their own** (D11): Go's standard library only, built on its FIPS 140-3 Cryptographic Module (Go ≥ 1.24, `GOFIPS140` build). Third-party crypto packages need a recorded reason (today: `go-pkcs12`) | Run with `fips140=only`, which refuses non-approved algorithms **[VERIFY]** |
| IKE (charon) | Crypto through the `openssl` plugin | OpenSSL's FIPS provider active (Debian 13 ships it, D90), `load_legacy = no`; strongSwan's own crypto plugins not loaded. ML-KEM: §14.6 |
| ESP (kernel XFRM) | Kernel crypto API | Kernel booted with `fips=1`, always (D97); works on the Debian 13 kernel (D90) |
| Web TLS | TLS 1.3 with AES-GCM suites, P-256 / P-384 (no ChaCha20-Poly1305, no X25519 alone) | Same |
| Password storage | PBKDF2 (§9) | Same |
| SSH | Modern defaults | Approved key exchange, ciphers, MACs and host keys only |

**Switched off in FIPS mode** (the flagged features; the list grows as features are added). The rule has no exceptions in either direction (D44): **a feature that FIPS denies is disabled only when FIPS mode is on.** With FIPS mode off, every item in the left column is available, including SHA-1, BGP neighbor passwords and classic NTP keys.

| Area | Off in FIPS mode | What remains |
|---|---|---|
| VPN algorithm catalog | Every algorithm without the "approved" flag: ChaCha20-Poly1305, Curve25519 / Curve448, MD5, DES / 3DES, Diffie-Hellman groups under 2048 bits, non-NIST curves; SHA-1 | AES-GCM / AES-CBC, SHA-2, NIST curves, MODP ≥ 2048, ML-KEM. Built-ins such as CNSA stay; the others are hidden |
| Admin authentication | RADIUS over UDP and TACACS+ (both depend on MD5) | Local accounts, LDAP / AD over TLS, RADIUS over TLS, TACACS+ over TLS (not built) |
| PKI | Import of legacy PKCS#12 files (3DES / RC2 / SHA-1); certificates signed with MD5 or SHA-1; RSA keys under 2048 bits | Everything the built-in PKI issues |
| Routing | BGP neighbor passwords (TCP MD5) and OSPF MD5 authentication (D96): with the kernel in FIPS mode a BGP session with an MD5 password does not come up (lab, D90) | BGP and OSPF inside the IPsec tunnel need none |
| Monitoring, time | SNMPv3 with MD5 / DES; NTP keys with MD5 / SHA-1 | SNMPv3 with SHA-2 / AES; NTP with stronger keys or NTS |

Also: power-on self-tests are the modules' own; random numbers only from the kernel / module DRBGs.

---

## 11. Monitoring
Dashboard (swanctl-tui Monitor in web form): VPNs, BGP neighbors, interfaces and rates, the cluster (every member's status in one view: tunnels, BGP and OSPF neighbors, health, configuration revision; §8.3), system health, certificate expiry. Logs: IKE/IPsec events with readable reasons (swanctl-tui I33), packet-filter drops, system, audit. Troubleshooting tools (D261): ping, traceroute and route lookup inside a routing instance, the ARP and neighbor discovery table, interface counters, the IKE daemon's log, and a bounded packet capture. Export: remote syslog (built, D319), SNMP v3 (read-only; D244), Prometheus metrics on the management interface **[OPEN]**. Certificate and CRL expiry is warned of on the Overview 30 days ahead (D317).

---

## 12. Code reuse from swanctl-tui
**Copy, then own (D72).** This project is likely to supersede swanctl-tui. Its code may be used and expanded on, but whatever is needed is **copied into this project**; nothing is imported from swanctl-tui and swanctl-tui itself is not changed. The packages copied first are model, render, vici, xfrm, pki, pkistore and store; from then on they belong to this project and may diverge (one charon instance per outside VRF, shared labels, the API in front of everything). What the gateway does not use is deleted (D296): store and the model file, with its validator of a whole model; model and render remain as the vocabulary of IKE and IPsec and the writer of swanctl configuration behind the gateway's own configuration. No shared module is planned. The conformance cases (`conformance/`) are this project's own copy as well and are extended as the model changes.

**The TUI (D48).** The web UI leads: every feature is designed and built there first, and the TUI follows it. swanctl-tui's TUI runs as root and writes swanctl configuration and calls VICI itself; that cannot be kept (§9, D13). Its screens and forms are reused where they fit, on top of the API, so the web UI and the TUI cannot drift apart in what they allow.

---

## 13. Milestones
1. **G0 — Lab**: two Debian 13 VMs with at least 3 ports each (management, outside, inside), plus the existing lab peers.
2. **G1 — Conversion + interface placement**: first the V8 lab check (charon in a VRF), then `vgw-init`, `VR-OUT-0001` and `VR-HOLD` VRFs created by `vgwd`, commit-confirmed, hardening baseline.
3. **G2 — vgwd + model + commit engine** (from swanctl-tui), CLI.
4. **G3 — VPN**: swanctl-tui feature set on product-managed interfaces + FRR routes.
5. **G4 — Web admin**: auth/MFA/RBAC, Monitor, VPN pages.
6. **G5 — Packet filter** for outside and management interfaces; NAT (D45; on the Tunnel Interface of a VPN Connection since D164); stateless forwarding verified (V14).
7. **G6 — BGP/BFD** per Virtual Router.
8. **G7 — Cluster**: joining handshake, cluster channel, shared configuration and admin database sync, cluster-wide status in the web UI.
9. **G8 — TUI on the API (D48); packaging, updates, backups, docs; AppArmor profiles enforced; security review; first release.**

---

## 14. Open questions
1. Decided (D52): the product is the **Roswell VPN Gateway**; package name `roswell-vpn-gateway` (D68). The `vgw` prefix of programs and commands is kept for now.
2. Decided (D48, D54, D68): the web UI is the focus of configuration; a TUI is kept with full parity, built in the last milestone after the web UI is complete.
3. Decided (D23): no HA link. The cluster channel runs over the management network; 3 ports are enough.
4. Decided (D25): no address groups; with no security policies nothing needs them (swanctl-tui D20 stands).
5. Decided (D110): the frontend is server-rendered Go templates with a small amount of the product's own JavaScript (§9).
6. Decided (D78, D83): the product packages its own strongSwan 6.1.0, plain `charon`, with IKEv1 and with OpenSSL for all cryptography including ML-KEM. Package layout (D110): strongSwan ships as its own package, `roswell-strongswan`, installed under `/opt/roswell/strongswan`, and the main package depends on it, so a strongSwan security fix can be released without a product release. Earlier text: strongSwan source: Debian + `ml` rebuild, or a newer upstream strongSwan packaged by the product. FIPS alignment (§10.1) favours the second if its `openssl` plugin gets ML-KEM from OpenSSL 3.5 (V3), since the `ml` plugin is outside any FIPS module.
7. Decided (D59): external authentication (RADIUS, LDAP, Active Directory, SAML 2.0) comes in version 2; the first release has local accounts with MFA. Decided (D299): TACACS+ is added, with accounting, and SAML 2.0 removed. Open for version 2: whether OIDC or client certificates are added.
8. Decided (D50, D53, D65, D66, D68, D292, D324): a directory per project; install script on the website at `https://undergroundlabs.dev/roswell-vpn-gateway/install.sh`; apt repository and ISO on the download host at `https://downloads.undergroundlabs.dev/roswell-vpn-gateway/debian` and `.../iso/` (`/rpm` and `/arch` later); signing key on the build VM, encrypted backup in the `roswell-signing-keys` project on the workstation.
9. Decided (D20, D44, D68): a setting labelled "FIPS mode", off by default; on switches off every feature flagged not FIPS-compliant (§10.1), and nothing is switched off otherwise.
10. Decided (D20): PBKDF2 in both modes.
11. Decided (D44): IKEv1 is kept, with a small warning in the web UI. strongSwan is built with `--enable-ikev1`.
12. Daemons from other vendors that run as root and face the network (charon above all): run charon without root using the product's own build (D10), or accept Debian's packaging? Lab result (D79): running without root works with the product's own build. Decided (D80): one unprivileged user per instance.
13. Decided (D20): classic RADIUS is available in normal mode and switched off in FIPS mode; RADIUS over TLS works in both.
14. Cluster design points (§8): all decided (D33, D37, D58, D60 to D68). Nothing open for the first release.
15. Decided (D50): BGP and OSPF (OSPFv2 and OSPFv3) are both in the first release.
16. Decided (D44, D45): NAT is in the first release, configured per Virtual Router on the same page as routing; static one-to-one (stateless) and port translation (stateful, with a warning).
17. Gateway certificate: decided (D27, D28, D36, D44, D68). ECDSA P-384 for `ClusterCA`, P-256 for the gateway and web UI certificates; 2 years, renewed automatically half way through their lives, with the same key (D294); random 10-digit decimal serial; UUID as a subject alternative name.
18. Decided (D70, D71): local accounts in one SQLite store owned by `vgw-api`; passwords stored only as PBKDF2 results; sshd reaches `vgw-api` through PAM. Open: `pam_exec` helper or a PAM module of the product's own (decided when SSH login is built).
19. Decided (D82): status and log data are passed by a separate daemon, `vgw-mon` (§9). Noted: VICI and FRR have no read-only access, so the reader could technically act on tunnels.
20. Install ISO (D302, D303, D305): built on Debian 13 with `simple-cdd`, beside the piped command; installs everything from the disc and fetches nothing; updated afterwards as any Debian install; converted at first boot by the setup wizard (§3.1). No ARM (D310): amd64 alone.
