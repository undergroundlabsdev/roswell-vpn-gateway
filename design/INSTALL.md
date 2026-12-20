# Roswell VPN Gateway — install script requirements (draft)

What the piped install command does on a minimal Debian 13, step by step. This file is the working definition of the installer; SPEC §3 summarises it. **[OPEN]** = default chosen, needs confirmation; **[VERIFY]** = check in the lab.

**Install goal (D8)**: when the installer finishes,
- the **management interface** is where it was: in the **default routing instance** (main table), with its addresses and default route untouched;
- the first outside VRF, **`VR-OUT-0001`**, exists and is empty, ready for the first outside interface (VPN termination);
- **every other interface** is in a **`VR-HOLD`** VRF, out of the way, until an admin configures it.
- the first VPN Virtual Router, **`VR-01`**, exists and is empty, ready for Inside and Tunnel interfaces.

Everything on the box that is not told otherwise (DNS, AAA, NTP, syslog, updates) therefore uses the management interface's default route and no other.

## 0. How it is run

1. The user installs a minimal Debian 13 on a machine with **at least three** network interfaces, and configures **only one of them** during the Debian install: the one with an IP address and a connection to the internet. It becomes the management interface (`Mgmt`). The other interfaces are left unconfigured, which is what the Debian installer does by default; the operating system then leaves them switched off (D56, D74). Nothing needs to be disconnected in a hypervisor.
2. The user runs, as root: `wget -qO- https://undergroundlabs.dev/roswell-vpn-gateway/install.sh | sh`

**Or from the install ISO (D302, D303, D305, D311):** the disc installs Debian 13 and the product and fetches nothing from the internet; afterwards the gateway is updated with `apt` as any Debian install. Its boot menu boots an installed gateway by default; Install is chosen on purpose, and then the installer asks nothing: it takes the first disk (not the install medium) whole, as LVM. At first boot the setup wizard, `vgw-setup`, takes every console: it asks for the management port and its address, the host name, the date and time and the administrator's password and, if there is one, SSH key (D362), makes `admin` (with sudo; root cannot log in), and then carries out §2 onward through `vgw-init` (SPEC §3, §3.1). With the piped command, `install.sh` starts the same wizard in its terminal.

Rules for the script itself:
- The whole body is inside a function called on the last line, so a truncated download runs nothing.
- Prompts read from `/dev/tty` (stdin is the pipe).
- Every check in §2 runs before anything in §3 changes the system. A failed check prints what was found, what is required, and exits non-zero with nothing changed except the repository added in §1.
- Re-running is safe: it detects what is already done.

## 1. Download and install the repository

1. Check: running as root, Debian 13, supported architecture (amd64 only, D310).
2. Download the product's files: the repository signing key and the apt source definition (HTTPS only).
3. Install the key and the repository, `apt update`.
4. Install the product package(s).

Hosts (D292, D324, replacing D50 and D53): HTTPS only, a directory of its own for each project, named after its package. The install script is on the website, `https://undergroundlabs.dev/roswell-vpn-gateway/install.sh`; the apt repository and its signing key, and the ISO, are on the download host, `https://downloads.undergroundlabs.dev/roswell-vpn-gateway/debian` and `.../iso/` (`/rpm` and `/arch` later beside it), object storage (Cloudflare R2) that takes files of any size, where the website's host takes none over 25 MiB. Other projects get directories of their own beside it. Only the product's own packages are there (the product and its strongSwan build); everything else comes from Debian's repositories. The repository signing key is created and held on the **build VM**, where the packages are built and signed (D65); a backup copy is kept on another machine. Package: `roswell-vpn-gateway`; repository path `/debian` below the project's directory (D68, D292). Signing key (D122, D123): `undergroundlabs <undergroundlabsdev@protonmail.com>`, Ed25519, fingerprint `7779 2FD6 DF19 84E7 056F F1DB 693C 5B8C 3C44 E879`, signing subkey `7A09 5C1B 5D11 F722 1511 5D5E 4750 2143 903E 52D4`, valid until 2029-11-13. Public key file: `roswell-archive-keyring.gpg`.

## 2. Examine the Linux install

| # | Check | Rule | On failure |
|---|---|---|---|
| 2.1 | Ethernet interfaces | **At least 3** physical Ethernet interfaces. Not counted: `lo`, wireless, bridges, bonds, VLANs, tunnels, other virtual devices | Stop: list the interfaces found |
| 2.2 | Link state scan | Read the state of each physical Ethernet interface **as the operating system left it** (what `ip link` shows: UP or DOWN). The installer does not switch any interface on to look. **A maximum of one may be UP** (D56, D74) | More than one: stop with the error "A maximum of one interface with link up is allowed", list each interface with its state, and say to take the others down or remove their configuration and run the installer again. None: stop |
| 2.3 | Management interface | **The one interface that is UP** (D56). Record its **name**, MAC, addresses (IPv4 and IPv6, with prefix lengths) and whether they are static or DHCP | — |
| 2.4 | Default route | Record the **default route** (gateway, IPv4 and IPv6 if present), if there is one (D302). It leaves through the management interface, the only one with link | None: a warning, not a stop: the gateway is then reachable only from the management subnet, and DNS, time, authentication and syslog servers need addresses there. A default route through another interface: stop |
| 2.5 | Outside interface | **Not chosen at install** (D57): no other interface has link, so there is nothing to choose from. The installer asks no question | — |
| 2.6 | Clock | When no time server is reachable (an offline install), show the date and time and ask the admin to confirm or correct them, since §4 dates the certificates from the clock (D302) | — |

Also recorded: which tool configures the management interface today (ifupdown, systemd-networkd, NetworkManager; it keeps doing so), and the DNS servers in use.

## 3. Place the interfaces

### 3.1 Management interface — default routing instance
Not moved, not renamed and not re-addressed. Its addresses, default route and DNS stay as they are, so the session the installer runs in is not interrupted.

### 3.2 First outside VRF — `VR-OUT-0001`
1. Create VRF **`VR-OUT-0001`** (Linux device name; shown as "Outside 1") with its own routing table (1001) and an unreachable default route, so nothing falls through to the main table.
2. No interface is placed in it. After install the admin connects the outside interface and assigns the label `OUT-0001` to it in the web UI, where the link state shows which interface has just come up; it then moves from `VR-HOLD` to `VR-OUT-0001`.
3. This is the VRF where IKE and ESP terminate (SPEC §5) **[VERIFY]** (DECISIONS V8).

Further outside interfaces added later get `VR-OUT-0002`, and so on.

### 3.3 All other interfaces — VRF `VR-HOLD`
1. Create VRF **`VR-HOLD`** (table 1999) with an unreachable default route and no other routes, ever.
2. Place every Ethernet interface other than the management interface in it.
3. On each of them: no IPv4 address, no DHCP, **IPv6 off** (no router advertisements accepted, no SLAAC, no link-local address). The VRF alone does not stop SLAAC; it only keeps an autoconfigured address and its route out of the main table. Both together are the rule: the setting prevents the address, the VRF contains anything that slips through.
   - **Order (D85): IPv6 off first, then into the VRF, then link up.** An interface switched on outside a VRF with IPv6 on puts a second default route into the management table. An interface that returns to `VR-HOLD` keeps its addresses unless they are removed, so `vgwd` removes them.
4. The packet filter drops everything received on or forwarded through `VR-HOLD` interfaces.
5. Links stay administratively up, so the UI can show link state (D68).

An interface leaves `VR-HOLD` when an admin configures it in the web UI, and returns to it when its configuration is removed. Interfaces added to the machine later start in `VR-HOLD`.

### 3.4 Persistence and isolation
- No network configuration files are written for these interfaces. `vgwd` creates `VR-OUT-0001`, `VR-HOLD` and their memberships in the kernel at every start (SPEC §2, D14), before strongSwan and FRR start **[VERIFY]**. The management interface stays under Debian's own network configuration.
- `net.ipv4.tcp_l3mdev_accept=0`, `udp_l3mdev_accept=0` and `raw_l3mdev_accept=0` (D85): management services listening in the default instance are not reachable from interfaces in any VRF **[VERIFY]** (DECISIONS V2).
- **Process memory (D98):** `fs.suid_dumpable = 0`, no core dump handler, `kernel.yama.ptrace_scope = 2`; existing swap is converted to dm-crypt (AES-XTS, random key per boot), or switched off with a message if it cannot be converted (SPEC §10).

### 3.5 Interface labels (D38)
1. Interface names are **not changed**. Nothing is added to the boot loader and no naming rules are written.
2. The installer creates and assigns one label: **`Mgmt`** → the management interface (2.3) (label standard: SPEC §4, D39, D40). `OUT-0001` is assigned later in the web UI (3.2). The interfaces in `VR-HOLD` get no label.
3. All later configuration refers to labels. The assignment of label to device (device name, with the MAC address recorded) is stored locally and is not part of the synchronised configuration (SPEC §4).

### 3.6 First VPN Virtual Router — `VR-01` (D46)
1. Create VRF **`VR-01`** with its own routing table (10001; `VR-<n>` uses 10000 + n) and an unreachable default route.
2. No interfaces are placed in it. Inside interfaces and Tunnel Interfaces are added in the web UI, to `VR-01` or to further `VR-` Virtual Routers created there (SPEC §4).
3. Like the others, it is recreated by `vgwd` at every start (3.4).

## 4. Certificate Authority, gateway certificate and gateway UUID (D27, D35)

Done by `vgwd` (root) with the product's built-in PKI, once. A re-run finds them and creates nothing.

### 4.1 Certificate Authority `ClusterCA`
1. Create a Certificate Authority with the name **`ClusterCA`** and a lifetime of **20 years**.
2. Its private key is stored by `vgwd`, readable by root only, and never leaves the gateway except inside the cluster channel (SPEC §8.3).
3. Every gateway creates one at install, including a gateway that will never be in a cluster. Two standalone gateways therefore each have their own `ClusterCA`; they are told apart by fingerprint.
4. Key type: ECDSA P-384 with SHA-384 (D68).

### 4.2 Gateway certificate `default-<serial>`
1. `ClusterCA` issues one certificate to the gateway. The gateway UUID (§4.4) is created first.
   - The certificate **carries the gateway UUID** (D36), as a subject alternative name of the form `urn:uuid:<uuid>` (D68). A certificate is therefore tied to one gateway identity, and is regenerated whenever the configuration is re-associated with the gateway (SPEC §8.8).
2. Its name is **`default-`** followed by the certificate's serial number, for example `default-0426783410`. The serial number is a random 10-digit decimal number, unique within the CA (D68).
3. Key type ECDSA P-256; lifetime 2 years, renewed automatically half way through its life with the same key (D68, D294). A renewed certificate has a new serial number but keeps its subject, so the gateway's certificate keeps its name.

### 4.3 What the gateway certificate is used for
- **Not the inter-process API** (D295): the connections between `vgw-web`, `vgw-api` and `vgwd` (SPEC §9) are Unix sockets checked by their permissions and the kernel's peer credentials, without TLS. Only `vgwd` and `vgw-cluster` hold the key.
- **Cluster sync traffic** (note): the same certificate is the gateway's identity on the cluster channel (SPEC §8.3). When the gateway joins an existing cluster (§6), its own `ClusterCA` is replaced by the cluster's, which issues it a new `default-<serial>` certificate.

It is not used for IKE, and not for the web UI, which has its own certificate (§4.5).

### 4.4 Gateway UUID (D35)
1. The gateway creates a random **UUID** that represents itself, once, at install. A re-run keeps it.
2. It is stored locally by `vgwd` and is never replaced by a configuration sync.
3. Every interface, route, routing and tunnel object configured later stores this UUID as its owner (shown in the web UI as the node name). If a configuration is loaded in which no object carries this UUID, the gateway reports a configuration mismatch and the web UI offers to re-associate (SPEC §8.8).

### 4.5 Web UI certificate (D44)
1. The installer creates a **self-signed certificate** for the admin web UI, with its own private key. It is separate from `ClusterCA` and from the gateway certificate, which browsers never see.
2. Names in it: the gateway's hostname and its management addresses, IPv4 and IPv6. Key type ECDSA P-256, lifetime 2 years, renewed automatically (D68).
3. Browsers warn about it until the admin replaces it in the web UI with a certificate from their own authority. Its SHA-256 fingerprint is printed at the end of the install, so the admin can check it at first login.
4. If the management addresses or hostname change, a new one is created, unless the admin has installed their own.

## 5. After the certificates

_To be added (SPEC §3: management services, hardening, first admin account, confirm)._

## 6. Joining a cluster (after install, in the web UI)

The installer does nothing for clustering (D29). Every gateway is installed standalone, with the config sync service **off** and its port closed. A cluster is formed afterwards from the Cluster page of the web UI: Cluster mode **Establish** and a one-time password on one gateway; **New Member**, the same password and the established gateway's IP address on the other (SPEC §8.4, D30). The two management interfaces must be in the same subnet; the config sync service uses TCP 12001. During the join the new member's install-time `ClusterCA` (§4.1) and gateway certificate (§4.2) are replaced by the established gateway's `ClusterCA` and a certificate issued by it.

The earlier `--join` option and join token are removed.

## Open points
1. Decided (D68): the script stops after §1 and hands over to the packaged program `vgw-init` for §2 onward, so the checks are testable code rather than shell.
2. Decided (D56): the management interface is the one interface with link up.
3. Decided (D56): more than one interface with link up stops the install with an error.
4. Decided (D68): no default route stops the install. Changed (D302): no default route is a warning, so an offline install can finish; a default route through another interface still stops it.
5. Decided (D57, confirmed D65): the installer does not choose an outside interface; `VR-OUT-0001` is created empty and `OUT-0001` is assigned in the web UI.
6. Decided (D42, D43, D68): VRFs `VR-OUT-0001` (table 1001) and `VR-HOLD` (table 1999); `VR-<n>` uses 10000 + n.
7. Decided (D68): `VR-HOLD` interfaces stay link up.
8. Decided (D41): Inside interfaces and Tunnel Interfaces live in Virtual Routers named `VR-<number>`, created in the web UI, never in `VR-OUT-0001`. The installer creates none.
9. Decided (D295, replacing D28): the processes on one gateway do not use the `default-<serial>` certificate among themselves; `vgw-api` and `vgw-web` never hold its key. A renewed certificate is rolled in by restarting `vgw-cluster` (D294); admin sessions live in `vgw-api` and are kept.
10. Decided (D44): the web UI gets its own self-signed certificate at install (§4.5); `default-<serial>` is not shown to browsers.
11. Decided (D68): key types, lifetimes, renewal and serial number form as written in §4.
12. 3.5: decided (D39, D57), the installer creates and assigns `Mgmt` only.
