# Roswell VPN Gateway — install script requirements (draft)

This file tells what the piped install command does on a minimal Debian 13, step by step. It is the current definition of the installer. SPEC §3 gives a summary of it. The markers in this file have these meanings:

- **[OPEN]**: a default is selected, and it must be confirmed.
- **[VERIFY]**: examine this item in the lab.

**Install goal (D8)**: When the installer stops, the gateway is in this condition:
- The **management interface** is where it was before: in the **default routing instance** (main table). Its addresses and its default route are not changed.
- The first outside VRF, **`VR-OUT-0001`**, exists and is empty. It is ready for the first outside interface (VPN termination).
- **Each other interface** is in a VRF with the name **`VR-HOLD`**, where it has no effect, until an admin configures it.
- The first VPN Virtual Router, **`VR-01`**, exists and is empty. It is ready for Inside interfaces and Tunnel Interfaces.

Thus, if a function of the gateway has no other setting, it uses only the default route of the management interface. Examples are DNS, AAA, NTP, syslog and updates.

## 0. How it is run

1. The admin installs a minimal Debian 13 on a machine with **at least three** network interfaces. During the Debian installation, the admin configures **only one of these interfaces**: the interface with an IP address and a connection to the internet. It becomes the management interface (`Mgmt`). The other interfaces stay unconfigured. This is the default of the Debian installer. The operating system then keeps them switched off (D56, D74). It is not necessary to disconnect an interface in a hypervisor.
2. The admin runs this command as root: `wget -qO- https://undergroundlabs.dev/roswell-vpn-gateway/install.sh | sh`

**Or from the install ISO (D302, D303, D305, D311):**

- The disc installs Debian 13 and the product. It gets nothing from the internet. After the installation, `apt` updates the gateway, as on each Debian installation.
- The boot menu of the disc starts an installed gateway by default. The admin must select Install intentionally. After this, the installer asks no questions. It uses the full first disk (not the install medium), as LVM.
- At the first boot, the setup wizard, `vgw-setup`, starts on each console. It asks for these items:
  - the management port and its address
  - the host name
  - the date, the time and the time servers: ntp.org by default, other time servers, or none (D372)
  - the password of the administrator, and an SSH key if there is one (D362).
- The wizard makes the account `admin` (with sudo; root cannot log in). Then it does §2 and the steps after it through `vgw-init` (SPEC §3, §3.1).
- With the piped command, `install.sh` starts the same wizard in its terminal.

Rules for the script itself:
- The full body of the script is in a function. The last line calls the function. Thus, if the download is not complete, the script does nothing.
- Prompts read from `/dev/tty`, because stdin is the pipe.
- Each check in §2 runs before §3 changes the system. If a check fails, the script prints what it found and what is necessary. Then it stops with a non-zero exit code. It changes nothing, except the repository that §1 added.
- You can run the script again safely. It finds the steps that are already done.

## 1. Download and install the repository

1. Examine these conditions: the script runs as root, the system is Debian 13, and the architecture is supported (amd64 only, D310).
2. Download the files of the product: the signing key of the repository and the apt source definition (HTTPS only).
3. Install the key and the repository. Run `apt update`.
4. Install the package or packages of the product.

Hosts (D292, D324, these replace D50 and D53):

- The hosts use only HTTPS. Each project has a directory of its own, with the name of its package.
- The install script is on the website: `https://undergroundlabs.dev/roswell-vpn-gateway/install.sh`.
- The apt repository, its signing key and the ISO are on the download host: `https://downloads.undergroundlabs.dev/roswell-vpn-gateway/debian` and `.../iso/`. Later, `/rpm` and `/arch` will be next to them.
- The download host is object storage (Cloudflare R2). It accepts files of all sizes. The host of the website accepts no file larger than 25 MiB.
- Other projects get directories of their own next to this directory.
- Only the packages of the product are there (the product and its strongSwan build). All other packages come from the Debian repositories.
- The signing key of the repository is made and kept on the **build VM**, where the packages are built and signed (D65). A backup copy is kept on another machine.
- Package: `roswell-vpn-gateway`. Repository path: `/debian` below the directory of the project (D68, D292).
- Signing key (D122, D123): `undergroundlabs <undergroundlabsdev@protonmail.com>`, Ed25519, fingerprint `7779 2FD6 DF19 84E7 056F F1DB 693C 5B8C 3C44 E879`, signing subkey `7A09 5C1B 5D11 F722 1511 5D5E 4750 2143 903E 52D4`, valid until 2029-11-13.
- Public key file: `roswell-archive-keyring.gpg`.

## 2. Examine the Linux installation

| # | Check | Rule | On failure |
|---|---|---|---|
| 2.1 | Ethernet interfaces | **At least 3** physical Ethernet interfaces. These are not counted: `lo`, wireless, bridges, bonds, VLANs, tunnels and other virtual devices | Stop. List the interfaces that were found |
| 2.2 | Link state scan | Read the state of each physical Ethernet interface **as the operating system left it** (what `ip link` shows: UP or DOWN). The installer does not switch an interface on to examine it. **A maximum of one interface can be UP** (D56, D74) | If more than one interface is UP: stop with the error "A maximum of one interface with link up is allowed". List each interface with its state. Tell the admin to take the other interfaces down or to remove their configuration, and then to run the installer again. If no interface is UP: stop |
| 2.3 | Management interface | **The one interface that is UP** (D56). Record its **name**, its MAC address and its addresses (IPv4 and IPv6, with prefix lengths). Record if the addresses are static or from DHCP | — |
| 2.4 | Default route | If there is a **default route**, record it (gateway, IPv4 and IPv6 if they are present) (D302). It goes out through the management interface, because that is the only interface with link | If there is no default route: show a warning, but do not stop. The gateway is then reachable only from the management subnet, and the DNS, time, authentication and syslog servers must have addresses in that subnet. If the default route goes through another interface: stop |
| 2.5 | Outside interface | **The installer does not select it** (D57). No other interface has link, thus there is nothing to select from. The installer asks no question | — |
| 2.6 | Clock | If no time server is reachable (an offline installation), show the date and time. Ask the admin to confirm or correct them, because §4 uses the clock for the dates of the certificates (D302) | — |

The installer also records these items:

- the tool that configures the management interface now (ifupdown, systemd-networkd, NetworkManager). This tool continues to configure it.
- the DNS servers that are in use.

## 3. Put the interfaces in their places

### 3.1 Management interface — default routing instance
The installer does not move the management interface, does not change its name and does not change its addresses. Its addresses, default route and DNS stay as they are. Thus, the session in which the installer runs continues without interruption.

### 3.2 First outside VRF — `VR-OUT-0001`
1. Create the VRF **`VR-OUT-0001`** (Linux device name; shown as "Outside 1"). It has its own routing table (1001) and an unreachable default route. Thus, no traffic goes through to the main table.
2. Put no interface in it. After the installation, the admin connects the outside interface. Then the admin gives the label `OUT-0001` to it in the web interface. There, the link state shows which interface came up. The interface then moves from `VR-HOLD` to `VR-OUT-0001`.
3. IKE and ESP terminate in this VRF (SPEC §5) **[VERIFY]** (DECISIONS V8).

Each outside interface that an admin adds later gets the next VRF: `VR-OUT-0002`, then `VR-OUT-0003`, and so on.

### 3.3 All other interfaces — VRF `VR-HOLD`
1. Create the VRF **`VR-HOLD`** (table 1999). It has an unreachable default route. It never has other routes.
2. Put in it each Ethernet interface that is not the management interface.
3. On each of these interfaces, set: no IPv4 address, no DHCP, **IPv6 off** (no router advertisements accepted, no SLAAC, no link-local address).
   - The VRF alone does not stop SLAAC. It only keeps an automatically configured address and its route out of the main table. Thus, the rule is to use the two together. The setting prevents the address. The VRF holds all that the setting does not stop.
   - **Order (D85): first set IPv6 off, then put the interface into the VRF, then set the link up.** If an interface is switched on outside a VRF with IPv6 on, it adds a second default route to the management table. When an interface goes back to `VR-HOLD`, it keeps its addresses until something removes them. Thus, `vgwd` removes them.
4. The packet filter drops all traffic that `VR-HOLD` interfaces receive or forward.
5. The links stay administratively up. Thus, the web interface can show the link state (D68).

An interface leaves `VR-HOLD` when an admin configures it in the web interface. It goes back to `VR-HOLD` when its configuration is removed. Interfaces that are added to the machine later start in `VR-HOLD`.

### 3.4 Persistence and isolation
- The installer writes no network configuration files for these interfaces. At each start, `vgwd` makes `VR-OUT-0001`, `VR-HOLD` and their members in the kernel (SPEC §2, D14). It does this before strongSwan and FRR start **[VERIFY]**. The management interface stays under the network configuration of Debian.
- `net.ipv4.tcp_l3mdev_accept=0`, `udp_l3mdev_accept=0` and `raw_l3mdev_accept=0` (D85): management services that listen in the default instance are not reachable from interfaces in a VRF **[VERIFY]** (DECISIONS V2).
- **Process memory (D98):**
  - `fs.suid_dumpable = 0`, no core dump handler, `kernel.yama.ptrace_scope = 2`.
  - Swap that exists is converted to dm-crypt (AES-XTS, a random key at each boot). If it cannot be converted, it is switched off, and a message is shown (SPEC §10).

### 3.5 Interface labels (D38)
1. The names of the interfaces **do not change**. The installer adds nothing to the boot loader and writes no rules for interface names.
2. The installer makes one label and gives it to one interface: **`Mgmt`** → the management interface (2.3) (label standard: SPEC §4, D39, D40). An admin gives `OUT-0001` later in the web interface (3.2). The interfaces in `VR-HOLD` get no label.
3. All later configuration uses labels. The relation of each label to its device (the device name, with the MAC address recorded) is stored locally. It is not part of the synchronized configuration (SPEC §4).

### 3.6 First VPN Virtual Router — `VR-01` (D46)
1. Create the VRF **`VR-01`**. It has its own routing table (10001; `VR-<n>` uses 10000 + n) and an unreachable default route.
2. Put no interfaces in it. Admins add Inside interfaces and Tunnel Interfaces in the web interface. They add them to `VR-01` or to more `VR-` Virtual Routers that they make there (SPEC §4).
3. As with the other VRFs, `vgwd` makes it again at each start (3.4).

## 4. Certificate Authority, gateway certificate and gateway UUID (D27, D35)

`vgwd` (root) makes these items one time, with the built-in PKI of the product. If the installer runs again, `vgwd` finds them and makes nothing.

### 4.1 Certificate Authority `ClusterCA`
1. Create a Certificate Authority with the name **`ClusterCA`** and a lifetime of **20 years**.
2. `vgwd` stores its private key. Only root can read the key. The key never leaves the gateway, except in the cluster channel (SPEC §8.3).
3. Each gateway makes one `ClusterCA` when it is installed. This is also true for a gateway that will never be in a cluster. Thus, two standalone gateways each have their own `ClusterCA`. Their fingerprints are different.
4. Key type: ECDSA P-384 with SHA-384 (D68).

### 4.2 Gateway certificate `default-<serial>`
1. `ClusterCA` issues one certificate to the gateway. The gateway UUID (§4.4) is made first.
   - The certificate **contains the gateway UUID** (D36) as a subject alternative name, in the form `urn:uuid:<uuid>` (D68). Thus, a certificate is tied to one gateway identity. When the configuration is associated with the gateway again, the gateway makes the certificate again (SPEC §8.8).
2. Its name is **`default-`** followed by the serial number of the certificate, for example `default-0426783410`. The serial number is a random decimal number of 10 digits. It is unique in the CA (D68).
3. Key type ECDSA P-256. The lifetime is 2 years. The gateway renews the certificate automatically at half of its life, with the same key (D68, D294). A renewed certificate has a new serial number but keeps its subject. Thus, the certificate of the gateway keeps its name.

### 4.3 What the gateway certificate is used for
- **Not for the API between the processes** (D295). The connections between `vgw-web`, `vgw-api` and `vgwd` (SPEC §9) are Unix sockets without TLS. Their permissions and the peer credentials of the kernel control access to them. Only `vgwd` and `vgw-cluster` hold the key.
- **Cluster synchronization traffic** (note): the same certificate is the identity of the gateway on the cluster channel (SPEC §8.3). When the gateway joins a cluster that exists (§6), the `ClusterCA` of the cluster replaces the gateway's own `ClusterCA`. The `ClusterCA` of the cluster then issues a new `default-<serial>` certificate to the gateway.

It is not used for IKE. It is not used for the web interface, which has its own certificate (§4.5).

### 4.4 Gateway UUID (D35)
1. The gateway makes a random **UUID** that identifies it. It does this one time, when it is installed. If the installer runs again, the gateway keeps the UUID.
2. `vgwd` stores it locally. A configuration synchronization never replaces it.
3. Each interface, route, routing object and tunnel object that an admin configures later stores this UUID as its owner. The web interface shows it as the name of the gateway. If the gateway loads a configuration in which no object has this UUID, the gateway reports a configuration mismatch. Then the web interface offers to associate the configuration with the gateway again (SPEC §8.8).

### 4.5 Certificate of the web interface (D44)
1. The installer makes a **self-signed certificate** for the web interface, with its own private key. It is separate from `ClusterCA` and from the gateway certificate. Browsers never see the gateway certificate.
2. Names in the certificate: the host name of the gateway and its management addresses, IPv4 and IPv6. Key type ECDSA P-256. The lifetime is 2 years. The gateway renews it automatically (D68).
3. Browsers show a warning about it until the admin replaces it in the web interface with a certificate from the admin's own authority. The installation prints its SHA-256 fingerprint at the end. Thus, the admin can examine the fingerprint at the first login.
4. If the management addresses or the host name change, the gateway makes a new certificate. It does not do this if the admin installed a certificate of their own.

## 5. After the certificates

_To be added (SPEC §3: management services, hardening, first admin account, confirm)._

## 6. Join a cluster (after the installation, in the web interface)

The installer does nothing for clusters (D29). Each gateway is installed as a standalone gateway. Its configuration synchronization service is **off**, and its port is closed. Admins form a cluster after the installation, on the Cluster page of the web interface (SPEC §8.4, D30):

1. On one gateway, set the Cluster mode **Establish** and set a one-time password.
2. On the other gateway, set **New Member**. Type the same password and the IP address of the established gateway.

The two management interfaces must be in the same subnet. The configuration synchronization service uses TCP 12001. During the join, the new member replaces its `ClusterCA` from the installation (§4.1) and its gateway certificate (§4.2). It gets the `ClusterCA` of the established gateway and a certificate that this CA issued.

The earlier `--join` option and the join token are removed.

## Open points
1. Decided (D68): the script stops after §1. The packaged program `vgw-init` does §2 and the steps after it. Thus, the checks are code that can be tested, not shell.
2. Decided (D56): the management interface is the one interface with link up.
3. Decided (D56): if more than one interface has link up, the installation stops with an error.
4. Decided (D68): if there is no default route, the installation stops. Changed (D302): if there is no default route, the installer shows a warning. Thus, an offline installation can complete. If the default route goes through another interface, the installation still stops.
5. Decided (D57, confirmed D65): the installer does not select an outside interface. `VR-OUT-0001` is made empty, and an admin gives the label `OUT-0001` in the web interface.
6. Decided (D42, D43, D68): VRFs `VR-OUT-0001` (table 1001) and `VR-HOLD` (table 1999). `VR-<n>` uses 10000 + n.
7. Decided (D68): `VR-HOLD` interfaces keep their link up.
8. Decided (D41): Inside interfaces and Tunnel Interfaces are in Virtual Routers with the name `VR-<number>`. Admins make these Virtual Routers in the web interface. These interfaces are never in `VR-OUT-0001`. The installer makes no Virtual Router of this type.
9. Decided (D295, replaces D28): the processes on one gateway do not use the `default-<serial>` certificate between them. `vgw-api` and `vgw-web` never hold its key. To use a renewed certificate, the gateway restarts `vgw-cluster` (D294). Admin sessions are in `vgw-api`, and they stay open.
10. Decided (D44): the web interface gets its own self-signed certificate at the installation (§4.5). Browsers do not see `default-<serial>`.
11. Decided (D68): key types, lifetimes, renewal and the form of the serial number are as written in §4.
12. 3.5: decided (D39, D57): the installer makes and gives only the label `Mgmt`.
