# Roswell VPN Gateway — code

This directory contains the Go code of the Roswell VPN Gateway. The design is in [`../design/`](../design/). The command-line reference is in [`docs/CLI.md`](docs/CLI.md).

## State (2026-12-23): version 1.12.2

You can convert a minimal Debian 13 machine into a gateway. You can
configure a site-to-site VPN, commit it and see it operate. You can do this
from the command line or in the web interface. The web interface has these
items:

- A login with a second factor.
- A status page.
- Forms for interface labels, interfaces, Virtual Routers with static routes
  and loopbacks, Tunnel Interfaces, VPN Connections, crypto profiles,
  certificates and admin accounts.
- A Commit button.
- An Objects tree in the menu. It holds addresses (named hosts, networks and
  host names for VPN Connections), tags, the crypto profiles (IKE Crypto,
  IPSec Crypto) and the certificates (Certificates, Certificate Authorities,
  Trusted CAs).
- A Configuration page. It shows the full configuration as text, and you can
  change the configuration there.

**Functions that operate:**

- The conversion of the machine, with a confirmation timer and an undo function.
- Interface labels.
- Outside and Inside interfaces with more than one address.
- Virtual Routers with static routes.
- VLAN interfaces (`IN-01.2011`) and loopbacks.
- Tunnel Interfaces.
- VPN Connections:
  - The authentication uses a pre-shared key or certificates. A certificate
    can use ECDSA, or ML-DSA-65 or -87 for post-quantum authentication (D345,
    D346).
  - Only IKEv2 is available. A commit refuses IKEv1 (D328).
  - Post-quantum key exchange (ML-KEM-512, 768 or 1024, optional or required)
    is available in the IKE profile. In the IPSec profile, it is available at
    each rekey (D333).
  - IPv4 and IPv6 can go through the tunnel.
- One charon for each Outside interface. Each charon runs without root, on
  the project's own strongSwan 6.2.0 (D329, D330).
- A candidate configuration and a running configuration, with revisions.
- A packet filter that protects the gateway itself. It accepts IKE and ESP
  only from configured peers. It accepts web and SSH only on management, from
  the admin networks. The gateway shows each rule of the filter with its
  counters.
- If a commit changes the admin networks, you must confirm the commit over a
  new connection. If you do not confirm it in 5 minutes, the gateway undoes
  the commit.
- NAT on the Tunnel Interface of a VPN Connection. NAT can show a network as
  another network of the same size, without state. NAT can also hide a
  network behind one address, with state.
- BGP with BFD for each Virtual Router.
- OSPF (OSPFv2 and OSPFv3) for each interface, with stub and NSSA areas and
  area ranges.
- The Overview, `vgw show bgp` and `vgw show ospf` show the state of each
  neighbor.
- Prefix lists and route maps, under Routing Profiles in the menu. Their
  rules can use a prefix list, a community or an AS path. They control which
  routes BGP accepts and sends, and which routes BGP and OSPF announce.
- The VPN Connection is one form with tabs (General, Authentication, Crypto,
  Proxy IDs, NAT).
- Each Virtual Router is a page with tabs (General, Static Routes, BGP, OSPF,
  NAT, Routing Table).
- The routing table, with a lookup by address (`vgw show routes`).
- The routes that the gateway exchanges with each BGP neighbor, and what the
  route map did with them (`vgw show bgp VR-01 <neighbor>`).
- The state of each BFD session (`vgw show bfd`).
- The routing functions use the project's own FRR 10.7.1 (D347).
- Encrypted swap. systemd opens it from `/etc/crypttab` at each boot (D327).
- The gateway signs the revocation lists of its own CAs again before they
  expire (D342).
- The gateway restores all of this at boot.

**Upgrades (D340, D350):** When you upgrade the product, it restarts its own
programs. The IKE daemons and FRR continue to run.

When you upgrade strongSwan or OpenSSL, the package starts its dpkg trigger.
At the end of the same dpkg run, the trigger restarts each IKE daemon that
runs a replaced file (`vgw restart ike --replaced`). Then, 15 to 25 seconds
after dpkg stops, the watchdog restarts FRR and all programs that the trigger
did not restart. The watchdog does this one time. It uses the inode and the
SHA-256 of the file that each process runs to find what to restart. To
restart the IKE daemons manually, use `vgw restart ike`.

**Cluster:** You can join two gateways into a cluster on the Cluster page or
from the command line (`vgw cluster establish`,
`vgw cluster join <address> <fingerprint>`). Then the two members
communicate over their own channel with mutual TLS. The two members hold one
configuration. This configuration has a section for each gateway, for the
items that only that gateway has (addresses, routes, the local end of each
VPN). The members also share one PKI and one set of admin accounts. When you
commit, or change a certificate or an account on one member, that member
sends the change to the other member. In one web session, you can see and
change the values and the status of each member.

If one member fails, the cluster addresses (VRRP with keepalived, D248) move
to the other member. A VPN Connection on a cluster address fails over with
that address.

You set the management settings of the gateway (addresses, routes, host
name, name servers) under System, Management. The gateway can make VLAN
interfaces, but they are not tested with real tagged traffic yet.

Version 0.14.0 changed the web interface. It added these items:

- A menu on the left.
- A commit bar on each page when there are changes that are not committed.
- An Overview with a list of first steps.
- A Changes page that shows what a commit will change.

The web interface is not tested on a phone or with a screen reader.

The gateway can also identify admins through an LDAP directory or Active
Directory, a RADIUS server, or a TACACS+ server (D279 to D281, D299). The
gateway can also tell the TACACS+ server about each login, logout and commit.
Configure this in the web interface, under System, Authentication. An account
of the gateway itself always has priority.

## Programs

| Program | What it does |
|---|---|
| `vgw-setup` | The setup wizard (D305, D306). It runs on the first console at boot until the machine is converted, or in the terminal of the install script. It asks for the initial settings and converts the machine with the steps of `vgw-init`. |
| `vgw-init` | Examines the machine and converts it (`check`, `apply`, `confirm`). It asks for a yes and for the password of the first account (D362). |
| `vgwd` | Runs as root at boot. It puts the interfaces in their places, applies the running configuration and supervises the IKE daemons. |
| `vgw-watchdog` | The watchdog (D315, D341), a service of its own. It runs the SNMP, LLDP and syslog daemons when they are configured. It supervises vgwd, the IKE daemons, the routing daemon and the cluster address daemon. It starts or restarts them if they stop, if they hang (45 seconds without an answer, D335), or if they run files that an upgrade replaced (D340). It does this a maximum of three times in one hour for each program (`vgw show watchdog`). |
| `vgw-auth` | The helper of the PAM module `pam_roswell.so` (D321). Through it, sudo asks the gateway if the password of a superuser is correct. sshd accepts only public keys. Through the helper, sshd asks if the account and the key can log in (D322: superusers only, D362). |
| `vgw` | The command-line tool. It asks `vgwd` to do all operations. |
| `vgw-api` | The API server. It runs as its own user and manages accounts, logins and sessions. |
| `vgw-web` | The web server. It runs as its own user, at `https://<management address>/`. |
| `vgw-cluster` | The cluster channel. It runs as its own unprivileged user, only on a gateway that is in a cluster or that forms a cluster. |

In bash, the Tab key completes all of these programs, also after `sudo`
(D337). The package recommends `bash-completion`, and the ISO installs it.
Each program itself tells what can come next, with the hidden argument
`__complete`. `vgw` and `vgw-init` get this from their usage text
(`vgw --help`). The services get it from their options.

For root (`sudo -i`, the console), `vgw` also completes the names that the
gateway has: VPN Connections, Virtual Routers, interface labels and devices,
BGP neighbors, revisions, certificates and CAs, admin accounts. `vgw` asks
`vgwd` for these names. If `vgwd` does not answer in one second, `vgw` stops
the request. For other users, `vgw` completes only the commands and options.

## Try it on a converted gateway (as root)

```
vgw show ports                    # interfaces, labels, where they are
vgw label set OUT-0001 enX1         # give the outside interface its label
vgw label set IN-0001 enX2
vgw load my-config.yaml           # becomes the candidate; problems are listed
vgw validate
vgw commit                        # put the candidate in force
vgw show status                   # the tunnels, per Outside interface
vgw show running
vgw edit                          # edit the candidate in $EDITOR
vgw discard
vgw confirm                       # keep a commit that changed the admin networks (new SSH session, also with sudo, or console)
vgw show filter                   # the packet filter in force, with counters
vgw show watchdog                 # what the watchdog restarted, and what it left to an admin
vgw restart ike OUT-0001          # restart an IKE daemon; its tunnels are negotiated again (asks first)

vgw pki list                                   # certificates for VPN Connections
vgw pki trust import peer-ca ca.pem            # a CA whose certificates are accepted
vgw pki cert import gw1 gw1.pem gw1-key.pem    # this gateway's certificate from that CA
vgw pki ca create site-ca                      # or: a CA of this gateway
vgw pki cert issue gw1 --ca site-ca --san 192.0.2.1,gw1.example.com
vgw pki sign asa-hq asa.csr --ca site-ca --san 198.51.100.7   # sign a peer's request; prints its certificate
vgw pki revoke site-ca 1F                      # a certificate the CA issued, by serial (vgw pki list)
vgw pki crl renew site-ca                      # sign its revocation list again now (done by itself before expiry, D342)
vgw pki ca create pq-ca --key mldsa87          # a post-quantum CA (ML-DSA-87, CNSA 2.0; D345)
vgw pki cert issue gw1-pq --ca pq-ca --san 192.0.2.1   # its certificates are of the CA's level too, unless --key mldsa65
vgw web certificate set --mldsa web-pq          # the web interface: an ML-DSA certificate for browsers that offer it (D346)
vgw web certificate                            # what it shows browsers, and any warning
```

If a VPN Connection uses certificates, it has this setting:
`auth: {local: {method: certificate, cert: gw1}, peer: {method: certificate, ca: peer-ca}}`.
The local ID must be a name that is in the certificate.

If a VPN Connection has its own ML-DSA certificate, it accepts only a peer
that also signs with ML-DSA. Under a CNSA 2.0 profile, it accepts only
ML-DSA-87 (D346). The gateway does not make ML-DSA-44 keys, but it accepts an
ML-DSA-44 key from a peer.

This is an example of a configuration file:

```yaml
schema_version: 1
interfaces:
  - label: OUT-0001
    addresses: [192.0.2.1/24]         # any number, IPv4 and IPv6
    gateways: [192.0.2.254]           # next hop towards the peers, optional
  - label: IN-0001
    virtual_router: VR-01
    addresses: [10.201.20.1/24]
virtual_routers:
  - name: VR-01
    static_routes:
      - {destination: 10.203.10.0/24, next_hop: interface, interface: TUN-0001}
tunnel_interfaces:
  - {id: 1, virtual_router: VR-01, addresses: [169.254.1.1/30]}
vpn_connections:
  - name: site-b
    outside_interface: OUT-0001
    local_address: 192.0.2.1          # one of OUT-0001's addresses
    peer_address: 192.0.2.3           # or a host name; vgwd resolves it. A peer
                                      # with several ISPs: [192.0.2.3, 198.51.100.3]
                                      # and a peer_id (D300)
    auth: {local: {method: psk}, peer: {method: psk}, psk: "at least 8 characters"}
    ike_profile: p1-Roswell-Default          # AES-256, SHA-256, groups 19 and 14
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0001
    proxy_id_family: ipv4             # ipv4 (default), ipv6 or both
```

## The web interface

```
vgw admin create <name>     # asks for a password; the first login sets the second factor up
                            # a new gateway has one account already: admin, with the password chosen
                            # in the setup wizard (D305, D306) or at "vgw-init apply" (D362); with
                            # "vgw-init apply --yes" it has none, and this command makes the first
vgw admin key add <name> id_ed25519.pub   # let a superuser log in over SSH: a public key, never a password (D362)
vgw admin key list                        # the superusers' keys; "vgw admin key check": who has none
```

Then open `https://<management address>/`. The gateway made its own
certificate when you installed it. Compare its SHA-256 fingerprint with the
fingerprint that the installation printed.

To replace this certificate with a certificate of the PKI, use Management,
Web Certificate (or `vgw web certificate set`). There, you can also add an
ML-DSA certificate for browsers and programs that offer ML-DSA (D346). These
browsers and programs get the ML-DSA certificate if they trust its CA or not.
Thus, install that CA on the computers of the admins first.

## Build

The product is built with Go 1.27 from the Debian backports. Before
`make package` makes the package, it examines the Go standard library and
each module of `go.mod` for known vulnerabilities (D284): `make vulncheck`.

Before you can package a new version number, you must add a directory for it
in `internal/engine/testdata/releases/`. The upgrade safety check (D273) uses
this directory. The README in that directory tells you how to add it.

To build, use Debian 13 with these packages (D284, D290):

- `golang-1.27` from `trixie-backports`
- `gcc`
- `libsqlite3-dev`
- `golang-github-mattn-go-sqlite3-dev`
- `libpam0g-dev`

```
make vet test build    # vet, tests, binaries in bin/
make test-completion   # the bash completion, driven by bash-completion (D337)
make package           # the .deb in dist/ (needs nfpm; runs make vulncheck first)
make repo              # signed apt repository and install.sh (needs the signing key)
make iso               # the install ISO (simple-cdd; needs the signing key)
packaging/publish.sh   # repository and ISO to the download host (D324)
```

The product must have the project's own strongSwan 6.2.0 packages (D329,
D330) and FRR 10.7.1 packages (D347). `make repo` and `make iso` get them
from `STRONGSWAN_DEBS` (`/build/strongswan/6.2.0-0~~roswell13+1` on the
build VM) and `FRR_DEBS` (`/build/frr/10.7.1-0~~roswell13+3`). To build these
packages, refer to `packaging/strongswan/README.md` and
`packaging/frr/README.md`.
