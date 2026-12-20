# Roswell VPN Gateway — code

The Go code of the Roswell VPN Gateway. The design is in [`../design/`](../design/), the command line reference in [`docs/CLI.md`](docs/CLI.md).

## State (2026-12-20): version 1.12.0

A minimal Debian 13 machine can be converted into a gateway, and a
site-to-site VPN can be configured, committed and seen working from the
command line or in the web interface, which has a login with a second
factor, a status page, and forms for interface labels, interfaces, Virtual
Routers with static routes and loopbacks, Tunnel Interfaces, VPN
Connections, crypto profiles, certificates and admin accounts, with a Commit
button. An Objects tree in the menu holds addresses (named hosts, networks
and host names for VPN Connections), tags, the crypto profiles (IKE Crypto,
IPSec Crypto) and the certificates (Certificates, Certificate Authorities,
Trusted CAs). A Configuration page also shows and
edits the whole configuration as text.

**Works:** conversion with a confirm timer and undo; interface labels;
Outside and Inside interfaces with several addresses; Virtual Routers with
static routes; VLAN interfaces (`IN-01.2011`) and loopbacks; Tunnel Interfaces; VPN Connections with a pre-shared key or
certificates (ECDSA, or ML-DSA-65 or -87 for post-quantum authentication, D345, D346), IKEv2 only (IKEv1 is refused at a commit, D328), post-quantum key
exchange (ML-KEM-512, 768 or 1024, optional or required) in the IKE profile
and at every rekey in the IPSec profile (D333), IPv4 and IPv6 inside the tunnel; one charon per Outside
interface, running without root, on the project's own strongSwan 6.2.0
(D329, D330); candidate and running configuration with
revisions; a packet filter protecting the gateway itself (IKE and ESP
only from configured peers, web and SSH on management only, from the admin
networks), shown rule by rule with counters; a commit that changes the admin
networks is undone after 5 minutes unless confirmed over a new connection;
NAT on a VPN Connection's Tunnel Interface (a network seen as another of the
same size, without state, or hidden behind one address, with state); BGP with BFD per Virtual
Router, and OSPF (OSPFv2 and OSPFv3) per interface, with stub and NSSA areas and area ranges, with neighbor state on
the Overview and in `vgw show bgp` and `vgw show ospf`; prefix lists and
route maps (under Routing Profiles in the menu; rules by prefix list, community or AS
path) for what BGP accepts and sends and for
what BGP and OSPF announce; the VPN Connection as one form with tabs (General,
Authentication, Crypto, Proxy IDs, NAT); each Virtual Router as a page with tabs (General,
Static Routes, BGP, OSPF, NAT, Routing Table), the routing table with a lookup by address
(`vgw show routes`), the routes exchanged with each BGP neighbor and what the
route map did with them (`vgw show bgp VR-01 <neighbor>`), and BFD session state (`vgw show bfd`), on the
project's own FRR 10.7.1 (D347); encrypted
swap, opened by systemd from `/etc/crypttab` at each boot (D327); the
gateway's own CAs' revocation lists signed again before they expire
(D342); everything restored at boot.

**Upgrades (D340, D350):** an upgrade of the product restarts its own
programs and leaves the IKE daemons and FRR running. An upgrade of
strongSwan or OpenSSL fires the package's dpkg trigger, which restarts
the IKE daemons that run a replaced file (`vgw restart ike --replaced`)
at the end of the same dpkg run; the watchdog restarts FRR, and anything
the trigger missed, 15 to 25 seconds after dpkg ends, deciding by the
inode and SHA-256 of what each process runs, once. `vgw restart ike`
restarts the IKE daemons by hand.

**Cluster:** two gateways can be joined into a cluster from the Cluster
page or the command line (`vgw cluster establish`,
`vgw cluster join <address> <fingerprint>`) and then talk
over their own channel with mutual TLS. The two hold one configuration, with a
section per gateway for what only that gateway has (addresses, routes, the
local end of each VPN), one PKI and one set of admin accounts; a commit, a
certificate change or an account change on either is sent to the other, and either
member's own values and status can be seen and edited from one web session.
Cluster addresses (VRRP with keepalived, D248) move to the other member
when one fails, and a VPN Connection on one fails over with it. The
gateway's own management settings (addresses, routes, host name, name servers) are
set under System, Management. VLAN interfaces are built but not yet tested
with real tagged traffic. The web interface was reworked in 0.14.0 (left
menu, a commit bar on every page while changes wait, an Overview with a
first-steps list, a Changes page that shows what a commit would change);
it has not been tried on a phone or with a screen reader.

Admins can also be known to an LDAP directory or Active Directory, to a RADIUS
server, or to a TACACS+ server, which can also be told of every login, logout
and commit (D279 to D281, D299): System, Authentication in the web interface.
An account of the gateway's own always comes first.

## Programs

| Program | What it does |
|---|---|
| `vgw-setup` | The setup wizard (D305, D306): on the first console at boot until the machine is converted, or in the install script's terminal; asks for the initial settings and converts the machine through `vgw-init`'s steps |
| `vgw-init` | Examines the machine and converts it (`check`, `apply`, `confirm`); asks for a yes and the password of the first account (D362) |
| `vgwd` | Runs as root at boot: places the interfaces, applies the running configuration, supervises the IKE daemons |
| `vgw-watchdog` | The watchdog (D315, D341), its own service: runs the SNMP, LLDP and syslog daemons when configured; starts or restarts vgwd, the IKE daemons, the routing daemon and the cluster address daemon when they stop, hang (45 seconds without an answer, D335) or run files an upgrade replaced (D340), at most three times an hour each (`vgw show watchdog`) |
| `vgw-auth` | The helper of the PAM module `pam_roswell.so` (D321): sudo asks the gateway, through it, whether a superuser's password is right, and sshd, which takes public keys alone, whether the account and the key may log in (D322: superusers only; D362) |
| `vgw` | The command-line tool; asks `vgwd` to do everything |
| `vgw-api` | The API server, as its own user: accounts, logins, sessions |
| `vgw-web` | The web server, as its own user: `https://<management address>/` |
| `vgw-cluster` | The cluster channel, as its own unprivileged user; runs only on a gateway that is forming or is in a cluster |

Tab completes every one of them in bash, also after `sudo` (D337; the
package recommends `bash-completion`, which the ISO installs). Each program
says what may come next itself, with the hidden argument `__complete`: `vgw`
and `vgw-init` from their usage text (`vgw --help`), the services from their
options. For root (`sudo -i`, the console), `vgw` also completes the names
the gateway has: VPN Connections, Virtual Routers, interface labels and
devices, BGP neighbors, revisions, certificates and CAs, admin accounts. It
asks `vgwd` for them and gives up after a second; for any other user it
offers the commands and options only.

## Trying it on a converted gateway (as root)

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

With certificates, a VPN Connection has
`auth: {local: {method: certificate, cert: gw1}, peer: {method: certificate, ca: peer-ca}}`
and the local ID must be a name that is in the certificate. With an ML-DSA
certificate of its own, a VPN Connection accepts only a peer that signs with
ML-DSA too, and only ML-DSA-87 under a CNSA 2.0 profile (D346). The gateway
makes no ML-DSA-44 key, but accepts a peer's.

A configuration file:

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

Then open `https://<management address>/`. The certificate is the gateway's
own, made at install; compare its SHA-256 fingerprint with the one the
install printed. Management, Web Certificate (or `vgw web certificate set`)
replaces it with a certificate of the PKI, and can add an ML-DSA one for
browsers and programs that offer ML-DSA (D346); they get it whether or
not they trust its CA, so that CA goes on the admins' machines first.

## Building

The product is built with Go 1.27 from Debian's backports, and `make package`
first checks the Go standard library and every module of `go.mod` for known
vulnerabilities (D284): `make vulncheck`.

A new version number needs a directory in `internal/engine/testdata/releases/`
before it can be packaged: the upgrade safety check (D273). The README there
says how.

Build on Debian 13 with `golang-1.27` from `trixie-backports`, `gcc`,
`libsqlite3-dev`, `golang-github-mattn-go-sqlite3-dev` and `libpam0g-dev`
(D284, D290):

```
make vet test build    # vet, tests, binaries in bin/
make test-completion   # the bash completion, driven by bash-completion (D337)
make package           # the .deb in dist/ (needs nfpm; runs make vulncheck first)
make repo              # signed apt repository and install.sh (needs the signing key)
make iso               # the install ISO (simple-cdd; needs the signing key)
packaging/publish.sh   # repository and ISO to the download host (D324)
```

The product requires the project's own strongSwan 6.2.0 packages (D329,
D330) and FRR 10.7.1 packages (D347), which `make repo` and `make iso` take
from `STRONGSWAN_DEBS` (`/build/strongswan/6.2.0-0~~roswell13+1` on the
build VM) and `FRR_DEBS` (`/build/frr/10.7.1-0~~roswell13+3`); how they are
built is in `packaging/strongswan/README.md` and `packaging/frr/README.md`.
