# Roswell VPN Gateway — code

The Go code of the Roswell VPN Gateway. The design is in [`../design/`](../design/).

## State (2026-11-30): version 1.7.1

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
certificates, IKEv2 or IKEv1, IPv4 and IPv6 inside the tunnel; one charon per Outside
interface, running without root; candidate and running configuration with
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
route map did with them (`vgw show bgp VR-01 <neighbor>`), and BFD session state (`vgw show bfd`); encrypted
swap; everything restored at boot.

**Cluster, begun:** two gateways can be joined into a cluster from the Cluster
page or the command line (`vgw cluster establish`, `vgw cluster join <address>`) and then talk
over their own channel with mutual TLS. The two hold one configuration, with a
section per gateway for what only that gateway has (addresses, routes, the
local end of each VPN), one PKI and one set of admin accounts; a commit, a
certificate change or an account change on either is sent to the other, and either
member's own values and status can be seen and edited from one web session. The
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
| `vgw-init` | Examines the machine and converts it (`check`, `apply`, `confirm`), without questions beyond a yes |
| `vgwd` | Runs as root at boot: places the interfaces, applies the running configuration, supervises the IKE daemons |
| `vgw-watch` | The watch (D315), its own service: runs the SNMP, LLDP and syslog daemons when configured; starts or restarts vgwd, the IKE daemons, the routing daemon and the cluster address daemon when they stop, hang or run files an upgrade replaced (`vgw show watch`) |
| `vgw-auth` | The helper of the PAM module `pam_roswell.so` (D321): sshd and sudo ask the gateway, through it, whether a superuser's password and code are right (D322: superusers only) |
| `vgw` | The command-line tool; asks `vgwd` to do everything |
| `vgw-api` | The API server, as its own user: accounts, logins, sessions |
| `vgw-web` | The web server, as its own user: `https://<management address>/` |
| `vgw-cluster` | The cluster channel, as its own unprivileged user; runs only on a gateway that is forming or is in a cluster |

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
vgw confirm                       # keep a commit that changed the admin networks (new SSH session or console)
vgw show filter                   # the packet filter in force, with counters

vgw pki list                                   # certificates for VPN Connections
vgw pki trust import peer-ca ca.pem            # a CA whose certificates are accepted
vgw pki cert import gw1 gw1.pem gw1-key.pem    # this gateway's certificate from that CA
vgw pki ca create site-ca                      # or: a CA of this gateway
vgw pki cert issue gw1 --ca site-ca --san 192.0.2.1,gw1.example.com
vgw pki sign asa-hq asa.csr --ca site-ca --san 198.51.100.7   # sign a peer's request; prints its certificate
vgw pki revoke site-ca 1F                      # a certificate the CA issued, by serial (vgw pki list)
```

With certificates, a VPN Connection has
`auth: {local: {method: certificate, cert: gw1}, peer: {method: certificate, ca: peer-ca}}`
and the local ID must be a name that is in the certificate.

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
    ike_profile: p1-swanctl-tui-Default      # AES-256, SHA-256, groups 19 and 14
    ipsec_profile: p2-swanctl-tui-Default
    tunnel_interface: TUN-0001
    proxy_id_family: ipv4             # ipv4 (default), ipv6 or both
```

## The web interface

```
vgw admin create <name>     # asks for a password; the first login sets the second factor up
                            # a new gateway has one account already: admin, password Roswell-1947,
                            # which the first login must change
```

Then open `https://<management address>/`. The certificate is the gateway's
own, made at install; compare its SHA-256 fingerprint with the one the
install printed.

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
make package           # the .deb in dist/ (needs nfpm; runs make vulncheck first)
make repo              # signed apt repository and install.sh (needs the signing key)
make iso               # the install ISO (simple-cdd; needs the signing key)
packaging/publish.sh   # repository and ISO to the download host (D324)
```
