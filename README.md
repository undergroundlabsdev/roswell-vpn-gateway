# Roswell VPN Gateway

A simplified IPsec VPN gateway for the masses and for enterprises. It turns a
minimal Debian 13 machine into a site-to-site VPN gateway that you manage from a
web browser: route-based and policy-based VPNs over IKEv2, with post-quantum key
exchange and certificates where the peer has them, IPv4 and IPv6, every network in a Virtual Router of its own, BGP and OSPF, a CA of its
own that signs peers' certificate requests, and clusters of two gateways that
share one configuration and fail over. It leans toward FIPS-minded choices:
algorithm profiles after NIST SP 800-77r1, NSA CNSA and BSI.

**Documentation:** <https://undergroundlabs.dev/roswell-vpn-gateway/>
(installation, the web interface, the command line). Every command in detail:
[`docs/CLI.md`](roswell-vpn-gateway/docs/CLI.md).

## Install

From the ISO, which installs Debian 13 and the gateway together:
<https://downloads.undergroundlabs.dev/roswell-vpn-gateway/iso/>
(check it against `SHA256SUMS` and `SHA256SUMS.asc`; the signing key is
`roswell-archive-keyring.gpg` beside the apt repository).

Or on a minimal Debian 13 (amd64), as root:

```
wget -qO- https://undergroundlabs.dev/roswell-vpn-gateway/install.sh | sh
```

Packages come from the signed apt repository at
`https://downloads.undergroundlabs.dev/roswell-vpn-gateway/debian`
(key fingerprint `7779 2FD6 DF19 84E7 056F F1DB 693C 5B8C 3C44 E879`).

## Layout

| Directory | What it holds |
|---|---|
| [`roswell-vpn-gateway/`](roswell-vpn-gateway/) | The product: Go code, packaging, the install ISO, the tests. Its [README](roswell-vpn-gateway/README.md) says how it is built. |
| [`design/`](design/) | The specification ([`SPEC.md`](design/SPEC.md)), what the installer does ([`INSTALL.md`](design/INSTALL.md)), notes on the Go stack and on a vendor's IPsec for comparison. |

References such as "D292" in the code and the specification name entries of
the project's decision log, which is not published here.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
