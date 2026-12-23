# Conformance suite (language-independent)

Each case has three files:

- `<name>.model.yaml`: the input (SPEC §2.2).
- `<name>.expected.conf`: the main VPN file.
- `<name>.expected.secrets.conf`: the secrets file.

Each implementation, in each language, must render the expected files **byte-for-byte**. At the start of a file, lines that start with `# DRAFT` or `# VERIFIED` are not compared. Each case renders exactly one VPN file.

The cases cover each pair of these items:

- authentication method (PSK, certificate)
- IKE version (1, 2)
- outer address family (IPv4, IPv6)
- Proxy IDs (default, explicit).

| Case | Covers |
|---|---|
| `psk-ikev2` | PSK, IKEv2, IPv4 peer object, default Proxy IDs on the two sides, one Tunnel Interface |
| `psk-ikev2-multi` | two tunnels on one gateway; Proxy IDs that mix raw CIDRs and Address objects, a `[tcp/443]` selector; FQDN peer object; FQDN IDs; AEAD with PRF, no PFS; DPD hold; life bytes; a PSK that must have base64 encoding (`0s…`) |
| `psk-ikev1` | IKEv1 (reauthentication instead of rekey, DPD timeout), IPv4-only default Proxy ID, email ID, CBC ESP profile with PFS |
| `gcm-suiteb-auto` | GCM-256 and GCM-128 in Phase 1 with only sha512 selected: the gateway adds the Suite B PRFs (sha384, sha256) automatically; an ESP profile with only GCM gets no hash |
| `cert-ikev2-ipv6` | certificates over IPv6 outer addresses, peer identified only by its CA, with a DN Peer ID, IPv6-only default Proxy IDs, send the certificate always |
| `psk-ikev1-ipv6` | IKEv1 PSK over IPv6, one pair of IPv6 subnets, FQDN IDs, negotiation on demand |
| `cert-ikev1-dn` | IKEv1 certificate authentication, DN identities (local = certificate subject, peer DN in quotes), send the certificate always |
| `ipv6-peer` | IPv6 outer addresses, IPv6-only default Proxy IDs (`::/0`), key-ID, custom IKE ports, built-in profiles |
| `cert-ikev2` | certificate authentication in the two directions (local certificate, peer CA and pinned peer certificate), IDs from the addresses, no secrets file |
| `mixed-algorithms` | GCM and CBC in one IKE profile and in one ESP profile → two proposals for each; for GCM, the authentication hashes become PRFs |
| `disabled-and-empty` | a disabled tunnel is not rendered; a disabled gateway and a gateway without tunnels render nothing; dynamic peer |

Status:

- All expected files load into strongSwan 6.0.1. They agree with the model as charon reports it (`swanctl-tui/internal/render/load_integration_test.go`).
- `test/lab/models/lab-site2.model.yaml` also proves that a rendered VPN comes up and passes traffic.
- `interop_integration_test.go` brings up three types of VPN against a second strongSwan with an intermediate-CA chain (M6): IKEv1 PSK, IKEv1 certificate and IKEv2 certificate/DN.
- Interoperation with commercial peers (peers that are not strongSwan) is not tested. These tests must have those devices.

Note: if a case has no secrets, it has no `.expected.secrets.conf`.

License: GPL-3.0-or-later, the same as the other parts of the design kit (`../LICENSE`). If an implementation copies these cases into its own source tree, it gets them under that license.

Harness: each stack tells in `stacks/<name>.md` how it runs these cases. For Go, the file is `internal/render/conformance_test.go`. `UPDATE_CONFORMANCE=1` makes the expected files again, for review.
