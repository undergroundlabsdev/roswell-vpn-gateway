# Conformance suite (language-independent)

Each case = `<name>.model.yaml` (input, SPEC §2.2) + `<name>.expected.conf` (main VPN file) + `<name>.expected.secrets.conf`.
Every implementation, in any language, must render the expected files **byte-for-byte**, ignoring leading lines that start with `# DRAFT` or `# VERIFIED`. Each case renders exactly one VPN file.

Together the cases cover every pair of auth method (PSK, certificate) × IKE version (1, 2) × outer address family (IPv4, IPv6) × Proxy IDs (default, explicit).

| Case | Covers |
|---|---|
| `psk-ikev2` | PSK, IKEv2, IPv4 peer object, default Proxy IDs on both sides, one Tunnel Interface |
| `psk-ikev2-multi` | two tunnels on one gateway; Proxy IDs mixing raw CIDRs and Address objects, a `[tcp/443]` selector; FQDN peer object; FQDN IDs; AEAD with PRF, no PFS; DPD hold; life bytes; a PSK that needs base64 (`0s…`) |
| `psk-ikev1` | IKEv1 (reauth instead of rekey, DPD timeout), IPv4-only default Proxy ID, email ID, CBC ESP profile with PFS |
| `gcm-suiteb-auto` | GCM-256 and GCM-128 in Phase 1 with only sha512 chosen: the Suite B PRFs (sha384, sha256) are added automatically; GCM-only ESP gets no hash |
| `cert-ikev2-ipv6` | certificates over IPv6 outer addresses, peer by CA only with a DN Peer ID, IPv6-only default Proxy IDs, send certificate always |
| `psk-ikev1-ipv6` | IKEv1 PSK over IPv6, one IPv6 subnet pair, FQDN IDs, on-demand negotiation |
| `cert-ikev1-dn` | IKEv1 certificate authentication, DN identities (local = certificate subject, peer DN quoted), send certificate always |
| `ipv6-peer` | IPv6 outer addresses, IPv6-only default Proxy IDs (`::/0`), key-ID, custom IKE ports, built-in profiles |
| `cert-ikev2` | certificate authentication both ways (local certificate, peer CA and pinned peer certificate), IDs from the addresses, no secrets file |
| `mixed-algorithms` | GCM and CBC in one IKE and one ESP profile → two proposals each; authentication hashes become PRFs for GCM |
| `disabled-and-empty` | disabled tunnel left out, disabled gateway and gateway without tunnels render nothing, dynamic peer |

Status: all expected files load into strongSwan 6.0.1 and match the model as charon reports it (`swanctl-tui/internal/render/load_integration_test.go`); `test/lab/models/lab-site2.model.yaml` additionally proves a rendered VPN comes up and passes traffic, and `interop_integration_test.go` brings up IKEv1 PSK, IKEv1 certificate and IKEv2 certificate/DN VPNs against a second strongSwan with an intermediate-CA chain (M6). Interop with commercial (non-strongSwan) peers needs those devices and is not covered.

Note: a case with no secrets has no `.expected.secrets.conf`.

License: GPL-3.0-or-later, like the rest of the design kit (`../LICENSE`); an implementation that copies these cases into its own source tree takes them under that license.

Harness: each stack describes in `stacks/<name>.md` how it runs these (Go: `internal/render/conformance_test.go`; `UPDATE_CONFORMANCE=1` regenerates the expected files for review).
