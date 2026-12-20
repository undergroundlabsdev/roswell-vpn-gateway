# Stack profile: Go (this project's stack, D11)

Implements `../SPEC.md`. Adapted from swanctl-tui's Go profile. All compiled code is Go; end users compile nothing. **The product writes no cryptographic code**: its own processes use Go's standard library crypto in FIPS mode, and the VPN uses strongSwan and the kernel (SPEC §10.1).

## Choices
| Topic | Choice |
|---|---|
| Language | Go 1.24+ (needed for the FIPS 140-3 module; build-time only) |
| Build | `CGO_ENABLED=0`, static binaries, linux/amd64 only (D310); `GOFIPS140` set at build; `fips140=only` at run time when FIPS mode is on (D20) **[VERIFY]** |
| Crypto | Standard library only: `crypto/tls`, `crypto/x509`, `crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/sha256`, `crypto/rand`, `crypto/pbkdf2`, `crypto/hmac`, `crypto/cipher` |
| Third-party crypto | Only with a recorded reason. Today: `software.sslmate.com/src/go-pkcs12` (PKCS#12; legacy files may be refused in FIPS mode **[VERIFY]**) |
| Web | Standard library `net/http` and `html/template` (auto-escaping); assets embedded with `embed`; no web framework |
| WebAuthn | `github.com/go-webauthn/webauthn` **[VERIFY]** it works under `fips140=only` |
| External authentication (D18), version 2 (D59) | LDAP / AD: `github.com/go-ldap/ldap`; RADIUS: `layeh.com/radius`; both **[VERIFY]** maintained, and their behaviour under `fips140=only` (RADIUS uses MD5, SPEC §14.13) |
| SAML (D19), version 2 (D59) | `github.com/crewjam/saml` **[VERIFY]** maintained, XML signature handling reviewed, works under `fips140=only` |
| VICI | `github.com/strongswan/govici` |
| Netlink | `github.com/vishvananda/netlink` (pure Go) |
| YAML | `gopkg.in/yaml.v3` |
| Local account store (D71) | SQLite through a pure-Go driver (`modernc.org/sqlite`, no cgo) **[VERIFY]** maintained and acceptable under `fips140=only` (it does no cryptography itself) |
| SSH and sudo (D71, D321, D362) | A PAM module of the product's own in C, `pam_roswell.so`, that runs the helper `vgw-auth`, which asks `vgw-api` over its Unix socket; no PAM library linked into Go code. Public keys are read by the product's own `internal/sshkey`, on the standard library |
| Tests | `go test -race`; `internal/render/conformance_test.go` runs `conformance/` (`UPDATE_CONFORMANCE=1` regenerates); integration tests load every case into a real charon |
| Lint, supply chain | `golangci-lint`, `go vet`, `govulncheck`; `go.sum` committed; dependencies vendored for release builds |
| Setup wizard (D305, D306) | The product's own text interface (`internal/tui`) on `golang.org/x/term`, which the product used already: no library added. Debian's Bubble Tea packages were tried and could not be used from the module (D306). `vgw-setup` and `vgw-init` share `internal/initflow`, which carries out the conversion; `vgw-setup` is built with cgo, as it writes the account store |
| Packaging | `nfpm`: `.deb` first, published in the product's apt repo; the same tool builds `.rpm` and pacman packages later (D16) |

## Layout
```
cmd/vgw-web   cmd/vgw-api   cmd/vgwd   cmd/vgw-cluster   cmd/vgw-mon   cmd/vgw-init   cmd/vgw-setup (first-boot wizard, D305)   cmd/vgw (CLI)   cmd/vgw-tui
internal/model internal/render internal/vici internal/pki internal/pkistore internal/netif
internal/vgwd       (vgwd itself; cmd/vgwd only starts it, D296)
internal/apitypes   (the typed, versioned messages between the three processes)
internal/web        (handlers, templates, embedded assets)
internal/platform   (per operating system: interfaces, packet filter, service control, peer credentials, sandbox, access-control profiles)
conformance/        (the test cases; moved here from the design kit, D126)
```
`render` has no I/O and imports nothing from `web`, `vici` or `netif`. The packages `model`, `render`, `vici`, `pki`, `pkistore` and `store` start as copies from swanctl-tui and are owned by this project from then on (SPEC §12, D72); nothing is imported from swanctl-tui. `store`, and the parts of `model` and `render` the gateway did not use, were deleted (D296).

## Capability check (SPEC §2)
| SPEC §2 row | Approach | Gap |
|---|---|---|
| IPsec / VICI | `govici`, one session per charon instance (one instance per outside VRF, D47); `render` writes one swanctl tree per instance | swanctl-tui assumes a single charon and a single VICI socket: `vici`, `render` and `store` are adapted |
| Kernel networking | `netlink` for creation and state, applied by `vgwd` at start and at commit | swanctl-tui's ifupdown and networkd persistence code is dropped |
| Routing | Render FRR configuration; apply with `frr-reload` | New code |
| Packet filter | Render one stateless nftables ruleset; apply with `nft -f` | New code, small |
| Cluster | `vgw-cluster`: mutual TLS with `crypto/tls` | New code |
| Crypto | Go Cryptographic Module in FIPS mode | Validation status and `fips140=only` behaviour to check (DECISIONS V6). |

## Platform notes
- First release: Debian 13. No dependency on systemd (D14): a unit file is shipped only as a start script for `vgwd`. Operating-system specifics live in `internal/platform` only (SPEC §2.1); `netlink` and `golang.org/x/sys/unix` are imported there and nowhere else.
- Only `vgwd` runs as root, and no user reaches it directly (SPEC §9). No setuid binaries or file capabilities. `vgwd` creates the Unix sockets and port 443 and starts `vgw-api` and `vgw-web` as their own users with the sockets inherited (`os/exec` with `SysProcAttr.Credential` and `ExtraFiles`). The sockets carry mutual TLS 1.3 (`crypto/tls` over `net.UnixConn`) with the gateway certificate issued by `ClusterCA` (D27). Peer credentials and sandboxing through `golang.org/x/sys/unix` (`SO_PEERCRED`, seccomp, Landlock), only inside `internal/platform`.
- strongSwan 6.1.0, compiled, for development (DECISIONS D10).
- Go crypto security fixes arrive with a Go release, so they need a product rebuild and release; they do not come from Debian's updates.

## Known limitations vs. the spec
- Secrets held in Go memory cannot be reliably wiped (garbage collector); keep PSKs and private keys in `vgwd` only and for as short a time as possible.
