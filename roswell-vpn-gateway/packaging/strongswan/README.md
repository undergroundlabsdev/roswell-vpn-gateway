# The gateway's strongSwan (D329, D330)

The product requires strongSwan 6.2.0 or later (`charon-systemd` and
`strongswan-swanctl (>= 6.2.0~)`), for ML-KEM. Debian 13 has 6.0.1 for its
whole life, so the project builds 6.2.0 itself, from upstream's signed
release, with Debian's packaging, and ships it in its repository and on the
ISO beside the product's package. The packages keep Debian's names, paths,
systemd units and AppArmor profiles, so nothing else on the gateway changes.

## What is here

- `debian/`: Debian's packaging of strongSwan 6.1.0-2 (by Debian's strongSwan
  maintainers; licence in `debian/copyright`), adapted to 6.2.0 only as far
  as needed, each change named in `debian/changelog`:
  - `libstrongswan.install`: the new `compsigs` plugin (composite ML-DSA
    keys and signatures) and its settings, beside the openssl plugin;
  - `strongswan-pki.install`: the manual pages `pki---bundle(1)` and
    `pki---pkcs12(1)` that 6.2.0 installs;
  - `rules`: the dependencies between the packages read
    `(>= <upstream version>~)` instead of `(>= <upstream version>)`, which a
    version of ours (below) could never meet.
  Debian's four patches apply unchanged; the configure flags are Debian's
  (no IKEv1, D328).
- `debian/upstream/signing-key.asc`: upstream's release key, as Debian's
  source package ships it: `948F 158A 4E76 A27B F3D0 7532 DF42 C170 B34D BA77`
  (Andreas Steffen; the key of D78).
- `build.sh <work dir>`: fetches `strongswan-6.2.0.tar.bz2` and its `.sig`
  from https://download.strongswan.org/ into the work directory if they are
  not there, checks the tarball's SHA-256
  (`d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c`) and
  upstream's signature against the key above, unpacks it, puts `debian/` in
  and runs `dpkg-buildpackage -b -us -uc` (with the test suite). The packages,
  the log and `SHA256SUMS-<version>` are left in the work directory.

## Building

On Debian 13 (the build VM), once:

    sudo apt-get build-dep ./packaging/strongswan    # from debian/control: Debian's build dependencies

then:

    packaging/strongswan/build.sh /build/src/strongswan-<version>

It takes about four minutes on the build VM, tests included. 14 packages
come out (and their `-dbgsym`): the same set as trixie's.

## Version

`6.2.0-0~~roswell13+N`: above trixie's 6.0.1 and its security updates, and
below any Debian version of 6.2.0, a backport (`~bpo`) included, as `~~`
sorts before `~`. So apt replaces ours with Debian's by itself when one is
offered, and Debian 14 replaces it at the upgrade.

## Releases

A build that was published is kept byte for byte and never built again: on
the build VM in `/build/strongswan/<version>/` (the 14 packages and their
`SHA256SUMS`), which the Makefile's `STRONGSWAN_DEBS` names; `make repo` and
`make iso` take them from there. A change of the recipe or a new upstream
release is a new build: an entry in `debian/changelog` with the next `+N`
(or a new upstream version with `+1`, and the tarball's SHA-256 in
`build.sh`), tested on a gateway, then kept in a directory of its own and
named in `STRONGSWAN_DEBS`.

While ours is installed, Debian's security updates of strongSwan (for 6.0.1)
no longer reach the gateway: the project follows upstream's security
announcements and makes a new build promptly.
