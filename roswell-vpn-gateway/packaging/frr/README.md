# The gateway's FRR (D347)

The product requires FRR 10.7.1 or later (`frr`, `frr-pythontools` and
`frr-snmp (>= 10.7.1~)`). Debian 13's FRR 10.3 starts zebra before mgmtd,
so zebra logs a burst of errors at every start of FRR (D338, fixed in FRR
10.5), and its zebra may crash when a Virtual Router is removed (D343,
fixed in FRR 10.4); Debian 13 keeps 10.3 for its whole life and
trixie-backports has no FRR. So the project builds FRR 10.7.1 itself, from
FRR's release, with Debian's packaging, and ships it in its repository and
on the ISO beside the product's package, as it does strongSwan
(`packaging/strongswan`, D329, D330). The packages keep Debian's names,
paths, conffiles and systemd units, so nothing else on the gateway changes.

## What is here

- `debian/`: Debian's packaging of FRR 10.7.1-10 (sid, by Daniel Baumann;
  licence in `debian/copyright`), adapted to Debian 13 only as far as
  needed, each change named in `debian/changelog`:
  - Debian's patches for libyang 5 and 6 are left out: the build uses
    trixie's libyang 3.12, which FRR 10.7.1 supports as released (FRR's
    own packages for Debian 13 use it too). Debian's three security
    patches (CVE-2026-119776, CVE-2026-120221, CVE-2026-120033) stay;
  - `control`: Lua 5.4 instead of 5.5, no version on python3-sphinx,
    debhelper compat 13 instead of 14 (trixie's debhelper offers 14 only
    as a level in development), with `${misc:Depends}`,
    `${shlibs:Depends}` and the sysusers sequence written out as compat 13
    needs them; no `Breaks: systemd (<< 259)`, which trixie's systemd 257
    could never meet;
  - `rules`: the dependencies between the packages read
    `(>= <upstream version>~)` instead of `(>= <upstream version>)`, which
    a version of ours (below) could never meet; the test suite runs;
  - two fixes of FRR's from master, in no release yet, which keep error
    lines out of the gateway's log (D347):
    `patches/upstream/0001-zebra-don-t-log-expected-ethtool-…` (commit
    `9d0c3ff98857`, by FRR's release manager, backported to 10.7.1): FRR
    10.7 asks the kernel for each interface's speed over ethtool's
    netlink; VRFs, tunnels, loopbacks and virtual cards have none and say
    so, and 10.7.1's zebra logs each answer as two error lines (48 at each
    start of FRR on the lab's gateway);
    `patches/upstream/0002-zebra-don-t-send-a-second-interface-delete-…`
    (commit `aa9244f228b2`, FRR issue 24682, as it is): when a VRF device
    is deleted, zebra told the daemons twice, and each logged an error at
    the second (five lines at each removal of a Virtual Router).
    Drop them when a release has them.
  The configure flags are Debian's.
- `signing-key.asc`: the key of FRR's release manager, Jafar Al-Gharaibeh,
  who signs FRR's source packages for Debian at deb.frrouting.org and
  tagged `frr-10.7.1`:
  `A90F C36D 9429 4097 98E9 C2D8 74DE ED43 AB19 4DBF` (from
  `https://deb.frrouting.org/frr/keys.asc`). FRR's git tags are not
  signed and its GitHub releases carry no files.
- `build.sh <work dir>`: fetches `frr_10.7.1.orig.tar.xz` and FRR's signed
  `frr_10.7.1-0~deb13u1.dsc` from https://deb.frrouting.org/frr/pool/frr-10.7/f/frr/
  into the work directory if they are not there, checks the tarball's
  SHA-256 (`9166848f39dfa719bc4fdb283c059ae9438cde9b94c8446b8555e70b89129f22`),
  the `.dsc`'s signature against the key above and that the `.dsc` names
  the tarball by that SHA-256, unpacks it, puts `debian/` in place of
  FRR's own and runs `dpkg-buildpackage -b -us -uc` (with the test suite,
  one job per processor). The packages, the log and
  `SHA256SUMS-<version>` are left in the work directory.

The tarball's tree is the tag `frr-10.7.1` (commit `f8c0b08d…`) without
git's dot files, with FRR's own `debian/changelog`, `redhat/frr.spec.in`
and a `README.SourceVersion.txt` from FRR's build system; its code is the
same, file for file, as Debian's `frr_10.7.1.orig.tar.xz` (whose `.dsc`
Debian's maintainer signed) and as the tag (checked 2026-12-08).

## Building

On Debian 13 (the build VM), once:

    sudo apt-get build-dep ./packaging/frr    # from debian/control: trixie's packages

then:

    packaging/frr/build.sh /build/frr/<work dir>

It takes about five minutes on the build VM (four processors), tests
included. Six packages come out (and their `-dbgsym`): trixie's five
(`frr`, `frr-doc`, `frr-pythontools`, `frr-rpki-rtrlib`, `frr-snmp`) and
Debian's newer `frr-dev` (headers for plugins built outside FRR).

## Version

`10.7.1-0~~roswell13+N`: above trixie's 10.3 and its security updates, and
below any Debian version of 10.7.1, a backport (`~bpo`) included, as `~~`
sorts before `~`. So apt replaces ours with Debian's by itself when one is
offered, and Debian 14 replaces it at the upgrade.

## Releases

A build that was published is kept byte for byte and never built again: on
the build VM in `/build/frr/<version>/` (the six packages and their
`SHA256SUMS`), which the Makefile's `FRR_DEBS` names; `make repo` and
`make iso` take them from there. A change of the recipe or a new upstream
release is a new build: an entry in `debian/changelog` with the next `+N`
(or a new upstream version with `+1`, and the tarball's SHA-256 and `.dsc`
in `build.sh`), tested on a gateway, then kept in a directory of its own
and named in `FRR_DEBS`.

While ours is installed, Debian's security updates of FRR (for 10.3) no
longer reach the gateway: the project follows FRR's and Debian's security
announcements (Debian's patches for 10.7.1 are in sid's package) and makes
a new build promptly.
