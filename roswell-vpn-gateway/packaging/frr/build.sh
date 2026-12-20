#!/bin/sh
# Builds the gateway's FRR packages (D347): FRR's release tarball as FRR
# publishes it, signed, with Debian's packaging adapted to Debian 13
# (debian/ beside this script). See README.md here.
# Usage: build.sh <work dir>
# The tarball and FRR's signed source description (.dsc) are fetched into
# <work dir> if they are not there; the .dsc must carry a good signature by
# FRR's release key (signing-key.asc beside this script) and name the
# tarball by the SHA-256 below. The packages are written into <work dir>.
# Needs Debian's build dependencies (apt-get build-dep on debian/control,
# on trixie) and dpkg-dev; the test suite runs.
set -eu
UPSTREAM=10.7.1
SHA256=9166848f39dfa719bc4fdb283c059ae9438cde9b94c8446b8555e70b89129f22
# FRR's source description of the release for Debian 13, signed by FRR's
# release manager (Jafar Al-Gharaibeh), who also tagged frr-10.7.1.
DSC=frr_10.7.1-0~deb13u1.dsc
FPR=A90FC36D9429409798E9C2D874DEED43AB194DBF
URL=https://deb.frrouting.org/frr/pool/frr-10.7/f/frr

SRC=$(cd "$(dirname "$0")" && pwd)
[ $# -eq 1 ] || { echo "usage: $0 <work dir>" >&2; exit 2; }
mkdir -p "$1"; WORK=$(cd "$1" && pwd)

# The recipe must be for this upstream version.
VERSION=$(dpkg-parsechangelog -l "$SRC/debian/changelog" -S Version)
case "$VERSION" in "$UPSTREAM"-*) ;; *) echo "debian/changelog is at $VERSION, not $UPSTREAM" >&2; exit 1 ;; esac
# A build that was published is never built again (D330): a change to the
# recipe takes the next +N in debian/changelog.
if ls "$WORK"/*_"$VERSION"_*.deb >/dev/null 2>&1; then
	echo "$WORK already holds packages of $VERSION" >&2; exit 1
fi

TAR=$WORK/frr_$UPSTREAM.orig.tar.xz
[ -f "$TAR" ] || wget -q -O "$TAR" "$URL/frr_$UPSTREAM.orig.tar.xz"
[ -f "$WORK/$DSC" ] || wget -q -O "$WORK/$DSC" "$URL/$DSC"
[ "$(sha256sum "$TAR" | cut -d' ' -f1)" = "$SHA256" ] || { echo "$TAR: SHA-256 does not match" >&2; exit 1; }

# The .dsc's signature, against the key in the recipe and nothing else,
# and the tarball's SHA-256 in it.
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
GNUPGHOME=$TMP gpg --batch --quiet --import "$SRC/signing-key.asc" 2>/dev/null
GNUPGHOME=$TMP gpg --batch --with-colons --list-keys | grep -q "^fpr:::::::::$FPR:" ||
	{ echo "signing-key.asc is not the key $FPR" >&2; exit 1; }
GNUPGHOME=$TMP gpg --batch --export "$FPR" > "$TMP/frr.gpg"
gpgv --status-fd 1 --keyring "$TMP/frr.gpg" --output "$TMP/dsc" "$WORK/$DSC" 2>/dev/null | grep -q "^\[GNUPG:\] VALIDSIG $FPR " ||
	{ echo "$DSC: FRR's signature does not verify" >&2; exit 1; }
awk '/^Checksums-Sha256:/{s=1;next} /^[^ ]/{s=0} s{print $1, $3}' "$TMP/dsc" | grep -qx "$SHA256 frr_$UPSTREAM.orig.tar.xz" ||
	{ echo "$DSC does not name frr_$UPSTREAM.orig.tar.xz with SHA-256 $SHA256" >&2; exit 1; }
echo "frr_$UPSTREAM.orig.tar.xz: SHA-256 good and named in FRR's signed $DSC"

# The source tree, with the recipe's debian/ in place of FRR's own.
# dpkg-buildpackage applies Debian's patches (debian/patches) itself.
TREE=$WORK/frr-$UPSTREAM
rm -rf "$TREE"
tar -C "$WORK" -xJf "$TAR"
[ -d "$TREE" ] || { echo "the tarball holds no frr-$UPSTREAM/" >&2; exit 1; }
rm -rf "$TREE/debian"
cp -a "$SRC/debian" "$TREE/debian"
cd "$TREE"
LOG=$WORK/build-$VERSION.log
echo "building $VERSION (log: $LOG)"
# -J: as many jobs as the machine has processors (the build and the test
# suite are long one at a time).
dpkg-buildpackage -b -us -uc -J"$(nproc)" > "$LOG" 2>&1 || { tail -40 "$LOG" >&2; echo "the build failed: $LOG" >&2; exit 1; }
cd "$WORK"
sha256sum *_"$VERSION"_*.deb > "SHA256SUMS-$VERSION"
echo "packages of $VERSION in $WORK; checksums in SHA256SUMS-$VERSION"
