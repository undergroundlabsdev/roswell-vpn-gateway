#!/bin/sh
# Builds the gateway's strongSwan packages (D329, D330): upstream's signed
# release tarball, with Debian's packaging adapted to it (debian/ beside
# this script). See README.md here.
# Usage: build.sh <work dir>
# The tarball is fetched into <work dir> if it is not there, and checked
# against the SHA-256 below and upstream's signature by the key in
# debian/upstream/signing-key.asc; the packages are written into <work dir>.
# Needs Debian's build dependencies (apt-get build-dep strongswan, on
# trixie) and dpkg-dev; the test suite runs.
set -eu
UPSTREAM=6.2.0
SHA256=d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c
# Upstream's release key (Andreas Steffen), the key of D78.
FPR=948F158A4E76A27BF3D07532DF42C170B34DBA77
URL=https://download.strongswan.org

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

TAR=$WORK/strongswan_$UPSTREAM.orig.tar.bz2
SIG=$TAR.sig
[ -f "$TAR" ] || wget -q -O "$TAR" "$URL/strongswan-$UPSTREAM.tar.bz2"
[ -f "$SIG" ] || wget -q -O "$SIG" "$URL/strongswan-$UPSTREAM.tar.bz2.sig"
[ "$(sha256sum "$TAR" | cut -d' ' -f1)" = "$SHA256" ] || { echo "$TAR: SHA-256 does not match" >&2; exit 1; }

# The signature, against the key in the recipe and nothing else.
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
GNUPGHOME=$TMP gpg --batch --quiet --import "$SRC/debian/upstream/signing-key.asc" 2>/dev/null
GNUPGHOME=$TMP gpg --batch --with-colons --list-keys | grep -q "^fpr:::::::::$FPR:" ||
	{ echo "debian/upstream/signing-key.asc is not the key $FPR" >&2; exit 1; }
GNUPGHOME=$TMP gpg --batch --export "$FPR" > "$TMP/upstream.gpg"
gpgv --status-fd 1 --keyring "$TMP/upstream.gpg" "$SIG" "$TAR" 2>/dev/null | grep -q "^\[GNUPG:\] VALIDSIG $FPR " ||
	{ echo "$TAR: upstream's signature does not verify" >&2; exit 1; }
echo "strongswan-$UPSTREAM.tar.bz2: SHA-256 and upstream's signature good"

# The source tree, with the recipe's debian/ in it. dpkg-buildpackage
# applies Debian's patches (debian/patches) itself.
TREE=$WORK/strongswan-$UPSTREAM
rm -rf "$TREE"
tar -C "$WORK" -xjf "$TAR"
[ -d "$TREE" ] || { echo "the tarball holds no strongswan-$UPSTREAM/" >&2; exit 1; }
cp -a "$SRC/debian" "$TREE/debian"
cd "$TREE"
LOG=$WORK/build-$VERSION.log
echo "building $VERSION (log: $LOG)"
dpkg-buildpackage -b -us -uc > "$LOG" 2>&1 || { tail -40 "$LOG" >&2; echo "the build failed: $LOG" >&2; exit 1; }
cd "$WORK"
sha256sum *_"$VERSION"_*.deb > "SHA256SUMS-$VERSION"
echo "packages of $VERSION in $WORK; checksums in SHA256SUMS-$VERSION"
