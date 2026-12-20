#!/bin/sh
# Builds the signed apt repository from the packages in dist/ (INSTALL §1).
# Usage: make-repo.sh <dist dir> <repository dir> <gnupg home> <strongswan dir> <frr dir>
# Layout: <repository dir>/debian, suite "trixie", component "main" (D68).
# The repository is signed with the signing subkey of the key in <gnupg home>;
# apt checks that signature, so the packages themselves carry none.
# <strongswan dir> and <frr dir> hold the project's strongSwan (D330) and
# FRR (D347) packages, which the product requires, each with its
# SHA256SUMS; they go into the repository beside the product's, as they
# are (never rebuilt).
set -e
SRC=$(cd "$(dirname "$0")" && pwd)
DIST=$(cd "$1" && pwd); REPO=$2/debian; export GNUPGHOME=$3; SWAN=$4; FRR=$5
SUITE=trixie; COMP=main
[ -n "$DIST" ] && [ -n "$2" ] && [ -d "$GNUPGHOME" ] && [ -d "$SWAN" ] && [ -d "$FRR" ] ||
	{ echo "usage: $0 <dist> <repo> <gnupg home> <strongswan dir> <frr dir>" >&2; exit 2; }
for d in "$SWAN" "$FRR"; do
	(cd "$d" && sha256sum -c --quiet SHA256SUMS) || { echo "the packages in $d do not match their SHA256SUMS" >&2; exit 1; }
	[ "$(ls "$d"/*.deb | wc -l)" = "$(wc -l < "$d/SHA256SUMS")" ] || { echo "$d holds packages that SHA256SUMS does not name" >&2; exit 1; }
done

rm -rf "$REPO.new"
mkdir -p "$REPO.new/pool/$COMP"
cp "$DIST"/*.deb "$SWAN"/*.deb "$FRR"/*.deb "$REPO.new/pool/$COMP/"
cd "$REPO.new"
for arch in $(ls pool/$COMP | sed -n 's/.*_\([a-z0-9]*\)\.deb$/\1/p' | sort -u); do
	mkdir -p dists/$SUITE/$COMP/binary-$arch
	apt-ftparchive --arch $arch packages pool/$COMP > dists/$SUITE/$COMP/binary-$arch/Packages
	gzip -9 -k dists/$SUITE/$COMP/binary-$arch/Packages
	ARCHS="$ARCHS $arch"
done
# By hash (D324): each index is also kept under by-hash/SHA256/<digest>,
# and apt fetches it there. Those paths never change, so a cache in front
# of the repository can never pair a new InRelease with an old Packages.
apt-ftparchive -o APT::FTPArchive::DoByHash=true \
	-o APT::FTPArchive::Release::Origin="Roswell VPN Gateway" \
	-o APT::FTPArchive::Release::Label="Roswell VPN Gateway" \
	-o APT::FTPArchive::Release::Suite=$SUITE \
	-o APT::FTPArchive::Release::Codename=$SUITE \
	-o APT::FTPArchive::Release::Components=$COMP \
	-o APT::FTPArchive::Release::Architectures="$(echo $ARCHS)" \
	release dists/$SUITE > Release.tmp
mv Release.tmp dists/$SUITE/Release
gpg --batch --yes --clearsign -o dists/$SUITE/InRelease dists/$SUITE/Release
gpg --batch --yes --detach-sign --armor -o dists/$SUITE/Release.gpg dists/$SUITE/Release
gpg --export > roswell-archive-keyring.gpg
cd ..

# The install script, with the key and its digest written into it. A lab
# build (REPO_URL not HTTPS) is marked as such; the published script
# refuses any address that is not HTTPS.
URL=${REPO_URL:-https://downloads.undergroundlabs.dev/roswell-vpn-gateway/debian}
case "$URL" in https://*) LAB=no ;; *) LAB=lab ;; esac
FPR=$(gpg --list-keys --with-colons | awk -F: '/^fpr/{print $10; exit}')
SUM=$(sha256sum "$REPO.new/roswell-archive-keyring.gpg" | cut -d' ' -f1)
base64 "$REPO.new/roswell-archive-keyring.gpg" > "$REPO.new/.key.b64"
sed -e "s|@REPO_URL@|$URL|" -e "s|@KEY_SHA256@|$SUM|" -e "s|@KEY_FPR@|$FPR|" -e "s|@LAB@|$LAB|" \
	-e "/@KEY_BASE64@/{r $REPO.new/.key.b64" -e "d}" "$SRC/install.sh.in" > "$(dirname "$REPO")/install.sh"
rm -f "$REPO.new/.key.b64"
sh -n "$(dirname "$REPO")/install.sh"
rm -rf "$REPO.old"; [ -d "$REPO" ] && mv "$REPO" "$REPO.old"; mv "$REPO.new" "$REPO"; rm -rf "$REPO.old"
echo "repository built in $REPO"
