#!/bin/sh
# Builds the signed apt repository from the packages in dist/ (INSTALL §1).
# Usage: make-repo.sh <dist dir> <repository dir> <gnupg home>
# Layout: <repository dir>/debian, suite "trixie", component "main" (D68).
# The repository is signed with the signing subkey of the key in <gnupg home>;
# apt checks that signature, so the packages themselves carry none.
set -e
SRC=$(cd "$(dirname "$0")" && pwd)
DIST=$(cd "$1" && pwd); REPO=$2/debian; export GNUPGHOME=$3
SUITE=trixie; COMP=main
[ -n "$DIST" ] && [ -n "$2" ] && [ -d "$GNUPGHOME" ] || { echo "usage: $0 <dist> <repo> <gnupg home>" >&2; exit 2; }

rm -rf "$REPO.new"
mkdir -p "$REPO.new/pool/$COMP"
cp "$DIST"/*.deb "$REPO.new/pool/$COMP/"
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
