#!/bin/sh
# Builds the Roswell VPN Gateway install ISO (D302, D303) with Debian's
# simple-cdd: Debian 13's installer, kernel and boot loader unchanged, and
# every package a gateway installs, so that the install fetches nothing.
# Building needs the network (Debian's mirror); installing does not.
#
# Usage: make-iso.sh <dist dir> <work dir> <gnupg home> <version> <repo url>
# The image and its signed SHA256SUMS are written into <dist dir>/iso.
set -eu
SRC=$(cd "$(dirname "$0")" && pwd)
DIST=$(cd "$1" && pwd); WORK=$2; export GNUPGHOME=$3; VERSION=$4; URL=$5
[ -d "$GNUPGHOME" ] || { echo "no signing key in $GNUPGHOME" >&2; exit 2; }
ls "$DIST"/roswell-vpn-gateway_*_amd64.deb >/dev/null

mkdir -p "$WORK/profiles" "$WORK/local"
rm -f "$WORK"/local/*.deb "$WORK"/profiles/*
cp "$DIST"/roswell-vpn-gateway_*_amd64.deb "$WORK/local/"
cp "$SRC"/profiles/default.preseed "$SRC"/profiles/roswell.description \
   "$SRC"/profiles/roswell.packages "$SRC"/profiles/roswell.downloads "$WORK/profiles/"

# The post-install script, with the product's key and repository in it.
KEYTMP=$(mktemp)
trap 'rm -f "$KEYTMP" "$KEYTMP.b64"' EXIT
gpg --export > "$KEYTMP"
SUM=$(sha256sum "$KEYTMP" | cut -d' ' -f1)
base64 "$KEYTMP" > "$KEYTMP.b64"
sed -e "s|@REPO_URL@|$URL|" -e "s|@KEY_SHA256@|$SUM|" \
	-e "/@KEY_BASE64@/{r $KEYTMP.b64" -e "d}" "$SRC/profiles/roswell.postinst.in" > "$WORK/profiles/roswell.postinst"
chmod 755 "$WORK/profiles/roswell.postinst"
sh -n "$WORK/profiles/roswell.postinst"

# Debian 13's installer for amd64, verified as simple-cdd would: the
# Release file against Debian's archive key, the installer's SHA256SUMS
# against the Release file, each file against SHA256SUMS. simple-cdd 0.6.9
# would also fetch the i386 installer, which Debian 13 no longer has; with
# the installer given, it does not, and 32-bit UEFI is left out (D310).
MIRROR_URL=http://deb.debian.org/debian
DI=$WORK/installer/amd64
rm -rf "$WORK/installer" "$WORK/di-tmp"
mkdir -p "$DI/images" "$WORK/di-tmp"
wget -q -O "$WORK/di-tmp/Release" "$MIRROR_URL/dists/trixie/Release"
wget -q -O "$WORK/di-tmp/Release.gpg" "$MIRROR_URL/dists/trixie/Release.gpg"
gpgv --keyring /usr/share/keyrings/debian-archive-keyring.gpg "$WORK/di-tmp/Release.gpg" "$WORK/di-tmp/Release" 2>/dev/null ||
	{ echo "Debian's Release file does not verify" >&2; exit 1; }
SUMS=main/installer-amd64/current/images/SHA256SUMS
WANT=$(awk -v f="$SUMS" '/^SHA256:/{s=1;next} /^[A-Za-z]/{s=0} s && $3==f {print $1}' "$WORK/di-tmp/Release")
[ -n "$WANT" ] || { echo "the Release file names no $SUMS" >&2; exit 1; }
wget -q -O "$DI/images/SHA256SUMS" "$MIRROR_URL/dists/trixie/$SUMS"
[ "$(sha256sum "$DI/images/SHA256SUMS" | cut -d' ' -f1)" = "$WANT" ] || { echo "the installer's SHA256SUMS does not match" >&2; exit 1; }
grep ' ./cdrom/' "$DI/images/SHA256SUMS" | while read -r sum rel; do
	rel=${rel#./}
	mkdir -p "$DI/images/$(dirname "$rel")"
	wget -q -O "$DI/images/$rel" "$MIRROR_URL/dists/trixie/main/installer-amd64/current/images/$rel"
	echo "$sum  $DI/images/$rel"
done | sha256sum -c --quiet

# The mirror is kept between builds; the product's package in it is
# replaced, as a package rebuilt under the same version differs.
if [ -d "$WORK/tmp/mirror/db" ]; then
	reprepro -b "$WORK/tmp/mirror" remove trixie roswell-vpn-gateway >/dev/null 2>&1 || true
	reprepro -b "$WORK/tmp/mirror" deleteunreferenced >/dev/null 2>&1 || true
fi

cd "$WORK"
rm -rf images
{
	cat "$SRC/roswell.conf"
	echo "custom_installer=\"$WORK/installer\""
	echo "export DISABLE_UEFI_32=1"
	echo "export SPLASHPNG=\"$SRC/../packaging/roswell-ufo.png\""
	echo "export DISKINFO=\"Roswell VPN Gateway $VERSION (Debian 13)\""
} > "$WORK/build.conf"
SCDD="build-simple-cdd --conf $WORK/build.conf --dist trixie --local-packages $WORK/local --logfile $WORK/build.log --quiet"
$SCDD --mirror-only

# The firmware for network cards goes on the disc (FORCE_FIRMWARE), for
# which debian-cd reads Debian's firmware metadata (dep11), which a
# mirror made by reprepro lacks: each file is taken from Debian and
# checked against the verified Release file.
for comp in main non-free-firmware; do
	f=$comp/dep11/Components-amd64.yml.gz
	want=$(awk -v f="$f" '/^SHA256:/{s=1;next} /^[A-Za-z]/{s=0} s && $3==f {print $1}' "$WORK/di-tmp/Release")
	[ -n "$want" ] || { echo "the Release file names no $f" >&2; exit 1; }
	mkdir -p "$WORK/tmp/mirror/dists/trixie/$comp/dep11"
	wget -q -O "$WORK/tmp/mirror/dists/trixie/$f" "$MIRROR_URL/dists/trixie/$f"
	[ "$(sha256sum "$WORK/tmp/mirror/dists/trixie/$f" | cut -d' ' -f1)" = "$want" ] || { echo "$f does not match" >&2; exit 1; }
done
rm -rf "$WORK/di-tmp"

$SCDD --build-only
IMG=$(ls images/*.iso | head -1)

# The boot menus (D311), under the product's name. The default, after 60
# seconds, is the gateway installed on this machine's disk: a disc left in
# the drive, or a stick left in a port, never installs over a gateway by
# itself; Install is chosen on purpose. Only the text installer is
# offered. The disc's boot records are kept (replay); only the menu files
# change.
POST="$WORK/post"
rm -rf "$POST"; mkdir -p "$POST"
xorriso -osirrox on -indev "$IMG" -extract /boot/grub "$POST/grub" -extract /isolinux "$POST/isolinux" >/dev/null 2>&1
chmod -R u+w "$POST"
TITLE="Roswell VPN Gateway $VERSION"
SUB="Installer, built on Debian GNU/Linux 13"
# GRUB (UEFI): every graphical entry goes, wherever it is in the menus.
awk -v title="$TITLE" '
	skip { if ($0 ~ /^[ \t]*}[ \t]*$/ && match($0, /[^ \t]/) == ind) skip = 0; next }
	/menuentry .*Graphical/ { skip = 1; ind = match($0, /[^ \t]/); next }
	!done && /^set theme=/ {
		print "set default=0"; print "set timeout=60"; print
		# The installed system, through its own signed boot loader (so
		# Secure Boot holds), found by the path the installer gave it.
		print "menuentry --hotkey=h \047Boot the installed gateway (hard disk)\047 {"
		print "    if search --no-floppy --file --set=root /EFI/debian/grubx64.efi; then"
		print "        chainloader /EFI/debian/grubx64.efi"
		print "    else"
		print "        echo \"No installed Roswell VPN Gateway was found on this machine.\""
		print "        echo \"Choose Install to install one; it uses the first disk whole.\""
		print "        sleep 10"
		print "    fi"
		print "}"
		done = 1; next }
	{ print }' "$POST/grub/grub.cfg" > "$POST/grub/grub.cfg.new"
mv "$POST/grub/grub.cfg.new" "$POST/grub/grub.cfg"
grep -q 'Graphical' "$POST/grub/grub.cfg" && { echo "a graphical entry is left in grub.cfg" >&2; exit 1; }
for f in "$POST"/grub/theme/*; do
	[ -f "$f" ] && sed -i -e "s|Debian GNU/Linux 13|$TITLE|g" -e "s|Debian GNU/Linux UEFI Installer menu|$SUB|g" "$f"
done
# isolinux (BIOS): the same.
for f in "$POST"/isolinux/*.cfg; do
	sed -i -e '/^include gtk.cfg/d' -e '/^include adgtk.cfg/d' -e '/^include spkgtk.cfg/d' \
		-e "s|Debian GNU/Linux installer menu (BIOS mode)|$TITLE: $SUB (BIOS)|g" "$f"
done
# The first hard disk first, and by default.
awk '!done && /^include / { print "label harddisk"; print "\tmenu label ^Boot the installed gateway (hard disk)"; print "\tmenu default"; print "\tlocalboot 0x80"; done = 1 } { print }' \
	"$POST/isolinux/menu.cfg" > "$POST/isolinux/menu.cfg.new" && mv "$POST/isolinux/menu.cfg.new" "$POST/isolinux/menu.cfg"
for f in "$POST"/isolinux/*.cfg; do
	[ "$f" = "$POST/isolinux/menu.cfg" ] || sed -i '/^[[:space:]]*menu default/d' "$f"
done
sed -i -e 's/^default .*/default vesamenu.c32/' -e 's/^timeout .*/timeout 600/' "$POST/isolinux/isolinux.cfg"
grep -q '^timeout' "$POST/isolinux/isolinux.cfg" || echo "timeout 600" >> "$POST/isolinux/isolinux.cfg"
xorriso -indev "$IMG" -outdev "$IMG.post" -boot_image any replay \
	-map "$POST/grub" /boot/grub -map "$POST/isolinux" /isolinux >/dev/null 2>&1
mv "$IMG.post" "$IMG"
OUT="$DIST/iso"
mkdir -p "$OUT"
NAME="roswell-vpn-gateway-$VERSION-amd64.iso"
cp "$IMG" "$OUT/$NAME"
cd "$OUT"
sha256sum "$NAME" > SHA256SUMS
gpg --batch --yes --detach-sign --armor -o SHA256SUMS.asc SHA256SUMS
ls -l "$OUT"
