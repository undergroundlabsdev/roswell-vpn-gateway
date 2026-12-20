#!/bin/sh
# Publishes the repository and the ISO to the download host (D324): an R2
# bucket behind https://downloads.undergroundlabs.dev, through its S3 API.
# Usage: publish.sh <site dir> <r2.env>
#   <site dir>: the project's directory as make repo and make iso leave it,
#               roswell-vpn-gateway/{debian,iso}; install.sh in it goes to
#               the website, not here.
#   <r2.env>:   R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_ENDPOINT, R2_BUCKET.
# Order matters, as a mirror's does: packages, images and the by-hash
# indexes first, InRelease last, so that no client is shown an index whose
# files are not there yet. Nothing is deleted: a client that still holds
# an older InRelease finds everything it names.
set -e
SITE=$1; ENV=$2
[ -d "$SITE/roswell-vpn-gateway/debian" ] && [ -r "$ENV" ] || { echo "usage: $0 <site dir> <r2.env>" >&2; exit 2; }
set -a; . "$ENV"; set +a
cd "$SITE"
FOREVER="public, max-age=31536000, immutable"
put() { # <path> <content type> <cache control>
	# The S3 signature encodes "+" (the strongSwan packages' "+N", D330) as
	# %2B, and curl signs the path as written: so it is written so ("~" is
	# signed as it is, and stays).
	key=$(printf '%s' "$1" | sed 's/+/%2B/g')
	code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 1800 --retry 3 \
		--aws-sigv4 "aws:amz:auto:s3" --user "$R2_ACCESS_KEY_ID:$R2_SECRET_ACCESS_KEY" \
		-H "Content-Type: $2" -H "Cache-Control: $3" --upload-file "$1" "$R2_ENDPOINT/$R2_BUCKET/$key")
	[ "$code" = 200 ] || { echo "upload of $1 failed: HTTP $code" >&2; exit 1; }
	echo "  $1"
}
R=roswell-vpn-gateway
for f in $R/debian/pool/*/*.deb; do put "$f" application/vnd.debian.binary-package "$FOREVER"; done
if [ -d $R/iso ]; then
	for f in $R/iso/*.iso; do put "$f" application/x-iso9660-image "$FOREVER"; done
	put $R/iso/SHA256SUMS "text/plain; charset=utf-8" "public, max-age=60"
	put $R/iso/SHA256SUMS.asc "text/plain; charset=utf-8" "public, max-age=60"
fi
find $R/debian/dists -path '*/by-hash/*' -type f | while read -r f; do put "$f" application/octet-stream "$FOREVER"; done
put $R/debian/roswell-archive-keyring.gpg application/pgp-keys "public, max-age=3600"
find $R/debian/dists -type f ! -path '*/by-hash/*' ! -name 'Release*' ! -name InRelease | while read -r f; do
	case $f in *.gz) t=application/gzip ;; *) t="text/plain; charset=utf-8" ;; esac
	put "$f" "$t" "public, max-age=60"
done
for f in Release Release.gpg InRelease; do put $R/debian/dists/trixie/$f "text/plain; charset=utf-8" "public, max-age=60"; done
echo "published to $R2_BUCKET"
