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
# The page at .../iso/ itself: R2 lists no directory and serves no
# index.html for one, but it serves an object whose key ends in "/". The
# page lists every image the bucket holds (nothing is deleted, so earlier
# versions stay), the one SHA256SUMS names first.
iso_index() {
	tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
	curl -s -f --max-time 60 --aws-sigv4 "aws:amz:auto:s3" --user "$R2_ACCESS_KEY_ID:$R2_SECRET_ACCESS_KEY" \
		"$R2_ENDPOINT/$R2_BUCKET?list-type=2&prefix=$R/iso/" >"$tmp/list.xml" || { echo "listing of $R/iso/ failed" >&2; exit 1; }
	grep -q '<IsTruncated>false</IsTruncated>' "$tmp/list.xml" || { echo "listing of $R/iso/ is not complete" >&2; exit 1; }
	current=$(awk '{print $2}' $R/iso/SHA256SUMS | head -n 1)
	sum=$(awk '{print $1}' $R/iso/SHA256SUMS | head -n 1)
	# One object a line; R2 gives Size before LastModified, S3 after.
	sed 's/<Contents>/\n/g' "$tmp/list.xml" | sed -n '/<Key>'"$R"'\/iso\/[^<]*\.iso<\/Key>/{
		s|.*<Key>'"$R"'/iso/\([^<]*\)</Key>.*|\1|p
	}' >"$tmp/names"
	# The listing ends without a newline: the last name is read all the same.
	while read -r n || [ -n "$n" ]; do
		o=$(sed 's/<Contents>/\n/g' "$tmp/list.xml" | grep -F "<Key>$R/iso/$n</Key>")
		d=$(printf '%s' "$o" | sed -n 's|.*<LastModified>\([0-9-]*\)T.*|\1|p')
		z=$(printf '%s' "$o" | sed -n 's|.*<Size>\([0-9]*\)</Size>.*|\1|p')
		echo "$n $d $z"
	done <"$tmp/names" \
		| sort -rV >"$tmp/isos"
	grep -q "^$current " "$tmp/isos" || { echo "$current is not in the bucket" >&2; exit 1; }
	row() { awk -v n="$1" '$1 == n { printf "<tr><td><a href=\"%s\">%s</a></td><td>%s</td><td>%d MB</td></tr>\n", $1, $1, $2, $3 / 1048576 }' "$tmp/isos"; }
	{
		cat <<-EOT
		<!DOCTYPE html>
		<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
		<title>Roswell VPN Gateway: install ISO</title>
		<style>body{font:16px/1.5 system-ui,sans-serif;max-width:46em;margin:2em auto;padding:0 1em;color:#1c1c1c;background:#fff}
		table{border-collapse:collapse}td,th{padding:.25em 1.2em .25em 0;text-align:left}code{word-break:break-all}
		@media(prefers-color-scheme:dark){body{color:#ddd;background:#161616}a{color:#8ab4f8}}</style></head><body>
		<h1>Roswell VPN Gateway: install ISO</h1>
		<p>The current image, its checksum and the checksum's signature (made with the
		<a href="../debian/roswell-archive-keyring.gpg">repository signing key</a>).
		<a href="https://undergroundlabs.dev/roswell-vpn-gateway/install.html#iso">How to check and install it.</a></p>
		<table><tr><th>File</th><th>Published</th><th>Size</th></tr>
		EOT
		row "$current"
		cat <<-EOT
		</table>
		<p>SHA-256: <code>$sum</code><br><a href="SHA256SUMS">SHA256SUMS</a> · <a href="SHA256SUMS.asc">SHA256SUMS.asc</a></p>
		<h2>Earlier versions</h2>
		<p>Kept for reference; <code>SHA256SUMS</code> names the current image only.</p>
		<table><tr><th>File</th><th>Published</th><th>Size</th></tr>
		EOT
		awk -v c="$current" '$1 != c {print $1}' "$tmp/isos" | while read -r n; do row "$n"; done
		echo '</table></body></html>'
	} >"$tmp/index.html"
	code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 --retry 3 -X PUT \
		--aws-sigv4 "aws:amz:auto:s3" --user "$R2_ACCESS_KEY_ID:$R2_SECRET_ACCESS_KEY" \
		-H "Content-Type: text/html; charset=utf-8" -H "Cache-Control: public, max-age=60" \
		--data-binary @"$tmp/index.html" "$R2_ENDPOINT/$R2_BUCKET/$R/iso/")
	[ "$code" = 200 ] || { echo "upload of the page $R/iso/ failed: HTTP $code" >&2; exit 1; }
	echo "  $R/iso/ (page)"
}
for f in $R/debian/pool/*/*.deb; do put "$f" application/vnd.debian.binary-package "$FOREVER"; done
if [ -d $R/iso ]; then
	for f in $R/iso/*.iso; do put "$f" application/x-iso9660-image "$FOREVER"; done
	put $R/iso/SHA256SUMS "text/plain; charset=utf-8" "public, max-age=60"
	put $R/iso/SHA256SUMS.asc "text/plain; charset=utf-8" "public, max-age=60"
	iso_index
fi
find $R/debian/dists -path '*/by-hash/*' -type f | while read -r f; do put "$f" application/octet-stream "$FOREVER"; done
put $R/debian/roswell-archive-keyring.gpg application/pgp-keys "public, max-age=3600"
find $R/debian/dists -type f ! -path '*/by-hash/*' ! -name 'Release*' ! -name InRelease | while read -r f; do
	case $f in *.gz) t=application/gzip ;; *) t="text/plain; charset=utf-8" ;; esac
	put "$f" "$t" "public, max-age=60"
done
for f in Release Release.gpg InRelease; do put $R/debian/dists/trixie/$f "text/plain; charset=utf-8" "public, max-age=60"; done
echo "published to $R2_BUCKET"
