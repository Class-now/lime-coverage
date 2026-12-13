#!/bin/bash
# R-5 / R-13: what existing tools say about the real captures. usage: bash run.sh VOL DATA_DIR
# DATA_DIR holds real-*.lime, *.sha256, iomem-complete.txt and isf/ (see ../../VALIDATION.md).
VOL=$1; D=$2
HERE=$(cd "$(dirname "$0")" && pwd); CS=$HERE/../case-study
# a private symbol cache: Volatility's shared cache can go stale between runs that use different -s folders
CACHE=$(mktemp -d); trap 'rm -rf "$CACHE"' EXIT
run() { # run OUTFILE args...
  out=$1; shift
  { echo "\$ vol $*" | sed "s#$D/##g"; start=$(date +%s); "$VOL" --cache-path "$CACHE" "$@" 2>&1 | tr -d '\r'; echo "exit=${PIPESTATUS[0]} seconds=$(( $(date +%s) - start ))"; } > "$out"
}
for img in real-complete real-interrupted real-boundary-cut; do
  run "$HERE/banners-$img.txt" -q -f "$D/$img.lime" banners.Banners
  run "$CS/pslist-$img.txt" -q -s "$D/isf" -f "$D/$img.lime" linux.pslist
  run "$CS/lsmod-$img.txt" -q -s "$D/isf" -f "$D/$img.lime" linux.lsmod
done
# layerwriter: copy the primary layer out; does it notice that the payload is short?
T=$(mktemp -d -p "$D"); (cd "$T" && run "$HERE/layerwriter-real-interrupted.txt" -q -f "$D/real-interrupted.lime" layerwriter.LayerWriter); (cd "$T" && for f in *; do echo "$(wc -c < "$f" | tr -d ' ') bytes written to $f"; done) >> "$HERE/layerwriter-real-interrupted.txt"; rm -rf "$T"
# LiME's own digest, checked by hand
{ echo "\$ sha256sum real-interrupted.lime; cat real-interrupted.lime.sha256"; (cd "$D" && sha256sum real-interrupted.lime && cat real-interrupted.lime.sha256 && echo); } > "$HERE/lime-digest-real-interrupted.txt"
echo done
