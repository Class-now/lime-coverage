#!/bin/bash
# Compress the published LiME images (xz, kept next to the originals) and hash them.
set -euo pipefail
cd /mnt/e/contest-data/1231-volatility
mkdir -p pub
for f in real-complete.lime real-interrupted.lime real-boundary-cut.lime; do
  xz -T6 -6 -c "$f" > "pub/$f.xz.tmp" && mv "pub/$f.xz.tmp" "pub/$f.xz"
done
cd pub && sha256sum *.xz > SHA256SUMS.xz.txt && ls -l
