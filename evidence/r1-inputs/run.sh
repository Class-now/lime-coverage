#!/bin/bash
# R-1: what does Volatility 3 stack for truncated LiME files given with -f (no symbols)?
# usage: bash run.sh VOL_EXE CASE_DIR [REAL_IMAGE ...] > ../stacker-behavior.txt
VOL=$1; shift
CASES=$1; shift
HERE=$(cd "$(dirname "$0")/../r1-probe" && pwd)
echo "# R-1 stacker behaviour"
echo "# $("$VOL" --help 2>&1 | head -1 | tr -d '\r') ; python $(python -c 'import sys;print(sys.version.split()[0])')"
echo "# date $(date -Iseconds)"
for f in "$CASES"/*.lime "$@"; do
  echo
  echo "## $(basename "$f") ($(stat -c %s "$f") bytes)"
  echo '$ vol -vvv -q -f '"$(basename "$f")"' layerprobe.LayerProbe'
  "$VOL" -vvv -q -p "$HERE" -f "$f" layerprobe.LayerProbe 2>&1 | tr -d '\r' \
    | grep -E 'Stacked|stacking|Exception during|LimeFormat|Layer|primary|Unsatisfied|^[ *]*(memory_layer|base_layer|LimeLayer|FileLayer)|LayerClass|layer_name|Elf64|AVML' \
    | grep -v '^DEBUG.*Importing' | head -40
  echo "exit=${PIPESTATUS[0]}"
done
