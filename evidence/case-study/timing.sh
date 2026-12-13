#!/bin/bash
# How long limecoverage.Coverage takes on the real captures (the numbers quoted in docs/CASE-STUDY.md).
# usage: bash timing.sh VOL DATA_DIR "MACHINE DESCRIPTION" > timing.txt
#   VOL       the vol executable of a venv with Volatility 3
#   DATA_DIR  the files of the images-2026-12 release, xz -d'ed
# Wall-clock time of the whole command (Python start-up, Volatility's automagic, the plugin), measured
# with date +%s%N around it. The cache folder is new, so run 1 of the first command also builds
# Volatility's plugin and symbol cache; runs 2-4 show the steady state. The files had been read before,
# so the operating system's file cache was warm.
VOL=$1; D=$2; MACHINE=${3:-}
HERE=$(cd "$(dirname "$0")" && pwd); PLUGINS=$HERE/../../plugins
CACHE=$(mktemp -d); trap 'rm -rf "$CACHE"' EXIT
PY=$(dirname "$VOL")/python
echo "# $(date -Iseconds)"
echo "# machine: $MACHINE"
echo "# $("$PY" -c "import volatility3.framework as f, sys, platform; print('volatility3', f.constants.PACKAGE_VERSION, 'python', sys.version.split()[0], platform.system())" | tr -d '\r')"
size() { wc -c < "$1" | tr -d ' \r'; }
timeit() { # timeit LABEL RUNS args...
  label=$1; runs=$2; shift 2
  echo; echo "\$ vol -q -p plugins $*" | sed "s#$D/##g"
  for i in $(seq 1 "$runs"); do
    t0=$(date +%s%N)
    "$VOL" -q --cache-path "$CACHE" -p "$PLUGINS" "$@" > "$CACHE/out.txt" 2>&1; code=$?
    t1=$(date +%s%N)
    summary=$(tr -d '\r' < "$CACHE/out.txt" | grep '^summary' | cut -f2,5,8 | tr '\t' ' ')
    ms=$(( (t1 - t0) / 1000000 ))
    echo "run $i: $(( ms / 1000 )).$(printf '%03d' $(( ms % 1000 ))) s  exit=$code  summary: $summary"
  done
}
I=$D/real-interrupted.lime; C=$D/real-complete.lime
echo "# real-interrupted.lime $(size "$I") bytes, real-complete.lime $(size "$C") bytes"
timeit interrupted 4 -f "$I" limecoverage.Coverage --iomem "$D/iomem-complete.txt"
timeit interrupted-digest 3 -f "$I" limecoverage.Coverage --iomem "$D/iomem-complete.txt" --digest "$D/real-interrupted.lime.sha256"
timeit complete 3 -f "$C" limecoverage.Coverage --iomem "$D/iomem-complete.txt"
timeit complete-digest 3 -f "$C" limecoverage.Coverage --iomem "$D/iomem-complete.txt" --digest "$D/real-complete.lime.sha256"
# KernelCoverage needs symbols: run 1 is the first symbol-based run on this image with this cache (Volatility scans the
# image for the kernel banner and reads the symbol file), run 2 reuses the cache.
timeit kernel 2 -s "$D/isf" -f "$C" limecoverage.KernelCoverage
