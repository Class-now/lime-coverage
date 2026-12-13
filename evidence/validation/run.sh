#!/bin/bash
# R-7: every number in VALIDATION.md comes from one of these outputs.
# usage: bash run.sh VOL DATA_DIR   (DATA_DIR: the files from the images-2026-12 release, xz -d'ed, plus isf/)
VOL=$1; D=$2
HERE=$(cd "$(dirname "$0")" && pwd); PLUGINS=$HERE/../../plugins
CACHE=$(mktemp -d); trap 'rm -rf "$CACHE"' EXIT
run() { # run NAME args...
  out=$HERE/$1.txt; shift
  { echo "\$ vol -p plugins $*" | sed "s#$D/##g"; "$VOL" -q --cache-path "$CACHE" -p "$PLUGINS" "$@" 2>&1 | tr -d '\r'; echo "exit=${PIPESTATUS[0]}"; } > "$out"
}
run complete          -f "$D/real-complete.lime"       limecoverage.Coverage --iomem "$D/iomem-complete.txt" --digest "$D/real-complete.lime.sha256" --zero-tail
run interrupted       -f "$D/real-interrupted.lime"    limecoverage.Coverage --iomem "$D/iomem-complete.txt" --digest "$D/real-interrupted.lime.sha256"
run interrupted-json  -r json -f "$D/real-interrupted.lime" limecoverage.Coverage --iomem "$D/iomem-complete.txt"
run boundary-cut      -f "$D/real-boundary-cut.lime"   limecoverage.Coverage --iomem "$D/iomem-complete.txt"
run boundary-cut-noplan -f "$D/real-boundary-cut.lime" limecoverage.Coverage
run timeout-padded    -f "$D/real-timeout-padded.lime" limecoverage.Coverage --iomem "$D/iomem-timeout-padded.txt" --digest "$D/real-timeout-padded.lime.sha256" --zero-tail
run plan-from-iomem   limecoverage.Plan --iomem "$D/iomem-complete.txt"
run plan-from-linux-iomem limecoverage.Plan --linux-iomem "$D/linux-iomem.json"
run kernel-complete   -s "$D/isf" -f "$D/real-complete.lime"    limecoverage.KernelCoverage
run kernel-interrupted -s "$D/isf" -f "$D/real-interrupted.lime" limecoverage.KernelCoverage
[ -f "$D/real.elf" ]  && run elf  -f "$D/real.elf"  limecoverage.Coverage --iomem "$D/iomem-avml.txt"
# real-elf-cut.elf = head -c 1200000000 real.elf
[ -f "$D/real-elf-cut.elf" ] && run elf-cut -f "$D/real-elf-cut.elf" limecoverage.Coverage --iomem "$D/iomem-avml.txt"
[ -f "$D/real.avml" ] && run avml -f "$D/real.avml" limecoverage.Coverage --iomem "$D/iomem-avml.txt"
[ -f "$D/real-snappy.avml" ] && run avml-snappy -f "$D/real-snappy.avml" limecoverage.Coverage --iomem "$D/iomem-avml.txt"
echo done
