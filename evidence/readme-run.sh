#!/bin/bash
# Unpack the ZIP into an empty folder, make an empty venv, install from requirements.txt and run
# every command of README.md, top to bottom, then the two test commands. Prints a transcript with
# the ZIP's SHA-256, every exit code and a count at the end.
# usage: bash readme-run.sh PYTHON ZIP [DATA_DIR] > transcript.txt
#   DATA_DIR: the unpacked images-2026-12 release plus isf/ (VALIDATION.md, "Reproduce"). Without it
#   the commands that need the real captures are left out and the real-capture tests are skipped.
# The transcript is kept outside the ZIP (it names the ZIP's own hash): it is attached to the
# GitHub release of the same version as readme-run-<version>.txt.
set -u
PY=$1; ZIP=$2; DATA=${3:-}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
RUN=0; FAILED=0
show() { if [ -n "$DATA" ]; then sed "s#$DATA#data#g"; else cat; fi; }
note() { RUN=$((RUN + 1)); [ "$1" = 0 ] || FAILED=$((FAILED + 1)); echo "exit=$1"; }
step() { echo; echo "\$ $*" | show; "$@" 2>&1 | tr -d '\r' | show; note "${PIPESTATUS[0]}"; }
echo "# $(date -Iseconds)"
echo "# zip $(basename "$ZIP")  $(wc -c < "$ZIP" | tr -d ' ') bytes  sha256 $(sha256sum "$ZIP" | cut -c1-64)"
cd "$W" && "$PY" -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall('.')" "$ZIP" || exit 1
cd "$W"/lime-coverage-* || exit 1
echo "# unpacked $(find . -type f | wc -l | tr -d ' ') files into an empty folder: $(basename "$PWD")"
"$PY" -m venv "$W/venv" >/dev/null
if [ -x "$W/venv/Scripts/python" ]; then BIN=$W/venv/Scripts; else BIN=$W/venv/bin; fi
export PATH="$BIN:$PATH" PYTHONDONTWRITEBYTECODE=1
echo "# new venv: $(python -m pip list --format=freeze 2>/dev/null | tr -d '\r' | tr '\n' ' ')"

echo; echo "## Quick start"
step pip install -q -r requirements.txt
step python -c "import volatility3.framework as f, sys, platform; print('volatility3', f.constants.PACKAGE_VERSION, 'python', sys.version.split()[0], platform.system())"
step vol -p plugins -f samples/interrupted.lime limecoverage.Coverage --iomem samples/iomem.txt

echo; echo "## Install"
step pip install -q "volatility3>=2.28.2"
echo; echo '$ vol -p /path/to/lime-coverage/plugins limecoverage.Coverage -h      (the absolute path of the unpacked plugins folder)'
vol -q -p "$PWD/plugins" limecoverage.Coverage -h 2>&1 | tr -d '\r'; note "${PIPESTATUS[0]}"

echo; echo "## The three plugins and the converter"
echo; echo '$ vol -p plugins -r csv limecoverage.Plan --iomem samples/iomem.txt > plan.csv'
vol -q -p plugins -r csv limecoverage.Plan --iomem samples/iomem.txt > plan.csv 2> plan.err; note $?; tr -d '\r' < plan.csv
step vol -q -p plugins -f samples/interrupted.lime limecoverage.Coverage --plan plan.csv
# --linux-iomem: outputs of vol linux.iomem saved from the real capture, in the three renderers
for f in txt csv json; do
  step vol -q -p plugins limecoverage.Plan --linux-iomem tests/fixtures/linux-iomem-real.$f
done
echo; echo '$ cat samples/iomem.txt | python3 tools/iomem2plan.py - -o plan2.csv'
python -I tools/iomem2plan.py - -o plan2.csv < samples/iomem.txt; note $?; tr -d '\r' < plan2.csv
step vol -q -p plugins -f samples/interrupted.lime limecoverage.Coverage --plan plan2.csv
step vol -q -p plugins -f samples/boundary-cut.lime limecoverage.Coverage --digest samples/lime-digest.sha256
step vol -q -p plugins -f samples/timeout-padded.lime limecoverage.Coverage --iomem samples/iomem.txt --zero-tail
step vol -q -p plugins -f samples/old-lime-virtio-mem.lime limecoverage.Coverage --iomem samples/iomem-virtio-mem.txt --top-level-only

echo; echo "## Reading the output"
step vol -q -p plugins -r json -f samples/interrupted.lime limecoverage.Coverage --iomem samples/iomem.txt

echo; echo "## What each kind of damage looks like (every row of the table)"
for s in complete.lime complete.elf interrupted.lime interrupted.elf boundary-cut.lime; do
  step vol -q -p plugins -f samples/$s limecoverage.Coverage --iomem samples/iomem.txt
done
step vol -q -p plugins -f samples/boundary-cut.lime limecoverage.Coverage
for s in cut-header.lime trailing-junk.lime duplicate-header.lime reversed-order.lime empty.lime; do
  step vol -q -p plugins -f samples/$s limecoverage.Coverage --iomem samples/iomem.txt
done
step vol -q -p plugins -f samples/complete.lime limecoverage.Coverage --iomem samples/iomem-virtio-mem.txt
step vol -q -p plugins -f samples/not-lime.bin limecoverage.Coverage --iomem samples/iomem.txt
step vol -q -p plugins -f samples/complete.lime limecoverage.Coverage --iomem samples/iomem-unprivileged.txt

echo; echo "## Files"
step python -I samples/make_samples.py --check
echo; echo '$ python -m unittest discover -s tests -v                    # real captures skipped'
python -m unittest discover -s tests -v > tests-noreal.txt 2>&1; code=$?
tr -d '\r' < tests-noreal.txt | grep -E "skipped|^Ran |^OK|^FAILED" | sed -E 's/^(test_[a-z_]+) .* \.\.\. /\1 ... /'; note $code

if [ -n "$DATA" ]; then
  echo; echo "## With the real captures (DATA_DIR shown as data/)"
  ( cd "$DATA" && sha256sum real-complete.lime real-interrupted.lime real-boundary-cut.lime real-timeout-padded.lime real.avml real.elf real-elf-cut.elf iomem-complete.txt iomem-avml.txt iomem-timeout-padded.txt | tr -d '\r*' )
  echo; echo "### README, first example"
  step vol -p plugins -f "$DATA/real-interrupted.lime" limecoverage.Coverage --iomem "$DATA/iomem-complete.txt" --digest "$DATA/real-interrupted.lime.sha256"
  echo; echo "### README, Reading the output"
  echo; echo "\$ vol -q -p plugins -r json -f data/real-interrupted.lime limecoverage.Coverage --iomem data/iomem-complete.txt   (first 24 lines)"
  vol -q -p plugins -r json -f "$DATA/real-interrupted.lime" limecoverage.Coverage --iomem "$DATA/iomem-complete.txt" > real.json 2> real.err; note $?
  tr -d '\r' < real.json | head -24
  echo; echo "### README, limecoverage.KernelCoverage (needs the symbols in data/isf)"
  step vol -q -p plugins -s "$DATA/isf" -f "$DATA/real-complete.lime" limecoverage.KernelCoverage
  echo; echo "### VALIDATION.md: the AVML and ELF rows"
  step vol -q -p plugins -f "$DATA/real.avml" limecoverage.Coverage --iomem "$DATA/iomem-avml.txt"
  step vol -q -p plugins -f "$DATA/real.elf" limecoverage.Coverage --iomem "$DATA/iomem-avml.txt"
  step vol -q -p plugins -f "$DATA/real-elf-cut.elf" limecoverage.Coverage --iomem "$DATA/iomem-avml.txt"
  echo; echo "### README, Files: the tests with the real captures"
  echo; echo "\$ LIMECOV_REAL_DIR=data python -m unittest discover -s tests -v"
  LIMECOV_REAL_DIR=$DATA python -m unittest discover -s tests -v 2>&1 | tr -d '\r' | show; note "${PIPESTATUS[0]}"
fi
echo; echo "# commands run: $RUN, with a non-zero exit code: $FAILED"
echo "# finished $(date -Iseconds)"
