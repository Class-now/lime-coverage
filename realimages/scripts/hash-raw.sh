#!/bin/bash
# SHA-256 of every raw image kept under contest-data (run in WSL; sha256sum is faster there).
set -euo pipefail
cd /mnt/e/contest-data/1231-volatility
sha256sum real-complete.lime real-interrupted.lime real-boundary-cut.lime real.avml real-snappy.avml real.elf real-timeout-padded.lime real-interrupted-timeout1000.lime > SHA256SUMS.raw.tmp
mv SHA256SUMS.raw.tmp SHA256SUMS.raw
cat SHA256SUMS.raw
