#!/bin/bash
# S-2 run 2: LiME captures with timeout=0.
# Run 1 used LiME's default timeout=1000 ms; the host wrote the stream to a slow disk, page writes
# blocked for over a second, and LiME zero-filled the rest of two ranges (kept as real-timeout-padded.lime).
set -euo pipefail
D=/mnt/e/contest-data/1231-volatility
S=$D/scripts
SSH="bash $S/ssh.sh"
SCP="scp -q -i /root/limevm/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -P 2222"
ts(){ date '+%Y-%m-%dT%H:%M:%S%z'; }
cd $D
until $SSH true 2>/dev/null; do sleep 5; done
until $SSH 'cloud-init status' 2>/dev/null | grep -q done; do sleep 5; done
echo "$(ts) vm ready"
$SCP build/lime.ko analyst@127.0.0.1:/home/analyst/
$SSH 'uname -a; cat /proc/version; head -2 /etc/os-release; nproc; free -b | head -2' > guest-info-run2.txt
PARAMS='path=tcp:4444 format=lime digest=sha256 timeout=0'
# --- complete
$SSH 'sudo cat /proc/iomem' > iomem-complete.txt
echo "$(ts) complete: insmod $PARAMS"
$SSH "sudo insmod /home/analyst/lime.ko \"$PARAMS\"; echo insmod-exit=\$?" > insmod-complete.log 2>&1 &
P=$!
python3 $S/recv.py real-complete.lime
python3 $S/recv.py real-complete.lime.sha256
wait $P || true
cat insmod-complete.log
$SSH 'sudo rmmod lime'
echo "$(ts) complete done"
# --- interrupted at 700 MiB
$SSH 'sudo cat /proc/iomem' > iomem-interrupted.txt
echo "$(ts) interrupted: insmod $PARAMS, receiver stops at 734003200 bytes"
$SSH "sudo insmod /home/analyst/lime.ko \"$PARAMS\"; echo insmod-exit=\$?" > insmod-interrupted.log 2>&1 &
P=$!
python3 $S/recv.py real-interrupted.lime 734003200
echo "$(ts) receiver closed; LiME keeps reading and then waits for the digest connection"
python3 $S/recv.py real-interrupted.lime.sha256
wait $P || true
cat insmod-interrupted.log
$SSH 'sudo rmmod lime; sudo dmesg | grep -i lime | tail -5' || true
echo "$(ts) done"
ls -l $D/real-complete.lime* $D/real-interrupted.lime*
