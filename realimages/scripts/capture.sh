#!/bin/bash
# S-2: acquire real LiME/AVML/ELF images from the throwaway VM. Run as root in WSL.
set -euo pipefail
D=/mnt/e/contest-data/1231-volatility
S=$D/scripts
SSH="bash $S/ssh.sh"
SCP="scp -q -i /root/limevm/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -P 2222"
ts(){ date '+%Y-%m-%dT%H:%M:%S%z'; }
cd $D
echo "$(ts) start" 
$SCP build/lime.ko build/avml analyst@127.0.0.1:/home/analyst/
$SSH 'uname -a; cat /proc/version; cat /etc/os-release | head -2; nproc; free -b | head -2' > guest-info.txt
$SSH 'cat /proc/iomem' > iomem-unprivileged.txt
# --- capture 1: complete
$SSH 'sudo cat /proc/iomem' > iomem-complete.txt
echo "$(ts) capture1 insmod"
$SSH 'sudo insmod /home/analyst/lime.ko "path=tcp:4444 format=lime digest=sha256"; echo insmod-exit=$?' > insmod-complete.log 2>&1 &
P=$!
python3 $S/recv.py real-complete.lime
echo "$(ts) capture1 payload done; digest"
python3 $S/recv.py real-complete.lime.sha256
wait $P || true
cat insmod-complete.log
$SSH 'sudo rmmod lime; lsmod | grep -c lime || true'
# --- capture 2: interrupted at 700 MiB
$SSH 'sudo cat /proc/iomem' > iomem-interrupted.txt
echo "$(ts) capture2 insmod"
$SSH 'sudo insmod /home/analyst/lime.ko "path=tcp:4444 format=lime digest=sha256"; echo insmod-exit=$?' > insmod-interrupted.log 2>&1 &
P=$!
python3 $S/recv.py real-interrupted.lime 734003200
wait $P || true
cat insmod-interrupted.log
$SSH 'sudo rmmod lime 2>&1; lsmod | grep -c lime || true; sudo dmesg | tail -5' > after-interrupted.log 2>&1 || true
cat after-interrupted.log
# --- AVML uncompressed and compressed
echo "$(ts) avml"
$SSH 'sudo /home/analyst/avml /home/analyst/real.avml && ls -l /home/analyst/real.avml'
$SCP analyst@127.0.0.1:/home/analyst/real.avml real.avml
$SSH 'sudo rm -f /home/analyst/real.avml; sudo /home/analyst/avml --compress /home/analyst/real-snappy.avml && ls -l /home/analyst/real-snappy.avml'
$SCP analyst@127.0.0.1:/home/analyst/real-snappy.avml real-snappy.avml
$SSH 'sudo rm -f /home/analyst/real-snappy.avml'
# --- ELF via QEMU monitor
echo "$(ts) elf"
python3 $S/mon.py "dump-guest-memory $D/real.elf"
python3 $S/mon.py "info mtree -f" > mtree.txt || true
echo "$(ts) done"
ls -l $D/*.lime $D/*.avml $D/*.elf $D/*.sha256
