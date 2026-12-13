#!/bin/bash
# S-2 (second half): AVML uncompressed and compressed, then a QEMU ELF core. Run as root in WSL.
# The first half (capture.sh) stopped at the AVML step: AVML v0.21 needs the "acquire" subcommand.
set -euo pipefail
D=/mnt/e/contest-data/1231-volatility
S=$D/scripts
SSH="bash $S/ssh.sh"
SCP="scp -q -i /root/limevm/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -P 2222"
ts(){ date '+%Y-%m-%dT%H:%M:%S%z'; }
cd $D
echo "$(ts) avml uncompressed"
$SSH 'sudo cat /proc/iomem' > iomem-avml.txt
$SSH 'sudo /home/analyst/avml acquire /home/analyst/real.avml && sudo chmod 644 /home/analyst/real.avml; ls -l /home/analyst/real.avml'
$SCP analyst@127.0.0.1:/home/analyst/real.avml real.avml
$SSH 'sudo rm -f /home/analyst/real.avml'
echo "$(ts) avml compressed"
$SSH 'sudo /home/analyst/avml acquire --compress /home/analyst/real-snappy.avml && sudo chmod 644 /home/analyst/real-snappy.avml; ls -l /home/analyst/real-snappy.avml'
$SCP analyst@127.0.0.1:/home/analyst/real-snappy.avml real-snappy.avml
$SSH 'sudo rm -f /home/analyst/real-snappy.avml'
echo "$(ts) elf"
$SSH 'sudo cat /proc/iomem' > iomem-elf.txt
python3 $S/mon.py "dump-guest-memory $D/real.elf"
python3 $S/mon.py "info mtree -f" > mtree.txt || true
echo "$(ts) done"
ls -l $D/*.lime $D/*.avml $D/*.elf $D/*.sha256
