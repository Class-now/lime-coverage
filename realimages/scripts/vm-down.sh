#!/bin/bash
# Stop the acquisition VM and remove its disk and the throwaway SSH key.
D=/mnt/e/contest-data/1231-volatility
if [ -f $D/vm/vm.pid ] && kill -0 "$(cat $D/vm/vm.pid)" 2>/dev/null; then
  python3 $D/scripts/mon.py quit >/dev/null 2>&1 || kill "$(cat $D/vm/vm.pid)"
fi
sleep 2
if [ -f $D/vm/vm.pid ] && kill -0 "$(cat $D/vm/vm.pid)" 2>/dev/null; then echo "vm still running"; else echo "vm stopped"; fi
pkill -f "python3 -m http.server 8000" || true
cp $D/vm/serial.log $D/serial-boot.log
rm -f $D/vm/disk.qcow2 /root/limevm/id_ed25519 /root/limevm/id_ed25519.pub /root/limevm/mon.sock
ls -la $D/vm /root/limevm
