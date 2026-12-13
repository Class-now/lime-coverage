#!/bin/bash
# Boot a throwaway Ubuntu 24.04 cloud VM for LiME acquisition (lime-coverage rebuild, S-2).
set -euo pipefail
D=/mnt/e/contest-data/1231-volatility
R=/root/limevm            # unix sockets and the ssh key live on the Linux side
mkdir -p $R $D/vm/seed
cd $D/vm
[ -f $R/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -C analyst@limecov-vm -f $R/id_ed25519
cat > seed/meta-data <<MD
instance-id: limecov-vm-1
local-hostname: limecov-vm
MD
cat > seed/user-data <<UD
#cloud-config
hostname: limecov-vm
users:
  - name: analyst
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat $R/id_ed25519.pub)
package_update: false
package_upgrade: false
UD
: > seed/vendor-data
# fresh overlay disk on the pristine cloud image, grown to 12G
rm -f disk.qcow2
qemu-img create -q -f qcow2 -F qcow2 -b noble.img disk.qcow2 12G
# NoCloud over HTTP (10.0.2.2 is the host in QEMU user networking)
pkill -f "http.server 8000" || true
( cd seed && nohup python3 -m http.server 8000 --bind 0.0.0.0 >/dev/null 2>&1 & )
rm -f $R/mon.sock vm.pid
qemu-system-x86_64 -name limecov-vm -accel kvm -cpu host \
  -machine q35,max-ram-below-4g=1G -m 2G -smp 2 \
  -display none -daemonize -pidfile $D/vm/vm.pid \
  -monitor unix:$R/mon.sock,server,nowait \
  -serial file:$D/vm/serial.log \
  -drive file=disk.qcow2,if=virtio,format=qcow2,file.locking=off \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:4444-:4444 \
  -device virtio-net-pci,netdev=n0 \
  -smbios "type=1,serial=ds=nocloud;s=http://10.0.2.2:8000/"
echo started pid $(cat vm.pid)
