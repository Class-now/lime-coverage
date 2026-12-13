#!/bin/bash
set -euo pipefail
pkill -f "cp -a hdr/root" || true
D=/mnt/e/contest-data/1231-volatility/build
cd $D
curl -sSL -o avml https://github.com/microsoft/avml/releases/download/v0.21.0/avml && chmod +x avml
echo "avml v0.21.0 https://github.com/microsoft/avml/releases/download/v0.21.0/avml" > avml-release.txt
sha256sum avml | tee -a avml-release.txt
./avml --version
rm -rf /root/limebuild && mkdir -p /root/limebuild/root
for d in hdr/*.deb; do dpkg-deb -x $d /root/limebuild/root; done
H=/root/limebuild/root/usr/src/linux-headers-6.8.0-147-generic
cd $H
for l in $(find . -maxdepth 1 -type l); do t=$(readlink $l); case $t in /usr/src/*) ln -sfn /root/limebuild/root/usr/src/${t#/usr/src/} $l;; esac; done
cp -a $D/LiME/src /root/limebuild/lime
make -C $H M=/root/limebuild/lime modules 2>&1 | tail -4
modinfo /root/limebuild/lime/*.ko | grep -E 'vermagic|^filename'
cp /root/limebuild/lime/*.ko $D/lime.ko
sha256sum $D/lime.ko
