#!/bin/bash
set -e
cd /mnt/e/contest-data/1231-volatility
mkdir -p vm build
cd vm
[ -f noble.img ] || curl -sSL -o noble.img https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img
curl -sSL -o SHA256SUMS https://cloud-images.ubuntu.com/noble/current/SHA256SUMS
grep 'noble-server-cloudimg-amd64.img$' SHA256SUMS > want.txt
sed 's/\*noble-server-cloudimg-amd64.img/noble.img/;s/ noble-server-cloudimg-amd64.img/ noble.img/' want.txt | sha256sum -c -
cd ../build
[ -d LiME ] || git clone -q https://github.com/504ensicsLabs/LiME.git
git -C LiME rev-parse HEAD > lime-commit.txt
curl -sSL -o avml https://github.com/microsoft/avml/releases/latest/download/avml && chmod +x avml
curl -sSLI https://github.com/microsoft/avml/releases/latest/download/avml | grep -i '^location' | tail -1 > avml-release.txt || true
mkdir -p hdr && cd hdr
apt-get download linux-headers-6.8.0-147-generic linux-headers-6.8.0-147 2>&1 | tail -2
for d in *.deb; do dpkg-deb -x $d root; done
ls root/usr/src
