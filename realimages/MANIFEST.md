# Real memory captures for LiME Coverage (2026-12-10)

Six captures taken from one throwaway virtual machine - four LiME files, one AVML file and one ELF
core written by QEMU - published so anyone can re-run the numbers in VALIDATION.md. Nothing personal is inside the guest: a stock Ubuntu cloud image, host
name `limecov-vm`, user `analyst`, an SSH key made for the occasion and deleted afterwards.

Download: GitHub release `images-2026-12` of https://github.com/Class-now/lime-coverage
(`real-*.lime.xz`, `real.avml.xz`, `real.elf.xz`, `SHA256SUMS`, the `/proc/iomem` saved at each capture and LiME's own digests). `xz -d` restores the files byte for byte.

## The machine

| Item | Value |
|---|---|
| Host | Windows 11, WSL2 Ubuntu 24.04, QEMU 8.2.2 with KVM |
| Guest | Ubuntu 24.04.5 cloud image `noble-server-cloudimg-amd64.img`, SHA-256 `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94` (matched the published SHA256SUMS) |
| Kernel | `Linux version 6.8.0-147-generic (buildd@lcy02-amd64-081) ... #147-Ubuntu SMP PREEMPT_DYNAMIC Thu Sep 24 11:33:16 UTC 2026` |
| QEMU | `-accel kvm -cpu host -machine q35,max-ram-below-4g=1G -m 2G -smp 2` - 1 GiB of RAM below 4 GiB and 1 GiB above, so a cut can fall between the ranges |
| RAM (`/proc/iomem`, as root) | `00001000-0009fbff`, `00100000-3ffdbfff`, `100000000-13fffffff` : System RAM (2,146,937,856 bytes) |
| LiME | github.com/504ensicsLabs/LiME commit `7511bffe797df9d87ae4db853ef123745cc5bc2c`, built against `linux-headers-6.8.0-147-generic`; `lime.ko` SHA-256 `289d1dc1c59317d74baa10c587d97a2e6e0c0607f2ac17a92c98ff27445daab5` |
| AVML | v0.21.0 release binary, SHA-256 `e75597dcdcaaa8475fdc61643effb050f72aaa9cff677c7271386a9781bf4460` |
| Symbols | `Ubuntu_6.8.0-147-generic_6.8.0-147.147_amd64.json.xz` from github.com/Abyss-W4tcher/volatility3-symbols (release `isf-Ubuntu-amd64-6.8.0`), SHA-256 `3b12e65300e15676117ce6c1f10909f4babaff37cf4f7e3718abf1fdedd94c9a` |

Scripts are in `scripts/` (boot, build, capture, receive, shut down), the raw records in `records/`. Both folders and
`derive_boundary_cut.py` are in the repository under [`realimages/`](https://github.com/Class-now/lime-coverage/tree/v2.0.1/realimages);
paths below are relative to that folder.

## The files

| File | How it was made | Bytes | SHA-256 |
|---|---|---|---|
| `real-complete.lime` | 2026-12-10 21:09:36-21:10:46 JST. `insmod lime.ko "path=tcp:4444 format=lime digest=sha256 timeout=0"`, the host read the TCP stream to the end (`scripts/capture3.sh`) | 2,146,937,952 | `7411a348a971b50b75bea8c0a329c021e3e5f5288b06de2c75840274b0e2b68d` |
| `real-interrupted.lime` | 21:10:48-21:11:13 JST, same boot, same `insmod`; the receiver closed the socket after 734,003,200 bytes (700 MiB), as a dropped network transfer would | 734,003,200 | `e3e3e0b3c6062ecd371b1cd57961bd19d440e267607bd8d323575060ac40b6d8` |
| `real-boundary-cut.lime` | Derived, not captured: `real-complete.lime` cut at file offset 1,073,196,096, the end of the second range's payload (`derive_boundary_cut.py`). A valid LiME file that never declares the range above 4 GiB | 1,073,196,096 | `89705a0ba96e78836c547f00185f20d6fabfddb4840d6d398351e82f4affbe98` |
| `real-timeout-padded.lime` | 20:12-20:13 JST, the first boot (RAM map `iomem-timeout-padded.txt`, same three ranges). The same `insmod` with LiME's default `timeout=1000`; the host wrote the stream to a slow disk. LiME's `write_range()` gives up on a range when one page takes longer than the timeout ("Reading is too slow.  Skipping Range...", `src/main.c`) and writes zeros for the rest of it. Full size, valid headers, digest matches - and 1,608,683,520 bytes of zeros at the ends of ranges 2 and 3 | 2,146,937,952 | `5ac2a8e8ad57a4c42698c6727be050b748c083b9523633635d25c756b88bfa3e` |
| `real.avml` | 20:28:52-20:32:55 JST, the first boot (RAM map `iomem-avml.txt`, saved as root just before; the same three ranges). `sudo ./avml acquire real.avml` in the guest, AVML v0.21.0, no compression: LiME v1 layout with one header per block of at most 16 MiB; AVML writes no header for a block that is all zero (`scripts/capture2.sh`) | 2,047,471,456 | `e06f0e22772a59d687664fb44b5b1418fca8c1cabfad26dd3ed329cb5aa94e57` |
| `real.elf` | 20:34:46-20:44:22 JST, the first boot (RAM map `iomem-elf.txt`, byte-identical to `iomem-avml.txt`). `dump-guest-memory` in the QEMU monitor (`scripts/mon.py`): an ELF64 core with one PT_NOTE and five PT_LOAD segments | 2,164,394,107 | `928e7114af024e366d7cc84d033804a90bbe25f9258b6fe939c93ada3894b217` |
| `real-elf-cut.elf` | Derived, not captured, and not uploaded: `head -c 1200000000 real.elf > real-elf-cut.elf`. The cut falls 109,347,728 bytes into the last PT_LOAD (physical 0x100000000, file offset 0x41020870) | 1,200,000,000 | `30f07b340b5b0de64e68cf71a9c41b4ebc1e8b0e42b986ca6bdee50a70989842` |
| `real-complete.lime.sha256`, `real-interrupted.lime.sha256`, `real-timeout-padded.lime.sha256` | The digests LiME itself sent after each capture (`digest=sha256`) | 64 each | in `records/` |
| `iomem-complete.txt` | `/proc/iomem` as root, second boot, before `real-complete.lime` | 1,372 | `13b58ae30dca1ff97a7b7d8b92a6c05a41dcee90225afa43b193fe10ca4f97b4` |
| `iomem-timeout-padded.txt`, `iomem-avml.txt` | `/proc/iomem` as root, first boot, before `real-timeout-padded.lime` and before `real.avml` (byte-identical) | 1,372 | `2b7cd37533f48c33499b817f3f93ab7362dbaa9264dcd9031927b1c021b76154` |

Compressed for download (`xz -6`):

| File | Bytes | SHA-256 |
|---|---|---|
| `real-complete.lime.xz` | 157,160,060 | `f1c452ca82c8bc376ea50884f4e1b2e7527aeff134ffa7431ac069917d0a9ae2` |
| `real-interrupted.lime.xz` | 56,340,340 | `2b8567839459d288ff3235599ab6f9ea9d05bad985ac477348d7b38ae7a3ef5c` |
| `real-boundary-cut.lime.xz` | 56,390,272 | `4c333605746d3eccf77a75bedcf5418f715fae1b0ca39da42e01e5f6dc85c175` |
| `real-timeout-padded.lime.xz` | 129,501,792 | `046080424463b96e4b150cf1b818b45cab4ecbf35e2c61662d285f0c23f4f8c0` |
| `real.avml.xz` | 381,128,008 | `e3116cd71d212c5f2f3877a5a08fafd6d1708ef4a619896daf0ddaa214651a11` |
| `real.elf.xz` | 1,013,216,364 | `ae4bc80539b68ce886975ff6174fde058f6de3bf6a1f7145c856fb30b8e85a26` |

`real.avml` and `real.elf` were added to the release on 2026-12-14; until then it held the four LiME files.

Kept locally but not published: `real-snappy.avml` (AVML v0.21.0 `acquire --compress`, the first boot, 20:32:59-20:34 JST,
1,078,581,813 bytes, `91f3f8e88218498195959cfe9f2f8c7063d85a4ab09bd52d8cbf3c858e4b1e10`). LiME Coverage does not read
compressed AVML and reports it as `error`, so no number in VALIDATION.md depends on it.
The first boot's interrupted capture, also taken with `timeout=1000` (734,003,200 bytes,
`bceab22aadf8e5df1a510034b01e600279c0b38b408e2319f1a39cfa9009f5a4`), was deleted after the second boot.
After the first boot showed the zero padding, the complete and interrupted captures were taken again with `timeout=0`.

## Checks

1. The SHA-256 values above were computed again from the files (`scripts/hash-raw.sh`, `records/` and the release's `SHA256SUMS`).
2. `real-complete.lime` starts with `45 4d 69 4c` ("EMiL").
3. Its three LiME headers declare exactly the three System RAM lines of `records/iomem-complete.txt`; `real-interrupted.lime` declares the first two and ends 733,352,896 bytes into the second payload.
4. `vol -f real-complete.lime banners.Banners` returns the kernel banner above (`evidence/prior-art/banners-real-complete.txt` in the repository), and with the symbols `linux.pslist` lists the guest's processes.
5. LiME's digest equals the SHA-256 of `real-complete.lime` and of `real-timeout-padded.lime` (the zeros were sent by LiME itself); for `real-interrupted.lime` it does not (the digest covers the whole stream LiME sent).
6. Zero tails, read backwards from the end of each range: `real-timeout-padded.lime` has 989,097,984 zero bytes from 0x5095000 and 619,585,536 from 0x11b11e000; `real-complete.lime` has 164,847,616 from 0x362a6000 (free memory below 1 GiB) and none in the range above 4 GiB, whose last page holds kernel data.
7. `real.avml` holds 123 LiME v1 headers: 2,047,471,456 - 123 x 32 = 2,047,467,520 payload bytes, 99,470,336 fewer than the
   2,146,937,856 bytes of System RAM. The addresses without a header are 0x9f000-0x9fbff (3,072 bytes, the last partial page of
   the first range), 0x32100000-0x340fffff (two 16 MiB blocks) and 0x3c100000-0x3ffdbfff (the last four blocks of the second range: three full ones and the final 15,581,184-byte one).
8. `real.elf` has six program headers: PT_NOTE, then PT_LOAD at physical 0x0 (655,360 bytes, file offset 0x870), 0xc0000
   (1,072,955,392, 0xa0870), 0xfd000000 (16,777,216, 0x3ffe0870), 0xfffc0000 (262,144, 0x40fe0870) and 0x100000000
   (1,073,741,824, 0x41020870). The first 1,200,000,000 bytes hash to the value given for `real-elf-cut.elf`.
9. Neither new file contains the host's user name, host name or paths (searched as text before upload); the e-mail addresses
   inside are those of Ubuntu package maintainers, as in any image of this distribution.
