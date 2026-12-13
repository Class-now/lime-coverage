# Validation on real captures

LiME Coverage was checked against memory captured for this purpose from a throwaway Ubuntu 24.04 VM
(kernel 6.8.0-147-generic, 2 GiB of RAM laid out as 1 GiB below and 1 GiB above 4 GiB). Each expected
number below is worked out by hand from the LiME headers, the cut position and `/proc/iomem` saved
as root at capture time; the "LiME Coverage" column is copied from the saved output in
[`evidence/validation/`](evidence/validation/). All six captures (four LiME, one AVML, one ELF core) are in the
[`images-2026-12` release](https://github.com/Class-now/lime-coverage/releases/tag/images-2026-12); its
MANIFEST.md says how every file was made and [the table below](#the-files-and-their-sha-256) lists what to
expect after download.

Tested with Volatility 3 2.28.2 (the latest release, PyPI) and the develop branch (2.29.0).

## The ground truth

`/proc/iomem` (as root, `iomem-complete.txt`) lists three System RAM ranges, 2,146,937,856 bytes in total:

| Range | Start | End (inclusive) | Bytes |
|---|---|---|---|
| 1 | 0x1000 | 0x9fbff | 650,240 |
| 2 | 0x100000 | 0x3ffdbfff | 1,072,545,792 |
| 3 | 0x100000000 | 0x13fffffff | 1,073,741,824 |

A LiME file stores a 32-byte header before each range's payload, so a complete capture is
2,146,937,856 + 3 × 32 = 2,146,937,952 bytes, with range 2's payload at file offset 650,304 and
range 3's header at 1,073,196,096.

## Results

| Capture | What happened | Expected by hand | LiME Coverage | Output |
|---|---|---|---|---|
| `real-complete.lime` | LiME ran to the end | all 3 ranges present, 2,146,937,856 bytes | `complete`, 2,146,937,856 of 2,146,937,856, 100.00%; LiME digest matches | [complete.txt](evidence/validation/complete.txt) |
| `real-interrupted.lime` | the receiver closed the TCP stream at 734,003,200 bytes | range 1 whole; range 2 has 734,003,200 − 650,304 = 733,352,896 bytes, so 1,072,545,792 − 733,352,896 = 339,192,896 bytes from 0x100000 + 733,352,896 = 0x2bc613c0 are missing; range 3 never declared (1,073,741,824). Present: 734,003,200 − 64 = 734,003,136 bytes = 34.18% | `incomplete`, 734,003,136 of 2,146,937,856, 34.18%; `beyond-eof` 0x2bc613c0-0x3ffdbfff 339,192,896; `not-declared` 0x100000000-0x13fffffff 1,073,741,824; LiME digest does not match | [interrupted.txt](evidence/validation/interrupted.txt), [JSON](evidence/validation/interrupted-json.txt) |
| `real-boundary-cut.lime` | the complete file cut after range 2's payload: a valid LiME file with two headers | 650,240 + 1,072,545,792 = 1,073,196,032 present (49.98%); range 3 (1,073,741,824) missing and **no header says so** | with the plan: `incomplete`, 49.98%, `not-declared` 0x100000000-0x13fffffff. Without a plan: `unknown`, 100.00% of the *declared* bytes - which is exactly why the plan matters | [boundary-cut.txt](evidence/validation/boundary-cut.txt), [no plan](evidence/validation/boundary-cut-noplan.txt) |
| `real-timeout-padded.lime` | LiME's default `timeout=1000`; reading was slow, LiME gave up on ranges 2 and 3 and wrote zeros for the rest | structurally complete (same size, valid headers, digest matches because LiME itself sent the zeros); content: zero tails | `complete`, 100.00% of the structure; `--zero-tail`: 989,097,984 zero bytes from 0x5095000 and 619,585,536 from 0x11b11e000; digest matches | [timeout-padded.txt](evidence/validation/timeout-padded.txt) |
| `real.elf` | QEMU `dump-guest-memory` of the same VM (the first boot; plan `iomem-avml.txt`, the same three ranges) | ELF64 core with 5 PT_LOAD segments (physical 0x0, 0xc0000, 0xfd000000, 0xfffc0000, 0x100000000) that hold every byte of the three RAM ranges plus non-RAM areas QEMU also dumps. Present: 2,146,937,856 of 2,146,937,856 | `complete`, 2,146,937,856 of 2,146,937,856, 100.00%; the non-RAM areas show as 6 `unplanned` rows and are not counted | [elf.txt](evidence/validation/elf.txt) |
| `real-elf-cut.elf` | `head -c 1200000000 real.elf` (plan `iomem-avml.txt`) | the last PT_LOAD (physical 0x100000000, file offset 0x41020870 = 1,090,652,272) keeps 1,200,000,000 − 1,090,652,272 = 109,347,728 bytes; 1,073,741,824 − 109,347,728 = 964,394,096 bytes from 0x100000000 + 109,347,728 = 0x106848390 are missing; present 650,240 + 1,072,545,792 + 109,347,728 = 1,182,543,760 = 55.08% | `incomplete`, 1,182,543,760 of 2,146,937,856, 55.08%; `beyond-eof` 0x106848390-0x13fffffff 964,394,096 | [elf-cut.txt](evidence/validation/elf-cut.txt) |
| `real.avml` | AVML 0.21.0 `avml acquire`, uncompressed (LiME v1 layout, one header per block of at most 16 MiB; plan `iomem-avml.txt`) | the file is 2,047,471,456 bytes with 123 headers: 2,047,471,456 − 123 × 32 = 2,047,467,520 payload bytes = 95.36% of the plan, so 2,146,937,856 − 2,047,467,520 = 99,470,336 planned bytes have no header. AVML reads a range in 16 MiB blocks and writes no header for a block that is all zero (`copy_if_nonzero` in AVML's [`src/image.rs`](https://github.com/microsoft/avml/blob/v0.21.0/src/image.rs)), so the gaps must be block-aligned inside a range: 0x32100000-0x340fffff (2 blocks, 33,554,432) and 0x3c100000-0x3ffdbfff (the last 4 blocks of range 2: three full ones and the final 15,581,184-byte one, 65,912,832), together 99,467,264; the remaining 3,072 bytes are range 1's last partial page, 0x9f000-0x9fbff | `incomplete`, 2,047,467,520 of 2,146,937,856, 95.36%; `not-declared` 99,470,336, of which 99,467,264 are labelled as aligned 16 MiB gaps followed by later data (the two ranges at the left) and 3,072 are 0x9f000-0x9fbff | [avml.txt](evidence/validation/avml.txt) |

The kernel's own view (`limecoverage.KernelCoverage`, needs the symbols listed in MANIFEST.md):

| Capture | Expected | LiME Coverage | Output |
|---|---|---|---|
| `real-complete.lime` | the resource tree in the image lists the same three System RAM ranges as `/proc/iomem` | plan recovered from 40 resources; `complete`, 100.00% | [kernel-complete.txt](evidence/validation/kernel-complete.txt) |
| `real-interrupted.lime` | the kernel allocated its `struct resource` entries at the top of RAM (memblock allocates top-down), which this capture lacks | no System RAM could be read; one `missing-kernel-data` row: the entry at physical 0x13ffce880 is `not-declared`, so the image is shown to be missing memory the kernel was using - without any record from the acquisition | [kernel-interrupted.txt](evidence/validation/kernel-interrupted.txt) |

The converter (`limecoverage.Plan` and `tools/iomem2plan.py`) turns `/proc/iomem` and all three
renderings of `linux.iomem` (quick text, CSV, JSON) saved from the same image into the same three
ranges ([plan-from-iomem.txt](evidence/validation/plan-from-iomem.txt),
[plan-from-linux-iomem.txt](evidence/validation/plan-from-linux-iomem.txt), and the test
`test_iomem.LinuxIomemOutput.test_real_outputs_saved_from_the_vm_image`).

## What other tools said about the same files

Saved in [`evidence/prior-art/`](evidence/prior-art/) and [`evidence/case-study/`](evidence/case-study/):

- `banners.Banners` finds the kernel banner in each of the three LiME files it was run on (complete, interrupted, boundary-cut), so it gives no hint that anything is missing.
- On `real-interrupted.lime` and `real-boundary-cut.lime`, `linux.pslist` and `linux.lsmod` print their column headers and **no rows**, with exit code 0; on `real-complete.lime` they list 124 processes and 52 modules. The task and module lists live in the missing gigabyte ([case study](docs/CASE-STUDY.md)). An analyst would see an empty system, not an incomplete image.
- `layerwriter.LayerWriter` on `real-interrupted.lime` stops with exit code 1 and "Volatility was unable to read a requested page: 0x2bc00000 in layer base_layer", leaving a 734,003,200-byte partial output - it reports the first unreadable offset, not how much is missing or that range 3 was never declared.
- LiME's own digest tells `real-interrupted.lime` apart (mismatch) but says nothing about where or how much, and it **matches** `real-timeout-padded.lime`, whose 1.6 GB of zeros LiME wrote itself.

## The files and their SHA-256

After step 1 of "Reproduce" the folder `data/` holds these files (`SHA256SUMS` in the release has the same
values, plus those of the `.xz` downloads):

| File | Bytes | SHA-256 | Plan to give with `--iomem` |
|---|---|---|---|
| `real-complete.lime` | 2,146,937,952 | `7411a348a971b50b75bea8c0a329c021e3e5f5288b06de2c75840274b0e2b68d` | `iomem-complete.txt` |
| `real-interrupted.lime` | 734,003,200 | `e3e3e0b3c6062ecd371b1cd57961bd19d440e267607bd8d323575060ac40b6d8` | `iomem-complete.txt` |
| `real-boundary-cut.lime` | 1,073,196,096 | `89705a0ba96e78836c547f00185f20d6fabfddb4840d6d398351e82f4affbe98` | `iomem-complete.txt` |
| `real-timeout-padded.lime` | 2,146,937,952 | `5ac2a8e8ad57a4c42698c6727be050b748c083b9523633635d25c756b88bfa3e` | `iomem-timeout-padded.txt` |
| `real.avml` | 2,047,471,456 | `e06f0e22772a59d687664fb44b5b1418fca8c1cabfad26dd3ed329cb5aa94e57` | `iomem-avml.txt` |
| `real.elf` | 2,164,394,107 | `928e7114af024e366d7cc84d033804a90bbe25f9258b6fe939c93ada3894b217` | `iomem-avml.txt` |
| `real-elf-cut.elf` (made in step 1 with `head -c`) | 1,200,000,000 | `30f07b340b5b0de64e68cf71a9c41b4ebc1e8b0e42b986ca6bdee50a70989842` | `iomem-avml.txt` |
| `iomem-complete.txt` (second boot) | 1,372 | `13b58ae30dca1ff97a7b7d8b92a6c05a41dcee90225afa43b193fe10ca4f97b4` | |
| `iomem-avml.txt`, `iomem-timeout-padded.txt` (first boot, identical) | 1,372 | `2b7cd37533f48c33499b817f3f93ab7362dbaa9264dcd9031927b1c021b76154` | |

Both boots list the same three System RAM ranges, so the hand-worked numbers above use one table.

## Reproduce

In a shell with `gh`, `xz`, `sha256sum` and `head` (Linux, macOS, or Git Bash on Windows), from the
folder where the ZIP was unpacked, in a venv with `pip install -r requirements.txt`:

```sh
# 1. download the captures (1.8 GB of downloads, 11.5 GB unpacked), unpack, derive the cut ELF, and check all hashes
gh release download images-2026-12 -R Class-now/lime-coverage -D data
cd data && xz -d *.xz && { [ ! -f real.elf ] || head -c 1200000000 real.elf > real-elf-cut.elf; }; sha256sum -c SHA256SUMS --ignore-missing; cd ..
# 2. the symbols (only for KernelCoverage and linux.* plugins)
mkdir -p data/isf/linux && curl -L -o data/isf/linux/Ubuntu_6.8.0-147-generic_6.8.0-147.147_amd64.json.xz \
  https://github.com/Abyss-W4tcher/volatility3-symbols/releases/download/isf-Ubuntu-amd64-6.8.0/Ubuntu_6.8.0-147-generic_6.8.0-147.147_amd64.json.xz
# 3. every output above, or the same checks as unit tests
bash evidence/validation/run.sh vol data
LIMECOV_REAL_DIR=data python -m unittest discover -s tests -v
```

Step 3 writes one file per row of the tables above into `evidence/validation/` (compare with `git diff` or
with the copies in the ZIP), and the test run must end with `OK` and no `skipped`: the three numbers for the
AVML and ELF captures are asserted by `test_avml_zero_blocks_are_labelled` (95.36%), `test_elf` (100.00%) and
`test_elf_cut` (55.08%) in `tests/test_cli.py`. On the test machine (images on an SSD)
`limecoverage.Coverage` took 3.3-3.9 s on the complete and the interrupted capture (9.8 s the very first time,
while Volatility built its cache), about 5 s with `--digest`,
and `limecoverage.KernelCoverage` 14-17 s ([timing.txt](evidence/case-study/timing.txt)); `--zero-tail` reads
the ends of the ranges and takes longer, and so does everything on a hard disk with nothing cached.

The four LiME files alone are 400 MB of downloads (`gh release download ... -p "real-*.lime.xz" -p "*.txt" -p "*.sha256" -p "linux-iomem.*" -p SHA256SUMS`);
without `real.avml.xz` (381 MB) and `real.elf.xz` (1.0 GB) the AVML and ELF rows and their three tests are skipped.
`gh` needs a GitHub login; without one, every file can be fetched with
`curl -L -O https://github.com/Class-now/lime-coverage/releases/download/images-2026-12/<file name>`.

The compressed AVML capture of the same boot is not in the release: Volatility needs the snappy library to
open it and LiME Coverage reports it as `error` ([avml-snappy.txt](evidence/validation/avml-snappy.txt)).
