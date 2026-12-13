# Why LiME Coverage, and why it should win

## The problem

Every Linux memory investigation starts by trusting a file. Somebody ran LiME (or AVML) on a
server, streamed the result over the network or copied it off a USB disk, and handed it over. From
then on, every Volatility result is only as good as that file - and nothing in the toolchain checks
whether the file actually holds the memory it was supposed to hold.

That matters because the failures are silent. On the real captures published with this entry:

- A LiME file cut at a range boundary is a perfectly valid LiME file. Volatility opens it without a
  warning, `banners` finds the kernel, and `linux.pslist` and `linux.lsmod` return **zero rows with
  exit code 0** - the task and module lists sat in the gigabyte that never arrived. The analyst
  sees an empty machine, not a broken image.
- A transfer that drops at 700 MiB leaves a file whose last header promises 1 GiB. Volatility
  registers the whole promised range; the first plugin to touch the missing part fails with a
  generic "unable to read a requested page" (`layerwriter` stops at 0x2bc00000 with exit code 1), and
  nothing says that another gigabyte was never declared at all.
- A LiME file whose header is cut in the middle is silently treated as a *raw* image by Volatility's
  stacker (see `evidence/stacker-behavior.txt`): no LiME layer, no error, just wrong addresses.
- LiME's default `timeout=1000` writes zeros for the rest of any range it finds too slow to read.
  The file is full size, every header is valid, and LiME's own digest matches. On our capture
  1.6 GB of the 2 GB were zeros.

Each of these turns into a wrong conclusion later ("the rootkit hid every process", "the module
was never loaded") or a wasted day of debugging symbols that were never the problem.

## What it does

LiME Coverage compares three things before any analysis: the **acquisition plan** (the System RAM
ranges the machine had, from `/proc/iomem` saved at acquisition time, from `linux.iomem`, or
recovered from the kernel inside the image), the **ranges the container declares** (read through
Volatility's own layer stack, so LiME, AVML's uncompressed format and ELF cores all work), and the
**bytes that really exist in the file**. Every physical byte ends up in exactly one state -
`file-backed`, `beyond-eof`, `not-declared` - plus file-level findings (`truncated-header`,
`trailing-data`, digest match or mismatch, zero tails), and the first row gives a verdict with a
percentage that is rounded down, so an image with a single missing page never shows 100.00%.

It ships as three Volatility 3 plugins and one standalone script:

| Entry | Who runs it | When |
|---|---|---|
| `limecoverage.Coverage` | the analyst receiving an image | before anything else; under 6 s on the 2 GB real captures (`evidence/case-study/timing.txt`), no symbols |
| `limecoverage.Plan` / `tools/iomem2plan.py` | the responder doing the acquisition | right after `insmod lime.ko`, to keep the plan next to the image (the script needs only Python's standard library, because the acquired machine has no Volatility) |
| `limecoverage.KernelCoverage` | the analyst with an image and no acquisition notes | when the image came from a third party; needs symbols |

## Why it should win

**Usefulness.** It answers the first question of every case - "can I trust this image?" - in
seconds, without symbols, and it turns silent failures into numbers that can go into a report.
It is the step that should run before `linux.pslist`, the same way btf2json (2024 winner) made
the step before analysis easier.

**Creativity.** Nothing else compares the plan, the container and the file. Volatility's LiME layer
trusts the headers; LiME's digest says "different" without saying where; `pagecheck` (Volatility 2)
and MemProcFS's `physmemmap.txt` describe the memory map the operating system sees, not what made it
into the file; Frankenstein measures acquisition quality in a lab where the ground truth is known.
LiME Coverage does it for the one file in front of the analyst, and when there are no acquisition
notes it uses the kernel's own resource tree - and when even that tree is missing, it reports *that*
as evidence, because the kernel's own data lives in the part of RAM the file lacks.

**Effort.** Three plugins and a converter, a pure interval engine checked against a byte-by-byte
model on random layouts, 76 tests including the real captures, run against the latest release and
Volatility's develop branch (with a GitHub Actions workflow for both on Linux and Windows), six real
captures - four LiME files, an AVML file and a QEMU ELF core - made and published for this entry with a
manifest anyone can re-check, and a validation where every number is worked out by hand first.

**Completeness and documentation.** Every state has a sample in the ZIP (all but `missing-kernel-data`,
which needs a real kernel and is shown on the real captures), every README command was
run from the unpacked ZIP in a clean environment and the transcript is published with the release, the
limits are written down (raw images have no
headers; compressed AVML and LiME's `compress=1` are not read; zero pages are only an indicator), and
the README starts from the situation an analyst is in, not from the implementation.

**It belongs in Volatility.** It only uses public layer APIs (`dependencies`, `mapping()`, the file
layer's size), needs no symbols for the main plugin, and fills a gap the framework itself has: the
LiME layer could adopt the same check and warn at load time. I would be glad to help upstream it.
