# LiME Coverage 2.0 - is this memory image complete?

Your Linux memory analysis comes back empty - no processes, no modules - and Volatility exits 0.
Is the machine clean, or is the image missing the memory those lists lived in? On a real LiME
capture that lost its last gigabyte, `linux.pslist` prints **zero rows with exit code 0** where the
complete capture of the same boot lists 124 processes ([case study](docs/CASE-STUDY.md)). LiME Coverage answers the question before you analyse: it compares
what should have been captured, what the file's headers declare, and what is really in the file,
and gives you a verdict, the missing ranges, and a percentage - in seconds, without symbols.

```
$ vol -p plugins -f real-interrupted.lime limecoverage.Coverage --iomem iomem-complete.txt --digest real-interrupted.lime.sha256
Kind	State	Start	End	Length	FileOffset	Plan	Rate	Detail
summary	incomplete	N/A	N/A	734003136	N/A	plan	34.18%	734003136 of 2146937856 planned bytes are in the file; beyond-eof 339192896; not-declared 1073741824; container LiME v1 (Volatility LimeLayer); file 734003200 bytes; plan --iomem
range	file-backed	0x1000	0x9fbff	650240	0x20	planned	N/A	System RAM
range	file-backed	0x100000	0x2bc613bf	733352896	0x9ec40	planned	N/A	System RAM
range	beyond-eof	0x2bc613c0	0x3ffdbfff	339192896	0x2bc00000	planned	N/A	System RAM
range	not-declared	0x100000000	0x13fffffff	1073741824	N/A	planned	N/A	System RAM
file	digest-mismatch	N/A	N/A	734003200	0x0	-	N/A	sha256 of the file is e3e3e0b3c6062ecd371b1cd57961bd19d440e267607bd8d323575060ac40b6d8, LiME's digest says 387dc2bd3e8e75c22eb01f52dfed548941f337e0f92f858d07df19f7de2ec828: the file is not what LiME sent
```

The transfer stopped 700 MiB in: range 2 is cut at 0x2bc613c0 (its header promised more than the
file holds), range 3, above 4 GiB, was never even declared, and the file is not what LiME sent.

## Quick start

Needs Python 3.8+ and Volatility 3 2.28.2 or newer (tested with 2.28.2 and the develop branch, 2.29.0).

```sh
pip install -r requirements.txt          # volatility3>=2.28.2
vol -p plugins -f samples/interrupted.lime limecoverage.Coverage --iomem samples/iomem.txt
```

`samples/` holds small synthetic images, one per kind of damage, all following the plan in
`samples/iomem.txt`. The real 2 GB captures used in [VALIDATION.md](VALIDATION.md) - four LiME files, one
AVML file and one ELF core - are in the
[`images-2026-12` release](https://github.com/Class-now/lime-coverage/releases/tag/images-2026-12).

## When it helps

| Who | When | What they look at | What they do next |
|---|---|---|---|
| Analyst receiving an image | Intake, before any plugin | the summary row: `complete` / `incomplete` and the rate | Start analysis, or ask for the image again before anyone spends a day on it |
| Analyst whose results are empty or odd | Mid-analysis: `linux.pslist` shows nothing, a known module is absent | which physical ranges are `beyond-eof` / `not-declared` | Treat "nothing found" as "not captured" for those ranges; do not conclude the system was clean |
| Responder still on site | Right after acquisition, while the machine is running | the verdict with the `--iomem` saved during acquisition, and `--digest` | Re-acquire now (e.g. with LiME `timeout=0` if `--zero-tail` shows padding), while that is still possible |
| Examiner writing the report | Documenting evidence integrity | the JSON output (`-r json`), saved next to the image hash | Attach it: which bytes the conclusions can and cannot rest on |
| Analyst given an image by a third party, no notes | Intake without a plan | `limecoverage.KernelCoverage`: the plan recovered from the kernel inside the image, or `missing-kernel-data` rows | Know the image is incomplete even without acquisition records |
| Team that builds acquisition tooling | Testing a collector or a transfer pipeline | the verdict in CI on a test VM | Catch truncation and padding regressions before they reach a case |

## How it differs from what exists

Measured on the same real captures (outputs in [`evidence/prior-art/`](evidence/prior-art/) and
[`evidence/case-study/`](evidence/case-study/)):

| Tool | What it tells you about an incomplete LiME file | What only LiME Coverage adds |
|---|---|---|
| Volatility 3 LiME layer (built in) | Nothing at load time. It registers each range at the length the header promises (`layers/lime.py`), so a cut file opens normally; a header cut mid-way makes the stacker fall back to a raw file layer without a message | Checks the promised length against the file before analysis and reports cut headers |
| `layerwriter.LayerWriter` | On `real-interrupted.lime`: stops with exit code 1 at the first unreadable page (`0x2bc00000 in layer base_layer`) | All missing ranges at once, in physical addresses, with sizes and the range never declared |
| `linux.pslist`, `linux.lsmod` | On `real-interrupted.lime` and `real-boundary-cut.lime`: zero rows, exit code 0 (the complete capture: 124 processes, 52 modules) | Says the 1 GiB holding those lists is `not-declared` ([case study](docs/CASE-STUDY.md)) |
| `banners.Banners` | Finds the kernel banner in every capture - no signal | - |
| LiME `digest=sha256` | "Different" for the interrupted file, but not where or how much; **matches** a file LiME padded with 1.6 GB of zeros | Locates the damage; `--zero-tail` measures the padding; `--digest` checks the hash in the same run |

From the documentation of tools that do not run on these files:

| Tool | What it does | Difference |
|---|---|---|
| Volatility 2 `pagecheck` ([wiki](https://github.com/volatilityfoundation/volatility/wiki/Command-Reference#pagecheck)) | Checks which virtual pages of processes are present | Works per process through page tables, needs a profile; says nothing about the physical ranges the capture was supposed to contain |
| MemProcFS `physmemmap.txt` ([wiki](https://github.com/ufrisk/MemProcFS/wiki/FS_SysInfo_Memory)) | Shows the physical memory map | The operating system's map, not a comparison with the bytes in the file |
| Frankenstein ([repo](https://github.com/jgru/frankenstein-ram-acquisition-simulation)) | Simulates acquisitions and measures their quality in a lab | Needs ground truth from a controlled setup; LiME Coverage works on the one file in front of you |

## Install

```sh
pip install "volatility3>=2.28.2"
vol -p /path/to/lime-coverage/plugins limecoverage.Coverage ...   # or copy plugins/* into volatility3/plugins/
```

The plugins use only Volatility 3 and the Python standard library.

## The three plugins and the converter

**`limecoverage.Coverage`** - no symbols needed.

```sh
vol -p plugins -f IMAGE limecoverage.Coverage [--iomem FILE | --linux-iomem FILE | --plan CSV] [--digest FILE] [--zero-tail] [--top-level-only]
```

- `--iomem`: `/proc/iomem` saved **as root** on the acquired machine (as an ordinary user every address reads 0, which is refused).
- `--linux-iomem`: saved output of `vol linux.iomem` in any renderer (quick text, CSV, JSON).
- `--plan`: a CSV written by `vol -r csv limecoverage.Plan ...` (below; `-r csv` goes before the plugin name) or by `tools/iomem2plan.py`.
- Without a plan, it still checks the declared ranges against the file, but cannot see ranges no header declares - the verdict is then `unknown` unless something is already missing.
- `--digest`: the hash file LiME wrote with `digest=sha256` (md5, sha1, sha512 also).
- `--zero-tail`: measures the all-zero run at the end of each range (see Limits).
- `--top-level-only`: LiME 1.11 and older write only top-level `System RAM`; LiME 1.12+ also writes System RAM nested under virtio-mem. Use this for images from old LiME.

**`limecoverage.Plan`** - turns `/proc/iomem` or `linux.iomem` output into the plan.

```sh
vol -p plugins -r csv limecoverage.Plan --iomem iomem.txt > plan.csv
```

**`tools/iomem2plan.py`** - the same converter as a single file with no dependencies, for the
acquired machine itself: `sudo cat /proc/iomem | python3 iomem2plan.py - -o plan.csv`.

**`limecoverage.KernelCoverage`** (experimental) - needs symbols for the image's kernel.

```sh
vol -p plugins -s SYMBOLS -f IMAGE limecoverage.KernelCoverage
```

Recovers the plan from the kernel's resource tree (the same data `linux.iomem` reads) and runs the
same comparison. If the tree cannot be read because its pages are not in the image, it says so and
adds a `missing-kernel-data` row for each kernel structure that lives in missing memory - on the
real interrupted capture, the kernel's resource entries sit at physical 0x13ffce880, in the gigabyte
that never arrived.

Like any symbol-based Volatility plugin, it first has to find the kernel in the image with the symbols
given by `-s`: 17 s for the 2 GiB real capture on the first run and 14 s on the second. `Coverage` needs
no symbols and took 3.3-3.9 s on the same capture, 5.1-5.3 s with `--digest` (all runs and the test
machine: [`evidence/case-study/timing.txt`](evidence/case-study/timing.txt); the images were on an SSD,
and a hard disk with nothing cached is slower).

## Reading the output

| Column | Meaning |
|---|---|
| Kind | `summary` (first row), `range` (physical addresses), `file` (file-level findings), `content` (`--zero-tail`), `kernel` (KernelCoverage) |
| State | see below |
| Start, End | physical addresses, End inclusive |
| Length | bytes |
| FileOffset | where the range's bytes start in the file |
| Plan | `planned` / `unplanned` for ranges; in the summary, whether the rate is over the plan or over the declared ranges |
| Rate | summary only, rounded **down** to 0.01% |
| Detail | range name from the plan, or an explanation |

| State | Meaning |
|---|---|
| `complete` / `incomplete` / `unknown` / `error` | summary verdict. `unknown`: nothing missing among the declared ranges, but no plan to check the rest against. `error`: the input could not be checked (the reason is in Detail; Volatility still exits 0, so scripts should read this column) |
| `file-backed` | declared, and every byte is in the file |
| `beyond-eof` | declared, but the file ends first |
| `not-declared` | in the plan, but no header declares it |
| `truncated-header` | the file ends inside a LiME header |
| `trailing-data` | from this file offset to the end, the file is not counted: the bytes are not a LiME header, or they are a header that repeats or goes back below an earlier range (Detail says which). Volatility's LiME layer refuses such a file, so no plugin can read those bytes as memory either |
| `digest-match` / `digest-mismatch` | the whole file against LiME's digest |
| `zero-tail` | from here to the end of the range every byte is zero |
| `missing-kernel-data` | a kernel structure that lives in memory this image lacks |

The same capture as JSON (`-r json`, without `--digest`), first two rows ([full output](evidence/validation/interrupted-json.txt)):

```json
[
  {
    "Detail": "734003136 of 2146937856 planned bytes are in the file; beyond-eof 339192896; not-declared 1073741824; container LiME v1 (Volatility LimeLayer); file 734003200 bytes; plan --iomem",
    "End": null,
    "FileOffset": null,
    "Kind": "summary",
    "Length": 734003136,
    "Plan": "plan",
    "Rate": "34.18%",
    "Start": null,
    "State": "incomplete",
    "__children": []
  },
  {
    "Detail": "System RAM",
    "End": 654335,
    "FileOffset": 32,
    "Kind": "range",
    "Length": 650240,
    "Plan": "planned",
    "Rate": null,
    "Start": 4096,
    "State": "file-backed",
    "__children": []
  }
  ...
]
```

## What each kind of damage looks like

Every row has a sample in `samples/` and a test in `tests/test_cli.py`.

| Damage | Sample | Container | Verdict and rows |
|---|---|---|---|
| None | `complete.lime`, `complete.elf` | LiME layer / ELF layer | `complete`, all `file-backed` |
| Transfer stopped inside a payload | `interrupted.lime`, `interrupted.elf` | LiME layer / ELF layer | `incomplete`; `beyond-eof` from the cut, later ranges `not-declared` (LiME) or `beyond-eof` (ELF, whose headers come first) |
| Stopped exactly at a range boundary | `boundary-cut.lime` | LiME layer | with a plan `incomplete` + `not-declared`; without a plan `unknown` (100% of what is declared); `--digest` also catches it |
| Stopped inside a header | `cut-header.lime` | Volatility falls back to a raw file; read by LiME Coverage's own lenient walk | `incomplete`, ranges before the cut, one `truncated-header` row |
| Extra bytes after the end | `trailing-junk.lime` | raw file (Volatility refuses the LiME layer); lenient walk | `complete`, 100.00% - ranges as normal, one `trailing-data` row (64 bytes at file offset 0x21060) |
| A range written twice (R1 R2 R2 R3: a retried write, two transfers joined) | `duplicate-header.lime` | raw file (Volatility's LiME layer refuses a header that starts below the previous end); lenient walk | `incomplete`, 75.75% (102400 of 135168) - ranges 1 and 2 `file-backed`; one `trailing-data` row from the repeated header to the end of the file (98368 bytes at file offset 0x19040); range 3, which comes after it, `not-declared` |
| Ranges out of address order (R1 R3 R2) | `reversed-order.lime` | raw file (same refusal); lenient walk | `incomplete`, 51.51% (69632 of 135168) - ranges 1 and 3 `file-backed`; one `trailing-data` row from range 2's header (65568 bytes at file offset 0x11040); range 2 `not-declared` |
| Empty file | `empty.lime` | - | `incomplete`, 0.00%, `truncated-header` at 0 |
| LiME timeout padding | `timeout-padded.lime` | LiME layer | `complete` (the structure is whole); `--zero-tail` shows the zeroed tail |
| virtio-mem with old LiME | `old-lime-virtio-mem.lime` + `iomem-virtio-mem.txt` | LiME layer | `incomplete` against the full plan, `complete` with `--top-level-only` |
| Not LiME/AVML/ELF | `not-lime.bin` | raw | `error`: a raw image has no headers to check |
| Unprivileged `/proc/iomem` | `iomem-unprivileged.txt` | - | `error`: all addresses are 0 |

| Format | Support |
|---|---|
| LiME `format=lime` (v1) | yes |
| AVML uncompressed (LiME v1 layout) | yes; an aligned 16 MiB gap followed by later data is labelled as AVML skipping an all-zero block (it stays `not-declared`). A gap at the end of what was written is not labelled, because a stopped transfer looks the same |
| ELF64 core (QEMU `dump-guest-memory`, kdump-style) | yes |
| AVML compressed (snappy) | no - reported as `error` (Volatility needs the snappy library to stack it, and the payload is compressed) |
| LiME `format=padded`, `format=raw` | no - no headers, so there are no declared ranges; compare the file size with the plan yourself |
| LiME `compress=1` | no - Volatility 3 cannot read it either |

## Limits

- **Zero-filled pages are bytes in the file.** LiME writes zeros when it gives up on a slow range (`timeout`, default 1000 ms), and the structure, size and digest all stay correct. `--zero-tail` measures the zero run at the end of each range; a long tail in the *highest* range is a strong sign, because the kernel allocates from the top of RAM, but free memory below 1 GiB is often zero too, so it is an indicator, not a verdict.
- **Smear is not detected.** Pages that changed while LiME was reading are present and counted as present.
- **The plan is only as good as its source.** `/proc/iomem` must be read as root on the same boot. KernelCoverage reads the plan from the image, so it fails exactly when the kernel's own data is missing - which it then reports.
- **Exit code.** Volatility exits 0 even when the verdict is `error`; read the summary row's State.

## Files

| Path | What |
|---|---|
| `plugins/limecoverage.py` | the three plugins |
| `plugins/lcov/intervals.py` | the comparison, pure Python, no Volatility imports |
| `plugins/lcov/iomem.py` | `/proc/iomem`, `linux.iomem` and plan CSV parsing (identical to `tools/iomem2plan.py`) |
| `plugins/lcov/lenient.py` | LiME header walk for files Volatility will not stack |
| `samples/` | synthetic samples and `make_samples.py` to rebuild them |
| `tests/` | unit, randomised (against a byte-by-byte model), CLI and real-capture tests |
| `evidence/` | saved outputs behind every claim in this README and VALIDATION.md |
| `VALIDATION.md` | the real captures and the hand-checked numbers |
| `MOTIVATION.md` | why this exists and why it should win |

```sh
python -m unittest discover -s tests -v                    # real captures skipped
LIMECOV_REAL_DIR=data python -m unittest discover -s tests # with the release files
```

`data` is the folder made by step 1 and 2 of [VALIDATION.md, "Reproduce"](VALIDATION.md#reproduce). Every
command in this README was run from the unpacked ZIP in a new, empty venv with `evidence/readme-run.sh`;
the transcript, which starts with the ZIP's SHA-256 and ends with the count of exit codes, is
`readme-run-2.0.1.txt` in the [v2.0.1 release](https://github.com/Class-now/lime-coverage/releases/tag/v2.0.1).

## Roadmap

- Compressed AVML: count present blocks from the snappy frame index once the layer is stacked.
- An option in Volatility's LiME layer to warn at load time, using the same check.
- LiME `padded` / `raw`: compare the file size with the plan.

MIT licensed. LiME Coverage 2.0.1 by Shotaro Takakura, for the 2026 Volatility Plugin Contest.
Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.
