# LiME Coverage for Volatility 3

When a Volatility query comes back empty, the analyst has to know whether the evidence was absent or the bytes were never captured.
LiME Coverage answers the second question first. Before any symbols or analysis plugins, it reports which physical RAM ranges a LiME image really holds, where the file ends inside a declared range, and which RAM ranges the acquisition never declared.
It runs as an ordinary Volatility 3 plugin (`vol -f image.lime limecoverage.LimeCoverage`) and needs no kernel symbols.

## Try it in 30 seconds

From the extracted directory:

```sh
python -m pip install -r requirements.txt
vol --offline --quiet -p plugins -f samples/complete.lime limecoverage.LimeCoverage --iomem samples/iomem.txt
vol --offline --quiet -p plugins -f samples/incomplete.lime limecoverage.LimeCoverage --iomem samples/iomem.txt
vol --offline --quiet -p plugins -f samples/boundary-cut.lime limecoverage.LimeCoverage --iomem samples/iomem.txt
```

`samples/iomem.txt` is the `/proc/iomem` saved on the (synthetic) source machine. It lists 16,384 bytes of System RAM.

| Sample | File size | What happened | Coverage | Rows that explain it |
|---|---:|---|---:|---|
| `complete.lime` | 16,480 bytes | Full acquisition | 100.00% | three `file-backed` rows |
| `incomplete.lime` | 8,256 bytes | Transfer stopped inside the second range's payload | 50.00% | 4,096 bytes `beyond-eof`, 4,096 bytes `not-declared` |
| `boundary-cut.lime` | 12,352 bytes | Transfer stopped exactly between two ranges | 75.00% | 4,096 bytes `not-declared` |

File size is not coverage. A LiME file carries a 32-byte header in front of each range, so `complete.lime` is 16,384 + 3 × 32 = 16,480 bytes. Coverage counts only System RAM bytes: `incomplete.lime` holds 8,192 of the 16,384 expected, which is 50.00%.

Volatility's built-in LiME layer opens all three files without a warning (`vol -f samples/<file> layerwriter --list` shows a `LimeLayer` each time, see `validation/builtin-lime-layer.txt`). On `incomplete.lime` it registers the range up to `0x5fff` from the header, and a read at `0x5000` fails only when some later plugin happens to touch it. `boundary-cut.lime` is a well-formed LiME file, so nothing in the file itself says that `0x9000–0x9fff` is missing. Only the RAM map recorded at acquisition shows it.

## Checked on real captures

The same three situations were reproduced with real LiME acquisitions of a 2 GiB virtual machine, and every number was compared with hand arithmetic from the saved `/proc/iomem` and the position of the cut ([VALIDATION.md](VALIDATION.md), output in `validation/real-run.txt`).

| Real capture | What happened | Coverage | Missing bytes |
|---|---|---:|---|
| `real-complete.lime` (2,146,937,952 bytes) | Full acquisition over TCP | 100.00% | none; the three ranges equal the three `System RAM` lines of `/proc/iomem` |
| `real-interrupted.lime` (734,003,200 bytes) | The receiver dropped the connection at 700 MiB | 34.18% | 339,192,896 `beyond-eof`, 1,073,741,824 `not-declared` |
| `real-boundary-cut.lime` (1,073,196,096 bytes) | Cut exactly between the second and third range | 49.98% | 1,073,741,824 `not-declared`, visible only through the RAM map |

Volatility 3 2.28.2 opens the two damaged files as a `LimeLayer` with exit code 0 and no warning. The images, their SHA-256 values and the `/proc/iomem` saved at capture are published at <https://github.com/Class-now/lime-coverage/releases/tag/images-2026-12>, so the table can be reproduced.

## How it differs from existing tools

| Tool | What it checks | What only LiME Coverage does |
|---|---|---|
| Volatility 3 built-in LiME layer ([lime.py](https://github.com/volatilityfoundation/volatility3/blob/v2.28.2/volatility3/framework/layers/lime.py)) | Parses headers and maps each declared range to its file offset. It does not compare a declaration with the end of the file. | Reports declared bytes past EOF and RAM ranges with no header, before analysis starts. |
| `linux.iomem` ([iomem.py](https://github.com/volatilityfoundation/volatility3/blob/v2.28.2/volatility3/framework/plugins/linux/iomem.py)) | Lists the kernel resource tree from inside the image. Needs kernel symbols. | Turns that list (or `/proc/iomem`) into an acquisition plan and checks the file against it. |
| Volatility 2 `pagecheck` ([command reference](https://github.com/volatilityfoundation/volatility/wiki/Command-Reference#pagecheck)) | Walks the kernel page tables and reports virtual pages that should be resident but cannot be read. Contrib plugin, non-PAE x86 only. | Works on the physical acquisition, without page tables or symbols, and gives byte counts per physical range. |
| MemProcFS `physmemmap.txt` ([wiki](https://github.com/ufrisk/MemProcFS/wiki/FS_SysInfo_Memory)) | Shows the Windows physical memory map as interpreted from the registry. | Compares the map with the bytes actually present in the dump file, for Linux LiME captures. |
| Frankenstein ([repository](https://github.com/jgru/frankenstein-ram-acquisition-simulation)) | Research framework that simulates acquisition strategies from a series of dumps and scores the result against a pristine dump. | Checks one received image at intake, with no pristine copy and no simulation. |

## When to use it

| Who | When | Look at | Next step |
|---|---|---|---|
| Evidence intake (lab technician) | On receipt of a LiME image, before it is logged as analysable | The `image` row: `coverage=` and `beyond_eof=` | 100.00% with `beyond_eof=0`: accept. Anything else: compare the file size and hash with the source copy, then request the missing transfer. |
| Analyst | A plugin returns nothing, or fails, for an address or process | The row whose range contains that physical address | `file-backed`: the empty result is about the evidence. `beyond-eof` or `not-declared`: report the result as "not captured", not "not present". |
| Incident responder | While the source host is still running, right after copying the image off it | `not-declared` and `beyond-eof` rows | Re-run LiME on the live host before it is rebooted or reimaged, and keep both reports. |
| Examiner writing the report | When the analysis is finished | The `-r json` output | Attach it with the image hash, so readers see exactly which physical ranges every finding could rest on. |
| Acquisition pipeline maintainer | After each automated collection | Exit code and the `image` row | Alert on coverage below 100.00% or a `truncated-header` row, so failed transfers are caught the same day. |

## Install

```sh
python -m pip install -r requirements.txt
```

`requirements.txt` asks for `volatility3>=2.28.2`. Every command in this README was run in an empty virtual environment with Volatility 3 2.28.2, the newest release on PyPI on 2026-12-13 UTC (`validation/readme-run.txt`). No kernel symbols, network access or extra packages are needed. Copy `plugins/limecoverage.py` into any directory you pass with `-p`.

## Usage

```sh
vol [-r json] -p plugins -f IMAGE limecoverage.LimeCoverage [--iomem IOMEM | --expected CSV]
vol [-r json] -p plugins limecoverage.LimeCoverage --image IMAGE [--iomem IOMEM | --expected CSV]
```

- **Image.** Pass it with `-f` like any other plugin. Volatility stacks its LiME layer, and the plugin walks down from that layer to the file below it. `--image PATH` reads a file directly and gives the same rows.
- **RAM map, option 1.** `--iomem FILE` takes `/proc/iomem` exactly as saved on the source machine by root (`cat /proc/iomem > iomem.txt`, before running LiME). Top-level `System RAM` lines are the ranges LiME acquires. A file saved without root shows `00000000-00000000` everywhere and is rejected.
- **RAM map, option 2.** `--expected FILE` takes a CSV with the header `start,length`, decimal or `0x` hex, lengths in bytes. `python samples/iomem_to_csv.py FILE > expected.csv` writes it from `/proc/iomem` or from the output of `vol -f IMAGE linux.iomem` (default text, `-r csv` or `-r json`), for images that arrive without an acquisition record. All four sources give the same CSV for the real capture (VALIDATION.md). It uses only the standard library, so it also runs on the acquisition host.
- **Without a map.** The file is still checked against its own headers, and coverage is `unknown`.

## Reading the output

This is `incomplete.lime` checked against `samples/iomem.txt` (`validation/incomplete-table.txt`):

```
Status	PhysicalStart	PhysicalEndExclusive	Bytes	Plan	Detail

image	N/A	N/A	8256	provided	file_backed=8192, beyond_eof=4096, expected=16384, expected_backed=8192, not_declared=4096, outside_plan_backed=0, coverage=50.00%
file-backed	0x1000	0x2000	4096	expected	
file-backed	0x4000	0x5000	4096	expected	
beyond-eof	0x5000	0x6000	4096	expected	
not-declared	0x9000	0xa000	4096	expected	
```

- The first row describes the whole file. `Bytes` is the file size. `Detail` holds the totals.
- `coverage` is expected bytes present in the file divided by all expected bytes, here `expected_backed=8192` over `expected=16384`. The file size (8,256, which includes two 32-byte headers) is not part of it. It rounds down to two decimals, so `100.00%` always means every expected byte is present.
- Every other row is one physical range, with the end excluded. `Bytes` is the length of the range.
- `Plan` is `expected` inside the RAM map, `outside-plan` for declared bytes the map does not list (they are reported but do not count toward coverage), and `unknown` without a map.
- Ranges absent from both the image and the map produce no row.

With `-r json` placed before `-f`, the same rows come out with integer addresses (`validation/incomplete.json`). The first two entries:

```json
  {
    "Bytes": 8256,
    "Detail": "file_backed=8192, beyond_eof=4096, expected=16384, expected_backed=8192, not_declared=4096, outside_plan_backed=0, coverage=50.00%",
    "PhysicalEndExclusive": null,
    "PhysicalStart": null,
    "Plan": "provided",
    "Status": "image",
    "__children": []
  },
  {
    "Bytes": 4096,
    "Detail": "",
    "PhysicalEndExclusive": 8192,
    "PhysicalStart": 4096,
    "Plan": "expected",
    "Status": "file-backed",
    "__children": []
  },
```

## What each kind of gap produces

| Situation in the file | Result | Test in `tests/test_limecoverage.py` |
|---|---|---|
| Payload shorter than its header declares (file ends mid-range) | `beyond-eof` row for the missing part | `test_beyond_eof_and_not_declared`, `test_samples` |
| RAM range in the map with no header (stopped between ranges, or ranges cut out later) | `not-declared` row | `test_beyond_eof_and_not_declared`, `test_samples` |
| File ends inside a header (1–31 bytes of it) | Earlier ranges are reported, then one `truncated-header` row with the file offset and whatever start/end could be read | `TruncatedHeaderTests` (all 31 cut points), `test_dash_f_reports_a_truncated_header` |
| Declared range the map does not list | `file-backed` row marked `outside-plan`, not counted in coverage | `test_outside_plan_is_reported_but_not_counted` |
| Overlapping, out-of-order or inverted ranges | Error naming the file offset, exit code 1 | `test_overlap_unordered_empty_and_inverted_stop` |
| Empty file | Error, exit code 1 | same |
| Not a LiME file (see formats below) | Error at offset `0x0`, exit code 1 | `test_formats_out_of_scope_stop_at_offset_zero`, `test_errors_exit_nonzero` |

## Supported formats

| Format | Status |
|---|---|
| LiME v1, `format=lime` (little-endian, uncompressed) | Supported |
| AVML without compression (writes LiME v1 headers) | Supported (`test_uncompressed_avml_is_lime_v1`) |
| LiME `format=padded` and `format=raw` | Not supported: no headers to check. Stops with an error. |
| LiME `compress=1` (zlib) | Not supported; Volatility 3 cannot read it either. Stops with an error. |
| AVML compressed (snappy) | Not supported in this version. Stops with an error. |
| ELF core (e.g. QEMU `dump-guest-memory`) | Not supported in this version. Stops with an error. |

Planned next: ELF core and compressed AVML through the same table, since Volatility already maps both as segmented layers, and a symbol-backed check that rebuilds the plan from the image's own resource tree when no `/proc/iomem` was saved.

## Limits

- `file-backed` means the bytes are in the file. Zero-filled pages, smear, payload authenticity and chain of custody need their own checks.
- A real example of that limit is in VALIDATION.md: with its default `timeout=1000`, LiME replaced 1.6 GB of a slow capture with zeros and still sent a matching digest. The file is full-size and reports 100.00%. Acquire with `timeout=0`.
- The result is only as good as the RAM map you supply. Save `/proc/iomem` in the same session as the acquisition.

## Tests

```sh
python -m unittest discover tests
```

The 30 tests cover the range arithmetic against a byte-by-byte oracle, every row of the tables above, the iomem readers, and the command line with both `-f` and `--image` (skipped if `vol` is not installed). Seven of them check the real captures against the hand-computed byte counts. They are skipped until `LIMECOVERAGE_REAL_DIR` points at the downloaded images (VALIDATION.md, "Run it yourself").

LiME format reference: [lime.h](https://github.com/jtsylve/LiME/blob/master/src/lime.h).

## Changes

- 1.1.2 (2026-12-14): documentation only. VALIDATION.md gave one size for all three samples. They are 16,480, 8,256 and 12,352 bytes, and both documents now give each file's size next to its coverage. The plugin, the converter and the tests are unchanged apart from the version number.
- 1.1.1 (2026-12-14): validation on real LiME captures (VALIDATION.md) and seven real-image tests. `samples/iomem_to_csv.py` now reads real `linux.iomem` output, where the `System RAM` entries sit below the root resource.
- 1.1.0 (2026-12-10): `vol -f`, `--iomem`, the converter, `truncated-header` rows.

Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.
