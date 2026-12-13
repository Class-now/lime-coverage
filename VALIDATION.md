# Validation against real LiME captures

The three samples in the ZIP are small synthetic files. Their source machine has 16,384 bytes of System RAM in three ranges (`samples/iomem.txt`), and the files differ in size because they stop at different points:

| Sample | File size | Headers in the file | Expected RAM in the file | Coverage |
|---|---:|---:|---:|---:|
| `samples/complete.lime` | 16,480 bytes | 3 | 16,384 of 16,384 bytes | 100.00% |
| `samples/incomplete.lime` | 8,256 bytes | 2 | 8,192 of 16,384 bytes | 50.00% |
| `samples/boundary-cut.lime` | 12,352 bytes | 2 | 12,288 of 16,384 bytes | 75.00% |

File size and coverage are different quantities. The file size counts every byte, including one 32-byte header per range. Coverage counts only the bytes of expected RAM that are in the file, divided by all expected RAM. So `incomplete.lime` is 8,256 bytes long and holds 8,256 − 2 × 32 = 8,192 bytes of RAM.

This page checks the plugin against real acquisitions: one complete LiME capture of a 2 GiB virtual machine, one whose network transfer was dropped, and one cut at a range boundary. Every number the plugin prints is compared with a number worked out by hand from the `/proc/iomem` saved at capture time and the position of the cut.

All output quoted here is in `validation/real-run.txt`, copied from the terminal without editing.

## The captures

| File | How it was made | Bytes | SHA-256 |
|---|---|---:|---|
| `real-complete.lime` | `insmod lime.ko "path=tcp:4444 format=lime digest=sha256 timeout=0"`, the receiver read the stream to the end | 2,146,937,952 | `7411a348a971b50b75bea8c0a329c021e3e5f5288b06de2c75840274b0e2b68d` |
| `real-interrupted.lime` | Same boot, same `insmod`. The receiver closed the socket after 700 MiB, as a dropped transfer does | 734,003,200 | `e3e3e0b3c6062ecd371b1cd57961bd19d440e267607bd8d323575060ac40b6d8` |
| `real-boundary-cut.lime` | Derived: `real-complete.lime` cut at the end of the second range's payload. A well-formed LiME file | 1,073,196,096 | `89705a0ba96e78836c547f00185f20d6fabfddb4840d6d398351e82f4affbe98` |
| `real-timeout-padded.lime` | An earlier boot, LiME's default `timeout=1000`, written to a slow disk (see "A limit" below) | 2,146,937,952 | `5ac2a8e8ad57a4c42698c6727be050b748c083b9523633635d25c756b88bfa3e` |

- Machine: a throwaway Ubuntu 24.04 guest under QEMU/KVM, kernel `6.8.0-147-generic`, started with `-machine q35,max-ram-below-4g=1G -m 2G`. That places 1 GiB of RAM below 4 GiB and 1 GiB above it, so a cut can fall between two ranges. Nothing personal is in the guest.
- LiME: [504ensicsLabs/LiME](https://github.com/504ensicsLabs/LiME) commit `7511bffe`, built in the guest.
- Download: <https://github.com/Class-now/lime-coverage/releases/tag/images-2026-12>. The release holds the four images as `.xz`, `SHA256SUMS`, the `/proc/iomem` saved before each capture, the `linux.iomem` output for the complete image in three renderers, the digests LiME sent, and `MANIFEST.md`, which records how and when each file was made.

## The expected numbers, by hand

`/proc/iomem`, saved as root just before the capture (`iomem-complete.txt`), has three top-level `System RAM` lines. Lengths are `end + 1 - start`:

| Range | `/proc/iomem` line | Bytes |
|---|---|---:|
| 1 | `00001000-0009fbff` | 650,240 |
| 2 | `00100000-3ffdbfff` | 1,072,545,792 |
| 3 | `100000000-13fffffff` | 1,073,741,824 |
| | Total | 2,146,937,856 |

A LiME file is a 32-byte header followed by the payload, once per range. From that:

- **Complete.** 2,146,937,856 + 3 × 32 = 2,146,937,952 bytes, the size of `real-complete.lime`. Nothing is missing.
- **Interrupted at 700 MiB = 734,003,200 bytes.** Header 1, payload 1 and header 2 take 32 + 650,240 + 32 = 650,304 bytes. The remaining 734,003,200 − 650,304 = 733,352,896 bytes belong to range 2, so range 2 ends in the file at physical `0x100000 + 733,352,896 = 0x2bc613c0`. Missing from range 2: 1,072,545,792 − 733,352,896 = 339,192,896 bytes. Range 3 was never announced: 1,073,741,824 bytes. Present: 650,240 + 733,352,896 = 734,003,136 of 2,146,937,856 bytes, 34.18% rounded down.
- **Boundary cut.** 32 + 650,240 + 32 + 1,072,545,792 = 1,073,196,096 bytes, the size of `real-boundary-cut.lime`. Ranges 1 and 2 are whole, range 3 has no header: 1,073,741,824 bytes missing. Present: 1,073,196,032 of 2,146,937,856 bytes, 49.98% rounded down.

## What the plugin reports

```sh
vol --offline --quiet -p plugins -f real/real-complete.lime limecoverage.LimeCoverage --iomem real/iomem-complete.txt
vol --offline --quiet -p plugins -f real/real-interrupted.lime limecoverage.LimeCoverage --iomem real/iomem-complete.txt
vol --offline --quiet -p plugins -f real/real-boundary-cut.lime limecoverage.LimeCoverage --iomem real/iomem-complete.txt
```

| Image | `coverage` | `beyond_eof` | `not_declared` | Rows | Hand arithmetic |
|---|---:|---:|---:|---|---|
| `real-complete.lime` | 100.00% | 0 | 0 | three `file-backed` rows, the three `/proc/iomem` ranges exactly | matches |
| `real-interrupted.lime` | 34.18% | 339,192,896 | 1,073,741,824 | `file-backed` to `0x2bc613c0`, `beyond-eof` `0x2bc613c0–0x3ffdc000`, `not-declared` `0x100000000–0x140000000` | matches |
| `real-boundary-cut.lime` | 49.98% | 0 | 1,073,741,824 | two `file-backed` rows, `not-declared` `0x100000000–0x140000000` | matches |

The interrupted capture, as printed:

```
Status	PhysicalStart	PhysicalEndExclusive	Bytes	Plan	Detail

image	N/A	N/A	734003200	provided	file_backed=734003136, beyond_eof=339192896, expected=2146937856, expected_backed=734003136, not_declared=1073741824, outside_plan_backed=0, coverage=34.18%
file-backed	0x1000	0x9fc00	650240	expected	
file-backed	0x100000	0x2bc613c0	733352896	expected	
beyond-eof	0x2bc613c0	0x3ffdc000	339192896	expected	
not-declared	0x100000000	0x140000000	1073741824	expected	
```

`--image real/real-interrupted.lime` prints the same rows as `-f`, and `-r json` gives them with integer addresses (both in `validation/real-run.txt`).

### Without the acquisition record

Run without `--iomem`, the interrupted capture still shows its 339,192,896 `beyond-eof` bytes, because the header declares them. The boundary-cut capture shows two `file-backed` rows and nothing else: the file is internally consistent, and only the saved `/proc/iomem` reveals the missing gigabyte. This is the case for saving `/proc/iomem` with every acquisition.

## What Volatility says about the same files

`vol -f IMAGE layerwriter --list` on Volatility 3 2.28.2:

| Image | Result |
|---|---|
| `real-complete.lime` | `primary` is a `LimeLayer`, exit code 0 |
| `real-interrupted.lime` | `primary` is a `LimeLayer`, exit code 0, no warning |
| `real-boundary-cut.lime` | `primary` is a `LimeLayer`, exit code 0, no warning |
| `real-complete.lime` cut 20 bytes into the third header | `primary` is a plain `FileLayer`, exit code 0, no warning: the LiME stacker declines the file and Volatility treats it as a raw image |

Nothing tells the analyst that 1.4 GB or 1 GB of the machine's 2 GB is absent. Later plugins run against whatever is there.

## A transfer that stops inside a header

```sh
head -c 1073196116 real/real-complete.lime > tmp/real-header-cut.lime
vol --offline --quiet -p plugins -f tmp/real-header-cut.lime limecoverage.LimeCoverage --iomem real/iomem-complete.txt
```

The file ends 20 bytes into the third header: the magic, version and start address arrived, the end address did not. The plugin keeps the two ranges before the cut and adds one row:

```
image	N/A	N/A	1073196116	provided	file_backed=1073196032, beyond_eof=0, expected=2146937856, expected_backed=1073196032, not_declared=1073741824, outside_plan_backed=0, coverage=49.98%, truncated_header=1
file-backed	0x1000	0x9fc00	650240	expected	
file-backed	0x100000	0x3ffdc000	1072545792	expected	
not-declared	0x100000000	0x140000000	1073741824	expected	
truncated-header	0x100000000	N/A	N/A	unknown	file ends 20 of 32 bytes into the header at file offset 0x3ff7ac40; start recovered
```

File offset `0x3ff7ac40` is 1,073,196,096, the hand-computed end of the second payload.

## The acquisition plan from four sources

`samples/iomem_to_csv.py` was run on the saved `/proc/iomem` and on the output of `vol -f real-complete.lime linux.iomem` in the text, CSV and JSON renderers (the kernel's symbols came from the public ISF collection). All four give the same CSV, equal to the table above:

```
start,length
0x1000,650240
0x100000,1072545792
0x100000000,1073741824
```

So an image that arrives without an acquisition record can still be checked, once symbols exist, against the resource tree inside it.

The real `linux.iomem` output corrected the converter. Version 1.1.0 looked for `System RAM` at the top level of that output. Volatility prints the kernel's root resource (`PCI mem`) first and the `/proc/iomem` top level one step below it, so 1.1.0 found no range in real output. Version 1.1.1 takes the outermost level at which `System RAM` appears, and the tests now use the real shape and the real files.

## A limit: zeros that LiME itself wrote

`real-timeout-padded.lime` has the full size, valid headers, and a SHA-256 equal to the digest LiME sent. The plugin reports 100.00%. Yet 1,608,683,520 bytes at the ends of ranges 2 and 3 are zeros: with its default `timeout=1000`, LiME gives up on a range when one page takes longer than a second to write and fills the rest with zeros.

This is outside what a coverage check of headers and file length can see, and the README says so under "Limits". Two practical notes for the acquisition side: pass `timeout=0` to LiME, as the complete capture above did, and treat a long run of zeros at the end of a range as a reason to look at the acquisition log.

## Run it yourself

```sh
mkdir real && cd real
# download the release assets listed above, then:
xz -d real-complete.lime.xz real-interrupted.lime.xz real-boundary-cut.lime.xz
sha256sum real-*.lime          # compare with the table at the top
cd ..
python samples/iomem_to_csv.py real/iomem-complete.txt
vol --offline --quiet -p plugins -f real/real-interrupted.lime limecoverage.LimeCoverage --iomem real/iomem-complete.txt
LIMECOVERAGE_REAL_DIR=real python -m unittest discover tests -v
```

With `LIMECOVERAGE_REAL_DIR` set, the 7 real-image tests run instead of being skipped. They assert the exact rows and byte counts derived above, the `-f` and `--image` paths on the interrupted capture, the header cut, and the four plan sources. The saved run shows 30 tests, all passing, none skipped.
