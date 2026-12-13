# Case study: the machine with no processes

Every output quoted here is copied from the files saved in [`../evidence/case-study/`](../evidence/case-study/),
[`../evidence/prior-art/`](../evidence/prior-art/) and [`../evidence/validation/`](../evidence/validation/);
where a long line is shortened, the cut is marked with `...`. The images are the real captures of the
[`images-2026-12` release](https://github.com/Class-now/lime-coverage/releases/tag/images-2026-12).

## 1. An image arrives

A responder ran LiME on a Linux server (2 GiB of RAM, 1 GiB of it above the 4 GiB boundary) and
streamed it over the network. The analyst receives `real-interrupted.lime`, 700 MiB. Nothing
looks wrong: Volatility opens it without a word, and `banners.Banners` finds the kernel three times.
The second of its three rows, whole ([banners-real-interrupted.txt](../evidence/prior-art/banners-real-interrupted.txt)):

```
0x283b2a00	Linux version 6.8.0-147-generic (buildd@lcy02-amd64-081) (x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0, GNU ld (GNU Binutils for Ubuntu) 2.42) #147-Ubuntu SMP PREEMPT_DYNAMIC Thu Sep 24 11:33:16 UTC 2026 (Ubuntu 6.8.0-147.147-generic 6.8.12)
```

## 2. The analysis comes back empty

With the right symbols, the first two plugins of any Linux triage:

```
$ vol -q -s isf -f real-interrupted.lime linux.pslist
Volatility 3 Framework 2.28.2

OFFSET (V)	PID	TID	PPID	COMM	UID	GID	EUID	EGID	CREATION TIME	File output

exit=0 seconds=14
$ vol -q -s isf -f real-interrupted.lime linux.lsmod
Volatility 3 Framework 2.28.2

Offset	Module Name	Code Size	Taints	Load Arguments	File Output

exit=0 seconds=13
```

No processes, no modules, no error. The same plugins on the complete capture of the same boot
(`real-complete.lime`) list **124 processes** (starting with `systemd`, PID 1) and **52 modules**
(including `lime` itself). An analyst who did not have the complete file would be looking at a
machine that seems to run nothing - the kind of result that gets written up as "the attacker
unlinked every process", or that sends someone off to rebuild symbol files for an afternoon.

The cut-at-a-boundary file, `real-boundary-cut.lime`, is worse: it is a perfectly valid LiME file
with no truncated payload at all, and `linux.pslist` and `linux.lsmod` are just as empty.

## 3. One command, five seconds

```
$ vol -p plugins -f real-interrupted.lime limecoverage.Coverage --iomem iomem-complete.txt --digest real-interrupted.lime.sha256
summary	incomplete	N/A	N/A	734003136	N/A	plan	34.18%	734003136 of 2146937856 planned bytes are in the file; beyond-eof 339192896; not-declared 1073741824; ...
range	file-backed	0x1000	0x9fbff	650240	0x20	planned	N/A	System RAM
range	file-backed	0x100000	0x2bc613bf	733352896	0x9ec40	planned	N/A	System RAM
range	beyond-eof	0x2bc613c0	0x3ffdbfff	339192896	0x2bc00000	planned	N/A	System RAM
range	not-declared	0x100000000	0x13fffffff	1073741824	N/A	planned	N/A	System RAM
file	digest-mismatch	N/A	N/A	734003200	0x0	-	N/A	sha256 of the file is e3e3e0b3..., LiME's digest says 387dc2bd...: the file is not what LiME sent
```

Only 34.18% of the RAM is in the file, and the whole gigabyte above 4 GiB was never even declared.

This command took 4.4-5.0 s on the 734,003,200-byte file (three runs), and 3.3-3.5 s without `--digest`,
which reads the whole file to hash it. The very first run in a new environment took 9.8 s, because
Volatility builds its plugin cache once. On the complete 2,146,937,952-byte capture the same two commands
took 5.1-5.3 s and 3.3-3.9 s. Every run, the machine and the conditions are in
[`timing.txt`](../evidence/case-study/timing.txt) (made by `timing.sh` next to it).

## 4. Why the lists were empty

The task list is reached through pointers in the kernel's direct map. In the complete capture,
`systemd`'s `task_struct` is at virtual `0x89010038a900` (first row of
[pslist-real-complete.txt](../evidence/case-study/pslist-real-complete.txt)). In this boot the direct map
puts virtual `0x89013ffce880` at physical `0x13ffce880` (the `missing-kernel-data` row below), an offset
of `0x890000000000`, so that `task_struct` is at physical `0x10038a900` - inside the range above 4 GiB,
which is `not-declared` here. The walk from `init_task` (kernel data, present) to the first process lands
in memory the file does not have, and the plugin stops with an empty list.

`limecoverage.KernelCoverage` shows the same thing from the kernel's side, without the
acquisition notes:

```
$ vol -p plugins -s isf -f real-interrupted.lime limecoverage.KernelCoverage
summary	incomplete	...	plan kernel resource tree (1 resources read, 2 unreadable); no System RAM could be read, so the plan is unknown - give --iomem from the acquisition; 1 resource entries the kernel was using are not in this image, which by itself shows the image is missing RAM
...
kernel	missing-kernel-data	0x13ffce880	...	struct resource at virtual 0x89013ffce880: physical 0x13ffce880 (direct map; the page tables for it are missing too) is not-declared in this image
```

The kernel keeps its own list of RAM ranges near the top of memory (memblock allocates top-down),
so the image cannot even say how much RAM the machine had - and that absence is itself the proof
that the image is incomplete.

## 5. What the analyst does next

- Records that the process and module lists are **not observable** in this image, rather than empty.
- Asks for a new capture (the digest mismatch shows the file is not what LiME sent; the responder can
  check the transfer and re-run LiME with `timeout=0`).
- Attaches the JSON output (`-r json`) to the case notes, next to the image's hash.

From receiving the file to knowing it was incomplete: one command, no symbols, and the five seconds
measured in section 3.
