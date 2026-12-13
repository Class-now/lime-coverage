#!/usr/bin/env python3
"""Rebuild the small synthetic samples in this folder (standard library only).

Every sample follows the same 3-range layout described by iomem.txt, so each kind of
damage can be compared against one plan.  Run from anywhere:

    python samples/make_samples.py          # rewrites the files next to this script
    python samples/make_samples.py --check  # only verifies the committed files are identical
"""
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LIME = struct.Struct("<IIQQQ")
MAGIC = 0x4C694D45

# start, end (inclusive) - the top-level "System RAM" lines of iomem.txt
RANGES = [(0x1000, 0x9FFF), (0x100000, 0x10FFFF), (0x200000, 0x207FFF)]
NESTED = (0x300000, 0x303FFF)  # "System RAM (virtio_mem)" nested under a virtio-mem parent

IOMEM = """00000000-00000fff : Reserved
00001000-00009fff : System RAM
0000a000-000fffff : Reserved
00100000-0010ffff : System RAM
  00100000-00100fff : Kernel code
  00101000-00101fff : Kernel data
00110000-001fffff : PCI Bus 0000:00
00200000-00207fff : System RAM
fec00000-fec003ff : IOAPIC 0
"""

IOMEM_VIRTIO = IOMEM.replace(
    "fec00000-fec003ff : IOAPIC 0\n",
    "00300000-00303fff : virtio-mem (virtio0)\n  00300000-00303fff : System RAM (virtio_mem)\nfec00000-fec003ff : IOAPIC 0\n",
)

# what a non-root user sees: the same tree with every address printed as 0
IOMEM_UNPRIVILEGED = "".join(
    line[: len(line) - len(line.lstrip())] + "00000000-00000000 :" + line.split(":", 1)[1] + "\n"
    for line in IOMEM.splitlines()
)


def payload(start, end):
    """Deterministic, recognisable bytes: every 8-byte word holds its own physical address."""
    out = bytearray()
    for addr in range(start, end + 1, 8):
        out += struct.pack("<Q", addr)
    return bytes(out[: end - start + 1])


def lime(ranges):
    blob = bytearray()
    for s, e in ranges:
        blob += LIME.pack(MAGIC, 1, s, e, 0) + payload(s, e)
    return bytes(blob)


def offsets(ranges):
    """File offset where each header starts, and the end of the file."""
    out, off = [], 0
    for s, e in ranges:
        out.append(off)
        off += LIME.size + (e - s + 1)
    return out, off


def elf_core(ranges):
    """A minimal ELF64 core (as written by QEMU dump-guest-memory) with one PT_LOAD per range."""
    ehsize, phentsize = 64, 56
    phnum = len(ranges)
    data_off = ehsize + phentsize * phnum
    eh = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    eh += struct.pack("<HHIQQQIHHHHHH", 4, 62, 1, 0, ehsize, 0, 0, ehsize, phentsize, phnum, 0, 0, 0)
    phdrs, body, off = b"", b"", data_off
    for s, e in ranges:
        n = e - s + 1
        phdrs += struct.pack("<IIQQQQQQ", 1, 0, off, s, s, n, n, 0)
        body += payload(s, e)
        off += n
    return eh + phdrs + body


def build():
    full = lime(RANGES)
    hdr, end = offsets(RANGES)
    files = {
        "iomem.txt": IOMEM.encode(),
        "iomem-virtio-mem.txt": IOMEM_VIRTIO.encode(),
        "iomem-unprivileged.txt": IOMEM_UNPRIVILEGED.encode(),
        "complete.lime": full,
        # the transfer stopped 0x3000 bytes into the payload of range 2
        "interrupted.lime": full[: hdr[1] + LIME.size + 0x3000],
        # the file ends exactly after range 2: valid LiME, range 3 is never declared
        "boundary-cut.lime": full[: hdr[2]],
        # the file ends 20 bytes into the header of range 3
        "cut-header.lime": full[: hdr[2] + 20],
        # 64 bytes that are not a LiME header after the last range
        "trailing-junk.lime": full + b"JUNKJUNK" * 8,
        # range 2 was written twice (a retried write, or two partial transfers joined): R1 R2 R2 R3
        "duplicate-header.lime": lime([RANGES[0], RANGES[1], RANGES[1], RANGES[2]]),
        # the ranges are not in address order: R1 R3 R2
        "reversed-order.lime": lime([RANGES[0], RANGES[2], RANGES[1]]),
        "empty.lime": b"",
        "not-lime.bin": payload(0, 0x3FFF),
        # what LiME v1.11.0 and older write on a machine with virtio-mem: top-level ranges only
        "old-lime-virtio-mem.lime": full,
        "complete.elf": elf_core(RANGES),
    }
    files["interrupted.elf"] = files["complete.elf"][: 64 + 56 * 3 + (0x9000) + 0x3000]
    # LiME's timeout gave up on range 3 half-way and wrote zeros for the rest: same size, valid headers
    padded = bytearray(full)
    cut = hdr[2] + LIME.size + 0x4000
    padded[cut:] = bytes(len(padded) - cut)
    files["timeout-padded.lime"] = bytes(padded)
    # what insmod lime.ko "... digest=sha256" writes next to the image: the hash of the whole stream.
    # interrupted.lime and boundary-cut.lime are cut copies of the same stream, so the digest no longer matches.
    files["lime-digest.sha256"] = hashlib.sha256(full).hexdigest().encode()
    return files


def main():
    files = build()
    check = "--check" in sys.argv
    bad = 0
    for name, data in files.items():
        path = os.path.join(HERE, name)
        if check:
            with open(path, "rb") as f:
                same = f.read() == data
            print(f"{'ok ' if same else 'DIFF'} {name}")
            bad += not same
        else:
            with open(path, "wb") as f:
                f.write(data)
            print(f"{name:26} {len(data):6} bytes  sha256 {hashlib.sha256(data).hexdigest()}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
