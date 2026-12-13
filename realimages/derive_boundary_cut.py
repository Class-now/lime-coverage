"""Derive real-boundary-cut.lime from real-complete.lime (not a capture: a copy cut at a segment boundary).

The copy keeps every LiME header and payload up to the end of the N-th range and drops the rest,
so it is a structurally valid LiME file that simply never declares the later ranges.
usage: python derive_boundary_cut.py real-complete.lime real-boundary-cut.lime [N=2]
"""
import struct
import sys

HDR = struct.Struct("<IIQQQ")
src, dst = sys.argv[1], sys.argv[2]
keep = int(sys.argv[3]) if len(sys.argv) > 3 else 2
offset = 0
with open(src, "rb") as f:
    for i in range(keep):
        f.seek(offset)
        magic, ver, start, end, _ = HDR.unpack(f.read(HDR.size))
        assert magic == 0x4C694D45 and ver == 1, f"bad header at {offset}"
        print(f"range {i + 1}: 0x{start:x}-0x{end:x} payload at file offset {offset + HDR.size}")
        offset += HDR.size + (end - start + 1)
    print(f"cut at file offset {offset}")
    f.seek(0)
    left = offset
    with open(dst, "wb") as out:
        while left:
            chunk = f.read(min(left, 64 << 20))
            out.write(chunk)
            left -= len(chunk)
