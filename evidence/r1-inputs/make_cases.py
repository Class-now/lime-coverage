"""Build the R-1 inputs from small synthetic LiME files.  usage: python make_cases.py OUTDIR"""
import os
import struct
import sys

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
H = struct.Struct("<IIQQQ")


def seg(start, length, fill):
    return H.pack(0x4C694D45, 1, start, start + length - 1, 0) + bytes([fill]) * length


full = seg(0x1000, 0x2000, 0x11) + seg(0x10000, 0x2000, 0x22)
cases = {
    "ok.lime": full,
    "cut-payload.lime": full[: 32 + 0x2000 + 32 + 0x800],  # second payload cut
    "cut-header.lime": full[: 32 + 0x2000 + 20],  # file ends 20 bytes into header 2
    "cut-first-header.lime": full[:12],  # file ends inside header 1
    "trailing-junk.lime": full + b"JUNKJUNK" * 8,  # 64 bytes that are not a header
}
for n, b in cases.items():
    with open(os.path.join(out, n), "wb") as f:
        f.write(b)
    print(n, len(b))
