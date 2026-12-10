"""Build the three small LiME v1 images used in the walkthrough."""

import struct
from pathlib import Path


def segment(start, declared_size, payload_size, byte):
    header = struct.pack("<IIQQ8x", 0x4C694D45, 1, start, start + declared_size - 1)
    return header + bytes([byte]) * payload_size


if __name__ == "__main__":
    output = Path(__file__).resolve().parent
    first = segment(0x1000, 4096, 4096, 0x11)
    second = segment(0x4000, 8192, 8192, 0x22)
    third = segment(0x9000, 4096, 4096, 0x33)
    (output / "complete.lime").write_bytes(first + second + third)
    # The transfer stops inside the second payload.
    (output / "incomplete.lime").write_bytes(first + second[:-4096])
    # The transfer stops exactly between two ranges: a well-formed LiME file.
    (output / "boundary-cut.lime").write_bytes(first + second)
