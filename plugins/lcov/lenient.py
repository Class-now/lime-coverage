# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Tolerant LiME header walk, used when Volatility's LimeLayer refuses the file.

Volatility's LimeLayer reads every header while it is constructed and raises on the
first short or malformed one; the stacker then drops the whole layer.  A capture whose
transfer stopped inside a header is exactly the file an examiner most needs to measure,
so this walk keeps every segment before the damage and reports the damage as a row.

The same rules as LimeLayer apply to the headers it accepts: magic 0x4C694D45 ("EMiL"),
version 1, end >= start, start not below the previous end.
"""

import struct
from typing import Callable, List, Tuple

from .intervals import TRAILING_DATA, TRUNCATED_HEADER, FileIssue, Segment

LIME_MAGIC = 0x4C694D45
LIME_MAGIC_BYTES = struct.pack("<I", LIME_MAGIC)  # b"EMiL"
HEADER = struct.Struct("<IIQQQ")  # magic, version, start, end (inclusive), reserved


class NotLimeError(ValueError):
    """The file does not start with a LiME header."""


def walk(read: Callable[[int, int], bytes], size: int) -> Tuple[List[Segment], List[FileIssue]]:
    """Walk LiME headers in a file of ``size`` bytes. ``read(offset, length)`` may return fewer bytes at EOF."""
    segments: List[Segment] = []
    issues: List[FileIssue] = []
    offset = 0
    prev_end = None
    if size == 0:
        return segments, [FileIssue(TRUNCATED_HEADER, 0, 0, "empty file: no LiME header was written")]
    while offset < size:
        raw = read(offset, min(HEADER.size, size - offset))
        if len(raw) < HEADER.size:
            if raw[:4] == LIME_MAGIC_BYTES[: len(raw[:4])]:
                issues.append(
                    FileIssue(
                        TRUNCATED_HEADER,
                        offset,
                        len(raw),
                        f"file ends {len(raw)} of {HEADER.size} bytes into a LiME header",
                    )
                )
            elif offset == 0:
                raise NotLimeError("file is shorter than one LiME header and has no LiME magic")
            else:
                issues.append(FileIssue(TRAILING_DATA, offset, size - offset, "short tail without LiME magic"))
            break
        magic, version, start, end, _reserved = HEADER.unpack(raw)
        problem = None
        if magic != LIME_MAGIC:
            problem = f"bad magic 0x{magic:08x}"
        elif version != 1:
            problem = f"unsupported LiME version {version}"
        elif end < start:
            problem = f"header end 0x{end:x} is below start 0x{start:x}"
        elif prev_end is not None and start <= prev_end:
            problem = f"header start 0x{start:x} overlaps or precedes previous end 0x{prev_end:x}"
        if problem:
            if offset == 0:
                raise NotLimeError(f"not a LiME v1 file: {problem} at offset 0")
            issues.append(FileIssue(TRAILING_DATA, offset, size - offset, f"{problem}; rest of file not interpreted"))
            break
        length = end - start + 1
        segments.append(Segment(start, length, offset + HEADER.size))
        prev_end = end
        offset += HEADER.size + length
    return segments, issues


def walk_file(path: str) -> Tuple[List[Segment], List[FileIssue], int]:
    import os

    size = os.path.getsize(path)
    with open(path, "rb") as f:

        def read(off: int, n: int) -> bytes:
            f.seek(off)
            return f.read(n)

        segs, issues = walk(read, size)
    return segs, issues, size
