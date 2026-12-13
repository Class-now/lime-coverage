"""Turn a RAM map into the start,length CSV that LiME Coverage reads with --expected.

Accepts /proc/iomem saved as root on the acquired machine, or the output of
``vol -f IMAGE linux.iomem`` in the default text, ``-r csv`` or ``-r json`` form.
Only the outermost "System RAM" resources are kept, the same ranges LiME acquires.
Standard library only, so it runs on the acquisition host or the analysis host.

    python iomem_to_csv.py iomem.txt > expected.csv

Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.
"""

import csv
import json
import re
import sys

IOMEM_LINE = re.compile(r"^(\s*)([0-9a-fA-F]+)-([0-9a-fA-F]+) : (.*)$")
VOL_NAME = re.compile(r"^(\**) ?(.*)$")

# Every reader yields (depth, where, start, inclusive end) for each "System RAM" entry.
# /proc/iomem prints the children of the kernel's root resource without indentation.
# linux.iomem also prints the root itself ("PCI mem"), so the same entries sit one
# level down. ranges() keeps the shallowest level at which System RAM appears.


def from_proc_iomem(lines):
    for number, line in enumerate(lines, 1):
        match = IOMEM_LINE.match(line)
        if not match:
            if line.strip():
                raise ValueError(f"line {number} is not /proc/iomem format")
            continue
        indent, start, end, name = match.groups()
        if name.strip() == "System RAM":
            yield len(indent), f"line {number}", int(start, 16), int(end, 16)


def from_vol_json(text):
    def walk(rows, depth):
        for row in rows:
            if row.get("Name") == "System RAM":
                start = int(row["Start"])
                yield depth, f"{start:#x}", start, int(row["End"])
            yield from walk(row.get("__children") or [], depth + 1)

    yield from walk(json.loads(text), 0)


def from_vol_csv(lines):
    for number, row in enumerate(csv.DictReader(lines), 2):
        if row.get("Name") == "System RAM":
            depth = int(row.get("TreeDepth") or 0)
            yield depth, f"line {number}", int(row["Start"], 0), int(row["End"], 0)


def from_vol_text(lines):
    in_table = False
    for number, line in enumerate(lines, 1):
        fields = line.split("\t")
        if fields[:3] == ["Name", "Start", "End"]:
            in_table = True
        elif in_table and len(fields) == 3:
            stars, name = VOL_NAME.match(fields[0]).groups()
            if name == "System RAM":
                yield len(stars), f"line {number}", int(fields[1], 0), int(fields[2], 0)


def ranges(text):
    lines = text.splitlines()
    stripped = text.lstrip()
    if stripped.startswith("["):
        source = from_vol_json(stripped)
    elif lines and lines[0].startswith("TreeDepth,"):
        source = from_vol_csv(lines)
    elif any(line.split("\t")[:3] == ["Name", "Start", "End"] for line in lines):
        source = from_vol_text(lines)
    else:
        source = from_proc_iomem(lines)
    entries = list(source)
    if not entries:
        raise ValueError("no System RAM range found")
    top = min(depth for depth, _, _, _ in entries)
    result = []
    for depth, where, start, end in entries:
        if depth != top:
            continue
        if start == 0 and end == 0:
            raise ValueError(
                f"System RAM at {where} reads 0-0: /proc/iomem was read without root"
            )
        if end < start:
            raise ValueError(f"System RAM at {where} has end before start")
        result.append((start, end + 1 - start))
    return result


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8-sig") as stream:
        text = stream.read()
    try:
        rows = ranges(text)
    except (ValueError, KeyError) as exc:
        print(f"iomem_to_csv: {exc}", file=sys.stderr)
        return 1
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["start", "length"])
    for start, length in rows:
        writer.writerow([f"{start:#x}", length])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
