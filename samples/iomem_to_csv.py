"""Turn a RAM map into the start,length CSV that LiME Coverage reads with --expected.

Accepts /proc/iomem saved as root on the acquired machine, or the output of
``vol -f IMAGE linux.iomem`` in the default text, ``-r csv`` or ``-r json`` form.
Only top-level "System RAM" resources are kept, the same ranges LiME acquires.
Standard library only, so it runs on the acquisition host or the analysis host.

    python iomem_to_csv.py iomem.txt > expected.csv
"""

import csv
import json
import re
import sys

IOMEM_LINE = re.compile(r"^(\s*)([0-9a-fA-F]+)-([0-9a-fA-F]+) : (.*)$")


def from_proc_iomem(lines):
    for number, line in enumerate(lines, 1):
        match = IOMEM_LINE.match(line)
        if not match:
            if line.strip():
                raise ValueError(f"line {number} is not /proc/iomem format")
            continue
        indent, start, end, name = match.groups()
        if not indent and name.strip() == "System RAM":
            yield number, int(start, 16), int(end, 16)


def from_vol_json(text):
    for number, row in enumerate(json.loads(text), 1):
        if row.get("Name") == "System RAM":
            yield number, int(row["Start"]), int(row["End"])


def from_vol_csv(lines):
    for row in csv.DictReader(lines):
        if row.get("TreeDepth", "0") == "0" and row.get("Name") == "System RAM":
            yield row, int(row["Start"], 0), int(row["End"], 0)


def from_vol_text(lines):
    in_table = False
    for number, line in enumerate(lines, 1):
        fields = line.split("\t")
        if fields[:3] == ["Name", "Start", "End"]:
            in_table = True
        elif in_table and len(fields) == 3 and fields[0] == "System RAM":
            yield number, int(fields[1], 0), int(fields[2], 0)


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
    result = []
    for where, start, end in source:
        if start == 0 and end == 0:
            raise ValueError(
                f"System RAM at {where} reads 0-0: /proc/iomem was read without root"
            )
        if end < start:
            raise ValueError(f"System RAM at {where} has end before start")
        result.append((start, end + 1 - start))
    if not result:
        raise ValueError("no top-level System RAM range found")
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
