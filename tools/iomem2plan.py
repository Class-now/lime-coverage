#!/usr/bin/env python3
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""iomem2plan: turn /proc/iomem (or Volatility's linux.iomem output) into an acquisition plan.

Standard library only, so the same file can be copied to the machine being acquired,
where Volatility is not installed:

    sudo cat /proc/iomem > iomem.txt          # read it as root, or every range is 0-0
    python3 iomem2plan.py iomem.txt > plan.csv

The plan is the list of RAM ranges LiME is expected to write.  LiME v1.12.0 (2026-03-24)
walks the whole resource tree and takes the outermost busy "System RAM" resources at any
depth, so nested ranges such as "System RAM (virtio_mem)" or "System RAM (kmem)" count.
LiME up to v1.11.0 took only top-level resources named exactly "System RAM"; use
``--top-level-only`` to model those builds.

Output CSV columns: Start,End,Length,Name with End inclusive, as in /proc/iomem.
The same file is shipped as plugins/lcov/iomem.py (used by limecoverage.Plan) and
tools/iomem2plan.py; tests/test_standalone.py checks they stay identical.
"""

import argparse
import csv
import io
import json
import re
import sys
from typing import Iterable, List, NamedTuple, Optional, Sequence

__all__ = [
    "Entry",
    "IomemError",
    "parse_proc_iomem",
    "parse_linux_iomem",
    "parse_any",
    "select_ram",
    "read_plan_csv",
    "write_plan_csv",
]

RAM_PREFIX = "System RAM"
_PROC_LINE = re.compile(r"^(?P<indent>\s*)(?P<start>[0-9a-fA-F]+)-(?P<end>[0-9a-fA-F]+) : (?P<name>.*)$")


class Entry(NamedTuple):
    depth: int
    start: int
    end: int  # inclusive
    name: str


class IomemError(ValueError):
    pass


def parse_proc_iomem(text: str) -> List[Entry]:
    """Parse the text of /proc/iomem. Children are indented by two spaces per level."""
    entries = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        m = _PROC_LINE.match(line.rstrip("\r\n"))
        if not m:
            raise IomemError(f"line {n} is not in /proc/iomem form 'start-end : name': {line!r}")
        entries.append(
            Entry(len(m.group("indent")) // 2, int(m.group("start"), 16), int(m.group("end"), 16), m.group("name").strip())
        )
    if not entries:
        raise IomemError("no /proc/iomem lines found")
    return entries


def _to_int(value) -> int:
    if isinstance(value, int):
        return value
    return int(str(value).strip(), 0)


def _drop_root(entries: List[Entry]) -> List[Entry]:
    """linux.iomem prints the iomem_resource root ("PCI mem", 0-ffffffffffffffff) at depth 0."""
    if entries and entries[0].depth == 0 and entries[0].start == 0 and entries[0].end >= 0xFFFFFFFF:
        rest = entries[1:]
        if rest and all(e.depth >= 1 for e in rest):
            return [Entry(e.depth - 1, e.start, e.end, e.name) for e in rest]
    return entries


def parse_linux_iomem(text: str) -> List[Entry]:
    """Parse the output of ``vol linux.iomem`` rendered as quick text, pretty, csv or json."""
    stripped = text.lstrip()
    # json: everything from the first '[' (Volatility prints a banner line before it)
    if "[" in text and stripped[:1] in "[{V":
        start = text.find("[")
        try:
            data = json.loads(text[start:])
        except ValueError:
            data = None
        if isinstance(data, list):
            entries: List[Entry] = []

            def visit(nodes, depth):
                for node in nodes:
                    entries.append(Entry(depth, _to_int(node["Start"]), _to_int(node["End"]), str(node["Name"])))
                    visit(node.get("__children", []), depth + 1)

            visit(data, 0)
            if entries:
                return _drop_root(entries)
    lines = text.splitlines()
    # csv: header "TreeDepth,Name,Start,End"
    for i, line in enumerate(lines):
        if line.startswith("TreeDepth,"):
            reader = csv.DictReader(io.StringIO("\n".join(lines[i:])))
            entries = [
                Entry(int(r["TreeDepth"]), _to_int(r["Start"]), _to_int(r["End"]), r["Name"])
                for r in reader
                if r.get("TreeDepth") not in (None, "")
            ]
            if entries:
                return _drop_root(entries)
    # pretty: "  | Name | Start | End" rows starting with '*' or ' '
    for i, line in enumerate(lines):
        cells = [c.strip() for c in line.split("|")]
        if len(cells) == 4 and cells[1:] == ["Name", "Start", "End"]:
            entries = []
            for row in lines[i + 1 :]:
                parts = [c.strip() for c in row.split("|")]
                if len(parts) != 4 or not parts[2]:
                    continue
                entries.append(Entry(parts[0].count("*"), _to_int(parts[2]), _to_int(parts[3]), parts[1]))
            if entries:
                return _drop_root(entries)
    # quick text: tab separated, depth as leading '*'
    for i, line in enumerate(lines):
        if line.split("\t") == ["Name", "Start", "End"]:
            entries = []
            for row in lines[i + 1 :]:
                if not row.strip():
                    continue
                stars = len(row) - len(row.lstrip("*"))
                parts = row[stars:].lstrip(" ").split("\t")
                if len(parts) != 3:
                    continue
                entries.append(Entry(stars, _to_int(parts[1]), _to_int(parts[2]), parts[0]))
            if entries:
                return _drop_root(entries)
    raise IomemError("could not recognise linux.iomem output (expected quick text, pretty, csv or json)")


def parse_any(text: str) -> List[Entry]:
    try:
        return parse_proc_iomem(text)
    except IomemError:
        return parse_linux_iomem(text)


def select_ram(entries: Sequence[Entry], top_level_only: bool = False) -> List[Entry]:
    """The ranges LiME writes: outermost "System RAM*" entries (top level only with --top-level-only)."""
    if all(e.start == 0 and e.end == 0 for e in entries):
        raise IomemError(
            "every range is 0-0: /proc/iomem was read without root. Read it again as root (sudo cat /proc/iomem)."
        )
    chosen: List[Entry] = []
    skip_below: Optional[int] = None
    for e in entries:
        if skip_below is not None:
            if e.depth > skip_below:
                continue
            skip_below = None
        is_ram = e.name == RAM_PREFIX if top_level_only else e.name.startswith(RAM_PREFIX)
        if is_ram and (e.depth == 0 or not top_level_only):
            chosen.append(e)
            skip_below = e.depth
    if not chosen:
        raise IomemError("no 'System RAM' ranges found")
    return chosen


def write_plan_csv(ranges: Iterable[Entry], out) -> None:
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["Start", "End", "Length", "Name"])
    for e in ranges:
        w.writerow([f"0x{e.start:x}", f"0x{e.end:x}", e.end - e.start + 1, e.name])


def read_plan_csv(text: str) -> List[Entry]:
    """Read a plan written by this script or by ``vol -r csv limecoverage.Plan`` (extra TreeDepth column)."""
    lines = [l for l in text.splitlines() if l.strip()]
    for i, line in enumerate(lines):
        header = [h.strip() for h in line.split(",")]
        if "Start" in header and "End" in header:
            reader = csv.DictReader(io.StringIO("\n".join(lines[i:])))
            out = []
            for n, r in enumerate(reader, i + 2):
                try:
                    start, end = _to_int(r["Start"]), _to_int(r["End"])
                except (TypeError, ValueError):
                    raise IomemError(f"plan line {n}: Start/End must be integers (0x.. or decimal)")
                if end < start:
                    raise IomemError(f"plan line {n}: End 0x{end:x} is below Start 0x{start:x}")
                if r.get("Length") not in (None, "") and _to_int(r["Length"]) != end - start + 1:
                    raise IomemError(f"plan line {n}: Length does not equal End - Start + 1 (End is inclusive)")
                out.append(Entry(0, start, end, (r.get("Name") or "plan").strip()))
            if not out:
                raise IomemError("plan has a header but no ranges")
            return out
    raise IomemError("plan CSV needs a header with Start and End columns")


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("input", help="/proc/iomem text or linux.iomem output ('-' for stdin)")
    ap.add_argument("--from", dest="kind", choices=["auto", "proc", "linux-iomem"], default="auto")
    ap.add_argument("--top-level-only", action="store_true", help="model LiME <= v1.11.0 (top-level 'System RAM' only)")
    ap.add_argument("-o", "--output", help="write the CSV here instead of stdout")
    args = ap.parse_args(argv)
    text = sys.stdin.read() if args.input == "-" else open(args.input, encoding="utf-8", errors="replace").read()
    try:
        if args.kind == "proc":
            entries = parse_proc_iomem(text)
        elif args.kind == "linux-iomem":
            entries = parse_linux_iomem(text)
        else:
            entries = parse_any(text)
        ram = select_ram(entries, args.top_level_only)
    except IomemError as e:
        print(f"iomem2plan: error: {e}", file=sys.stderr)
        return 2
    if args.output:
        with open(args.output, "w", newline="", encoding="utf-8") as f:
            write_plan_csv(ram, f)
    else:
        write_plan_csv(ram, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
