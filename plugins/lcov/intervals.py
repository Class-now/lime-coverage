# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Pure interval arithmetic for LiME Coverage.

Nothing in this module imports Volatility.  It compares three things:

* the acquisition plan  - physical ranges that should have been captured
  (normally the top-level "System RAM" lines of /proc/iomem);
* the declared segments - physical ranges the container header says it holds,
  with the file offset where each payload starts;
* the file size         - how many bytes actually exist on disk.

and returns rows with one of these states:

file-backed       declared, and every byte of the payload is in the file
beyond-eof        declared, but the file ends before the payload does
not-declared      in the plan, but no header declares it
truncated-header  a container header that the file cuts short (file offsets only)
trailing-data     bytes after the last readable segment that are not a valid header
"""

from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence, Tuple

FILE_BACKED = "file-backed"
BEYOND_EOF = "beyond-eof"
NOT_DECLARED = "not-declared"
TRUNCATED_HEADER = "truncated-header"
TRAILING_DATA = "trailing-data"

STATES = (FILE_BACKED, BEYOND_EOF, NOT_DECLARED, TRUNCATED_HEADER, TRAILING_DATA)

COMPLETE = "complete"
INCOMPLETE = "incomplete"
UNKNOWN = "unknown"


@dataclass(frozen=True)
class Segment:
    """A range the container declares: physical start, length, and where its payload starts in the file."""

    start: int
    length: int
    file_offset: int

    @property
    def end(self) -> int:  # exclusive
        return self.start + self.length


@dataclass(frozen=True)
class PlanRange:
    """A range that should have been captured. ``end`` is inclusive, as in /proc/iomem."""

    start: int
    end: int
    name: str = "System RAM"

    @property
    def length(self) -> int:
        return self.end - self.start + 1


@dataclass(frozen=True)
class FileIssue:
    """A part of the file that is not a payload: a cut header or unparseable tail."""

    state: str
    file_offset: int
    length: int
    note: str = ""


@dataclass(frozen=True)
class Row:
    state: str
    start: Optional[int]  # physical, None for file-only rows
    end: Optional[int]  # physical, inclusive
    length: int
    file_offset: Optional[int]
    plan: str  # "planned", "unplanned" or "-" when there is no plan
    note: str = ""


@dataclass
class Report:
    verdict: str
    rows: List[Row]
    file_size: int
    declared_bytes: int
    file_backed_bytes: int
    beyond_eof_bytes: int
    planned_bytes: Optional[int] = None
    planned_file_backed_bytes: Optional[int] = None
    not_declared_bytes: Optional[int] = None
    issues: List[FileIssue] = field(default_factory=list)

    @property
    def basis(self) -> str:
        return "plan" if self.planned_bytes is not None else "declared"

    @property
    def numerator(self) -> int:
        if self.planned_bytes is not None:
            return self.planned_file_backed_bytes or 0
        return self.file_backed_bytes

    @property
    def denominator(self) -> int:
        if self.planned_bytes is not None:
            return self.planned_bytes
        return self.declared_bytes

    @property
    def rate(self) -> str:
        return floor_percent(self.numerator, self.denominator)


def floor_percent(num: int, den: int) -> str:
    """Percentage with two decimals, rounded down, so a gap never prints as 100.00%."""
    if den <= 0:
        return "n/a"
    hundredths = num * 10000 // den
    return f"{hundredths // 100}.{hundredths % 100:02d}%"


def merge_plan(plan: Iterable[PlanRange]) -> List[Tuple[int, int]]:
    """Sorted, coalesced half-open intervals covering the plan."""
    spans = sorted((p.start, p.end + 1) for p in plan if p.end >= p.start)
    merged: List[List[int]] = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    return [(s, e) for s, e in merged]


def split_by_eof(segments: Sequence[Segment], file_size: int) -> List[Tuple[int, int, Optional[int], str]]:
    """Each declared segment becomes up to two pieces: (start, end_exclusive, file_offset, state)."""
    pieces = []
    for seg in segments:
        if seg.length <= 0:
            continue
        avail = max(0, min(seg.length, file_size - seg.file_offset))
        if avail:
            pieces.append((seg.start, seg.start + avail, seg.file_offset, FILE_BACKED))
        if avail < seg.length:
            pieces.append((seg.start + avail, seg.end, seg.file_offset + avail, BEYOND_EOF))
    pieces.sort()
    return pieces


def _overlap(a0: int, a1: int, spans: Sequence[Tuple[int, int]]) -> int:
    total = 0
    for s, e in spans:
        lo, hi = max(a0, s), min(a1, e)
        if hi > lo:
            total += hi - lo
    return total


def compare(
    segments: Sequence[Segment],
    file_size: int,
    plan: Optional[Sequence[PlanRange]] = None,
    issues: Sequence[FileIssue] = (),
) -> Report:
    pieces = split_by_eof(segments, file_size)
    declared = sum(max(0, s.length) for s in segments)
    backed = sum(e - s for s, e, _o, st in pieces if st == FILE_BACKED)
    beyond = sum(e - s for s, e, _o, st in pieces if st == BEYOND_EOF)
    cut_header = any(i.state == TRUNCATED_HEADER for i in issues)

    rows: List[Row] = []
    if plan is None:
        for s, e, off, st in pieces:
            rows.append(Row(st, s, e - 1, e - s, off, "-"))
        for i in issues:
            rows.append(Row(i.state, None, None, i.length, i.file_offset, "-", i.note))
        verdict = INCOMPLETE if (beyond or cut_header) else UNKNOWN
        return Report(verdict, rows, file_size, declared, backed, beyond, issues=list(issues))

    spans = merge_plan(plan)
    names = sorted(((p.start, p.end + 1, p.name) for p in plan), key=lambda t: t[0])

    def plan_name(a: int, b: int) -> str:
        found = [n for s, e, n in names if s < b and a < e]
        return ",".join(dict.fromkeys(found)) if found else ""

    # cut every declared piece and every plan span at all boundaries
    cuts = set()
    for s, e, _o, _st in pieces:
        cuts.update((s, e))
    for s, e in spans:
        cuts.update((s, e))
    points = sorted(cuts)
    elementary: List[Tuple[int, int, str, Optional[int], bool]] = []
    pi = 0
    for a, b in zip(points, points[1:]):
        while pi < len(pieces) and pieces[pi][1] <= a:
            pi += 1
        piece = pieces[pi] if pi < len(pieces) and pieces[pi][0] <= a < pieces[pi][1] else None
        planned = _overlap(a, b, spans) == b - a
        if piece is not None:
            off = piece[2] + (a - piece[0])
            elementary.append((a, b, piece[3], off, planned))
        elif planned:
            elementary.append((a, b, NOT_DECLARED, None, True))
    # merge neighbours with the same state, plan flag and contiguous file offsets
    merged: List[List] = []
    for a, b, st, off, planned in elementary:
        if merged:
            pa, pb, pst, poff, pplanned = merged[-1]
            contiguous_file = (poff is None and off is None) or (
                poff is not None and off is not None and poff + (pb - pa) == off
            )
            if pb == a and pst == st and pplanned == planned and contiguous_file:
                merged[-1][1] = b
                continue
        merged.append([a, b, st, off, planned])
    not_declared = 0
    planned_backed = 0
    for a, b, st, off, planned in merged:
        rows.append(
            Row(st, a, b - 1, b - a, off, "planned" if planned else "unplanned", plan_name(a, b) if planned else "")
        )
        if st == NOT_DECLARED:
            not_declared += b - a
        if planned and st == FILE_BACKED:
            planned_backed += b - a
    for i in issues:
        rows.append(Row(i.state, None, None, i.length, i.file_offset, "-", i.note))
    planned_total = sum(e - s for s, e in spans)
    if planned_backed == planned_total and not beyond and not cut_header and planned_total > 0:
        verdict = COMPLETE
    else:
        verdict = INCOMPLETE
    return Report(
        verdict,
        rows,
        file_size,
        declared,
        backed,
        beyond,
        planned_total,
        planned_backed,
        not_declared,
        list(issues),
    )


AVML_BLOCK = 16 << 20  # AVML writes each RAM range in blocks of at most 16 MiB and skips all-zero blocks


def looks_like_avml(segments: Sequence[Segment]) -> bool:
    """True when the declared ranges have AVML's shape: many headers, almost all exactly one 16 MiB block."""
    if len(segments) < 4:
        return False
    full = sum(1 for s in segments if s.length == AVML_BLOCK)
    return full * 2 > len(segments) and all(s.length <= AVML_BLOCK for s in segments)


def annotate_avml_gaps(report: Report, plan: Optional[Sequence[PlanRange]]) -> int:
    """Mark not-declared rows that line up with AVML's skipped all-zero blocks; returns their byte total.

    The state stays not-declared (Volatility cannot read those addresses either). A gap is labelled
    only when the file holds declared data at a higher address: a transfer that stops loses
    everything after the stop, so a gap followed by data cannot be the cut, while a gap at the very
    end of what was written can be either and is left unlabelled.
    """
    if not plan:
        return 0
    ends = {p.start: p.end for p in plan}
    starts = sorted(ends)
    last_written = max(
        (r.end for r in report.rows if r.state == FILE_BACKED and r.end is not None), default=-1
    )
    total = 0
    for i, r in enumerate(report.rows):
        if r.state != NOT_DECLARED or r.start is None or r.end >= last_written:
            continue
        base = max((s for s in starts if s <= r.start), default=None)
        if base is None:
            continue
        aligned_start = (r.start - base) % AVML_BLOCK == 0
        aligned_len = r.length % AVML_BLOCK == 0 or r.end == ends[base]
        if aligned_start and aligned_len:
            report.rows[i] = Row(
                r.state, r.start, r.end, r.length, r.file_offset, r.plan,
                (r.note + "; " if r.note else "") + "aligned 16 MiB gap before later data: AVML skips all-zero blocks",
            )
            total += r.length
    return total


def naive_states(
    segments: Sequence[Segment], file_size: int, plan: Optional[Sequence[PlanRange]], universe: int
) -> List[Optional[str]]:
    """Byte-by-byte reference model used by the tests (only for small address spaces)."""
    out: List[Optional[str]] = [None] * universe
    if plan is not None:
        for p in plan:
            for a in range(max(0, p.start), min(universe, p.end + 1)):
                out[a] = NOT_DECLARED
    for seg in segments:
        for i in range(seg.length):
            a = seg.start + i
            if 0 <= a < universe:
                out[a] = FILE_BACKED if seg.file_offset + i < file_size else BEYOND_EOF
    return out
