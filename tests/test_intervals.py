"""Unit tests for the pure interval logic, including a randomised check against a byte-by-byte model."""
import random
import unittest

import helpers  # noqa: F401  (puts plugins/ on sys.path)
from lcov import intervals as iv
from lcov.intervals import FileIssue, PlanRange, Segment


def seg_file(ranges):
    """LiME-like layout: 32-byte header before each payload. Returns segments and the full file size."""
    segs, off = [], 0
    for start, length in ranges:
        off += 32
        segs.append(Segment(start, length, off))
        off += length
    return segs, off


class FloorPercent(unittest.TestCase):
    def test_never_rounds_up_to_100(self):
        total = 16 << 30
        self.assertEqual(iv.floor_percent(total - 4096, total), "99.99%")
        self.assertEqual(iv.floor_percent(total - 1, total), "99.99%")
        self.assertEqual(iv.floor_percent(total, total), "100.00%")

    def test_zero_and_empty(self):
        self.assertEqual(iv.floor_percent(0, 10), "0.00%")
        self.assertEqual(iv.floor_percent(0, 0), "n/a")

    def test_real_interrupted_numbers(self):
        # real-interrupted.lime: 734,003,136 of 2,146,937,856 planned bytes
        self.assertEqual(iv.floor_percent(734003136, 2146937856), "34.18%")


class Compare(unittest.TestCase):
    def setUp(self):
        self.segs, self.size = seg_file([(0x1000, 0x9000), (0x100000, 0x10000), (0x200000, 0x8000)])
        self.plan = [PlanRange(0x1000, 0x9FFF), PlanRange(0x100000, 0x10FFFF), PlanRange(0x200000, 0x207FFF)]

    def test_complete(self):
        r = iv.compare(self.segs, self.size, self.plan)
        self.assertEqual(r.verdict, iv.COMPLETE)
        self.assertEqual(r.rate, "100.00%")
        self.assertEqual([x.state for x in r.rows], [iv.FILE_BACKED] * 3)

    def test_without_plan_is_unknown_not_complete(self):
        r = iv.compare(self.segs, self.size, None)
        self.assertEqual(r.verdict, iv.UNKNOWN)
        self.assertEqual(r.basis, "declared")

    def test_cut_inside_payload(self):
        cut = self.segs[1].file_offset + 0x3000
        r = iv.compare(self.segs, cut, self.plan)
        self.assertEqual(r.verdict, iv.INCOMPLETE)
        self.assertEqual(r.beyond_eof_bytes, 0x10000 - 0x3000 + 0x8000)
        self.assertEqual(r.planned_file_backed_bytes, 0x9000 + 0x3000)
        states = [(x.state, x.start, x.end) for x in r.rows]
        self.assertIn((iv.BEYOND_EOF, 0x103000, 0x10FFFF), states)
        self.assertIn((iv.BEYOND_EOF, 0x200000, 0x207FFF), states)

    def test_boundary_cut_only_plan_sees_it(self):
        segs = self.segs[:2]
        size = segs[1].file_offset + segs[1].length
        self.assertEqual(iv.compare(segs, size, None).verdict, iv.UNKNOWN)
        r = iv.compare(segs, size, self.plan)
        self.assertEqual(r.verdict, iv.INCOMPLETE)
        self.assertEqual(r.not_declared_bytes, 0x8000)
        self.assertEqual(r.rows[-1].state, iv.NOT_DECLARED)

    def test_unplanned_declared_range_is_reported_but_not_counted(self):
        plan = self.plan[:2]
        r = iv.compare(self.segs, self.size, plan)
        self.assertEqual(r.verdict, iv.COMPLETE)
        self.assertEqual(r.rows[-1].plan, "unplanned")
        self.assertEqual(r.planned_bytes, 0x9000 + 0x10000)

    def test_truncated_header_blocks_complete(self):
        issue = FileIssue(iv.TRUNCATED_HEADER, self.size, 20, "cut")
        r = iv.compare(self.segs, self.size + 20, self.plan, [issue])
        self.assertEqual(r.verdict, iv.INCOMPLETE)
        self.assertEqual(r.rows[-1].state, iv.TRUNCATED_HEADER)
        self.assertIsNone(r.rows[-1].start)

    def test_trailing_data_alone_does_not_block_complete(self):
        issue = FileIssue(iv.TRAILING_DATA, self.size, 64, "junk")
        r = iv.compare(self.segs, self.size + 64, self.plan, [issue])
        self.assertEqual(r.verdict, iv.COMPLETE)
        self.assertEqual(r.rows[-1].state, iv.TRAILING_DATA)

    def test_partially_planned_segment_splits_at_plan_edge(self):
        plan = [PlanRange(0x100000, 0x107FFF)]
        r = iv.compare(self.segs[1:2], self.size, plan)
        self.assertEqual([(x.plan, x.length) for x in r.rows], [("planned", 0x8000), ("unplanned", 0x8000)])
        self.assertEqual(r.rows[1].file_offset, self.segs[1].file_offset + 0x8000)

    def test_overlapping_plan_lines_are_merged(self):
        plan = [PlanRange(0x1000, 0x5FFF), PlanRange(0x4000, 0x9FFF)]
        r = iv.compare(self.segs[:1], self.size, plan)
        self.assertEqual(r.planned_bytes, 0x9000)
        self.assertEqual(r.verdict, iv.COMPLETE)

    def test_empty_file(self):
        r = iv.compare([], 0, self.plan, [FileIssue(iv.TRUNCATED_HEADER, 0, 0, "empty")])
        self.assertEqual(r.verdict, iv.INCOMPLETE)
        self.assertEqual(r.not_declared_bytes, 0x9000 + 0x10000 + 0x8000)
        self.assertEqual(r.rate, "0.00%")


class RandomisedAgainstNaive(unittest.TestCase):
    """Compare every row against a byte-by-byte model on random layouts, cuts and plans."""

    UNIVERSE = 512

    def random_case(self, rnd):
        segs, off, pos = [], 0, rnd.randrange(0, 16)
        for _ in range(rnd.randrange(0, 6)):
            pos += rnd.randrange(0, 40)
            length = rnd.randrange(1, 60)
            if pos + length > self.UNIVERSE:
                break
            off += rnd.choice([0, 8, 32])
            segs.append(Segment(pos, length, off))
            off += length
            pos += length
        size = rnd.randrange(0, off + 10)
        plan = None
        if rnd.random() < 0.8:
            plan = []
            for _ in range(rnd.randrange(0, 5)):
                s = rnd.randrange(0, self.UNIVERSE - 1)
                plan.append(PlanRange(s, min(self.UNIVERSE - 1, s + rnd.randrange(0, 80))))
        return segs, size, plan

    def test_random_layouts(self):
        rnd = random.Random(20261210)
        for case in range(3000):
            segs, size, plan = self.random_case(rnd)
            with self.subTest(case=case):
                report = iv.compare(segs, size, plan)
                got = [None] * self.UNIVERSE
                planned_flag = [None] * self.UNIVERSE
                for row in report.rows:
                    if row.start is None:
                        continue
                    self.assertEqual(row.end - row.start + 1, row.length)
                    for a in range(row.start, row.end + 1):
                        self.assertIsNone(got[a], f"byte {a} reported twice")
                        got[a] = row.state
                        planned_flag[a] = row.plan
                want = iv.naive_states(segs, size, plan, self.UNIVERSE)
                if plan is None:
                    self.assertEqual(got, want)
                else:
                    in_plan = set()
                    for p in plan:
                        in_plan.update(range(p.start, p.end + 1))
                    for a in range(self.UNIVERSE):
                        self.assertEqual(got[a], want[a], f"byte {a}")
                        if got[a] is not None:
                            self.assertEqual(planned_flag[a], "planned" if a in in_plan else "unplanned", f"byte {a}")
                    covered = sum(1 for a in in_plan if want[a] == iv.FILE_BACKED)
                    self.assertEqual(report.planned_bytes, len(in_plan))
                    self.assertEqual(report.planned_file_backed_bytes, covered)
                    expect = iv.COMPLETE if (in_plan and covered == len(in_plan) and not report.beyond_eof_bytes) else iv.INCOMPLETE
                    self.assertEqual(report.verdict, expect)
                    if covered < len(in_plan):
                        self.assertNotEqual(report.rate, "100.00%")


if __name__ == "__main__":
    unittest.main()


class AvmlGaps(unittest.TestCase):
    MB16 = 16 << 20

    def test_aligned_gaps_are_labelled_and_unaligned_are_not(self):
        base = 0x100000
        plan = [PlanRange(base, base + 8 * self.MB16 - 1)]
        blocks = [0, 1, 3, 4, 5]  # blocks 2, 6 and 7 are missing
        segs, size = seg_file([(base + b * self.MB16, self.MB16) for b in blocks])
        self.assertTrue(iv.looks_like_avml(segs))
        report = iv.compare(segs, size, plan)
        total = iv.annotate_avml_gaps(report, plan)
        # block 2 has data after it, so it can only be a skipped all-zero block; blocks 6-7 end the
        # file and could equally be a stopped transfer, so they stay unlabelled
        self.assertEqual(total, 1 * self.MB16)
        gaps = [(r.start, "AVML" in (r.note or "")) for r in report.rows if r.state == iv.NOT_DECLARED]
        self.assertEqual(gaps, [(base + 2 * self.MB16, True), (base + 6 * self.MB16, False)])

    def test_gap_at_the_end_of_what_was_written_is_not_labelled(self):
        # the transfer stopped after two blocks of range 2: that loss must not look like zero blocks
        mb = self.MB16
        plan = [PlanRange(0, 8 * mb - 1), PlanRange(0x100000000, 0x100000000 + 8 * mb - 1)]
        segs, size = seg_file([(b * mb, mb) for b in range(8)] + [(0x100000000 + b * mb, mb) for b in range(2)])
        report = iv.compare(segs, size, plan)
        self.assertEqual(iv.annotate_avml_gaps(report, plan), 0)

    def test_lime_layout_is_not_avml(self):
        segs, _ = seg_file([(0x1000, 0x9000), (0x100000, 0x10000), (0x200000, 0x8000)])
        self.assertFalse(iv.looks_like_avml(segs))

    def test_gap_not_on_a_block_boundary(self):
        base = 0
        plan = [PlanRange(base, 4 * self.MB16 - 1)]
        segs, size = seg_file([(0, self.MB16), (self.MB16, self.MB16), (2 * self.MB16, self.MB16), (3 * self.MB16 + 4096, self.MB16 - 4096)])
        report = iv.compare(segs, size, plan)
        self.assertEqual(iv.annotate_avml_gaps(report, plan), 0)
