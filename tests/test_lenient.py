"""The tolerant LiME header walk used when Volatility's LimeLayer refuses a file."""
import struct
import unittest

import helpers
from lcov import intervals as iv
from lcov import lenient

H = struct.Struct("<IIQQQ")


def header(start, end, magic=0x4C694D45, version=1):
    return H.pack(magic, version, start, end, 0)


def reader(blob):
    return lambda off, n: blob[off : off + n]


FULL = header(0x1000, 0x1FFF) + b"\x11" * 0x1000 + header(0x8000, 0x8FFF) + b"\x22" * 0x1000


class Walk(unittest.TestCase):
    def walk(self, blob):
        return lenient.walk(reader(blob), len(blob))

    def test_whole_file(self):
        segs, issues = self.walk(FULL)
        self.assertEqual(segs, [iv.Segment(0x1000, 0x1000, 32), iv.Segment(0x8000, 0x1000, 32 + 0x1000 + 32)])
        self.assertEqual(issues, [])

    def test_every_cut_inside_the_second_header(self):
        second = 32 + 0x1000
        for k in range(1, 32):
            with self.subTest(bytes_of_header=k):
                segs, issues = self.walk(FULL[: second + k])
                self.assertEqual(segs, [iv.Segment(0x1000, 0x1000, 32)], "the range before the cut is kept")
                self.assertEqual(len(issues), 1)
                self.assertEqual(issues[0].state, iv.TRUNCATED_HEADER)
                self.assertEqual((issues[0].file_offset, issues[0].length), (second, k))

    def test_every_cut_inside_the_first_header(self):
        for k in range(1, 32):
            with self.subTest(bytes_of_header=k):
                segs, issues = self.walk(FULL[:k])
                self.assertEqual(segs, [])
                self.assertEqual([i.state for i in issues], [iv.TRUNCATED_HEADER])

    def test_empty_file(self):
        segs, issues = self.walk(b"")
        self.assertEqual(segs, [])
        self.assertEqual([i.state for i in issues], [iv.TRUNCATED_HEADER])

    def test_cut_inside_payload_is_a_segment_not_an_issue(self):
        segs, issues = self.walk(FULL[: 32 + 0x800])
        self.assertEqual(segs, [iv.Segment(0x1000, 0x1000, 32)])
        self.assertEqual(issues, [])

    def test_trailing_junk(self):
        segs, issues = self.walk(FULL + b"JUNKJUNK" * 8)
        self.assertEqual(len(segs), 2)
        self.assertEqual([(i.state, i.file_offset, i.length) for i in issues], [(iv.TRAILING_DATA, len(FULL), 64)])

    def test_short_trailing_junk(self):
        segs, issues = self.walk(FULL + b"xy")
        self.assertEqual([i.state for i in issues], [iv.TRAILING_DATA])

    def test_partial_magic_at_end_is_a_cut_header(self):
        segs, issues = self.walk(FULL + b"EM")
        self.assertEqual([i.state for i in issues], [iv.TRUNCATED_HEADER])

    def test_overlapping_and_out_of_order_headers_stop_the_walk(self):
        for bad in (header(0x1800, 0x18FF), header(0x0, 0xFFF), header(0x9000, 0x8FFF)):
            with self.subTest(bad=bad.hex()):
                blob = header(0x1000, 0x1FFF) + b"\x11" * 0x1000 + bad + b"\x00" * 0x100
                segs, issues = self.walk(blob)
                self.assertEqual(len(segs), 1)
                self.assertEqual(issues[0].state, iv.TRAILING_DATA)

    def test_wrong_version_later_in_file(self):
        blob = FULL + header(0x10000, 0x10FFF, version=2) + b"\x00" * 0x1000
        segs, issues = self.walk(blob)
        self.assertEqual(len(segs), 2)
        self.assertIn("version 2", issues[0].note)

    def test_not_lime_at_start(self):
        for blob in (b"\x00" * 64, b"\x7fELF" + b"\x00" * 60, b"AVML\x02\x00\x00\x00" + b"\x00" * 24, b"xyz"):
            with self.subTest(head=blob[:4]):
                with self.assertRaises(lenient.NotLimeError):
                    self.walk(blob)

    def test_samples_match_what_make_samples_says(self):
        segs, issues, size = lenient.walk_file(helpers.sample("cut-header.lime"))
        self.assertEqual(len(segs), 2)
        self.assertEqual([(i.state, i.length) for i in issues], [(iv.TRUNCATED_HEADER, 20)])


if __name__ == "__main__":
    unittest.main()
