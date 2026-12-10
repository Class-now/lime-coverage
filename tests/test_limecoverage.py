"""Tests for LiME Coverage. Run from the extracted directory:

    python -m unittest discover tests

The command-line tests run the installed ``vol`` and are skipped when it is absent.
Set LIMECOVERAGE_REAL_DIR to the folder with the published real images to run the
real-image tests (see VALIDATION.md).
"""

import importlib.util
import io
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SUBMISSION = Path(__file__).resolve().parent.parent
SAMPLES = SUBMISSION / "samples"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


coverage = load("limecoverage", SUBMISSION / "plugins" / "limecoverage.py")
iomem_to_csv = load("iomem_to_csv", SAMPLES / "iomem_to_csv.py")
VOL = shutil.which("vol")


def scan(data):
    return list(coverage.image_ranges(io.BytesIO(data), len(data)))


def scan_all(data):
    return coverage.scan_image(lambda offset, length: data[offset : offset + length], len(data))


def header(start, inclusive_end, version=1):
    return struct.pack("<IIQQ8x", 0x4C694D45, version, start, inclusive_end)


def summary(rows, has_plan=True, truncated=None, file_size=0):
    return next(coverage.LimeCoverage._results(file_size, rows, has_plan, truncated))[1][-1]


class ImageRangeTests(unittest.TestCase):
    def test_samples(self):
        expected = list(coverage.expected_ranges(SAMPLES / "expected.csv"))
        complete = coverage.compare_ranges(scan((SAMPLES / "complete.lime").read_bytes()), expected)
        self.assertEqual(complete, [(start, end, "file-backed", "expected") for start, end in expected])
        incomplete = coverage.compare_ranges(
            scan((SAMPLES / "incomplete.lime").read_bytes()), expected
        )
        self.assertEqual(
            incomplete,
            [
                (0x1000, 0x2000, "file-backed", "expected"),
                (0x4000, 0x5000, "file-backed", "expected"),
                (0x5000, 0x6000, "beyond-eof", "expected"),
                (0x9000, 0xA000, "not-declared", "expected"),
            ],
        )

    def test_header_validation_and_last_address(self):
        for data in (
            b"",
            header(0, 0, version=2),
            header(2, 1),
            header(0, 2) + b"abc" + header(2, 3),
            header(0, 0) + b"a" + b"x",
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                scan_all(data)
        last = 2**64 - 1
        self.assertEqual(scan(header(last, last) + b"x"), [(last, last + 1, last + 1)])
        self.assertEqual(scan(header(last, last)), [(last, last + 1, last)])

    def test_expected_map_rejects_invalid_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "map.csv"
            for row in ("-1,1", "1,0", "0xffffffffffffffff,2", "0,1,4", "0,bad"):
                with self.subTest(row=row), self.assertRaises(ValueError):
                    path.write_text(f"start,length\n{row}\n", encoding="utf-8")
                    list(coverage.expected_ranges(path))

    def test_small_gap_in_large_image_never_rounds_to_full_coverage(self):
        end = 16 * 1024**3
        rows = [
            (0, end - 4096, "file-backed", "expected"),
            (end - 4096, end, "beyond-eof", "expected"),
        ]
        self.assertTrue(summary(rows, file_size=end).endswith("coverage=99.99%"))

    def test_interval_sweep_matches_byte_oracle(self):
        rng = random.Random(1231)
        for _ in range(250):
            image = [(0, 3, rng.randrange(4)), (6, 9, rng.randrange(6, 10))]
            plan = [(start, rng.randrange(start + 1, 11)) for start in rng.sample(range(10), 3)]
            for active_plan in (plan, None):
                with self.subTest(image=image, plan=active_plan):
                    observations = {}
                    for start, end, status, expectation in coverage.compare_ranges(image, active_plan):
                        for offset in range(start, end):
                            self.assertNotIn(offset, observations)
                            observations[offset] = (status, expectation)
                    expected = {}
                    for offset in range(11):
                        planned = any(start <= offset < end for start, end in (active_plan or []))
                        declared = any(start <= offset < end for start, end, _ in image)
                        backed = any(start <= offset < backed for start, _, backed in image)
                        if planned or declared:
                            status = (
                                "file-backed" if backed else "beyond-eof" if declared else "not-declared"
                            )
                            expectation = (
                                "unknown" if active_plan is None else "expected" if planned else "outside-plan"
                            )
                            expected[offset] = (status, expectation)
                    self.assertEqual(observations, expected)


class TruncatedHeaderTests(unittest.TestCase):
    """A file that ends inside a header keeps the ranges before it (README behaviour table)."""

    def test_every_cut_inside_the_second_header(self):
        complete = (SAMPLES / "complete.lime").read_bytes()
        second_header = 32 + 4096
        plan = list(coverage.expected_ranges(SAMPLES / "expected.csv"))
        for present in range(1, 32):
            data = complete[: second_header + present]
            with self.subTest(present=present):
                ranges, truncated = scan_all(data)
                self.assertEqual(ranges[0], (0x1000, 0x2000, 0x2000))
                self.assertEqual(truncated.file_offset, second_header)
                self.assertEqual(truncated.present, present)
                self.assertEqual(truncated.start, 0x4000 if present >= 16 else None)
                self.assertEqual(truncated.end, 0x6000 if present >= 24 else None)
                rows = list(
                    coverage.LimeCoverage._results(
                        len(data), coverage.compare_ranges(ranges, plan), True, truncated
                    )
                )
                statuses = [row[1][0] for row in rows]
                self.assertEqual(statuses.count("truncated-header"), 1)
                self.assertEqual(rows[1][1][:3], ("file-backed", 0x1000, 0x2000))
                self.assertIn("coverage=25.00%", rows[0][1][-1])
                self.assertIn("truncated_header=1", rows[0][1][-1])

    def test_cut_inside_the_first_header(self):
        for present in range(1, 32):
            with self.subTest(present=present):
                ranges, truncated = scan_all(header(0x1000, 0x1FFF)[:present])
                self.assertEqual(truncated.present, present)
                self.assertEqual(len(ranges), 1 if present >= 24 else 0)

    def test_partial_bytes_that_are_not_a_header_are_rejected(self):
        with self.assertRaises(ValueError):
            scan_all(header(0, 0) + b"x" + b"ELF")

    def test_open_file_api_still_refuses_partial_headers(self):
        with self.assertRaises(ValueError):
            scan(header(0, 0)[:-1])


class BehaviourTableTests(unittest.TestCase):
    """One test per row of the README behaviour and scope tables."""

    def test_beyond_eof_and_not_declared(self):
        rows = coverage.compare_ranges(scan(header(0, 7) + b"abcd"), [(0, 8), (16, 20)])
        self.assertEqual(
            rows,
            [
                (0, 4, "file-backed", "expected"),
                (4, 8, "beyond-eof", "expected"),
                (16, 20, "not-declared", "expected"),
            ],
        )

    def test_overlap_unordered_empty_and_inverted_stop(self):
        overlap = header(0, 7) + b"x" * 8 + header(4, 11) + b"y" * 8
        unordered = header(8, 15) + b"x" * 8 + header(0, 7) + b"y" * 8
        inverted = header(8, 7)
        for name, data in (("overlap", overlap), ("unordered", unordered), ("empty", b""), ("inverted", inverted)):
            with self.subTest(name), self.assertRaisesRegex(ValueError, "Overlapping|empty"):
                scan_all(data)

    def test_formats_out_of_scope_stop_at_offset_zero(self):
        cases = {
            "raw or padded": b"\x00" * 64,
            "AVML compressed": b"AVML" + struct.pack("<I", 2) + b"\x00" * 24,
            "ELF core": b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 57,
            "LiME version 2": header(0, 7, version=2) + b"x" * 8,
            "zlib (compress=1)": b"\x78\x9c" + b"\x00" * 62,
        }
        for name, data in cases.items():
            with self.subTest(name), self.assertRaisesRegex(ValueError, "header at 0x0"):
                scan_all(data)

    def test_uncompressed_avml_is_lime_v1(self):
        # AVML writes LiME v1 headers when compression is off, so the same reader applies.
        ranges, truncated = scan_all(header(0x100000, 0x100FFF) + b"\x00" * 4096)
        self.assertEqual((ranges, truncated), ([(0x100000, 0x101000, 0x101000)], None))

    def test_outside_plan_is_reported_but_not_counted(self):
        rows = coverage.compare_ranges(scan(header(0, 7) + b"x" * 8), [(0, 4)])
        self.assertEqual(rows[1], (4, 8, "file-backed", "outside-plan"))
        self.assertIn("coverage=100.00%", summary(rows))


class IomemTests(unittest.TestCase):
    def test_plugin_reads_proc_iomem_like_the_csv(self):
        self.assertEqual(
            coverage.iomem_ranges(SAMPLES / "iomem.txt"),
            list(coverage.expected_ranges(SAMPLES / "expected.csv")),
        )

    def test_converter_matches_hand_arithmetic(self):
        text = (SAMPLES / "iomem.txt").read_text(encoding="utf-8")
        # end + 1 - start for each top-level System RAM line.
        self.assertEqual(
            iomem_to_csv.ranges(text),
            [(0x1000, 0x1FFF + 1 - 0x1000), (0x4000, 0x5FFF + 1 - 0x4000), (0x9000, 0x9FFF + 1 - 0x9000)],
        )

    def test_converter_reads_linux_iomem_text_csv_and_json(self):
        expected = iomem_to_csv.ranges((SAMPLES / "iomem.txt").read_text(encoding="utf-8"))
        text = (
            "Volatility 3 Framework 2.28.2\n\nName\tStart\tEnd\n\n"
            "Reserved\t0x0\t0xfff\nSystem RAM\t0x1000\t0x1fff\nSystem RAM\t0x4000\t0x5fff\n"
            "* Kernel code\t0x4000\t0x47ff\nSystem RAM\t0x9000\t0x9fff\n"
        )
        csv_text = (
            "TreeDepth,Name,Start,End\n0,Reserved,0x0,0xfff\n0,System RAM,0x1000,0x1fff\n"
            "0,System RAM,0x4000,0x5fff\n1,Kernel code,0x4000,0x47ff\n0,System RAM,0x9000,0x9fff\n"
        )
        json_text = json.dumps(
            [
                {"Name": "System RAM", "Start": 0x1000, "End": 0x1FFF, "__children": []},
                {
                    "Name": "System RAM",
                    "Start": 0x4000,
                    "End": 0x5FFF,
                    "__children": [{"Name": "Kernel code", "Start": 0x4000, "End": 0x47FF}],
                },
                {"Name": "System RAM", "Start": 0x9000, "End": 0x9FFF, "__children": []},
            ]
        )
        for name, source in (("text", text), ("csv", csv_text), ("json", json_text)):
            with self.subTest(name):
                self.assertEqual(iomem_to_csv.ranges(source), expected)

    def test_unprivileged_iomem_stops(self):
        unprivileged = "00000000-00000000 : Reserved\n00000000-00000000 : System RAM\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "iomem.txt"
            path.write_text(unprivileged, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "root"):
                coverage.iomem_ranges(path)
        with self.assertRaisesRegex(ValueError, "without root"):
            iomem_to_csv.ranges(unprivileged)

    def test_iomem_without_system_ram_stops(self):
        with self.assertRaises(ValueError):
            iomem_to_csv.ranges("00000000-00000fff : Reserved\n")


@unittest.skipUnless(VOL, "vol is not installed")
class CommandLineTests(unittest.TestCase):
    def vol(self, *args):
        result = subprocess.run(
            [VOL, "--offline", "--quiet", "-p", str(SUBMISSION / "plugins"), "-r", "json", *args],
            capture_output=True,
            text=True,
            cwd=SUBMISSION,
        )
        return result.returncode, result.stdout, result.stderr

    def rows(self, *args):
        code, out, err = self.vol(*args)
        self.assertEqual(code, 0, err)
        return json.loads(out[out.index("[") :])

    def test_dash_f_and_image_print_the_same_rows(self):
        for sample in ("complete.lime", "incomplete.lime"):
            path = str(SAMPLES / sample)
            with self.subTest(sample):
                via_f = self.rows("-f", path, "limecoverage.LimeCoverage", "--expected", "samples/expected.csv")
                via_image = self.rows("limecoverage.LimeCoverage", "--image", path, "--expected", "samples/expected.csv")
                self.assertEqual(via_f, via_image)

    def test_iomem_option_matches_expected_csv(self):
        path = str(SAMPLES / "incomplete.lime")
        self.assertEqual(
            self.rows("limecoverage.LimeCoverage", "--image", path, "--iomem", "samples/iomem.txt"),
            self.rows("limecoverage.LimeCoverage", "--image", path, "--expected", "samples/expected.csv"),
        )

    def test_dash_f_reports_a_truncated_header(self):
        data = (SAMPLES / "complete.lime").read_bytes()[: 32 + 4096 + 20]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "cut.lime"
            path.write_bytes(data)
            via_f = self.rows("-f", str(path), "limecoverage.LimeCoverage")
            via_image = self.rows("limecoverage.LimeCoverage", "--image", str(path))
        self.assertEqual(via_f, via_image)
        self.assertEqual(via_f[-1]["Status"], "truncated-header")

    def test_errors_exit_nonzero(self):
        for args in (
            ("limecoverage.LimeCoverage",),
            ("-f", "samples/expected.csv", "limecoverage.LimeCoverage"),
            ("limecoverage.LimeCoverage", "--image", "samples/complete.lime", "--iomem", "samples/iomem.txt", "--expected", "samples/expected.csv"),
        ):
            with self.subTest(args=args):
                code, _, _ = self.vol(*args)
                self.assertNotEqual(code, 0)


REAL_DIR = os.environ.get("LIMECOVERAGE_REAL_DIR")


@unittest.skipUnless(REAL_DIR, "LIMECOVERAGE_REAL_DIR is not set")
class RealImageTests(unittest.TestCase):
    """Checks against the VM acquisitions described in VALIDATION.md."""

    def load(self, name):
        path = Path(REAL_DIR) / name
        with path.open("rb") as stream:
            size = os.fstat(stream.fileno()).st_size

            def read(offset, length):
                stream.seek(offset)
                return stream.read(length)

            return size, coverage.scan_image(read, size)

    def test_complete_matches_iomem(self):
        plan = coverage.iomem_ranges(Path(REAL_DIR) / "iomem-complete.txt")
        _, (ranges, truncated) = self.load("real-complete.lime")
        self.assertIsNone(truncated)
        self.assertEqual([(start, end) for start, end, _ in ranges], plan)
        self.assertTrue(all(end == backed for _, end, backed in ranges))

    def test_cut_images_lose_bytes(self):
        plan = coverage.iomem_ranges(Path(REAL_DIR) / "iomem-complete.txt")
        for name in ("real-interrupted.lime", "real-boundary-cut.lime"):
            with self.subTest(name):
                _, (ranges, _) = self.load(name)
                rows = coverage.compare_ranges(ranges, plan)
                self.assertTrue(any(status != "file-backed" for _, _, status, _ in rows))


if __name__ == "__main__":
    unittest.main()
