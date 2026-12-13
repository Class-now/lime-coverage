"""End-to-end tests through the Volatility 3 CLI: every state on the bundled samples, and the real captures.

The real captures are 0.7-2 GB, so they are not in the ZIP. Point LIMECOV_REAL_DIR at the folder that
holds real-complete.lime, real-interrupted.lime, real-boundary-cut.lime (and optionally real.avml,
real.elf, iomem-complete.txt, iomem-avml.txt) to run them; otherwise those tests are skipped.
"""
import os
import unittest

import helpers
from helpers import ranges, sample, summary, vol

REAL = os.environ.get("LIMECOV_REAL_DIR", "")


def real(name):
    return os.path.join(REAL, name)


def states(rows, kind="range"):
    return [(r["State"], r["Start"], r["Length"]) for r in ranges(rows, kind)]


@unittest.skipUnless(helpers.HAVE_VOLATILITY, "volatility3 is not installed")
class Samples(unittest.TestCase):
    """The ZIP's samples all share one plan (samples/iomem.txt): 0x1000-0x9fff, 0x100000-0x10ffff, 0x200000-0x207fff."""

    def cov(self, name, *extra):
        code, rows, err = vol("-f", sample(name), "limecoverage.Coverage", *extra)
        self.assertEqual(code, 0, err)
        return rows

    def test_complete(self):
        rows = self.cov("complete.lime", "--iomem", sample("iomem.txt"))
        s = summary(rows)
        self.assertEqual((s["State"], s["Rate"], s["Length"]), ("complete", "100.00%", 135168))
        self.assertEqual({r["State"] for r in ranges(rows)}, {"file-backed"})

    def test_interrupted_payload(self):
        rows = self.cov("interrupted.lime", "--iomem", sample("iomem.txt"))
        s = summary(rows)
        self.assertEqual((s["State"], s["Rate"], s["Length"]), ("incomplete", "36.36%", 49152))
        self.assertEqual(
            states(rows),
            [
                ("file-backed", 0x1000, 36864),
                ("file-backed", 0x100000, 12288),
                ("beyond-eof", 0x103000, 53248),
                ("not-declared", 0x200000, 32768),
            ],
        )

    def test_boundary_cut_is_only_visible_with_a_plan(self):
        with_plan = self.cov("boundary-cut.lime", "--iomem", sample("iomem.txt"))
        self.assertEqual(summary(with_plan)["State"], "incomplete")
        self.assertIn(("not-declared", 0x200000, 32768), states(with_plan))
        without = self.cov("boundary-cut.lime")
        s = summary(without)
        self.assertEqual((s["State"], s["Plan"], s["Rate"]), ("unknown", "declared", "100.00%"))

    def test_cut_inside_a_header(self):
        rows = self.cov("cut-header.lime", "--iomem", sample("iomem.txt"))
        self.assertEqual(summary(rows)["State"], "incomplete")
        files = ranges(rows, "file")
        self.assertEqual([(r["State"], r["FileOffset"], r["Length"]) for r in files], [("truncated-header", 0x19040, 20)])
        self.assertIn("lenient walk", summary(rows)["Detail"])

    def test_cut_inside_a_header_without_plan_is_still_incomplete(self):
        rows = self.cov("cut-header.lime")
        self.assertEqual(summary(rows)["State"], "incomplete")

    def test_trailing_data(self):
        rows = self.cov("trailing-junk.lime", "--iomem", sample("iomem.txt"))
        s = summary(rows)
        self.assertEqual((s["State"], s["Rate"]), ("complete", "100.00%"))
        files = ranges(rows, "file")
        self.assertEqual([(r["State"], r["FileOffset"], r["Length"]) for r in files], [("trailing-data", 0x21060, 64)])

    def test_duplicate_header(self):
        # R1 R2 R2 R3: Volatility's LimeLayer refuses the file ("bad start/end"), so `vol -f` hands us the raw
        # file; the ranges before the repeated header are kept, everything from it on is one trailing-data row
        rows = self.cov("duplicate-header.lime", "--iomem", sample("iomem.txt"))
        s = summary(rows)
        self.assertEqual((s["State"], s["Rate"], s["Length"]), ("incomplete", "75.75%", 102400))
        self.assertIn("lenient walk", s["Detail"])
        self.assertIn("trailing-data at file offset 0x19040", s["Detail"])
        self.assertEqual(
            states(rows),
            [("file-backed", 0x1000, 36864), ("file-backed", 0x100000, 65536), ("not-declared", 0x200000, 32768)],
        )
        files = ranges(rows, "file")
        self.assertEqual([(r["State"], r["FileOffset"], r["Length"]) for r in files], [("trailing-data", 0x19040, 98368)])
        self.assertIn("overlaps or precedes previous end 0x10ffff", files[0]["Detail"])
        # without a plan the kept ranges are all there, so the verdict is unknown, and the row still says why
        without = self.cov("duplicate-header.lime")
        s = summary(without)
        self.assertEqual((s["State"], s["Plan"], s["Length"]), ("unknown", "declared", 102400))
        self.assertEqual([r["State"] for r in ranges(without, "file")], ["trailing-data"])

    def test_headers_out_of_address_order(self):
        # R1 R3 R2: range 3 is kept, range 2's header (below range 3) is refused and range 2 stays not-declared
        rows = self.cov("reversed-order.lime", "--iomem", sample("iomem.txt"))
        s = summary(rows)
        self.assertEqual((s["State"], s["Rate"], s["Length"]), ("incomplete", "51.51%", 69632))
        self.assertIn("lenient walk", s["Detail"])
        self.assertEqual(
            states(rows),
            [("file-backed", 0x1000, 36864), ("not-declared", 0x100000, 65536), ("file-backed", 0x200000, 32768)],
        )
        files = ranges(rows, "file")
        self.assertEqual([(r["State"], r["FileOffset"], r["Length"]) for r in files], [("trailing-data", 0x11040, 65568)])
        self.assertIn("overlaps or precedes previous end 0x207fff", files[0]["Detail"])

    def test_empty_file(self):
        rows = self.cov("empty.lime", "--iomem", sample("iomem.txt"))
        s = summary(rows)
        self.assertEqual((s["State"], s["Rate"]), ("incomplete", "0.00%"))
        self.assertEqual({r["State"] for r in ranges(rows)}, {"not-declared"})

    def test_not_lime_is_an_error_row(self):
        rows = self.cov("not-lime.bin")
        s = summary(rows)
        self.assertEqual(s["State"], "error")
        self.assertIn("raw image", s["Detail"])

    def test_virtio_mem_needs_the_nested_ram(self):
        # LiME >= 1.12 also writes "System RAM" nested under virtio-mem; older LiME only the top level.
        rows = self.cov("complete.lime", "--iomem", sample("iomem-virtio-mem.txt"))
        self.assertEqual(summary(rows)["State"], "incomplete")
        old = self.cov("old-lime-virtio-mem.lime", "--iomem", sample("iomem-virtio-mem.txt"), "--top-level-only")
        self.assertEqual(summary(old)["State"], "complete")

    def test_unprivileged_iomem_is_refused(self):
        rows = self.cov("complete.lime", "--iomem", sample("iomem-unprivileged.txt"))
        s = summary(rows)
        self.assertEqual(s["State"], "error")
        self.assertIn("root", s["Detail"])

    def test_elf_core(self):
        self.assertEqual(summary(self.cov("complete.elf", "--iomem", sample("iomem.txt")))["State"], "complete")
        rows = self.cov("interrupted.elf", "--iomem", sample("iomem.txt"))
        s = summary(rows)
        self.assertEqual((s["State"], s["Length"]), ("incomplete", 49152))
        self.assertIn("ELF64", s["Detail"])

    def test_plan_round_trip_through_csv(self):
        code, text, err = vol("limecoverage.Plan", "--iomem", sample("iomem.txt"), renderer="csv")
        self.assertEqual(code, 0, err)
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as f:
            f.write(text)
        try:
            by_csv = self.cov("interrupted.lime", "--plan", f.name)
        finally:
            os.unlink(f.name)
        by_iomem = self.cov("interrupted.lime", "--iomem", sample("iomem.txt"))
        self.assertEqual(states(by_csv), states(by_iomem))

    def test_zero_tail(self):
        rows = self.cov("timeout-padded.lime", "--iomem", sample("iomem.txt"), "--zero-tail")
        self.assertEqual(summary(rows)["State"], "complete")  # structurally whole: only the content shows it
        tails = [(r["Start"], r["Length"]) for r in ranges(rows, "content") if r["State"] == "zero-tail"]
        self.assertEqual(tails, [(0x204000, 0x4000)])
        clean = self.cov("complete.lime", "--zero-tail")
        self.assertEqual(ranges(clean, "content"), [])

    def test_digest(self):
        ok = self.cov("complete.lime", "--digest", sample("lime-digest.sha256"))
        self.assertEqual([r["State"] for r in ranges(ok, "file")], ["digest-match"])
        cut = self.cov("boundary-cut.lime", "--digest", sample("lime-digest.sha256"))
        # without a plan the boundary cut looks whole; the digest still catches it
        self.assertEqual(summary(cut)["State"], "incomplete")
        self.assertEqual([r["State"] for r in ranges(cut, "file")], ["digest-mismatch"])

    def test_bad_digest_file(self):
        rows = self.cov("complete.lime", "--digest", sample("iomem.txt"))
        self.assertEqual(summary(rows)["State"], "error")

    def test_only_one_plan_source(self):
        rows = self.cov("complete.lime", "--iomem", sample("iomem.txt"), "--plan", sample("iomem.txt"))
        self.assertEqual(summary(rows)["State"], "error")


@unittest.skipUnless(helpers.HAVE_VOLATILITY and REAL, "set LIMECOV_REAL_DIR to the folder with the real captures")
class RealCaptures(unittest.TestCase):
    """Numbers checked by hand from the LiME headers and the cut positions (VALIDATION.md)."""

    PLANNED = 650240 + 1072545792 + 1073741824  # the three System RAM lines of iomem-complete.txt

    def cov(self, name, plan="iomem-complete.txt"):
        code, rows, err = vol("-f", real(name), "limecoverage.Coverage", "--iomem", real(plan))
        self.assertEqual(code, 0, err)
        return rows

    def test_complete(self):
        s = summary(self.cov("real-complete.lime"))
        self.assertEqual((s["State"], s["Length"], s["Rate"]), ("complete", self.PLANNED, "100.00%"))

    def test_interrupted(self):
        rows = self.cov("real-interrupted.lime")
        s = summary(rows)
        # file 734,003,200 bytes - 2 headers of 32 bytes
        self.assertEqual((s["State"], s["Length"], s["Rate"]), ("incomplete", 734003136, "34.18%"))
        self.assertEqual(
            states(rows),
            [
                ("file-backed", 0x1000, 650240),
                ("file-backed", 0x100000, 733352896),
                ("beyond-eof", 0x2BC613C0, 339192896),
                ("not-declared", 0x100000000, 1073741824),
            ],
        )

    def test_boundary_cut(self):
        rows = self.cov("real-boundary-cut.lime")
        s = summary(rows)
        self.assertEqual((s["State"], s["Length"]), ("incomplete", 650240 + 1072545792))
        self.assertEqual(states(rows)[-1], ("not-declared", 0x100000000, 1073741824))

    @unittest.skipUnless(REAL and os.path.exists(real("real-timeout-padded.lime")), "real-timeout-padded.lime not present")
    def test_zero_tail(self):
        rows = self.cov("real-timeout-padded.lime", "iomem-timeout-padded.txt")
        self.assertEqual(summary(rows)["State"], "complete")
        code, rows, err = vol(
            "-f", real("real-timeout-padded.lime"), "limecoverage.Coverage", "--zero-tail"
        )
        self.assertEqual(code, 0, err)
        tails = {r["Start"]: r["Length"] for r in ranges(rows, "content")}
        self.assertEqual(tails.get(0x5095000), 989097984)
        self.assertEqual(tails.get(0x11B11E000), 619585536)

    def test_digest(self):
        code, rows, err = vol(
            "-f", real("real-interrupted.lime"), "limecoverage.Coverage", "--digest", real("real-interrupted.lime.sha256")
        )
        self.assertEqual(code, 0, err)
        self.assertEqual([r["State"] for r in ranges(rows, "file")], ["digest-mismatch"])

    @unittest.skipUnless(REAL and os.path.isdir(real("isf")), "no isf/ folder with the VM kernel's symbols")
    def test_kernel_coverage(self):
        # Volatility first has to find the kernel in the 2 GB image; with the image on a slow disk and nothing
        # cached this can take minutes, hence the long timeout
        code, rows, err = vol("-s", real("isf"), "-f", real("real-complete.lime"), "limecoverage.KernelCoverage", timeout=1800)
        self.assertEqual(code, 0, err)
        s = summary(rows)
        self.assertEqual((s["State"], s["Length"]), ("complete", self.PLANNED))
        code, rows, err = vol("-s", real("isf"), "-f", real("real-interrupted.lime"), "limecoverage.KernelCoverage", timeout=1800)
        self.assertEqual(code, 0, err)
        self.assertEqual(summary(rows)["State"], "incomplete")
        missing = ranges(rows, "kernel")
        self.assertTrue(missing)
        self.assertTrue(all(r["State"] == "missing-kernel-data" for r in missing))

    @unittest.skipUnless(REAL and os.path.exists(real("real.elf")), "real.elf not present")
    def test_elf(self):
        s = summary(self.cov("real.elf", "iomem-avml.txt"))
        self.assertEqual((s["State"], s["Length"], s["Rate"]), ("complete", self.PLANNED, "100.00%"))

    @unittest.skipUnless(REAL and os.path.exists(real("real-elf-cut.elf")), "real-elf-cut.elf not present")
    def test_elf_cut(self):
        # head -c 1200000000 real.elf: the last PT_LOAD (0x100000000, file offset 0x41020870) keeps 109,347,728 bytes
        rows = self.cov("real-elf-cut.elf", "iomem-avml.txt")
        s = summary(rows)
        self.assertEqual((s["State"], s["Length"], s["Rate"]), ("incomplete", 650240 + 1072545792 + 109347728, "55.08%"))
        self.assertEqual(states(rows)[-1], ("beyond-eof", 0x106848390, 964394096))

    @unittest.skipUnless(REAL and os.path.exists(real("real.avml")), "real.avml not present")
    def test_avml_zero_blocks_are_labelled(self):
        rows = self.cov("real.avml", "iomem-avml.txt")
        s = summary(rows)
        # 2,047,467,520 of the 2,146,937,856 planned bytes have a header; 99,470,336 do not (VALIDATION.md)
        self.assertEqual((s["State"], s["Length"], s["Rate"]), ("incomplete", 2047467520, "95.36%"))
        self.assertIn("AVML leaving out all-zero blocks", s["Detail"])
        gaps = [r for r in ranges(rows) if r["State"] == "not-declared"]
        labelled = [r for r in gaps if "AVML" in str(r["Detail"])]
        self.assertEqual(sum(r["Length"] for r in gaps), 99470336)
        self.assertEqual(sum(r["Length"] for r in labelled), 99467264)


if __name__ == "__main__":
    unittest.main()
