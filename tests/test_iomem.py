"""The plan builder: /proc/iomem, linux.iomem output in every renderer, and plan CSV files."""
import glob
import io
import os
import unittest

import helpers
from lcov import iomem

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

PLAN_SAMPLE = [(0x1000, 0x9FFF), (0x100000, 0x10FFFF), (0x200000, 0x207FFF)]


def spans(entries):
    return [(e.start, e.end) for e in entries]


class ProcIomem(unittest.TestCase):
    def read(self, name):
        with open(helpers.sample(name), encoding="utf-8") as f:
            return f.read()

    def test_sample(self):
        ram = iomem.select_ram(iomem.parse_proc_iomem(self.read("iomem.txt")))
        self.assertEqual(spans(ram), PLAN_SAMPLE)

    def test_end_is_inclusive_in_lengths(self):
        out = io.StringIO()
        iomem.write_plan_csv(iomem.select_ram(iomem.parse_proc_iomem(self.read("iomem.txt"))), out)
        lines = out.getvalue().splitlines()
        self.assertEqual(lines[0], "Start,End,Length,Name")
        self.assertEqual(lines[1], "0x1000,0x9fff,36864,System RAM")  # 0x9fff - 0x1000 + 1

    def test_children_of_ram_are_not_counted_twice(self):
        ram = iomem.select_ram(iomem.parse_proc_iomem(self.read("iomem.txt")))
        self.assertNotIn("Kernel code", [e.name for e in ram])

    def test_nested_virtio_mem_ram_counts_like_lime_1_12(self):
        entries = iomem.parse_proc_iomem(self.read("iomem-virtio-mem.txt"))
        ram = iomem.select_ram(entries)
        self.assertEqual(spans(ram), PLAN_SAMPLE + [(0x300000, 0x303FFF)])
        self.assertEqual(ram[-1].name, "System RAM (virtio_mem)")
        old = iomem.select_ram(entries, top_level_only=True)
        self.assertEqual(spans(old), PLAN_SAMPLE)

    def test_unprivileged_read_is_refused(self):
        with self.assertRaises(iomem.IomemError) as cm:
            iomem.select_ram(iomem.parse_proc_iomem(self.read("iomem-unprivileged.txt")))
        self.assertIn("without root", str(cm.exception))

    def test_garbage_is_refused(self):
        with self.assertRaises(iomem.IomemError):
            iomem.parse_proc_iomem("hello world\n")
        with self.assertRaises(iomem.IomemError):
            iomem.parse_any("hello world\n")

    def test_no_ram(self):
        with self.assertRaises(iomem.IomemError):
            iomem.select_ram(iomem.parse_proc_iomem("00000000-00000fff : Reserved\n"))


# Hand-made renderer outputs in the exact shapes Volatility 2.28.2 prints (quick, pretty, csv, json).
QUICK = """Volatility 3 Framework 2.28.2

Name\tStart\tEnd

PCI mem\t0x0\t0xffffffffffffffff
* Reserved\t0x0\t0xfff
* System RAM\t0x1000\t0x9fff
* System RAM\t0x100000\t0x10ffff
** Kernel code\t0x100000\t0x100fff
* virtio-mem (virtio0)\t0x300000\t0x303fff
** System RAM (virtio_mem)\t0x300000\t0x303fff
* System RAM\t0x200000\t0x207fff
"""
PRETTY = """Volatility 3 Framework 2.28.2

  | Name | Start | End
  | PCI mem | 0x0 | 0xffffffffffffffff
* | Reserved | 0x0 | 0xfff
* | System RAM | 0x1000 | 0x9fff
* | System RAM | 0x100000 | 0x10ffff
** | Kernel code | 0x100000 | 0x100fff
* | virtio-mem (virtio0) | 0x300000 | 0x303fff
** | System RAM (virtio_mem) | 0x300000 | 0x303fff
* | System RAM | 0x200000 | 0x207fff
"""
CSV = """Volatility 3 Framework 2.28.2
TreeDepth,Name,Start,End
0,PCI mem,0x0,0xffffffffffffffff
1,Reserved,0x0,0xfff
1,System RAM,0x1000,0x9fff
1,System RAM,0x100000,0x10ffff
2,Kernel code,0x100000,0x100fff
1,virtio-mem (virtio0),0x300000,0x303fff
2,System RAM (virtio_mem),0x300000,0x303fff
1,System RAM,0x200000,0x207fff
"""
JSON = """Volatility 3 Framework 2.28.2

[
  {"End": 18446744073709551615, "Name": "PCI mem", "Start": 0, "__children": [
    {"End": 4095, "Name": "Reserved", "Start": 0, "__children": []},
    {"End": 40959, "Name": "System RAM", "Start": 4096, "__children": []},
    {"End": 1114111, "Name": "System RAM", "Start": 1048576, "__children": [
      {"End": 1052671, "Name": "Kernel code", "Start": 1048576, "__children": []}]},
    {"End": 3162111, "Name": "virtio-mem (virtio0)", "Start": 3145728, "__children": [
      {"End": 3162111, "Name": "System RAM (virtio_mem)", "Start": 3145728, "__children": []}]},
    {"End": 2129919, "Name": "System RAM", "Start": 2097152, "__children": []}
  ]}
]
"""
WANT = [(0x1000, 0x9FFF), (0x100000, 0x10FFFF), (0x300000, 0x303FFF), (0x200000, 0x207FFF)]
WANT_TOP = [(0x1000, 0x9FFF), (0x100000, 0x10FFFF), (0x200000, 0x207FFF)]


class LinuxIomemOutput(unittest.TestCase):
    def test_every_renderer(self):
        for name, text in (("quick", QUICK), ("pretty", PRETTY), ("csv", CSV), ("json", JSON)):
            with self.subTest(renderer=name):
                entries = iomem.parse_linux_iomem(text)
                self.assertEqual(entries[0].depth, 0, "the PCI mem root is dropped")
                self.assertEqual(spans(iomem.select_ram(entries)), WANT)
                self.assertEqual(spans(iomem.select_ram(entries, top_level_only=True)), WANT_TOP)

    def test_real_outputs_saved_from_the_vm_image(self):
        files = sorted(glob.glob(os.path.join(FIXTURES, "linux-iomem-real.*")))
        if not files:
            self.skipTest("no saved linux.iomem outputs")
        with open(os.path.join(FIXTURES, "iomem-real.txt"), encoding="utf-8") as f:
            want = spans(iomem.select_ram(iomem.parse_proc_iomem(f.read())))
        for path in files:
            with self.subTest(file=os.path.basename(path)):
                with open(path, encoding="utf-8") as f:
                    got = spans(iomem.select_ram(iomem.parse_linux_iomem(f.read())))
                self.assertEqual(got, want)

    def test_unrecognised(self):
        with self.assertRaises(iomem.IomemError):
            iomem.parse_linux_iomem("Volatility 3 Framework 2.28.2\n\nPID\tPPID\n1\t0\n")


class PlanCsv(unittest.TestCase):
    def test_round_trip(self):
        out = io.StringIO()
        iomem.write_plan_csv([iomem.Entry(0, s, e, "System RAM") for s, e in PLAN_SAMPLE], out)
        self.assertEqual(spans(iomem.read_plan_csv(out.getvalue())), PLAN_SAMPLE)

    def test_reads_volatility_csv_with_tree_depth(self):
        text = "Volatility 3 Framework 2.28.2\nTreeDepth,Start,End,Length,Name\n0,0x1000,0x9fff,36864,System RAM\n\n"
        self.assertEqual(spans(iomem.read_plan_csv(text)), [(0x1000, 0x9FFF)])

    def test_decimal_values(self):
        self.assertEqual(spans(iomem.read_plan_csv("Start,End\n4096,40959\n")), [(0x1000, 0x9FFF)])

    def test_length_must_match_inclusive_end(self):
        with self.assertRaises(iomem.IomemError) as cm:
            iomem.read_plan_csv("Start,End,Length\n0x1000,0x9fff,36863\n")
        self.assertIn("inclusive", str(cm.exception))

    def test_bad_rows(self):
        for text in ("Start,End\n0x2000,0x1000\n", "Start,End\nabc,0x10\n", "Start,End\n", "a,b\n1,2\n"):
            with self.subTest(text=text):
                with self.assertRaises(iomem.IomemError):
                    iomem.read_plan_csv(text)


if __name__ == "__main__":
    unittest.main()
