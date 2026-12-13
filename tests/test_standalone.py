"""tools/iomem2plan.py runs on the acquired machine without Volatility and must stay identical to the plugin copy."""
import filecmp
import os
import subprocess
import sys
import unittest

import helpers

STANDALONE = os.path.join(helpers.TOOLS, "iomem2plan.py")
PLUGIN_COPY = os.path.join(helpers.PLUGINS, "lcov", "iomem.py")


class Standalone(unittest.TestCase):
    def run_tool(self, *args, stdin=None):
        # -I: no site-packages, no current directory, so only the standard library is available
        return subprocess.run([sys.executable, "-I", STANDALONE, *args], capture_output=True, text=True, input=stdin)

    def test_identical_to_plugin_copy(self):
        self.assertTrue(filecmp.cmp(STANDALONE, PLUGIN_COPY, shallow=False), "copy plugins/lcov/iomem.py to tools/iomem2plan.py")

    def test_plan_from_proc_iomem(self):
        p = self.run_tool(helpers.sample("iomem.txt"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(
            p.stdout.splitlines(),
            [
                "Start,End,Length,Name",
                "0x1000,0x9fff,36864,System RAM",
                "0x100000,0x10ffff,65536,System RAM",
                "0x200000,0x207fff,32768,System RAM",
            ],
        )

    def test_stdin_and_top_level_only(self):
        with open(helpers.sample("iomem-virtio-mem.txt"), encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(len(self.run_tool("-", stdin=text).stdout.splitlines()), 5)
        self.assertEqual(len(self.run_tool("--top-level-only", "-", stdin=text).stdout.splitlines()), 4)

    def test_unprivileged_exit_code(self):
        p = self.run_tool(helpers.sample("iomem-unprivileged.txt"))
        self.assertEqual(p.returncode, 2)
        self.assertIn("without root", p.stderr)
        self.assertEqual(p.stdout, "")


if __name__ == "__main__":
    unittest.main()
