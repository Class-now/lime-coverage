"""Shared paths and a Volatility runner for the tests (standard library + Volatility 3 only)."""
import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGINS = os.path.join(ROOT, "plugins")
SAMPLES = os.path.join(ROOT, "samples")
TOOLS = os.path.join(ROOT, "tools")

if PLUGINS not in sys.path:
    sys.path.insert(0, PLUGINS)

try:
    import volatility3  # noqa: F401

    HAVE_VOLATILITY = True
except ImportError:  # the pure parts are tested without it
    HAVE_VOLATILITY = False

# A private symbol cache per test run: Volatility's shared cache can go stale when other runs use other -s folders.
CACHE = tempfile.mkdtemp(prefix="limecov-cache-")
atexit.register(shutil.rmtree, CACHE, True)

VOL_MAIN = "import sys; from volatility3.cli import main; sys.argv[0] = 'vol'; main()"


def sample(name: str) -> str:
    return os.path.join(SAMPLES, name)


def vol(*args, renderer="json", timeout=600):
    """Run the Volatility CLI with our plugin folder; returns (exit code, parsed JSON or text, stderr)."""
    cmd = [sys.executable, "-c", VOL_MAIN, "-q", "--cache-path", CACHE, "-p", PLUGINS, "-r", renderer, *args]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    out = proc.stdout
    if renderer == "json":
        start = out.find("[")
        out = json.loads(out[start:]) if start >= 0 else None
    return proc.returncode, out, proc.stderr


def summary(rows):
    assert rows and rows[0]["Kind"] == "summary", rows
    return rows[0]


def ranges(rows, kind="range"):
    return [r for r in rows if r["Kind"] == kind]
