"""Build dist/lime-coverage-2.0.1.zip from this folder (standard library only).

Everything a judge needs goes in: plugins, tools, samples, tests, evidence, the documents and
the CI definition. Caches and the dist folder itself stay out. File times are fixed so the ZIP
is byte-for-byte reproducible.  usage: python -I evidence/build_dist.py
"""
import hashlib
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "lime-coverage-2.0.1"
SKIP_DIRS = {"__pycache__", "dist", ".pytest_cache"}
STAMP = (2026, 12, 14, 0, 0, 0)


def files():
    for base, dirs, names in os.walk(ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for n in sorted(names):
            if n.endswith((".pyc", ".pyo")):
                continue
            full = os.path.join(base, n)
            yield full, os.path.relpath(full, ROOT).replace(os.sep, "/")


def main():
    out_dir = os.path.join(ROOT, "dist")
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, NAME + ".zip")
    count = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for full, rel in files():
            info = zipfile.ZipInfo(f"{NAME}/{rel}", STAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            executable = rel.endswith((".sh",)) or rel in ("tools/iomem2plan.py", "samples/make_samples.py")
            info.external_attr = (0o100755 if executable else 0o100644) << 16
            with open(full, "rb") as f:
                data = f.read()
            if rel.endswith((".py", ".sh", ".md", ".txt", ".yml", ".csv", ".json")) or rel == "LICENSE":
                data = data.replace(b"\r\n", b"\n")  # same bytes whatever the checkout's line endings
            z.writestr(info, data)
            count += 1
    with open(out, "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    print(f"{out}: {count} files, {os.path.getsize(out)} bytes, sha256 {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
