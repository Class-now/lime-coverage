# LiME Coverage 2.0.1 - check what a memory image is missing before you analyse it.
# SPDX-License-Identifier: MIT
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Volatility 3 plugins that measure how much of a memory capture actually made it into the file.

limecoverage.Coverage        compare the acquisition plan, the container's declared ranges and the
                             bytes really present in the file (no symbols needed)
limecoverage.Plan            build the acquisition plan from /proc/iomem or linux.iomem output
limecoverage.KernelCoverage  recover the plan from the kernel inside the image (needs symbols)
"""

import logging
from typing import Iterator, List, Optional, Sequence, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import physical, resources, segmented
from volatility3.framework.renderers import format_hints

from volatility3.plugins.lcov import intervals, iomem, lenient

vollog = logging.getLogger(__name__)

VERSION = (2, 0, 1)

_COLUMNS = [
    ("Kind", str),
    ("State", str),
    ("Start", format_hints.Hex),
    ("End", format_hints.Hex),
    ("Length", int),
    ("FileOffset", format_hints.Hex),
    ("Plan", str),
    ("Rate", str),
    ("Detail", str),
]


class CoverageError(exceptions.VolatilityException):
    pass


def _na():
    return renderers.NotApplicableValue()


def _hex(value: Optional[int]):
    return format_hints.Hex(value) if value is not None else _na()


def _read_text(context: interfaces.context.ContextInterface, url: str) -> str:
    with resources.ResourceAccessor().open(url) as f:
        return f.read().decode("utf-8", errors="replace")


def layer_chain(context: interfaces.context.ContextInterface, layer_name: str) -> List[interfaces.layers.DataLayerInterface]:
    """The layer and everything below it, following the first dependency (the memory, not swap)."""
    chain = []
    seen = set()
    name = layer_name
    while name and name not in seen:
        seen.add(name)
        layer = context.layers[name]
        chain.append(layer)
        deps = layer.dependencies
        name = deps[0] if deps else None
    return chain


class Container:
    """What the container declares and how big the file is, found by walking down Volatility's layers."""

    def __init__(self, fmt: str, file_size: int, segments, issues, layer_names: Sequence[str], file_layer=None):
        self.file_layer = file_layer
        self.format = fmt
        self.file_size = file_size
        self.segments = segments
        self.issues = issues
        self.layer_names = list(layer_names)


def describe_container(context: interfaces.context.ContextInterface, layer_name: str) -> Container:
    chain = layer_chain(context, layer_name)
    names = [l.name for l in chain]
    bottom = chain[-1]
    if not isinstance(bottom, (physical.FileLayer, physical.BufferDataLayer)):
        raise CoverageError(f"the lowest layer {bottom.name} is {type(bottom).__name__}, not a file")
    file_size = bottom.maximum_address + 1
    container = next((l for l in chain if isinstance(l, segmented.NonLinearlySegmentedLayer)), None)

    if container is not None and isinstance(container, segmented.SegmentedLayer):
        # LimeLayer (LiME v1 and AVML's uncompressed output) and Elf64Layer: payload is stored as-is,
        # so a declared range maps byte-for-byte onto the file.
        segments = []
        lo, hi = container.minimum_address, container.maximum_address
        for offset, length, mapped_offset, _mlen, _layer in container.mapping(lo, hi - lo + 1, ignore_errors=True):
            segments.append(intervals.Segment(offset, length, mapped_offset))
        issues = []
        kind = type(container).__name__
        if kind == "LimeLayer" and segments:
            end_in_file = segments[-1].file_offset + segments[-1].length
            if end_in_file < file_size:  # LimeLayer would normally refuse this, kept for completeness
                issues.append(
                    intervals.FileIssue(intervals.TRAILING_DATA, end_in_file, file_size - end_in_file, "bytes after the last segment")
                )
        fmt = {"LimeLayer": "LiME v1 (Volatility LimeLayer)", "Elf64Layer": "ELF64 core (Volatility Elf64Layer)"}.get(
            kind, f"{kind} (Volatility)"
        )
        return Container(fmt, file_size, segments, issues, names, bottom)

    if container is not None:
        raise CoverageError(
            f"{type(container).__name__} stores compressed payload; byte coverage of compressed AVML is not supported"
        )

    # Volatility stacked nothing: read the raw file ourselves.
    head = bottom.read(0, min(4, file_size), pad=False) if file_size else b""
    if head[:4] == lenient.LIME_MAGIC_BYTES[: len(head[:4])]:

        def read(off: int, n: int) -> bytes:
            n = min(n, file_size - off)
            return bottom.read(off, n, pad=False) if n > 0 else b""

        segments, issues = lenient.walk(read, file_size)
        return Container(
            "LiME v1 (lenient walk: Volatility's LimeLayer refused the file)", file_size, segments, issues, names, bottom
        )
    if head == b"AVML":
        raise CoverageError("compressed AVML file, but Volatility could not stack it (is the snappy library installed?)")
    if head == b"\x7fELF":
        raise CoverageError("ELF file whose program headers Volatility could not read; it may be cut inside the headers")
    raise CoverageError(
        "not a LiME, AVML or ELF core file: a raw image has no headers, so there are no declared ranges to check"
    )


def _compare(container: Container, plan) -> Tuple[intervals.Report, int]:
    report = intervals.compare(container.segments, container.file_size, plan, container.issues)
    avml_gap = 0
    if container.format.startswith("LiME v1") and intervals.looks_like_avml(container.segments):
        avml_gap = intervals.annotate_avml_gaps(report, plan)
    return report, avml_gap


def _rows_for(
    report: intervals.Report, container: Container, plan_source: str, avml_gap: int = 0
) -> Iterator[Tuple[int, tuple]]:
    if report.planned_bytes is not None:
        detail = (
            f"{report.numerator} of {report.denominator} planned bytes are in the file"
            f"; beyond-eof {report.beyond_eof_bytes}; not-declared {report.not_declared_bytes}"
        )
    else:
        detail = (
            f"{report.numerator} of {report.denominator} declared bytes are in the file"
            f"; beyond-eof {report.beyond_eof_bytes}; no plan given, so ranges the headers never declared cannot be seen"
        )
    if avml_gap:
        detail += f"; {avml_gap} of the not-declared bytes are aligned 16 MiB gaps followed by later data, the pattern of AVML leaving out all-zero blocks"
    if report.issues:
        detail += "; " + "; ".join(f"{i.state} at file offset 0x{i.file_offset:x}" for i in report.issues)
    detail += f"; container {container.format}; file {report.file_size} bytes; plan {plan_source}"
    yield 0, ("summary", report.verdict, _na(), _na(), report.numerator, _na(), report.basis, report.rate, detail)
    for r in report.rows:
        yield 0, (
            "range" if r.start is not None else "file",
            r.state,
            _hex(r.start),
            _hex(r.end),
            r.length,
            _hex(r.file_offset),
            r.plan,
            _na(),
            r.note or _na(),
        )


ZERO_TAIL_NOTE = 1 << 20  # tails this long are mentioned in the summary

_DIGESTS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}


def check_digest(context, url: str, container: Container) -> Tuple[bool, str]:
    """Compare the file with the hash LiME wrote for it (insmod ... digest=<algo>). Returns (match, detail)."""
    import hashlib

    text = _read_text(context, url).strip()
    want = text.split()[0].lower() if text else ""
    algo = _DIGESTS.get(len(want))
    if algo is None or any(c not in "0123456789abcdef" for c in want):
        raise CoverageError(f"--digest: expected one md5, sha1, sha256 or sha512 hex string, got {want[:20]!r}")
    h = hashlib.new(algo)
    layer, size, off = container.file_layer, container.file_size, 0
    while off < size:
        n = min(16 << 20, size - off)
        h.update(layer.read(off, n, pad=False))
        off += n
    got = h.hexdigest()
    if got == want:
        return True, f"{algo} of the whole file matches LiME's digest {want}"
    return False, f"{algo} of the file is {got}, LiME's digest says {want}: the file is not what LiME sent"


def zero_tails(container: Container, page: int = 4096) -> List[Tuple[int, int, int]]:
    """For each declared range, the all-zero run at its end: (first zero address, length, file offset).

    LiME's timeout (default 1000 ms per page) stops reading a range that is too slow and writes
    zeros for the rest of it ("Reading is too slow.  Skipping Range..."). The file stays full-size
    and well formed, so only the content shows it. Reads backwards from the end of each payload
    until the first non-zero byte (1 MiB at a time), so a normal image costs one read per range.
    The run starts at the page boundary after the last non-zero byte.
    """
    chunk = 1 << 20  # a multiple of page
    zero = bytes(chunk)
    out = []
    for seg in container.segments:
        avail = max(0, min(seg.length, container.file_size - seg.file_offset))
        last_nonzero = -1
        end = avail
        while end > 0:
            start = (end - 1) // chunk * chunk
            data = container.file_layer.read(seg.file_offset + start, end - start, pad=False)
            if data != zero[: end - start]:
                last_nonzero = start + len(data.rstrip(b"\0")) - 1
                break
            end = start
        pos = min(avail, (last_nonzero // page + 1) * page) if last_nonzero >= 0 else 0
        if pos < avail:
            out.append((seg.start + pos, avail - pos, seg.file_offset + pos))
    return out


def _error_grid(message: str) -> renderers.TreeGrid:
    """Report a refusal as the summary row (State "error") instead of Volatility's generic crash text."""
    vollog.error(message)
    row = ("summary", "error", _na(), _na(), 0, _na(), "-", _na(), message)
    return renderers.TreeGrid(_COLUMNS, iter([(0, row)]))


def _plan_from_config(context, config) -> Tuple[Optional[List[intervals.PlanRange]], str]:
    sources = [k for k in ("plan", "iomem", "linux_iomem") if config.get(k)]
    if len(sources) > 1:
        raise CoverageError("give only one of --plan, --iomem, --linux-iomem")
    if not sources:
        return None, "none"
    key = sources[0]
    text = _read_text(context, config[key])
    try:
        if key == "plan":
            entries = iomem.read_plan_csv(text)
        else:
            parsed = iomem.parse_proc_iomem(text) if key == "iomem" else iomem.parse_linux_iomem(text)
            entries = iomem.select_ram(parsed, bool(config.get("top_level_only")))
    except iomem.IomemError as e:
        raise CoverageError(f"--{key.replace('_', '-')}: {e}")
    return [intervals.PlanRange(e.start, e.end, e.name) for e in entries], f"--{key.replace('_', '-')}"


class Coverage(interfaces.plugins.PluginInterface):
    """Compares the acquisition plan, the container's declared ranges and the bytes present in the file."""

    _required_framework_version = (2, 0, 0)
    _version = VERSION

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.TranslationLayerRequirement(
                name="primary", description="Memory image given with -f", optional=False
            ),
            requirements.URIRequirement(
                name="plan", description="Acquisition plan CSV (Start,End inclusive), e.g. from vol -r csv limecoverage.Plan", optional=True
            ),
            requirements.URIRequirement(
                name="iomem", description="/proc/iomem saved as root on the acquired machine", optional=True
            ),
            requirements.URIRequirement(
                name="linux_iomem", description="Saved output of vol linux.iomem (quick, pretty, csv or json)", optional=True
            ),
            requirements.BooleanRequirement(
                name="zero_tail",
                description="Also measure the all-zero run at the end of every range (LiME's timeout pads with zeros)",
                default=False,
                optional=True,
            ),
            requirements.URIRequirement(
                name="digest", description="Hash file LiME wrote with digest=<algo> (md5, sha1, sha256, sha512)", optional=True
            ),
            requirements.BooleanRequirement(
                name="top_level_only",
                description="With --iomem/--linux-iomem: plan only top-level 'System RAM' (LiME v1.11.0 and older)",
                default=False,
                optional=True,
            ),
        ]

    def run(self):
        try:
            container = describe_container(self.context, self.config["primary"])
            plan, source = _plan_from_config(self.context, self.config)
            digest = check_digest(self.context, self.config["digest"], container) if self.config.get("digest") else None
        except CoverageError as e:
            return _error_grid(str(e))
        report, avml_gap = _compare(container, plan)
        if digest is not None and not digest[0]:
            report.verdict = intervals.INCOMPLETE
        rows = list(_rows_for(report, container, source, avml_gap))
        if self.config.get("zero_tail"):
            tails = zero_tails(container)
            big = [t for t in tails if t[1] >= ZERO_TAIL_NOTE]
            if big:
                first = rows[0][1]
                rows[0] = (0, first[:8] + (
                    first[8] + f"; {sum(t[1] for t in big)} bytes are all-zero range tails of 1 MiB or more"
                    " (LiME's timeout writes zeros for the rest of a slow range; check the zero-tail rows)",))
            for start, length, off in tails:
                rows.append((0, ("content", "zero-tail", format_hints.Hex(start), format_hints.Hex(start + length - 1),
                                 length, format_hints.Hex(off), "-", _na(),
                                 "all bytes from here to the end of the range are zero")))
        if digest is not None:
            state = "digest-match" if digest[0] else "digest-mismatch"
            rows.append((0, ("file", state, _na(), _na(), container.file_size, format_hints.Hex(0), "-", _na(), digest[1])))
        return renderers.TreeGrid(_COLUMNS, iter(rows))


class Plan(interfaces.plugins.PluginInterface):
    """Builds the acquisition plan (the RAM ranges LiME should write) from /proc/iomem or linux.iomem output."""

    _required_framework_version = (2, 0, 0)
    _version = VERSION

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.URIRequirement(name="iomem", description="/proc/iomem saved as root", optional=True),
            requirements.URIRequirement(
                name="linux_iomem", description="Saved output of vol linux.iomem (quick, pretty, csv or json)", optional=True
            ),
            requirements.BooleanRequirement(
                name="top_level_only",
                description="Only top-level 'System RAM' (LiME v1.11.0 and older)",
                default=False,
                optional=True,
            ),
        ]

    def _generator(self, entries):
        for e in entries:
            yield 0, (format_hints.Hex(e.start), format_hints.Hex(e.end), e.end - e.start + 1, e.name)

    def run(self):
        try:
            if not self.config.get("iomem") and not self.config.get("linux_iomem"):
                raise CoverageError("give --iomem FILE or --linux-iomem FILE")
            if self.config.get("plan"):
                raise CoverageError("Plan reads --iomem or --linux-iomem, not --plan")
            plan, _source = _plan_from_config(self.context, self.config)
        except CoverageError as e:
            vollog.error(f"limecoverage.Plan: {e}")
            plan = []
        entries = [iomem.Entry(0, p.start, p.end, p.name) for p in plan]
        return renderers.TreeGrid(
            [("Start", format_hints.Hex), ("End", format_hints.Hex), ("Length", int), ("Name", str)],
            self._generator(entries),
        )


class KernelCoverage(interfaces.plugins.PluginInterface):
    """Recovers the acquisition plan from the kernel's resource tree inside the image, then runs Coverage.

    Experimental: the resource tree is read from the image itself, so if the pages that hold it
    are missing the recovered plan is partial; the summary says how many resources could be read.
    """

    _required_framework_version = (2, 0, 0)
    _version = VERSION

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel", architectures=["Intel32", "Intel64"]),
            requirements.VersionRequirement(name="iomem_plugin", component=_iomem_plugin(), version=(1, 0, 0)),
            requirements.BooleanRequirement(
                name="top_level_only",
                description="Only top-level 'System RAM' (LiME v1.11.0 and older)",
                default=False,
                optional=True,
            ),
        ]

    def run(self):
        try:
            return self._run()
        except CoverageError as e:
            return _error_grid(str(e))

    def _run(self):
        kernel = self.context.modules[self.config["kernel"]]
        if not kernel.has_symbol("iomem_resource"):
            raise CoverageError("the symbol table has no iomem_resource")
        root = kernel.get_absolute_symbol_address("iomem_resource")
        raw = []
        warnings: List[str] = []
        handler = _CollectWarnings(warnings)
        iomem_logger = logging.getLogger(_iomem_plugin().__module__)
        iomem_logger.addHandler(handler)
        try:
            for depth, (name, start, end) in _iomem_plugin().parse_resource(
                self.context, self.config["kernel"], root, seen=set(), depth=0
            ):
                raw.append(iomem.Entry(depth, int(start), int(end), str(name)))
        finally:
            iomem_logger.removeHandler(handler)
        entries = iomem._drop_root(raw)
        container = describe_container(self.context, kernel.layer_name)
        missing = self._locate(kernel.layer_name, warnings, container)
        try:
            ram = iomem.select_ram(entries, bool(self.config.get("top_level_only")))
            plan = [intervals.PlanRange(e.start, e.end, e.name) for e in ram]
        except iomem.IomemError:
            plan = None  # nothing usable: fall back to the declared ranges and report the evidence
        report, avml_gap = _compare(container, plan)
        if missing and report.verdict != intervals.INCOMPLETE:
            report.verdict = intervals.INCOMPLETE
        source = f"kernel resource tree ({len(entries)} resources read"
        source += f", {len(warnings)} unreadable)" if warnings else ")"
        if plan is None:
            source += "; no System RAM could be read, so the plan is unknown - give --iomem from the acquisition"
        if missing:
            source += (
                f"; {len(missing)} resource entries the kernel was using are not in this image,"
                " which by itself shows the image is missing RAM"
            )
        rows = list(_rows_for(report, container, source, avml_gap))
        for virt, phys, why in missing:
            rows.append(
                (0, ("kernel", "missing-kernel-data", _hex(phys), _na(), 0, _na(), "-", _na(),
                     f"struct resource at virtual 0x{virt:x}: {why}"))
            )
        return renderers.TreeGrid(_COLUMNS, iter(rows))

    def _locate(self, layer_name: str, warnings: Sequence[str], container: Container):
        """For each resource the kernel could not read, say where it lives and why the image lacks it."""
        import re

        layer = self.context.layers[layer_name]
        kernel = self.context.modules[self.config["kernel"]]
        page_offset = None
        try:  # x86-64 direct map: virtual = page_offset_base + physical (randomised per boot by KASLR)
            if kernel.has_symbol("page_offset_base"):
                page_offset = int(kernel.object_from_symbol("page_offset_base"))
        except exceptions.InvalidAddressException:
            page_offset = None
        if page_offset is not None:
            page_offset &= layer.address_mask  # Volatility reports canonical addresses without the sign bits
        backed = intervals.split_by_eof(container.segments, container.file_size)
        out = []
        seen = set()
        for message in warnings:
            m = re.search(r"resource object at (0x[0-9a-fA-F]+)", message)
            if not m or int(m.group(1), 16) in seen:
                continue
            virt = int(m.group(1), 16)
            seen.add(virt)
            how = ""
            try:
                phys, _layer = layer.translate(virt)
            except exceptions.InvalidAddressException:
                if page_offset is None or virt < page_offset:
                    out.append((virt, None, "its page-table entry is itself missing from the image"))
                    continue
                phys, how = virt - page_offset, " (direct map; the page tables for it are missing too)"
            state = next((st for s, e, _o, st in backed if s <= phys < e), intervals.NOT_DECLARED)
            if state == intervals.FILE_BACKED:
                continue
            out.append((virt, phys, f"physical 0x{phys:x}{how} is {state} in this image"))
        return out


def _iomem_plugin():
    from volatility3.plugins.linux import iomem as linux_iomem

    return linux_iomem.IOMem


class _CollectWarnings(logging.Handler):
    def __init__(self, sink: list):
        super().__init__(logging.WARNING)
        self.sink = sink

    def emit(self, record):
        self.sink.append(record.getMessage())
