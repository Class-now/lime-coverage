"""Read-only coverage checks for uncompressed, little-endian LiME v1 images.

Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.
"""

import csv
import logging
import os
import re
import struct
from collections import defaultdict
from pathlib import Path

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.automagic import stacker
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import lime, physical
from volatility3.framework.renderers import format_hints


HEADER = struct.Struct("<IIQQ8x")
MAGIC_BYTES = struct.pack("<II", lime.LimeLayer.MAGIC, lime.LimeLayer.VERSION)
ADDRESS_SPACE_END = 1 << 64
IOMEM_LINE = re.compile(r"^(\s*)([0-9a-fA-F]+)-([0-9a-fA-F]+) : (.*)$")
LOGGER = logging.getLogger(__name__)


class TruncatedHeader:
    """A LiME header that the file ends inside of."""

    def __init__(self, file_offset, present, start=None, end=None):
        self.file_offset = file_offset
        self.present = present
        self.start = start
        self.end = end


def scan_image(read, file_size):
    """Return (ranges, truncated header or None) for a LiME v1 file.

    ``read(offset, length)`` returns up to ``length`` bytes of the file. Each range
    is (physical start, declared end, file-backed end), with exclusive ends.
    """
    if file_size == 0:
        raise ValueError("The LiME image is empty.")
    ranges = []
    truncated = None
    offset = 0
    last_end = 0
    while offset < file_size:
        present = min(HEADER.size, file_size - offset)
        header = read(offset, present)
        if len(header) != present:
            raise ValueError(f"Could not read the LiME header at file offset {offset:#x}.")
        if present < HEADER.size:
            if header[: len(MAGIC_BYTES)] != MAGIC_BYTES[:present]:
                raise ValueError(f"Expected an uncompressed LiME v1 header at {offset:#x}.")
            start = end = None
            if present >= 16:
                start = struct.unpack_from("<Q", header, 8)[0]
            if present >= 24:
                end = struct.unpack_from("<Q", header, 16)[0] + 1
                if start < last_end or end <= start:
                    raise ValueError(
                        f"Overlapping, unordered or inverted LiME range at {offset:#x}."
                    )
                ranges.append((start, end, start))
            truncated = TruncatedHeader(offset, present, start, end)
            break
        magic, version, start, end_inclusive = HEADER.unpack(header)
        if magic != lime.LimeLayer.MAGIC or version != lime.LimeLayer.VERSION:
            raise ValueError(f"Expected an uncompressed LiME v1 header at {offset:#x}.")
        if start < last_end or end_inclusive < start:
            raise ValueError(f"Overlapping, unordered or inverted LiME range at {offset:#x}.")
        payload_offset = offset + HEADER.size
        end = end_inclusive + 1
        backed_end = min(end, start + file_size - payload_offset)
        ranges.append((start, end, backed_end))
        last_end = end
        offset = payload_offset + end - start
    return ranges, truncated


def image_ranges(stream, file_size):
    """Yield (physical start, declared end, file-backed end) from an open file."""

    def read(offset, length):
        stream.seek(offset)
        return stream.read(length)

    ranges, truncated = scan_image(read, file_size)
    if truncated is not None:
        raise ValueError(f"Incomplete LiME header at file offset {truncated.file_offset:#x}.")
    yield from ranges


def expected_ranges(path):
    """Read start,length CSV rows as the union of expected physical RAM ranges."""
    with Path(path).open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        if next(reader, None) != ["start", "length"]:
            raise ValueError("Expected range CSV must begin with start,length.")
        for row in reader:
            try:
                start, length = (int(field, 0) for field in row)
                if start < 0 or length <= 0 or start + length > ADDRESS_SPACE_END:
                    raise ValueError()
            except ValueError:
                raise ValueError(
                    f"Invalid physical address or length on CSV line {reader.line_num}."
                ) from None
            yield start, start + length


def iomem_ranges(path):
    """Read the top-level System RAM ranges of a saved /proc/iomem as (start, end)."""
    ranges = []
    with Path(path).open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            match = IOMEM_LINE.match(line.rstrip("\r\n"))
            if not match:
                if line.strip():
                    raise ValueError(f"Line {number} of {path} is not /proc/iomem format.")
                continue
            indent, start, end, name = match.groups()
            if indent or name.strip() != "System RAM":
                continue
            start, end = int(start, 16), int(end, 16)
            if start == 0 and end == 0:
                raise ValueError(
                    f"Line {number} of {path} reads 00000000-00000000. Save /proc/iomem as root."
                )
            if end < start:
                raise ValueError(f"Inverted range on line {number} of {path}.")
            ranges.append((start, end + 1))
    if not ranges:
        raise ValueError(f"No top-level System RAM line in {path}.")
    return ranges


def compare_ranges(image, plan):
    # Each event changes the number of active declared, backed and planned ranges.
    events = defaultdict(lambda: [0, 0, 0])

    def add_range(start, end, field):
        if start < end:
            events[start][field] += 1
            events[end][field] -= 1

    for start, end, backed_end in image:
        add_range(start, end, 0)
        add_range(start, backed_end, 1)
    if plan is not None:
        for start, end in plan:
            add_range(start, end, 2)

    rows = []
    declared = backed = planned = 0
    previous = 0
    for address in sorted(events):
        if previous < address and (declared or planned):
            if backed:
                status = "file-backed"
            elif declared:
                status = "beyond-eof"
            else:
                status = "not-declared"
            expectation = "unknown"
            if plan is not None:
                expectation = "expected" if planned else "outside-plan"
            if rows and rows[-1][1:] == (previous, status, expectation):
                previous, _, _, _ = rows.pop()
            rows.append((previous, address, status, expectation))
        declared_change, backed_change, planned_change = events[address]
        declared += declared_change
        backed += backed_change
        planned += planned_change
        previous = address
    return rows


def find_layers(context, layer_name):
    """Walk down from layer_name to the first LiME layer and the file below the stack."""
    pending = [layer_name]
    seen = set()
    lime_layer = file_layer = None
    while pending:
        name = pending.pop(0)
        if name in seen:
            continue
        seen.add(name)
        layer = context.layers[name]
        if lime_layer is None and isinstance(layer, lime.LimeLayer):
            lime_layer = layer
        if not layer.dependencies and file_layer is None:
            file_layer = layer
        pending.extend(layer.dependencies)
    if lime_layer is not None:
        file_layer = context.layers[lime_layer.dependencies[0]]
    if file_layer is None:
        raise ValueError(f"No file layer below {layer_name}.")
    return lime_layer, file_layer


def layer_ranges(context, layer_name):
    """Return (file size, ranges, truncated header) for the image Volatility opened."""
    lime_layer, file_layer = find_layers(context, layer_name)
    file_size = file_layer.maximum_address + 1
    if lime_layer is None:
        # The LiME stacker declines files whose headers fail to parse, such as a file
        # that ends inside a header. Read the same file layer without reopening the path.
        def read(offset, length):
            return file_layer.read(offset, min(length, file_size - offset))

        ranges, truncated = scan_image(read, file_size)
        return file_size, ranges, truncated
    ranges = []
    first = lime_layer.minimum_address
    for start, length, mapped_offset, _, _ in lime_layer.mapping(
        first, lime_layer.maximum_address - first + 1, ignore_errors=True
    ):
        backed = max(0, min(length, file_size - mapped_offset))
        ranges.append((start, start + length, start + backed))
    return file_size, ranges, None


class LimeCoverage(interfaces.plugins.PluginInterface):
    """Check LiME image coverage against the file boundary and an optional RAM map."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 1, 2)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.TranslationLayerRequirement(
                name="primary",
                description="Memory layer opened with -f (used when --image is absent)",
                optional=True,
            ),
            requirements.StringRequirement(
                name="image",
                description="Local uncompressed LiME v1 memory image (instead of -f)",
                optional=True,
            ),
            requirements.StringRequirement(
                name="expected", description="CSV of expected RAM ranges", optional=True
            ),
            requirements.StringRequirement(
                name="iomem",
                description="/proc/iomem saved as root at acquisition (instead of --expected)",
                optional=True,
            ),
        ]

    def _load(self):
        image = self.config.get("image")
        if image:
            image = Path(image)
            if not image.is_file():
                raise ValueError(f"Image is not a regular file: {image}")
            with image.open("rb") as stream:
                file_size = os.fstat(stream.fileno()).st_size

                def read(offset, length):
                    stream.seek(offset)
                    return stream.read(length)

                ranges, truncated = scan_image(read, file_size)
            return file_size, ranges, truncated
        if self.config.get("primary"):
            return layer_ranges(self.context, self.config["primary"])
        location = self.context.config.get("automagic.LayerStacker.single_location")
        if location:
            # The automagic skips optional layer requirements, so run the same stackers
            # on the -f location here, as the LayerStacker documentation recommends.
            context = self.context.clone()
            config_path = interfaces.configuration.path_join(self.config_path, "stack", "file")
            context.config[interfaces.configuration.path_join(config_path, "location")] = location
            file_layer = physical.FileLayer(context, config_path, "LimeCoverageFile")
            context.add_layer(file_layer)
            stacked = stacker.LayerStacker.stack_layer(
                context, file_layer.name
            )
            return layer_ranges(context, stacked[0] if stacked else file_layer.name)
        raise ValueError("Pass the image with -f before the plugin name, or with --image.")

    def _plan(self):
        expected, iomem = self.config.get("expected"), self.config.get("iomem")
        if expected and iomem:
            raise ValueError("Use either --expected or --iomem, not both.")
        if expected:
            return list(expected_ranges(expected))
        if iomem:
            return iomem_ranges(iomem)
        return None

    def run(self):
        try:
            plan = self._plan()
            file_size, ranges, truncated = self._load()
            rows = compare_ranges(ranges, plan)
        except (OSError, ValueError, csv.Error, exceptions.InvalidAddressException) as exc:
            LOGGER.error("LiME Coverage: %s", exc)
            raise exceptions.VolatilityException(f"LiME Coverage: {exc}") from exc

        return renderers.TreeGrid(
            [
                ("Status", str),
                ("PhysicalStart", format_hints.Hex),
                ("PhysicalEndExclusive", format_hints.Hex),
                ("Bytes", int),
                ("Plan", str),
                ("Detail", str),
            ],
            self._results(file_size, rows, plan is not None, truncated),
        )

    @staticmethod
    def _results(file_size, rows, has_plan, truncated=None):
        totals = defaultdict(int)
        expected = expected_backed = outside_backed = 0
        for start, end, status, expectation in rows:
            length = end - start
            totals[status] += length
            if expectation == "expected":
                expected += length
                if status == "file-backed":
                    expected_backed += length
            elif expectation == "outside-plan" and status == "file-backed":
                outside_backed += length

        detail = (
            f"file_backed={totals['file-backed']}, beyond_eof={totals['beyond-eof']}"
        )
        if has_plan:
            coverage = "n/a"
            if expected:
                basis_points = 10000 * expected_backed // expected
                coverage = f"{basis_points // 100}.{basis_points % 100:02d}%"
                if expected_backed and not basis_points:
                    coverage = "<0.01%"
            detail += (
                f", expected={expected}, expected_backed={expected_backed}, "
                f"not_declared={totals['not-declared']}, outside_plan_backed={outside_backed}, "
                f"coverage={coverage}"
            )
        else:
            detail += ", expected=unknown, coverage=unknown"
        if truncated is not None:
            detail += ", truncated_header=1"
        yield 0, (
            "image",
            renderers.NotApplicableValue(),
            renderers.NotApplicableValue(),
            file_size,
            "provided" if has_plan else "unknown",
            detail,
        )
        for start, end, status, expectation in rows:
            yield 0, (
                status,
                format_hints.Hex(start),
                format_hints.Hex(end),
                end - start,
                expectation,
                "",
            )
        if truncated is not None:
            known = "start and end" if truncated.end is not None else (
                "start" if truncated.start is not None else "neither start nor end"
            )
            yield 0, (
                "truncated-header",
                renderers.NotApplicableValue()
                if truncated.start is None
                else format_hints.Hex(truncated.start),
                renderers.NotApplicableValue()
                if truncated.end is None
                else format_hints.Hex(truncated.end),
                renderers.NotApplicableValue(),
                "unknown",
                f"file ends {truncated.present} of {HEADER.size} bytes into the header "
                f"at file offset {truncated.file_offset:#x}; {known} recovered",
            )
