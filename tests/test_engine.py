"""Fast tests that need no memory image. Run with: pytest"""

import struct
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import volatility3.plugins
import volatility3.plugins.windows

ROOT = Path(__file__).resolve().parent
volatility3.plugins.__path__.append(str(ROOT.parent / "plugins"))
volatility3.plugins.windows.__path__.append(str(ROOT.parent / "plugins" / "windows"))

from volatility3.framework import exceptions, renderers  # noqa: E402
from volatility3.plugins.dotnet import analysis, loader  # noqa: E402
from volatility3.plugins.dotnet.capabilities import summarise  # noqa: E402
from volatility3.plugins.dotnet.image import read_image  # noqa: E402
from volatility3.plugins.dotnet.metadata import Metadata, MetadataError  # noqa: E402
from volatility3.plugins.dotnet.process import ProcessMemory, Region  # noqa: E402
from volatility3.plugins.windows.dotnet import WindowsProcesses  # noqa: E402

PAYLOAD = (ROOT / "fixtures" / "DemoPayload.dll").read_bytes()
METADATA = PAYLOAD.index(b"BSJB")
RUNTIME = "/opt/dotnet/libcoreclr.so"
BASES = {8: (0x7F0000000000, 0x7F1000000000, 0x7F2000010000), 4: (0x10000000, 0x20000000, 0x30010000)}


class FakeLayer:
    def __init__(self, blocks):
        self.blocks = {start: bytearray(data) for start, data in blocks.items()}

    def read(self, address, size, pad=False):
        for start, data in self.blocks.items():
            if start <= address and address + size <= start + len(data):
                return bytes(data[address - start : address - start + size])
        if pad:
            return b"".join(self._byte(address + index) for index in range(size))
        raise exceptions.InvalidAddressException("fake", address, "absent")

    def _byte(self, address):
        try:
            return self.read(address, 1)
        except exceptions.InvalidAddressException:
            return b"\0"

    def mapping(self, address, size, ignore_errors=False):
        for start, data in self.blocks.items():
            low, high = max(address, start), min(address + size, start + len(data))
            if low < high:
                yield low, high - low, low, high - low, "fake"

    def scan(self, _context, scanner, sections):
        for start, size in sections:
            yield from scanner(self.read(start, size, pad=True), start)


def make_process(width=8, payload=PAYLOAD, payload_file=None, vtable=None, size=None, deleted=False):
    """One runtime module, one heap holding a loader record, and one image."""
    runtime, heap, image = BASES[width]
    code = "Q" if width == 8 else "I"
    nt_headers = struct.unpack_from("<I", PAYLOAD, 0x3C)[0]
    record = struct.pack(
        f"<{code}{code}II{code}{code}",
        runtime + 0x100 if vtable is None else vtable,
        image, len(PAYLOAD) if size is None else size, 0x72, image + nt_headers, image + 0x208,
    )  # fmt: skip
    layer = FakeLayer({runtime: bytes(0x1000), heap: b"\xaa" * 0x40 + record + bytes(0xF00), image: payload})
    regions = [
        Region(runtime, runtime + 0x1000, "r-x", RUNTIME),
        Region(heap, heap + 0x1000, "rw-", None, True),
        Region(image, image + 0x1000, "rw-", payload_file, True, deleted),
    ]
    return ProcessMemory(None, layer, 1, "dotnet", regions)


@pytest.mark.parametrize("width", [8, 4])
def test_finds_memory_only_assembly(width):
    target = analysis.DotNetProcess.detect(make_process(width))
    (assembly,) = target.assemblies()
    image = target.image(assembly)
    assert assembly.kind == analysis.MEMORY_ONLY
    assert image.data == PAYLOAD and image.name == "DemoPayload" and not image.damage


@pytest.mark.parametrize("width", [8, 4])
def test_ignores_records_that_do_not_belong_to_the_runtime(width):
    process = make_process(width, vtable=BASES[width][1])
    assert analysis.DotNetProcess.detect(process).assemblies() == []


def test_ignores_records_larger_than_their_memory():
    process = make_process(size=0x5000)
    assert loader.find_records(process, RUNTIME) == []


def test_rejects_arrays_of_pointers():
    pointers = struct.pack("<QQQQ", *(0x7F0000001000 + 0x100 * index for index in range(4)))
    assert loader.parse_record(pointers, 0) is None


def test_separates_files_from_deleted_files():
    on_disk = analysis.DotNetProcess.detect(make_process(payload_file="/app/a.dll")).assemblies()
    deleted = analysis.DotNetProcess.detect(
        make_process(payload_file="/tmp/a.dll", deleted=True)
    ).assemblies()
    assert [item.kind for item in on_disk + deleted] == [analysis.FILE, analysis.DELETED_FILE]
    assert not on_disk[0].without_file and deleted[0].without_file


@pytest.mark.parametrize("wiped, damage", [(0x200, ["MZ", "PE"]), (METADATA + 4, ["MZ", "PE", "metadata"])])
def test_recovers_assembly_with_wiped_headers(wiped, damage):
    target = analysis.DotNetProcess.detect(make_process(payload=bytes(wiped) + PAYLOAD[wiped:]))
    (assembly,) = target.assemblies()
    image = target.image(assembly)
    assert image.damage == damage and image.name == "DemoPayload"
    assert "wiped" in analysis.verdict(assembly, image.damage, False)


def test_file_with_a_paged_out_name_is_still_a_file():
    process = make_process()
    image = process.regions[-1]
    process.regions[-1] = Region(image.start, image.end, image.protection, None, True, name_missing=True)
    target = analysis.DotNetProcess.detect(process)
    (assembly,) = target.assemblies()
    assert assembly.kind == analysis.FILE and not assembly.without_file
    assert analysis.verdict(assembly, [], False) == "ok"
    assert target.unreferenced_images([]) == []


def test_skips_empty_version_records():
    empty = analysis.WINDOWS_VERSION_MARKER + bytes(24)
    real = analysis.WINDOWS_VERSION_MARKER + struct.pack("<4H", 8, 4, 0, 10011) + bytes(16)
    process = make_process()
    process._layer.blocks[BASES[8][0]][0x200:0x240] = empty + real
    assert analysis.DotNetProcess.detect(process).version == "4.8.10011.0"


class FakeVad:
    """A Windows memory region: no file, a named file, or a file whose name is paged out."""

    def __init__(self, file_object=0, name=None, short=False):
        self._name, self._short = name, short
        area = SimpleNamespace(FilePointer=SimpleNamespace(Object=file_object))
        self.Subsection = SimpleNamespace(ControlArea=area)

    def has_member(self, name):
        return name == "Subsection" and not self._short

    def get_protection(self, _values, _names):
        return "PAGE_EXECUTE_WRITECOPY"

    def get_file_name(self):
        return self._name or renderers.NotApplicableValue()

    def get_start(self):
        return 0x10000

    def get_size(self):
        return 0x1000


@pytest.mark.parametrize(
    "vad, modules, path, name_missing",
    [
        (FakeVad(), {}, None, False),
        (FakeVad(short=True), {}, None, False),
        (FakeVad(0xFFFF8001, r"\Windows\a.dll"), {}, r"\Windows\a.dll", False),
        (FakeVad(0xFFFF8001), {}, None, True),
        (FakeVad(0xFFFF8001), {0x10000: r"C:\Windows\a.dll"}, r"\Windows\a.dll", False),
        (FakeVad(), {0x10000: r"C:\Windows\a.dll"}, None, False),
    ],
)
def test_windows_regions_tell_no_file_from_no_name(vad, modules, path, name_missing):
    region = WindowsProcesses._region(vad, [], modules)
    assert (region.file_path, region.name_missing) == (path, name_missing)


def test_reports_missing_pages():
    image = read_image(make_process(payload=PAYLOAD[:0xC00]), BASES[8][2], len(PAYLOAD), mapped=False)
    assert image.missing == len(PAYLOAD) - 0xC00 and not image.damage


def test_summarises_capabilities():
    rows = set(summarise(Metadata(PAYLOAD[METADATA:])))
    assert ("Indicator", "https://c2.example.invalid/tasks") in rows
    assert ("Native import", "kernel32.dll!GetTickCount64") in rows
    assert ("Method", "Demo.Payload::Run") in rows


def test_metadata_survives_corruption():
    blob = PAYLOAD[METADATA:]
    for position in range(0, len(blob), 7):
        damaged = bytearray(blob)
        damaged[position] ^= 0xFF
        try:
            list(summarise(Metadata(bytes(damaged))))
        except MetadataError:
            pass
    for length in range(0, len(blob), 13):
        try:
            list(summarise(Metadata(blob[:length])))
        except MetadataError:
            pass


if __name__ == "__main__":
    sys.exit(pytest.main([__file__]))
