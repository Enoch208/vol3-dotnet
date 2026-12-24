"""Runs the analysis engine on a live Linux or Wine process, without a memory image.

Useful for checking a new .NET version quickly. usage: live.py <pid> [<pid> ...]
"""

import hashlib
import struct
import sys
from pathlib import Path

import volatility3.plugins

volatility3.plugins.__path__.append(str(Path(__file__).resolve().parent.parent / "plugins"))

from volatility3.framework import exceptions  # noqa: E402
from volatility3.plugins.dotnet.analysis import DotNetProcess, verdict  # noqa: E402
from volatility3.plugins.dotnet.process import ProcessMemory, Region  # noqa: E402

UNBACKED = ("/dev/zero", "/memfd:", "/SYSV")


class LiveLayer:
    """The few layer methods the engine uses, backed by /proc/<pid>/mem."""

    def __init__(self, pid, spans):
        self._memory = open(f"/proc/{pid}/mem", "rb", 0)
        self._spans = spans

    def _page(self, address, size):
        try:
            self._memory.seek(address)
            return self._memory.read(size)
        except (OSError, ValueError, OverflowError):
            return b""

    def read(self, address, size, pad=False):
        data = self._page(address, size)
        if len(data) == size:
            return data
        if not pad:
            raise exceptions.InvalidAddressException("live", address, "unreadable")
        result, cursor = b"", address
        while cursor < address + size:
            step = min(0x1000 - cursor % 0x1000, address + size - cursor)
            result += self._page(cursor, step).ljust(step, b"\0")
            cursor += step
        return result

    def mapping(self, address, size, ignore_errors=False):
        cursor = address
        while cursor < address + size:
            step = min(0x1000 - cursor % 0x1000, address + size - cursor)
            if len(self._page(cursor, 1)) == 1:
                yield cursor, step, cursor, step, "live"
            cursor += step

    def scan(self, _context, scanner, sections):
        for start, size in sections:
            yield from scanner(self._page(start, size), start)


def read_regions(pid):
    """Reads /proc/<pid>/maps. Wine maps only a DLL's headers from the file, so extend its path to the rest."""
    regions, image_path, image_end = [], None, 0
    for line in open(f"/proc/{pid}/maps"):
        span, protection, offset, _device, _inode, *name = line.split(None, 5)
        start, end = (int(part, 16) for part in span.split("-"))
        path = name[0].strip() if name else ""
        backed = path.startswith("/") and not path.startswith(UNBACKED) and "/tmpmap-" not in path
        path = path if backed else None
        if path and int(offset, 16) == 0 and path.lower().endswith((".dll", ".exe")):
            with open(path, "rb") as handle:
                header = handle.read(0x1000)
            image_path = path
            image_end = (
                start + struct.unpack_from("<I", header, struct.unpack_from("<I", header, 0x3C)[0] + 0x50)[0]
            )
        elif not path and start < image_end:
            path = image_path
        if protection.startswith("r") and "vvar" not in line:
            regions.append(Region(start, end, protection, path, "w" in protection))
    return regions


def main(pids):
    for pid in pids:
        regions = read_regions(pid)
        layer = LiveLayer(pid, regions)
        target = DotNetProcess.detect(ProcessMemory(None, layer, pid, "live", regions))
        assemblies = target.assemblies()
        print(f"\nPID {pid}  {target.runtime_path}  {target.version}  runtime list: {target.walkable}")
        for item in assemblies:
            image = target.image(item) if item.without_file else None
            name = (image.name if image else "") or item.path.replace("\\", "/").split("/")[-1]
            line = f"  {item.kind:12} {name:40} list={bool(item.runtime)!s:5} record={bool(item.record)!s:5}"
            print(line, verdict(item, image.damage if image else [], target.walkable))
            if image:
                print("    sha256", hashlib.sha256(image.data).hexdigest(), "missing", image.missing)


if __name__ == "__main__":
    main([int(pid) for pid in sys.argv[1:]])
