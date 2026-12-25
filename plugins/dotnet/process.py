"""A small view of one process: its memory regions and typed reads."""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass
from typing import Iterator, List, Optional, Sequence, Tuple

PAGE_SIZE = 0x1000


@dataclass(frozen=True)
class Region:
    start: int
    end: int
    protection: str
    file_path: Optional[str] = None
    writable: bool = False
    file_deleted: bool = False
    name_missing: bool = False  # The OS maps a file here, but the capture does not hold its name.

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def has_file(self) -> bool:
        return bool(self.file_path) or self.name_missing


class ProcessMemory:
    """Wraps a Volatility process layer together with the regions the OS knows about."""

    def __init__(self, context, layer, pid: int, name: str, regions: Sequence[Region]):
        self._context = context
        self._layer = layer
        self.pid = pid
        self.name = name
        self.pointer_size = 8
        self.regions: List[Region] = sorted(regions, key=lambda region: region.start)
        self._starts = [region.start for region in self.regions]

    def region_at(self, address: int) -> Optional[Region]:
        index = bisect.bisect_right(self._starts, address) - 1
        if index >= 0 and address < self.regions[index].end:
            return self.regions[index]
        return None

    def read(self, address: int, size: int) -> bytes:
        return self._layer.read(address, size)

    def read_padded(self, address: int, size: int) -> Tuple[bytes, int]:
        """Reads memory, zero-filling absent pages. Returns the data and the number of missing bytes."""
        present = sum(length for _, length, _, _, _ in self._layer.mapping(address, size, ignore_errors=True))
        return self._layer.read(address, size, pad=True), max(0, size - present)

    def u32(self, address: int) -> int:
        return struct.unpack("<I", self.read(address, 4))[0]

    def pointer(self, address: int) -> int:
        return int.from_bytes(self.read(address, self.pointer_size), "little")

    def utf16(self, address: int, max_chars: int = 1024) -> str:
        """Reads a NUL-terminated UTF-16 string, a page at a time so a missing tail is not fatal."""
        if not address:
            return ""
        data = b""
        while len(data) < max_chars * 2:
            step = min(PAGE_SIZE - (address + len(data)) % PAGE_SIZE, max_chars * 2 - len(data))
            data += self.read(address + len(data), step)
            for index in range(0, len(data) - 1, 2):
                if data[index : index + 2] == b"\0\0":
                    return data[:index].decode("utf-16-le", errors="replace")
        return data.decode("utf-16-le", errors="replace")

    def scan(self, scanner, regions: Sequence[Region]) -> Iterator:
        sections = [(region.start, region.size) for region in regions]
        if sections:
            yield from self._layer.scan(self._context, scanner, sections=sections)
