"""Finds the records the .NET loader keeps for every image it opens.

CoreCLR describes each image with a PEDecoder object that starts:

    vtable*  base*  size (4)  flags (4)  NT headers*  CLI header*        * = pointer-sized

The record validates itself: the vtable lies inside the runtime module, both header pointers lie
inside the image that `base` names, and `size` fits the memory mapped there. No symbols or
version-specific offsets are needed, and it does not matter whether the image headers are still
intact. The layout is unchanged from .NET Core 1.0 to .NET 10.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional

from volatility3.framework import exceptions
from volatility3.framework.layers import scanners

from volatility3.plugins.dotnet.process import ProcessMemory

RECORDS = {8: struct.Struct("<QIIQQ"), 4: struct.Struct("<IIIII")}
FLAG_MAPPED = 0x1
FLAG_CONTENTS = 0x2
MAX_FLAGS = 0x1000
MIN_IMAGE_SIZE = 0x200
MAX_IMAGE_SIZE = 1 << 30
MIN_NT_OFFSET = 0x40
MAX_NT_OFFSET = 0x1000

# A page-aligned base, a size, small flags, a pointer into the same page as the base, a second pointer.
_PAGE = rb"[\x00\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0\xb0\xc0\xd0\xe0\xf0]"
_SIZE_AND_FLAGS = rb".{3}[\x00-\x3f]" rb".[\x00-\x0f]\x00\x00"
PATTERNS = {
    8: rb"\x00" + _PAGE + rb"(?!\x00{4})(.{3}[\x00-\x7f])\x00\x00" + _SIZE_AND_FLAGS
    + rb"..\1\x00\x00" rb".{5}[\x00-\x7f]\x00\x00",
    4: rb"\x00" + _PAGE + rb"(?!\x00\x00)(..)" + _SIZE_AND_FLAGS + rb"..\1" rb".{4}",
}  # fmt: skip


@dataclass(frozen=True)
class LoaderRecord:
    address: int
    base: int
    size: int
    flags: int
    nt_headers: int
    cli_header: int

    @property
    def mapped(self) -> bool:
        """True when sections sit at their virtual addresses, False for a raw copy of the file."""
        return bool(self.flags & FLAG_MAPPED)


def parse_record(data: bytes, address: int, pointer_size: int = 8) -> Optional[LoaderRecord]:
    record = LoaderRecord(address, *RECORDS[pointer_size].unpack(data))
    plausible = (
        MIN_IMAGE_SIZE <= record.size <= MAX_IMAGE_SIZE
        and record.flags < MAX_FLAGS
        and record.flags & FLAG_CONTENTS
        and MIN_NT_OFFSET <= record.nt_headers - record.base < MAX_NT_OFFSET
        and record.nt_headers < record.cli_header < record.base + MAX_IMAGE_SIZE
    )
    return record if plausible else None


def _fits_memory(process: ProcessMemory, record: LoaderRecord) -> bool:
    """A raw image is contiguous, so its last byte must be mapped. A mapped one may have gaps."""
    last = record.cli_header if record.mapped else record.base + record.size - 1
    return bool(process.region_at(record.base) and process.region_at(last))


def find_records(process: ProcessMemory, runtime_path: str) -> List[LoaderRecord]:
    """Returns one record per image base, in address order."""
    heaps = [region for region in process.regions if region.writable and not region.file_path]
    width = process.pointer_size
    found: Dict[int, LoaderRecord] = {}
    for address in process.scan(scanners.RegExScanner(PATTERNS[width], re.DOTALL), heaps):
        if address % width:
            continue
        try:
            record = parse_record(process.read(address, RECORDS[width].size), address, width)
            owner = process.region_at(process.pointer(address - width)) if record else None
        except exceptions.InvalidAddressException:
            continue
        if owner and owner.file_path == runtime_path and _fits_memory(process, record):
            found.setdefault(record.base, record)
    return [found[base] for base in sorted(found)]
