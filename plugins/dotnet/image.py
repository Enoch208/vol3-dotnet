"""Interprets one .NET image in memory, including images whose headers were wiped."""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from itertools import islice
from typing import List, NamedTuple, Optional

from volatility3.plugins.dotnet.metadata import SIGNATURE, Metadata, MetadataError
from volatility3.plugins.dotnet.process import ProcessMemory

CLI_DIRECTORY = 14
MAX_IMAGE_SIZE = 1 << 30
PE32_PLUS = 0x20B
VERSION_STRING = re.compile(rb"v[1-4]\.\d\.\d{4,5}\0")


class Section(NamedTuple):
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_address: int


@dataclass
class Headers:
    nt_offset: int
    sections: List[Section]
    cli_rva: int
    headers_size: int

    def to_offset(self, rva: int, mapped: bool) -> Optional[int]:
        if mapped:
            return rva
        for section in self.sections:
            if (
                section.virtual_address
                <= rva
                < section.virtual_address + max(section.virtual_size, section.raw_size)
            ):
                return rva - section.virtual_address + section.raw_address
        return None


def parse_headers(data: bytes) -> Optional[Headers]:
    """Returns the PE headers when `data` starts with a valid .NET image, otherwise None."""
    try:
        if data[:2] != b"MZ":
            return None
        nt_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if not 0x40 <= nt_offset < 0x1000 or data[nt_offset : nt_offset + 4] != b"PE\0\0":
            return None
        section_count, optional_size = struct.unpack_from("<H12xH", data, nt_offset + 6)
        optional = nt_offset + 24
        magic = struct.unpack_from("<H", data, optional)[0]
        headers_size = struct.unpack_from("<I", data, optional + 60)[0]
        directories = optional + (112 if magic == PE32_PLUS else 96)
        cli_rva = struct.unpack_from("<I", data, directories + 8 * CLI_DIRECTORY)[0]
        if not cli_rva or not 0 < section_count <= 96:
            return None
        sections = [
            Section(*struct.unpack_from("<IIII", data, optional + optional_size + 40 * index + 8))
            for index in range(section_count)
        ]
    except struct.error:
        return None
    return Headers(nt_offset, sections, cli_rva, headers_size)


@dataclass
class ImageDetails:
    data: bytes
    missing: int
    headers: Optional[Headers]
    metadata: Optional[Metadata]
    damage: List[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.metadata.assembly_name if self.metadata else ""


def read_image(process: ProcessMemory, base: int, size: int, mapped: bool) -> ImageDetails:
    """Reads an image and returns the original file layout wherever that can be rebuilt."""
    size = min(size, MAX_IMAGE_SIZE)
    region = process.region_at(base)
    first, _ = process.read_padded(base, min(0x1000, region.size if region else 0x1000))
    headers = parse_headers(first)
    if mapped and headers:
        data, missing = _unmap(process, base, size, headers)
        mapped = False
    else:
        data, missing = process.read_padded(base, size)
    metadata = _find_metadata(data, headers, mapped)
    damage = []
    if not missing:
        if data[:2] != b"MZ":
            damage.append("MZ")
        if headers is None:
            damage.append("PE")
        if metadata is None or not metadata.signed:
            damage.append("metadata")
    return ImageDetails(data, missing, headers, metadata, damage)


def _unmap(process: ProcessMemory, base: int, size: int, headers: Headers):
    data, missing = bytearray(size), 0
    parts = [Section(headers.headers_size, 0, headers.headers_size, 0)] + headers.sections
    for section in parts:
        length = min(section.raw_size, max(section.virtual_size, 1), max(size - section.raw_address, 0))
        if length:
            chunk, absent = process.read_padded(base + section.virtual_address, length)
            data[section.raw_address : section.raw_address + length] = chunk
            missing += absent
    return bytes(data), missing


def _find_metadata(data: bytes, headers: Optional[Headers], mapped: bool) -> Optional[Metadata]:
    candidates = []
    if headers:
        cli = headers.to_offset(headers.cli_rva, mapped)
        if cli is not None and cli + 16 <= len(data):
            root = headers.to_offset(struct.unpack_from("<I", data, cli + 8)[0], mapped)
            if root is not None:
                candidates.append(root)
    # Without usable headers, look for the metadata itself: its signature, or the version string that
    # follows 16 bytes later if the signature was wiped too.
    candidates += [match.start() for match in islice(re.finditer(SIGNATURE, data), 8)]
    candidates += [match.start() - 16 for match in islice(VERSION_STRING.finditer(data, 16), 8)]
    for offset in candidates:
        try:
            return Metadata(data[offset:])
        except MetadataError:
            continue
    return None
