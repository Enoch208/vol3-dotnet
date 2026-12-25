"""Combines the runtime's list, the loader's records and the OS view into one answer per assembly."""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional

from volatility3.framework import exceptions
from volatility3.framework.layers import scanners

from volatility3.plugins.dotnet.contract import DataContract, find_contract
from volatility3.plugins.dotnet.image import ImageDetails, parse_headers, read_image
from volatility3.plugins.dotnet.loader import FLAG_MAPPED, LoaderRecord, find_records
from volatility3.plugins.dotnet.process import ProcessMemory, Region
from volatility3.plugins.dotnet.runtime import CONTRACTS, LAYOUTS, RuntimeAssembly, RuntimeWalker

RUNTIME_MODULE = re.compile(r"(^|[\\/])(libcoreclr\.so|coreclr\.dll|clr\.dll|mscorwks\.dll)$", re.IGNORECASE)
LINUX_VERSION = re.compile(rb"@\(#\)Version (\d+(?:\.\d+){2,3})")
WINDOWS_VERSION_MARKER = b"\xbd\x04\xef\xfe\x00\x00\x01\x00"  # VS_FIXEDFILEINFO signature and version
FOUR_GIB = 1 << 32

FILE, DELETED_FILE, MEMORY_ONLY, PRIVATE_COPY, DYNAMIC = (
    "File",
    "Deleted file",
    "Memory-only",
    "Private copy",
    "Dynamic",
)


@dataclass
class LoadedAssembly:
    base: int
    size: int
    flags: int
    region: Optional[Region]
    runtime: Optional[RuntimeAssembly]
    record: Optional[LoaderRecord]

    @property
    def path(self) -> str:
        if self.runtime and self.runtime.path:
            return self.runtime.path
        return (self.region.file_path or "") if self.region else ""

    @property
    def kind(self) -> str:
        if not self.base:
            return DYNAMIC
        if self.region and self.region.has_file:
            return DELETED_FILE if self.region.file_deleted else FILE
        return PRIVATE_COPY if self.path else MEMORY_ONLY

    @property
    def name_missing(self) -> bool:
        """True when a file accounts for the image but nothing in the capture names it."""
        return bool(not self.path and self.region and self.region.name_missing)

    @property
    def mapped(self) -> bool:
        return bool(self.flags & FLAG_MAPPED)

    @property
    def without_file(self) -> bool:
        """True when the image exists but no file on disk accounts for it."""
        return self.kind in (DELETED_FILE, MEMORY_ONLY, PRIVATE_COPY)


class DotNetProcess:
    """Everything the plugins need to know about one .NET process."""

    def __init__(self, process: ProcessMemory, runtime_path: str):
        self.process = process
        self.runtime_path = runtime_path
        self._runtime_regions = [region for region in process.regions if region.file_path == runtime_path]
        # A 64-bit process loads its runtime above 4 GiB, so the address tells us the pointer size.
        process.pointer_size = 4 if self._runtime_regions[0].start < FOUR_GIB else 8
        self.contract: Optional[DataContract] = find_contract(process, self._runtime_regions)
        self.walkable = bool(self.contract and self.contract.supports(LAYOUTS, CONTRACTS))
        self.unreadable = 0

    @classmethod
    def detect(cls, process: ProcessMemory) -> Optional["DotNetProcess"]:
        for region in process.regions:
            if region.file_path and RUNTIME_MODULE.search(region.file_path):
                return cls(process, region.file_path)
        return None

    @property
    def version(self) -> str:
        scanner = scanners.MultiStringScanner([b"@(#)Version ", WINDOWS_VERSION_MARKER])
        for address, marker in self.process.scan(scanner, self._runtime_regions):
            data = self.process.read_padded(address, 64)[0]
            if marker == WINDOWS_VERSION_MARKER:
                minor, major, revision, build = struct.unpack_from("<4H", data, 8)
                if major:  # .NET Framework also holds an empty record.
                    return f"{major}.{minor}.{build}.{revision}"
                continue
            match = LINUX_VERSION.match(data)
            if match:
                return match.group(1).decode()
        return ""

    def runtime_list(self) -> List[RuntimeAssembly]:
        if not self.walkable:
            return []
        walker = RuntimeWalker(self.process, self.contract)
        try:
            return walker.assemblies()
        except (exceptions.InvalidAddressException, ValueError):
            self.walkable = False
            return []
        finally:
            self.unreadable = walker.unreadable

    def assemblies(self) -> List[LoadedAssembly]:
        """Merges both sources, keyed by image base. Assemblies without an image are kept separately."""
        listed = self.runtime_list()
        merged: Dict[int, LoadedAssembly] = {}
        dynamic = [LoadedAssembly(0, 0, 0, None, item, None) for item in listed if not item.base]
        for item in listed:
            if item.base:
                region = self.process.region_at(item.base)
                merged[item.base] = LoadedAssembly(item.base, item.size, item.flags, region, item, None)
        known_paths = {item.path for item in listed if item.path}
        for record in find_records(self.process, self.runtime_path):
            if record.base in merged:
                merged[record.base].record = record
            else:
                region = self.process.region_at(record.base)
                if region and region.file_path:
                    if region.file_path in known_paths:
                        continue  # The runtime often keeps a second view of a file.
                    known_paths.add(region.file_path)
                merged[record.base] = LoadedAssembly(
                    record.base, record.size, record.flags, region, None, record
                )
        return [merged[base] for base in sorted(merged)] + dynamic

    def image(self, assembly: LoadedAssembly) -> ImageDetails:
        return read_image(self.process, assembly.base, assembly.size, assembly.mapped)

    def unreferenced_images(self, known: List[LoadedAssembly]) -> List[int]:
        """Valid .NET images in private memory that the loader has no record of."""
        bases = {assembly.base for assembly in known}
        private = [region for region in self.process.regions if not region.has_file]
        return [
            address
            for address in self.process.scan(scanners.BytesScanner(b"MZ"), private)
            if address not in bases and parse_headers(self.process.read_padded(address, 0x1000)[0])
        ]


def verdict(assembly: LoadedAssembly, damage: List[str], walkable: bool) -> str:
    """Explains what the combined views say. These are leads for an analyst, not a malware score."""
    notes = []
    if damage:
        notes.append(f"{'/'.join(damage)} wiped")
    if walkable and assembly.record and not assembly.runtime:
        notes.append("not in runtime list")
    if assembly.kind == DELETED_FILE:
        notes.append("file deleted from disk")
    elif assembly.kind == MEMORY_ONLY:
        notes.append("loaded from memory")
    elif assembly.kind == PRIVATE_COPY:
        notes.append("path given but not mapped from it")
    elif assembly.kind == DYNAMIC:
        notes.append("generated at run time")
    return ", ".join(notes) or "ok"
