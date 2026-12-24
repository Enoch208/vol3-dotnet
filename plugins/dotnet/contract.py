"""Reads the data contract descriptor that .NET 10 embeds in its own runtime.

The descriptor tells Microsoft's debuggers where every runtime field lives. Reading it from the
memory image means no offset in this project is hard-coded or guessed.
Format: dotnet/runtime, docs/design/datacontracts/contract-descriptor.md
"""

from __future__ import annotations

import json
import struct
from typing import Dict, Optional, Sequence

from volatility3.framework import exceptions
from volatility3.framework.layers import scanners

from volatility3.plugins.dotnet.process import ProcessMemory, Region

MAGIC = b"DNCCDAC\0"
HEADERS = {8: struct.Struct("<8sIIQIIQ"), 4: struct.Struct("<8sIIIIII")}
MAX_JSON_SIZE = 1 << 20
MAX_POINTERS = 4096


class DataContract:
    def __init__(self, process: ProcessMemory, address: int):
        header = HEADERS[process.pointer_size]
        magic, _flags, json_size, json_address, count, _pad, table = header.unpack(
            process.read(address, header.size)
        )
        if magic != MAGIC or not 0 < json_size <= MAX_JSON_SIZE or not 0 < count <= MAX_POINTERS:
            raise ValueError("not a data contract descriptor")
        document = json.loads(process.read(json_address, json_size).rstrip(b"\0"))
        self.address = address
        self.types: Dict[str, dict] = document["types"]
        self.contracts: Dict[str, int] = document["contracts"]
        self._globals: Dict[str, list] = document["globals"]
        code = "Q" if process.pointer_size == 8 else "I"
        self._pointers = struct.unpack(f"<{count}{code}", process.read(table, process.pointer_size * count))

    def supports(self, layouts: Dict[str, Sequence[str]], contracts: Dict[str, int]) -> bool:
        """True when the runtime publishes every field we need, at contract versions we understand."""
        fields_present = all(
            field in self.types.get(name, {}) for name, fields in layouts.items() for field in fields
        )
        return fields_present and all(
            self.contracts.get(name) == version for name, version in contracts.items()
        )

    def field(self, base: int, type_name: str, field: str) -> int:
        offset = self.types[type_name][field]
        return base + (offset[0] if isinstance(offset, list) else offset)

    def global_address(self, name: str) -> int:
        """Resolves a global that is stored indirectly, as an index into the pointer table."""
        value = self._globals[name][0]
        if not isinstance(value, list):
            raise ValueError(f"global {name} is not a pointer-table entry")
        return self._pointers[value[0]]


def find_contract(process: ProcessMemory, regions: Sequence[Region]) -> Optional[DataContract]:
    for address in process.scan(scanners.BytesScanner(MAGIC), regions):
        try:
            return DataContract(process, address)
        except (exceptions.InvalidAddressException, ValueError, KeyError):
            continue
    return None
