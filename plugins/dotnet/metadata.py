"""A tolerant reader for .NET metadata (ECMA-335, partition II), limited to what triage needs."""

from __future__ import annotations

import struct
import uuid
from typing import Dict, Iterator, List, NamedTuple, Optional, Tuple

SIGNATURE = b"BSJB"
WIPED_SIGNATURE = b"\0\0\0\0"
MAX_ROWS = 1 << 22

# Column codes: 2/4 = fixed size, S/G/B = string/guid/blob heap, Txx = table index, others = coded index.
SCHEMA: Dict[int, str] = {
    0x00: "2 S G G G", 0x01: "RS S S", 0x02: "4 S S TR T04 T06", 0x03: "T04", 0x04: "2 S B",
    0x05: "T06", 0x06: "4 2 2 S B T08", 0x07: "T08", 0x08: "2 2 S", 0x09: "T02 TR",
    0x0A: "MP S B", 0x0B: "2 HC B", 0x0C: "HA CT B", 0x0D: "HM B", 0x0E: "2 HD B",
    0x0F: "2 4 T02", 0x10: "4 T04", 0x11: "B", 0x12: "T02 T14", 0x13: "T14", 0x14: "2 S TR",
    0x15: "T02 T17", 0x16: "T17", 0x17: "2 S B", 0x18: "2 T06 HS", 0x19: "T02 MD MD",
    0x1A: "S", 0x1B: "B", 0x1C: "2 MF S T1A", 0x1D: "4 T04", 0x1E: "4 4", 0x1F: "4",
    0x20: "4 2 2 2 2 4 B S S", 0x21: "4", 0x22: "4 4 4", 0x23: "2 2 2 2 4 B S S B",
}  # fmt: skip
CODED: Dict[str, Tuple[int, Tuple[int, ...]]] = {
    "TR": (2, (0x02, 0x01, 0x1B)), "HC": (2, (0x04, 0x08, 0x17)), "HM": (1, (0x04, 0x08)),
    "HA": (5, (0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B,
               0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B)),
    "HD": (2, (0x02, 0x06, 0x20)), "MP": (3, (0x02, 0x01, 0x1A, 0x06, 0x1B)),
    "HS": (1, (0x14, 0x17)), "MD": (1, (0x06, 0x0A)), "MF": (1, (0x04, 0x06)),
    "CT": (3, (0x06, 0x0A)), "RS": (2, (0x00, 0x1A, 0x23, 0x01)),
}  # fmt: skip
MODULE, TYPE_REF, TYPE_DEF, METHOD_DEF = 0x00, 0x01, 0x02, 0x06
MEMBER_REF, MODULE_REF, IMPL_MAP, ASSEMBLY = 0x0A, 0x1A, 0x1C, 0x20


class MetadataError(ValueError):
    pass


class NativeImport(NamedTuple):
    library: str
    function: str


class Metadata:
    """Parses a metadata root. `data` starts at the BSJB signature."""

    def __init__(self, data: bytes):
        self._data = data
        self._streams = self._read_streams()
        self._strings = self._streams.get("#Strings", b"")
        self._rows: Dict[int, int] = {}
        self._offsets: Dict[int, int] = {}
        self._widths: Dict[int, List[int]] = {}
        self._tables = self._streams.get("#~", self._streams.get("#-", b""))
        try:
            self._read_table_layout()
        except struct.error as error:
            raise MetadataError("truncated table stream") from error

    def _read_streams(self) -> Dict[str, bytes]:
        try:
            if self._data[:4] not in (SIGNATURE, WIPED_SIGNATURE):
                raise MetadataError("missing BSJB signature")
            self.signed = self._data[:4] == SIGNATURE
            length = struct.unpack_from("<I", self._data, 12)[0]
            if length > 255:
                raise MetadataError("implausible version string")
            self.runtime_version = self._data[16 : 16 + length].split(b"\0")[0].decode("ascii", "replace")
            count = struct.unpack_from("<H", self._data, 18 + length)[0]
            cursor, streams = 20 + length, {}
            if not 0 < count <= 16:
                raise MetadataError("implausible stream count")
            for _ in range(count):
                offset, size = struct.unpack_from("<II", self._data, cursor)
                end = self._data.index(b"\0", cursor + 8)
                name = self._data[cursor + 8 : end].decode("ascii", "replace")
                cursor = end + 4 - (end - cursor - 8) % 4
                streams.setdefault(name, self._data[offset : offset + size])
        except (struct.error, ValueError) as error:
            raise MetadataError(str(error)) from error
        return streams

    def _read_table_layout(self) -> None:
        heap_flags = self._tables[6] if len(self._tables) > 24 else 0
        self._heap_widths = {
            "S": 2 + 2 * (heap_flags & 1),
            "G": 2 + (heap_flags & 2),
            "B": 2 + (heap_flags & 4) // 2,
        }
        valid = struct.unpack_from("<Q", self._tables, 8)[0]
        cursor = 24
        for table in range(64):
            if valid >> table & 1:
                self._rows[table] = struct.unpack_from("<I", self._tables, cursor)[0]
                cursor += 4
                if self._rows[table] > MAX_ROWS:
                    raise MetadataError("implausible row count")
        if heap_flags & 0x40:
            cursor += 4
        for table in sorted(self._rows):
            if table not in SCHEMA:
                break
            self._widths[table] = [self._column_width(code) for code in SCHEMA[table].split()]
            self._offsets[table] = cursor
            cursor += sum(self._widths[table]) * self._rows[table]

    def _column_width(self, code: str) -> int:
        if code.isdigit():
            return int(code)
        if code in self._heap_widths:
            return self._heap_widths[code]
        if code in CODED:
            bits, tables = CODED[code]
            return 2 if max(self._rows.get(table, 0) for table in tables) < 1 << (16 - bits) else 4
        return 2 if self._rows.get(int(code[1:], 16), 0) < 1 << 16 else 4

    def _table(self, table: int) -> Iterator[Tuple[int, ...]]:
        if table not in self._offsets:
            return
        widths = self._widths[table]
        row_format = struct.Struct("<" + "".join("H" if width == 2 else "I" for width in widths))
        for index in range(self._rows[table]):
            start = self._offsets[table] + index * row_format.size
            if start + row_format.size > len(self._tables):
                return
            yield row_format.unpack_from(self._tables, start)

    def _string(self, offset: int) -> str:
        end = self._strings.find(b"\0", offset)
        return self._strings[offset : end if end >= 0 else None].decode("utf-8", "replace")

    @property
    def assembly_name(self) -> str:
        return next((self._string(row[7]) for row in self._table(ASSEMBLY)), "")

    @property
    def assembly_version(self) -> str:
        return next((".".join(map(str, row[1:5])) for row in self._table(ASSEMBLY)), "")

    @property
    def mvid(self) -> Optional[str]:
        """The module version ID: unique per compilation, so it identifies copies of one build."""
        guids = self._streams.get("#GUID", b"")
        for row in self._table(MODULE):
            raw = guids[(row[2] - 1) * 16 : row[2] * 16] if row[2] else b""
            return str(uuid.UUID(bytes_le=raw)) if len(raw) == 16 else None
        return None

    def methods(self) -> Iterator[Tuple[str, str]]:
        """Yields (type, method) for everything the assembly defines."""
        types, names = list(self._table(TYPE_DEF)), [self._string(row[3]) for row in self._table(METHOD_DEF)]
        for index, row in enumerate(types):
            last = types[index + 1][5] if index + 1 < len(types) else len(names) + 1
            type_name = ".".join(filter(None, (self._string(row[2]), self._string(row[1]))))
            for method in names[max(row[5], 1) - 1 : last - 1]:
                yield type_name, method

    def native_imports(self) -> Iterator[NativeImport]:
        libraries = [self._string(row[0]) for row in self._table(MODULE_REF)]
        for _flags, _member, name, scope in self._table(IMPL_MAP):
            library = libraries[scope - 1] if 0 < scope <= len(libraries) else "?"
            yield NativeImport(library, self._string(name))

    def referenced_members(self) -> Iterator[str]:
        """Yields Namespace.Type.Member for the framework members this assembly refers to."""
        types = [
            ".".join(filter(None, (self._string(row[2]), self._string(row[1]))))
            for row in self._table(TYPE_REF)
        ]
        for parent, name, _signature in self._table(MEMBER_REF):
            index = parent >> 3
            if parent & 7 == 1 and 0 < index <= len(types):
                yield f"{types[index - 1]}.{self._string(name)}"

    def user_strings(self) -> Iterator[str]:
        """Yields string literals from the #US heap."""
        heap, cursor = self._streams.get("#US", b""), 1
        while cursor < len(heap):
            first = heap[cursor]
            if first & 0x80 == 0:
                size, cursor = first, cursor + 1
            elif first & 0xC0 == 0x80 and cursor + 1 < len(heap):
                size, cursor = (first & 0x3F) << 8 | heap[cursor + 1], cursor + 2
            elif first & 0xE0 == 0xC0 and cursor + 3 < len(heap):
                size = (first & 0x1F) << 24 | int.from_bytes(heap[cursor + 1 : cursor + 4], "big")
                cursor += 4
            else:
                return
            if size > 1:
                yield heap[cursor : cursor + size - 1].decode("utf-16-le", "replace")
            cursor += size
