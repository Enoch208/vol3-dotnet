"""Lists the assemblies the .NET 10 runtime says it has loaded."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterator, List

from volatility3.framework import exceptions

from volatility3.plugins.dotnet.contract import DataContract
from volatility3.plugins.dotnet.process import ProcessMemory

MAX_ASSEMBLIES = 1 << 16
LAYOUTS = {
    "AppDomain": ("DomainAssemblyList",),
    "ArrayListBase": ("Count", "FirstBlock"),
    "ArrayListBlock": ("Next", "Size", "ArrayStart"),
    "Assembly": ("Module", "IsCollectible"),
    "Module": ("PEAssembly", "Path"),
    "PEAssembly": ("PEImage",),
    "PEImage": ("LoadedImageLayout",),
    "PEImageLayout": ("Base", "Size", "Flags"),
}
CONTRACTS = {"Loader": 1}


@dataclass(frozen=True)
class RuntimeAssembly:
    address: int
    path: str
    base: int
    size: int
    flags: int
    collectible: bool


class RuntimeWalker:
    def __init__(self, process: ProcessMemory, contract: DataContract):
        self._process = process
        self._contract = contract
        self.unreadable = 0

    def assemblies(self) -> List[RuntimeAssembly]:
        result = []
        for address in self._assembly_pointers():
            try:
                result.append(self._read_assembly(address))
            except exceptions.InvalidAddressException:
                self.unreadable += 1
        return result

    def _assembly_pointers(self) -> Iterator[int]:
        process, contract = self._process, self._contract
        domain = process.pointer(contract.global_address("AppDomain"))
        array = contract.field(domain, "AppDomain", "DomainAssemblyList")
        remaining = process.u32(contract.field(array, "ArrayListBase", "Count"))
        block = contract.field(array, "ArrayListBase", "FirstBlock")
        visited = set()
        if remaining > MAX_ASSEMBLIES:
            return
        while block and remaining and block not in visited:
            visited.add(block)
            capacity = process.u32(contract.field(block, "ArrayListBlock", "Size"))
            entries = contract.field(block, "ArrayListBlock", "ArrayStart")
            for index in range(min(capacity, remaining)):
                try:
                    # Each entry is a DomainAssembly, whose first field points to the Assembly.
                    domain_assembly = process.pointer(entries + process.pointer_size * index)
                    if domain_assembly:
                        yield process.pointer(domain_assembly)
                except exceptions.InvalidAddressException:
                    self.unreadable += 1
            remaining -= min(capacity, remaining)
            block = process.pointer(contract.field(block, "ArrayListBlock", "Next"))

    def _read_assembly(self, address: int) -> RuntimeAssembly:
        process, contract = self._process, self._contract

        def follow(base: int, type_name: str, field: str) -> int:
            return process.pointer(contract.field(base, type_name, field)) if base else 0

        module = follow(address, "Assembly", "Module")
        image = follow(follow(module, "Module", "PEAssembly"), "PEAssembly", "PEImage")
        layout = follow(image, "PEImage", "LoadedImageLayout")
        return RuntimeAssembly(
            address=address,
            path=process.utf16(follow(module, "Module", "Path")),
            base=follow(layout, "PEImageLayout", "Base"),
            size=process.u32(contract.field(layout, "PEImageLayout", "Size")) if layout else 0,
            flags=process.u32(contract.field(layout, "PEImageLayout", "Flags")) if layout else 0,
            collectible=process.read(contract.field(address, "Assembly", "IsCollectible"), 1) != b"\0",
        )
