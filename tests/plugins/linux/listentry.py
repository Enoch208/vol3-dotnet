"""Test helper: finds the runtime-list entry that points to an assembly, so tests can unlink it."""

from volatility3.framework import interfaces
from volatility3.framework.renderers import format_hints
from volatility3.plugins.dotnet import views
from volatility3.plugins.linux.dotnet import LinuxProcesses


class ListEntry(LinuxProcesses, views.DotNetView, interfaces.plugins.PluginInterface):
    columns = [("Entry", format_hints.Hex), ("Assembly", format_hints.Hex)]

    def rows(self, target):
        process, contract = target.process, target.contract
        wanted = {item.runtime.address for item in target.assemblies() if item.without_file and item.runtime}
        domain = process.pointer(contract.global_address("AppDomain"))
        array = contract.field(domain, "AppDomain", "DomainAssemblyList")
        block = contract.field(array, "ArrayListBase", "FirstBlock")
        while block:
            for index in range(process.u32(contract.field(block, "ArrayListBlock", "Size"))):
                entry = contract.field(block, "ArrayListBlock", "ArrayStart") + 8 * index
                pointer = process.pointer(entry)
                if pointer and process.pointer(pointer) in wanted:
                    yield format_hints.Hex(entry), format_hints.Hex(process.pointer(pointer))
            block = process.pointer(contract.field(block, "ArrayListBlock", "Next"))
