"""The four plugins, written once. linux.dotnet and windows.dotnet supply only the process list."""

from __future__ import annotations

import hashlib
import re
from typing import Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from volatility3.plugins.dotnet.analysis import FILE, DotNetProcess, LoadedAssembly, verdict
from volatility3.plugins.dotnet.capabilities import summarise
from volatility3.plugins.dotnet.image import ImageDetails
from volatility3.plugins.dotnet.process import ProcessMemory


class DotNetView:
    """Shared behaviour. Subclasses define `columns` and `rows`."""

    _required_framework_version = (2, 13, 0)
    _version = (1, 0, 0)
    columns: List[Tuple[str, type]] = []

    @classmethod
    def options(cls) -> List[interfaces.configuration.RequirementInterface]:
        return []

    @classmethod
    def common_options(cls) -> List[interfaces.configuration.RequirementInterface]:
        pid = requirements.ListRequirement(
            name="pid", element_type=int, optional=True, description="Only analyse these process IDs"
        )
        return [pid, *cls.options()]

    def processes(self) -> Iterator[ProcessMemory]:
        raise NotImplementedError

    def rows(self, target: DotNetProcess) -> Iterator[tuple]:
        raise NotImplementedError

    def _generator(self):
        for process in self.processes():
            target = DotNetProcess.detect(process)
            if target:
                for row in self.rows(target):
                    yield 0, (process.pid, process.name, *row)

    def run(self):
        return renderers.TreeGrid([("PID", int), ("Process", str), *self.columns], self._generator())


def display_name(assembly: LoadedAssembly, image: ImageDetails = None) -> str:
    name = image.name if image else ""
    return name or re.split(r"[\\/]", assembly.path)[-1] or "-"


class InfoView(DotNetView):
    """Lists processes that run .NET and how each one can be analysed."""

    columns = [("Runtime", str), ("Version", str), ("Method", str), ("Assemblies", int), ("No file", int)]

    def rows(self, target):
        assemblies = target.assemblies()
        method = "runtime list + loader records" if target.walkable else "loader records"
        without_file = sum(item.without_file for item in assemblies)
        yield target.runtime_path, target.version or "-", method, len(assemblies), without_file


class AssembliesView(DotNetView):
    """Lists loaded .NET assemblies and recovers the ones that have no file on disk."""

    columns = [
        ("Base", format_hints.Hex), ("Size", int), ("Kind", str), ("Name", str), ("Version", str),
        ("MVID", str), ("Path", str), ("Missing", int), ("SHA256", str), ("File output", str),
    ]  # fmt: skip

    @classmethod
    def options(cls):
        return [
            requirements.BooleanRequirement(
                name="no-file",
                default=False,
                optional=True,
                description="Only show assemblies without a file",
            ),
            requirements.BooleanRequirement(
                name="dump", default=False, optional=True, description="Save assemblies without a file"
            ),
        ]

    def rows(self, target):
        for assembly in target.assemblies():
            if not assembly.without_file:
                if not self.config["no-file"]:
                    image = target.image(assembly) if assembly.name_missing else None
                    path = "(name not in memory)" if assembly.name_missing else assembly.path or "-"
                    yield format_hints.Hex(assembly.base), assembly.size, assembly.kind, display_name(
                        assembly, image
                    ), "-", "-", path, 0, "-", "-"
                continue
            image = target.image(assembly)
            metadata = image.metadata
            yield (
                format_hints.Hex(assembly.base), assembly.size, assembly.kind, display_name(assembly, image),
                (metadata.assembly_version if metadata else "") or "-",
                (metadata.mvid if metadata else None) or "-",
                assembly.path or "-", image.missing, hashlib.sha256(image.data).hexdigest(),
                self._save(target.process.pid, assembly, image) if self.config["dump"] else "Disabled",
            )  # fmt: skip

    def _save(self, pid: int, assembly: LoadedAssembly, image: ImageDetails) -> str:
        with self.open(f"dotnet.{pid}.{assembly.base:#x}.dll") as handle:
            handle.write(image.data)
            return handle.preferred_filename


class XviewView(DotNetView):
    """Compares what the runtime, the loader, the image headers and the OS each say is loaded."""

    columns = [
        ("Base", format_hints.Hex), ("Name", str), ("Runtime list", str), ("Loader record", str),
        ("Headers", str), ("Mapped file", str), ("Finding", str),
    ]  # fmt: skip

    @classmethod
    def options(cls):
        return [
            requirements.BooleanRequirement(
                name="all", default=False, optional=True, description="Also show assemblies with no finding"
            ),
            requirements.BooleanRequirement(
                name="unreferenced", default=False, optional=True,
                description="Also list .NET images in private memory that were never loaded",
            ),
        ]  # fmt: skip

    def rows(self, target):
        assemblies = target.assemblies()
        for assembly in assemblies:
            image = target.image(assembly) if assembly.without_file else None
            damage = image.damage if image else []
            finding = verdict(assembly, damage, target.walkable)
            if finding == "ok" and not self.config["all"]:
                continue
            in_list = str(bool(assembly.runtime)) if target.walkable else "n/a"
            headers = "-" if not image else "wiped" if damage else "partial" if image.missing else "ok"
            mapped = str(assembly.kind == FILE)
            named = target.image(assembly) if assembly.name_missing else image
            yield (
                format_hints.Hex(assembly.base), display_name(assembly, named), in_list,
                str(bool(assembly.record)), headers, mapped, finding,
            )  # fmt: skip
        if self.config["unreferenced"]:
            for base in target.unreferenced_images(assemblies):
                in_list = "False" if target.walkable else "n/a"
                yield format_hints.Hex(
                    base
                ), "-", in_list, "False", "ok", "False", "copy in memory, never loaded"


class InspectView(DotNetView):
    """Shows what assemblies without a file can do: indicators, native imports, notable APIs, strings."""

    columns = [("Base", format_hints.Hex), ("Assembly", str), ("Category", str), ("Value", str)]

    def rows(self, target):
        for assembly in target.assemblies():
            if not assembly.without_file:
                continue
            image = target.image(assembly)
            name = display_name(assembly, image)
            if image.metadata:
                for category, value in summarise(image.metadata):
                    yield format_hints.Hex(assembly.base), name, category, value
            else:
                yield format_hints.Hex(assembly.base), name, "Error", "metadata could not be read"
