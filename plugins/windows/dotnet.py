"""Windows front end for .NET memory forensics."""

import contextlib
import re
from typing import Dict, Iterator

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements

from volatility3.plugins.dotnet import views
from volatility3.plugins.dotnet.process import ProcessMemory, Region
from volatility3.plugins.windows import pslist, vadinfo


class WindowsProcesses:
    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Windows kernel", architectures=["Intel64"]
            ),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.VersionRequirement(name="vadinfo", component=vadinfo.VadInfo, version=(2, 0, 0)),
            *cls.common_options(),
        ]

    def processes(self) -> Iterator[ProcessMemory]:
        kernel = self.context.modules[self.config["kernel"]]
        protections = vadinfo.VadInfo.protect_values(
            self.context, kernel.layer_name, kernel.symbol_table_name
        )
        for process in pslist.PsList.list_processes(
            context=self.context,
            kernel_module_name=self.config["kernel"],
            filter_func=pslist.PsList.create_pid_filter(self.config.get("pid")),
        ):
            try:
                layer_name = process.add_process_layer()
                modules = self._module_paths(process)
                regions = [
                    self._region(vad, protections, modules) for vad in vadinfo.VadInfo.list_vads(process)
                ]
            except exceptions.InvalidAddressException:
                continue
            name = process.ImageFileName.cast(
                "string", max_length=process.ImageFileName.vol.count, errors="replace"
            )
            layer = self.context.layers[layer_name]
            yield ProcessMemory(self.context, layer, int(process.UniqueProcessId), str(name), regions)

    @staticmethod
    def _module_paths(process) -> Dict[int, str]:
        """Paths from the process's own module list, keyed by base address."""
        paths = {}
        with contextlib.suppress(exceptions.InvalidAddressException):
            for module in process.load_order_modules():
                with contextlib.suppress(exceptions.InvalidAddressException):
                    paths[int(module.DllBase)] = module.FullDllName.get_string()
        return paths

    @staticmethod
    def _maps_file(vad) -> bool:
        """Asks the kernel whether a file is mapped. This works even when the file's name is paged out."""
        with contextlib.suppress(exceptions.InvalidAddressException):
            if vad.has_member("Subsection"):
                return bool(int(vad.Subsection.ControlArea.FilePointer.Object) & ~0xF)
        return False

    @classmethod
    def _region(cls, vad, protections, modules: Dict[int, str]) -> Region:
        protection = vad.get_protection(protections, vadinfo.winnt_protections)
        path = vad.get_file_name()
        path = str(path) if isinstance(path, str) and path else None
        start = int(vad.get_start())
        maps_file = bool(path) or cls._maps_file(vad)
        if maps_file and not path and start in modules:
            # The process could forge its module list, so it only names files the kernel vouches for.
            path = re.sub(r"^[A-Za-z]:", "", modules[start]) or None
        return Region(
            start=start,
            end=start + int(vad.get_size()),
            protection=protection,
            file_path=path,
            writable="WRITE" in protection,
            name_missing=maps_file and not path,
        )


class Info(WindowsProcesses, views.InfoView, interfaces.plugins.PluginInterface):
    __doc__ = views.InfoView.__doc__


class Assemblies(WindowsProcesses, views.AssembliesView, interfaces.plugins.PluginInterface):
    __doc__ = views.AssembliesView.__doc__


class Xview(WindowsProcesses, views.XviewView, interfaces.plugins.PluginInterface):
    __doc__ = views.XviewView.__doc__


class Inspect(WindowsProcesses, views.InspectView, interfaces.plugins.PluginInterface):
    __doc__ = views.InspectView.__doc__
