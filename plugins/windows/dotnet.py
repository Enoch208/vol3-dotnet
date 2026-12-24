"""Windows front end for .NET memory forensics."""

from typing import Iterator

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
                regions = [self._region(vad, protections) for vad in vadinfo.VadInfo.list_vads(process)]
            except exceptions.InvalidAddressException:
                continue
            name = process.ImageFileName.cast(
                "string", max_length=process.ImageFileName.vol.count, errors="replace"
            )
            layer = self.context.layers[layer_name]
            yield ProcessMemory(self.context, layer, int(process.UniqueProcessId), str(name), regions)

    @staticmethod
    def _region(vad, protections) -> Region:
        protection = vad.get_protection(protections, vadinfo.winnt_protections)
        path = vad.get_file_name()
        start = int(vad.get_start())
        return Region(
            start=start,
            end=start + int(vad.get_size()),
            protection=protection,
            file_path=str(path) if isinstance(path, str) and path else None,
            writable="WRITE" in protection,
        )


class Info(WindowsProcesses, views.InfoView, interfaces.plugins.PluginInterface):
    __doc__ = views.InfoView.__doc__


class Assemblies(WindowsProcesses, views.AssembliesView, interfaces.plugins.PluginInterface):
    __doc__ = views.AssembliesView.__doc__


class Xview(WindowsProcesses, views.XviewView, interfaces.plugins.PluginInterface):
    __doc__ = views.XviewView.__doc__


class Inspect(WindowsProcesses, views.InspectView, interfaces.plugins.PluginInterface):
    __doc__ = views.InspectView.__doc__
