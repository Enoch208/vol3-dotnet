"""Linux front end for .NET memory forensics."""

from typing import Iterator, Optional

from volatility3.framework import interfaces
from volatility3.framework.configuration import requirements

from volatility3.plugins.dotnet import views
from volatility3.plugins.dotnet.process import ProcessMemory, Region
from volatility3.plugins.linux import pslist

# Kernel-provided names for memory that has no file behind it.
UNBACKED_PREFIXES = ("/dev/zero", "/memfd:", "/SYSV")
DELETED_SUFFIX = " (deleted)"


def make_region(vma, name: Optional[str]) -> Region:
    protection = vma.get_protection()
    path = (name or "").strip()
    deleted = path.endswith(DELETED_SUFFIX)
    if not path.startswith("/") or path.startswith(UNBACKED_PREFIXES):
        path, deleted = "", False
    return Region(
        start=int(vma.vm_start),
        end=int(vma.vm_end),
        protection=protection,
        file_path=path[: -len(DELETED_SUFFIX)] if deleted else path or None,
        writable="w" in protection,
        file_deleted=deleted,
    )


class LinuxProcesses:
    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Linux kernel", architectures=["Intel64"]
            ),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            *cls.common_options(),
        ]

    def processes(self) -> Iterator[ProcessMemory]:
        pid_filter = pslist.PsList.create_pid_filter(self.config.get("pid"))
        for task in pslist.PsList.list_tasks(self.context, self.config["kernel"], filter_func=pid_filter):
            layer_name = task.add_process_layer() if task.mm else None
            if not layer_name:
                continue
            regions = [make_region(vma, vma.get_name(self.context, task)) for vma in task.mm.get_vma_iter()]
            name = task.comm.cast("string", max_length=task.comm.vol.count, errors="replace")
            yield ProcessMemory(
                self.context, self.context.layers[layer_name], int(task.pid), str(name), regions
            )


class Info(LinuxProcesses, views.InfoView, interfaces.plugins.PluginInterface):
    __doc__ = views.InfoView.__doc__


class Assemblies(LinuxProcesses, views.AssembliesView, interfaces.plugins.PluginInterface):
    __doc__ = views.AssembliesView.__doc__


class Xview(LinuxProcesses, views.XviewView, interfaces.plugins.PluginInterface):
    __doc__ = views.XviewView.__doc__


class Inspect(LinuxProcesses, views.InspectView, interfaces.plugins.PluginInterface):
    __doc__ = views.InspectView.__doc__
