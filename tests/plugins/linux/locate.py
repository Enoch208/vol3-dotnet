"""Test helper: finds where bytes of a process live in the image file, so tests can edit a copy."""

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import pslist


class Locate(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 13, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Linux kernel", architectures=["Intel64"]
            ),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(4, 0, 0)),
            requirements.ListRequirement(
                name="where", element_type=str, description="pid:address:length in hex"
            ),
        ]

    def _file_offset(self, layer, address):
        while not layer.config["class"].endswith("FileLayer"):
            _, _, address, _, lower = next(iter(layer.mapping(address, 1)))
            layer = self.context.layers[lower]
        return address

    def _generator(self):
        for item in self.config["where"]:
            pid, address, length = (int(part, 0) for part in item.split(":"))
            wanted = pslist.PsList.create_pid_filter([pid])
            for task in pslist.PsList.list_tasks(self.context, self.config["kernel"], filter_func=wanted):
                layer = self.context.layers[task.add_process_layer()]
                yield 0, (pid, format_hints.Hex(address), self._file_offset(layer, address), length)

    def run(self):
        columns = [("PID", int), ("Address", format_hints.Hex), ("File offset", int), ("Length", int)]
        return renderers.TreeGrid(columns, self._generator())
