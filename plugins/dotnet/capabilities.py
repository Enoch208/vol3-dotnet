"""Summarises what an assembly can do, from its metadata. Reports facts and assigns no score."""

from __future__ import annotations

import re
from typing import Iterator, Tuple

from volatility3.plugins.dotnet.metadata import Metadata

INDICATOR = re.compile(
    r"(?i)\b(?:https?|ftp|wss?|tcp)://[^\s\"'<>]+|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b"
)
NOTABLE_APIS = {
    "Network": ("System.Net.", "System.Net.Sockets."),
    "Process": ("System.Diagnostics.Process.", "System.Diagnostics.ProcessStartInfo."),
    "Code loading": ("System.Reflection.Assembly.Load", "System.Runtime.Loader.", "System.Reflection.Emit.",
                     "System.Activator.", "System.Reflection.MethodBase.Invoke"),
    "Cryptography": ("System.Security.Cryptography.",),
    "Native memory": ("System.Runtime.InteropServices.Marshal.",),
    "Registry": ("Microsoft.Win32.Registry",),
    "PowerShell": ("System.Management.Automation.",),
}  # fmt: skip


def summarise(metadata: Metadata) -> Iterator[Tuple[str, str]]:
    """Yields (category, value) rows, most useful first."""
    strings = list(metadata.user_strings())
    for text in strings:
        for match in INDICATOR.finditer(text):
            yield "Indicator", match.group()
    for item in metadata.native_imports():
        yield "Native import", f"{item.library}!{item.function}"
    members = sorted(set(metadata.referenced_members()))
    for category, prefixes in NOTABLE_APIS.items():
        for member in members:
            if member.startswith(prefixes):
                yield category, member
    for type_name, method in metadata.methods():
        yield "Method", f"{type_name}::{method}"
    for text in strings:
        yield "String", text
