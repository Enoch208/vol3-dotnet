"""Edits a copy of a Linux image the way an attacker would, to test detection.

It wipes the PE headers of the first memory-only assembly, wipes headers and the metadata signature of
the second, and unlinks the third from the runtime's list. Only the image copy is changed.

usage: tamper.py <image> <copy> <symbols dir> <pid: headers> <pid: headers + metadata> <pid: unlink>
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGINS = f"{ROOT / 'plugins'};{ROOT / 'tests' / 'plugins'}"


def volatility(image, symbols, plugin, *arguments):
    command = ["vol", "-q", "-r", "json", "-p", PLUGINS, "-s", symbols, "-f", image, plugin, *arguments]
    return json.loads(subprocess.run(command, check=True, capture_output=True, text=True).stdout)


def main(image, copy, symbols, headers_pid, metadata_pid, unlink_pid):
    pids = [headers_pid, metadata_pid]
    rows = volatility(image, symbols, "linux.dotnet.Assemblies", "--no-file", "--pid", *pids)
    bases = {str(row["PID"]): row["Base"] for row in rows}
    entry = volatility(image, symbols, "linux.listentry.ListEntry", "--pid", unlink_pid)[0]["Entry"]
    edits = [
        f"{headers_pid}:{bases[headers_pid]:#x}:0x200",
        f"{metadata_pid}:{bases[metadata_pid]:#x}:0x264",
        f"{unlink_pid}:{entry:#x}:0x8",
    ]
    offsets = volatility(image, symbols, "linux.locate.Locate", "--where", *edits)
    shutil.copyfile(image, copy)
    with open(copy, "r+b") as handle:
        for row in offsets:
            handle.seek(row["File offset"])
            handle.write(bytes(row["Length"]))
            print(f"PID {row['PID']}: zeroed {row['Length']} bytes at {row['Address']:#x}")


if __name__ == "__main__":
    main(*sys.argv[1:])
