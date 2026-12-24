"""Boots a disk image under QEMU, waits for a marker on the serial console, then saves the RAM.

usage: capture.py <kernel> <disk image> <output> <marker> [megabytes]
"""

import os
import socket
import subprocess
import sys
import time

# 5-level paging (la57) must stay off: Volatility lists no processes with it on.
CPU = "max,la57=off,pku=off,smap=off"
TIMEOUT = 600


def wait_for_marker(serial, marker, machine):
    deadline = time.time() + TIMEOUT
    while time.time() < deadline and machine.poll() is None:
        if os.path.exists(serial) and marker in open(serial, errors="replace").read():
            return
        time.sleep(2)
    raise SystemExit(f"{marker!r} never appeared, see {serial}")


def dump_memory(monitor, output):
    with socket.socket(socket.AF_UNIX) as control:
        control.connect(monitor)
        control.settimeout(TIMEOUT)
        time.sleep(0.5)
        control.recv(9999)
        control.sendall(f"dump-guest-memory {os.path.abspath(output)}\n".encode())
        reply = b""
        while b"\n(qemu)" not in reply:
            reply += control.recv(9999)
        control.sendall(b"quit\n")


def main(kernel, disk, output, marker, megabytes="2560"):
    serial, monitor = f"{output}.serial", f"{output}.sock"
    options = [
        "-cpu", CPU, "-smp", "2", "-m", megabytes, "-kernel", kernel,
        "-append", "console=ttyS0 root=/dev/vda rw init=/init panic=5 quiet",
        "-drive", f"file={disk},format=raw,if=virtio", "-display", "none",
        "-serial", f"file:{serial}", "-monitor", f"unix:{monitor},server,nowait", "-no-reboot",
    ]  # fmt: skip
    machine = subprocess.Popen(["qemu-system-x86_64", *options])
    wait_for_marker(serial, marker, machine)
    time.sleep(3)
    dump_memory(monitor, output)
    machine.wait(30)


if __name__ == "__main__":
    main(*sys.argv[1:])
