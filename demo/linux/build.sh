#!/bin/sh
# Builds the Linux test guest, boots it under QEMU, and saves its RAM. Needs only Docker.
#
# usage: build.sh <output directory>
#
# Writes sample.elf (the memory image), sample.elf.serial (the console log, which holds the
# ground truth) and symbols/ (the kernel symbol table for Volatility) to the output directory.
set -eu

[ $# -eq 1 ] || { echo "usage: build.sh <output directory>" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)

docker build --target guest -t vol3dotnet-guest "$here"
docker build --target tools -t vol3dotnet-tools "$here"

# The guest image holds x86-64 programs. Docker warns about that on other hosts, which is expected.
container=$(docker create vol3dotnet-guest 2>/dev/null)
docker export "$container" > "$out/rootfs.tar"
docker rm "$container" > /dev/null

docker run --rm -v "$out:/out" -v "$here:/demo:ro" vol3dotnet-tools sh /demo/guest.sh

echo
echo "Memory image:  $out/sample.elf"
echo "Ground truth:  $out/sample.elf.serial"
echo "Symbols:       $out/symbols"
