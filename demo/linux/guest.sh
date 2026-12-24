#!/bin/sh
# Runs inside the tools container, started by build.sh. Fetches the kernel, makes the guest's
# disk, captures its RAM, and makes the kernel symbol table. Everything is written to /out.
set -eu

kernel=6.8.0-31
build=$kernel.31
archive=http://archive.ubuntu.com/ubuntu/pool/main/l/linux
debug_archive=http://ddebs.ubuntu.com/pool/main/l/linux
symbols=/out/symbols/linux/ubuntu-$kernel-generic.json

mkdir -p /out/cache /out/symbols/linux

# Downloads are kept in /out/cache, so a second run does not fetch them again.
fetch() {
    if [ ! -s "/out/cache/$1" ]; then
        echo "Downloading $1"
        curl -fsSL -o "/out/cache/$1.part" "$2/$1"
        mv "/out/cache/$1.part" "/out/cache/$1"
    fi
}

# Prints one file from a Debian package.
extract() {
    dpkg-deb --fsys-tarfile "/out/cache/$1" | tar -xO --wildcards "$2"
}

image=linux-image-unsigned-$kernel-generic_${build}_amd64.deb
fetch "$image" "$archive"
extract "$image" "*/vmlinuz-$kernel-generic" > /out/vmlinuz

echo "Making the disk"
mkdir /rootfs
tar -xf /out/rootfs.tar -C /rootfs
rm -f /out/rootfs.tar /out/disk.img
mke2fs -q -t ext4 -d /rootfs /out/disk.img 4G

echo "Booting the guest and waiting for its ten processes"
rm -f /out/sample.elf /out/sample.elf.serial
python3 /demo/capture.py /out/vmlinuz /out/disk.img /out/sample.elf TRUTH-END
rm -f /out/sample.elf.sock /out/disk.img

if [ ! -s "$symbols" ]; then
    debug=linux-image-unsigned-$kernel-generic-dbgsym_${build}_amd64.ddeb
    fetch "$debug" "$debug_archive"
    echo "Making the symbol table"
    extract "$debug" "*/vmlinux-$kernel-generic" > /tmp/vmlinux
    dwarf2json linux --elf /tmp/vmlinux > "$symbols.part"
    mv "$symbols.part" "$symbols"
fi
