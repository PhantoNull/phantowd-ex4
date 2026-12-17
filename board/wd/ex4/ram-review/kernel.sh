#!/bin/bash
set -euo pipefail
export LC_ALL=C SOURCE_DATE_EPOCH=0 KBUILD_BUILD_TIMESTAMP='Thu Jan  1 00:00:00 UTC 1970' KBUILD_BUILD_USER=phantowd KBUILD_BUILD_HOST=ram KBUILD_BUILD_VERSION=1
B=$(dirname "$(realpath "$0")")
W=$B/work
export PATH="$W/tools/usr/bin:$PATH" LD_LIBRARY_PATH="$W/tools/usr/lib/x86_64-linux-gnu" BISON_PKGDATADIR="$W/tools/usr/share/bison" ARCH=arm CROSS_COMPILE=arm-linux-gnueabi- BR_BINARIES_DIR="$W"
export M4="$W/tools/usr/bin/m4"
cd "$W/linux-6.18.68"
if [[ ! -e .config ]]; then
    cp ../base/linux.config .config
    scripts/config --disable LOCALVERSION_AUTO --disable DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT --enable DEBUG_INFO_NONE --enable INITRAMFS_FORCE --enable ARCH_VERSATILE --enable SERIAL_AMBA_PL011 --enable SERIAL_AMBA_PL011_CONSOLE --set-str CMDLINE 'console=ttyAMA0,115200n8 console=ttyS0,115200n8 rdinit=/init panic=0' --disable PCI --disable DEVMEM --disable DEVKMEM --disable KEXEC --disable KEXEC_FILE
fi
make olddefconfig
scripts/diffconfig ../base/linux.config .config > "$B/config.diff"
for key in INITRAMFS_FORCE ARM_APPENDED_DTB ARCH_VERSATILE SERIAL_AMBA_PL011_CONSOLE KIRKWOOD_THERMAL CMDLINE_FORCE; do grep -qx "CONFIG_$key=y" .config; done
! grep -E '^CONFIG_(MTD|BLOCK|ATA|PCI_MVEBU|PCI_VERSATILE|USB|DEVMEM|KEXEC|MODULES|IP_PNP|NFS_FS)=y' .config || exit 1
make -j2 zImage
