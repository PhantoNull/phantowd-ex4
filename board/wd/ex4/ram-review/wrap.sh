#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$(realpath "$0")")"
W=$PWD/work
export LD_LIBRARY_PATH="$W/tools/usr/lib/x86_64-linux-gnu" SOURCE_DATE_EPOCH=0
mkdir -p review
cat "$W/linux-6.18.68/arch/arm/boot/zImage" "$W/base/kirkwood-wd-mycloud-ex4-stage-b3.dtb" > "$W/payload"
"$W/tools/usr/bin/mkimage" -A arm -O linux -T kernel -C none -a 0x8000 -e 0x8000 -n 'PhantoWD EX4 RAM 5e4d23ba' -d "$W/payload" review/ex4-ram.uImage
"$W/tools/usr/bin/dumpimage" -T kernel -p 0 -o "$W/recovered" review/ex4-ram.uImage
cmp "$W/payload" "$W/recovered"
cp "$W/linux-6.18.68/.config" linux.config
