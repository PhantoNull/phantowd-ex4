#!/bin/bash
set -eu
cd "$(dirname "$(realpath "$0")")"
target=work/linux-6.18.68/arch/arm/mach-mvebu
cp ex4-observe.c "$target/ex4-observe.c"
grep -qxF 'obj-y += ex4-observe.o' "$target/Makefile" || echo 'obj-y += ex4-observe.o' >> "$target/Makefile"
