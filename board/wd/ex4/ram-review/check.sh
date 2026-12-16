#!/bin/bash
# Host fixtures only. Do not access any device or start a listener.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
repo=$(realpath "$here/../../../..")
scratch=$(mktemp -d)
trap 'find "$scratch" -xdev -depth -delete' EXIT
cp "$here"/{init,ex4-observe.c,mock.c,test-observer.sh,test-init.py} "$scratch/"
mkdir "$scratch/work"
sh -n "$scratch/init"
bash "$scratch/test-observer.sh"
python3 -I "$scratch/test-init.py" "$repo"
