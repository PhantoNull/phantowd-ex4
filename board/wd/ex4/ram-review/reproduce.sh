#!/bin/bash
# Frozen offline review only. Use a fresh output directory outside the checkout.
set -euo pipefail
umask 077
if [[ $# != 5 ]]; then
    echo "usage: $0 STAGE_B3_DIR LINUX_TAR_XZ GO_LINUX_AMD64_TAR_GZ DEB_DIR NEW_OUTPUT" >&2
    exit 2
fi
here=$(dirname "$(realpath "$0")")
repo=$(realpath "$here/../../../..")
seed=$(realpath "$1")
linux=$(realpath "$2")
sdk=$(realpath "$3")
debs=$(realpath "$4")
out=$(realpath -m "$5")
[[ $out != "$repo" && $out != "$repo/"* && ! -e $out ]]
(cd "$seed"; sha256sum --strict --quiet -c "$here/stage-b3.sha256")
(cd "$debs"; sha256sum --strict --quiet -c "$here/packages.sha256")
echo "9d7f704852de64d324b3583de3c639762895dfb4a00ef788a7109ac6591e340b  $linux" | sha256sum --strict -c -
pin=$(awk '$1=="+sha256" && $NF=="go1.26.12.linux-amd64.tar.gz" {print $2}' \
    "$repo/support/buildroot-patches/2025.02.20/0008-go-1.26.12-maintenance.patch")
[[ $pin =~ ^[0-9a-f]{64}$ ]]
echo "$pin  $sdk" | sha256sum --strict -c -
bash "$here/check.sh"
mkdir "$out"
scratch=$(mktemp -d "$out/build.XXXXXXXX")
trap 'find "$scratch" -xdev -depth -delete' EXIT
cd "$scratch"
cp "$here"/{init,ex4-observe.c,add-observer.sh,kernel.sh,pack.py,wrap.sh,verify.py} .
mkdir -p work/{base,tools}
cp "$seed"/{rootfs.cpio,linux.config,kirkwood-wd-mycloud-ex4-stage-b3.dtb} work/base/
while read -r hash file; do
    dpkg-deb -x "$debs/$file" work/tools
done < "$here/packages.sha256"
tar -xf "$linux" -C work
tar -xf "$sdk" -C work
patch --batch --fuzz=0 -p1 -d work/linux-6.18.68 < \
    "$repo/board/wd/ex4/stage-b3/patches/0001-thermal-kirkwood-use-signed-temperature-arithmetic.patch"
bash add-observer.sh
export GOCACHE="$scratch/work/go-cache" GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
(cd "$repo/src/phantowd-api"
 CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5 "$scratch/work/go/bin/go" build \
    -mod=vendor -trimpath -buildvcs=false -ldflags='-s -w' -o "$scratch/work/phantowd-api" .)
python3 -I pack.py "$repo"
bash kernel.sh
bash wrap.sh
python3 -I verify.py "$repo" | tee verified.txt
echo '03ea599df572ae626be7a789170b3151b136312367d627775f22c89406a0972f  review/ex4-ram.uImage' | sha256sum --strict -c -
cp verified.txt config.diff linux.config work/linux-6.18.68/arch/arm/boot/zImage review/ex4-ram.uImage "$out/"
