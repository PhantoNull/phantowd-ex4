#!/bin/bash
set -euo pipefail
[[ $# == 1 ]] || exit 2
echo "03ea599df572ae626be7a789170b3151b136312367d627775f22c89406a0972f  $1" | sha256sum --strict -c -
W=$(mktemp -d)
trap 'find "$W" -xdev -depth -delete' EXIT
mkdir -p "$W/export"
chmod 755 "$W/export"
install -m 0444 "$1" "$W/export/ex4-ram.uImage"
port=$(python3 -c 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
"${ATFTPD:-atftpd}" --daemon --no-fork --user "$(id -un).$(id -gn)" --port "$port" --bind-address 127.0.0.1 --no-multicast --logfile - --pidfile "$W/tftp.pid" "$W/export" > "$W/tftp.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true; find "$W" -xdev -depth -delete' EXIT
sleep .25
kill -0 "$pid" || { cat "$W/tftp.log"; exit 1; }
for size in 512 1468; do
    curl -q --noproxy '*' -fsS --max-time 15 --tftp-blksize "$size" "tftp://127.0.0.1:$port/ex4-ram.uImage" -o "$W/retrieved"
    cmp "$1" "$W/retrieved"
    printf 'TFTP loopback block=%s sha256=' "$size"
    sha256sum "$W/retrieved"|cut -d' ' -f1
done
