#!/usr/bin/env bash
# TEST_BASIS 3.2-6. Boot the published Rocky 8/9/10 kernels without a disk,
# network or host filesystem inside the guest. Requires x86_64 Linux.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tree="$tmp/initrd"
mkdir -p "$tree"/{bin,proc,dev}
busybox=$(command -v busybox)
cp "$busybox" "$tree/bin/busybox"
# Dynamic busybox distributions also need the interpreter and shared libraries.
while read -r lib; do
    mkdir -p "$tree$(dirname "$lib")"
    cp -L "$lib" "$tree$lib"
done < <(ldd "$busybox" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if ($i ~ /^\//) print $i}')
cat > "$tree/init" <<'GUEST'
#!/bin/busybox sh
set -eu
b=/bin/busybox
$b mount -t devtmpfs none /dev
exec </dev/console >/dev/console 2>&1
$b mount -t proc none /proc
$b cp "$b" '/live (deleted)'
$b ln -s '/live (deleted)' /bin/sleep
/bin/sleep 90 &
pid=$!
i=0
while [ "$($b readlink "/proc/$pid/exe")" != '/live (deleted)' ]; do
    i=$((i+1))
    [ "$i" -lt 100 ]
    $b sleep 0.02
done
before=$($b stat -Lc %h "/proc/$pid/exe")
$b rm '/live (deleted)'
after=$($b stat -Lc %h "/proc/$pid/exe")
[ "$before:$after" = 1:0 ]
echo "RHM_EXE_PASS kernel=$($b uname -r) linked=$before unlinked=$after"
$b poweroff -f
GUEST
chmod +x "$tree/init"
(cd "$tree" && find . -print0 | cpio --null -o -H newc --quiet | gzip -1) > "$tmp/initramfs.gz"
for major in 8 9 10; do
    base="https://dl.rockylinux.org/pub/rocky/$major/BaseOS/x86_64/os/images/pxeboot"
    curl --fail --silent --show-error --location --retry 2 "$base/vmlinuz" -o "$tmp/kernel"
    # SHA-256 from the respective Rocky BaseOS installation tree (.treeinfo).
    case "$major" in
        8) expected=4df48703b86574bb20576b14f9c209e6149aabe6ad06ccb709131fee48b46fed ;;
        9) expected=d527e7002f40dfcf56e5e87481e8bed3439343e74a509aa68e9e78c248665a9a ;;
        10) expected=5145d92a92ffcb35f3b4396bc34c043b9f7b639309956faffacc3952db47d014 ;;
    esac
    echo "$expected  $tmp/kernel" | sha256sum --check --status
    timeout 120 qemu-system-x86_64 -accel tcg -cpu max -smp 1 -m 512M -nographic -no-reboot -nic none -monitor none \
        -kernel "$tmp/kernel" -initrd "$tmp/initramfs.gz" -append 'console=ttyS0 quiet panic=1 rdinit=/init' > "$tmp/boot.log" 2>&1 || true
    if ! grep -ao 'RHM_EXE_PASS kernel=[^[:space:]]* linked=1 unlinked=0' "$tmp/boot.log"; then
        head -c 3000 "$tmp/boot.log" >&2
        exit 1
    fi
done
