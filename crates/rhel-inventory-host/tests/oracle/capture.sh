#!/bin/sh
# Run inside the same namespace as the probe. Keep raw output in a private temp dir.
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
probe=$1
out=$2
ref=${3:-/nonexistent}
run() {
    key=$1
    name=$2
    shift 2
    if command -v "$name" >/dev/null 2>&1; then
        "$name" "$@" >"$out/$key" 2>"$out/$key.err" && return 0
    elif [ -x "$ref/$name" ]; then
        "$ref/loader" --library-path "$ref/lib" "$ref/$name" "$@" >"$out/$key" 2>"$out/$key.err" && return 0
    fi
    touch "$out/$key.unavailable"
}
run sockets_before ss -nlptue
if [ "${4:-}" = "rpm" ]; then
    rpm -qal > "$out/rpm-files"
    "$probe" "$out/rpm-files" > "$out/report.json"
else
    "$probe" > "$out/report.json"
fi
run sockets ss -nlptue
run block lsblk -abnro KNAME,MAJ:MIN,SIZE,TYPE
run links ip -o link show
run addresses ip -o address show
run routes4 ip -4 -o route show table all
run routes6 ip -6 -o route show table all
run modules lsmod
run units systemctl --all --no-pager --no-legend --full list-units
run timers systemctl --all --no-pager --no-legend --full list-timers
run unit_files systemctl --root=/ --no-pager --no-legend --full list-unit-files
run manufacturer dmidecode -s system-manufacturer
run model dmidecode -s system-product-name
run serial dmidecode -s system-serial-number
run mounts findmnt -rn -o ID
run cpu lscpu -p=CPU
for key in passwd group; do
    if getent -s files "$key" >/dev/null 2>&1; then
        getent -s files "$key" | awk -F: -v k="$key" '{if(k=="passwd") print $1,$3,$4; else print $1,$3}' > "$out/$key"
    fi
done
run memory free -k
run numa lscpu -p=NODE
run os cat /etc/os-release
run kernel uname -r
if [ -r /etc/crontab ]; then
    awk '!/^[[:space:]]*(#|$)/ && !/^[[:space:]]*[a-zA-Z_][a-zA-Z_0-9]*[[:space:]]*=/{n++} END{print n+0}' /etc/crontab > "$out/cron_jobs"
fi
run dns cat /etc/resolv.conf
run filesystems cat /proc/filesystems

for p in /etc/sudoers /etc/sudoers.d; do
    if [ -e "$p" ]; then echo "$p"; fi
done > "$out/sudo_present"
awk '$1=="MemTotal:" {print $2}' /proc/meminfo > "$out/memtotal"
for key in kernel.randomize_va_space kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope fs.protected_hardlinks fs.protected_symlinks net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv6.conf.all.forwarding vm.swappiness crypto.fips_enabled; do
    path="/proc/sys/$(printf %s "$key" | tr . /)"
    if [ -r "$path" ]; then printf '%s ' "$key"; cat "$path"; fi
done > "$out/sysctl"
for p in /usr/bin /usr/local /opt /app /srv; do
    [ -d "$p" ] || continue
    depth=
    [ "$p" != /usr/bin ] || depth='-maxdepth 1'
    find "$p" -xdev $depth \( -name 'python*' -o -name 'pip*' -o -name node -o -name nodejs -o -name '*.jar' \) \( -type f -o -type l \) -print 2>/dev/null || :
done | while IFS= read -r p; do
    [ -f "$p" ] || continue
    case "${p##*/}" in
        *.jar) printf '%s\n' "$p" ;;
        *) if [ -x "$p" ]; then printf '%s\n' "$p"; fi ;;
    esac
done > "$out/runtime"

readlink /proc/self/ns/net > "$out/netns"
if [ "${4:-}" = "rpm" ]; then
    while IFS= read -r p; do
        case "${p##*/}" in
            python*|pip*|node|nodejs|*.jar)
                if rpm -qf "$p" >/dev/null 2>&1; then echo "Rpm $p"; else echo "NonRpm $p"; fi ;;
        esac
    done < "$out/runtime" > "$out/rpm-query"
fi
