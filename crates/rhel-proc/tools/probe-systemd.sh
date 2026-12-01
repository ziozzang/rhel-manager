#!/bin/sh
# Run inside the disposable systemd oracle container.
set -eu
inode=$(awk '$4=="00010000" && $8=="/run/dbus/system_bus_socket" {print $7; exit}' /proc/net/unix)
test -n "$inode"
find /proc/1/fd -lname "socket:\[$inode\]" -print | sed -n '1p' | grep .
systemctl list-sockets --no-pager --no-legend | awk '$1=="/run/dbus/system_bus_socket" && $2=="dbus.socket" {print $1, $2; found=1} END {exit !found}'
cat /proc/1/cgroup
