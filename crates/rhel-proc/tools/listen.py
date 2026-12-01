"""Disposable systemd service with shared, wildcard, and connected sockets."""
import os
import signal
import socket
import sys
import zlib  # Keep the RPM-provided library mapped across replacement.
from pathlib import Path

sockets = []


def bind(family, kind, addr, port=0, v6only=1):
    sock = socket.socket(family, kind)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, v6only)
    sock.bind((addr, port))
    if kind == socket.SOCK_STREAM:
        sock.listen()
    sockets.append(sock)
    return sock


if len(sys.argv) > 1:
    bind(socket.AF_INET, socket.SOCK_STREAM, "0.0.0.0", 8080)
    Path(sys.argv[1]).write_text(str(os.getpid()))
else:
    bind(socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1", 8080)
    bind(socket.AF_INET, socket.SOCK_STREAM, "0.0.0.0", 8022)
    bind(socket.AF_INET6, socket.SOCK_STREAM, "::1", 9000)
    bind(socket.AF_INET6, socket.SOCK_STREAM, "::", 8443, v6only=0)
    bind(socket.AF_INET6, socket.SOCK_STREAM, "::", 8444, v6only=1)
    bind(socket.AF_INET, socket.SOCK_DGRAM, "0.0.0.0", 8053)
    bind(socket.AF_INET6, socket.SOCK_DGRAM, "::", 8053)
    bind(socket.AF_INET, socket.SOCK_DGRAM, "127.0.0.1").connect(("127.0.0.1", 8053))
    for kind in [socket.SOCK_STREAM, socket.SOCK_DGRAM]:
        sock = socket.socket(socket.AF_UNIX, kind)
        sock.bind(f"/run/rhm-unix-{kind}")
        if kind == socket.SOCK_STREAM:
            sock.listen()
        sockets.append(sock)
    sockets.append(socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP))
    sockets.append(socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6))
    workers = []
    for _ in range(4):
        pid = os.fork()
        if pid == 0:
            signal.pause()
            sys.exit()
        workers.append(pid)
    Path("/run/rhm-pids").write_text(" ".join(map(str, [os.getpid(), *workers])))
signal.pause()
