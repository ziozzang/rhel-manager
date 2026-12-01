"""PROC-13. Generate reproducible, read-only input with a 50,000-row maps file.

Run with the release proc-oracle example path as the only argument. The
fixture uses shared files to avoid duplicating identical inputs 5,000 times.
"""
from pathlib import Path
import subprocess
import sys
import tempfile


def scan(binary, root, count):
    line = subprocess.check_output([binary, "--benchmark", str(root)], text=True)
    assert int(line.split()[0]) == count, line
    print(line, end="")


def main(binary):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        common = root / "self"
        common.mkdir()
        (common / "status").write_text("Uid: 0 0 0 0\nCapEff: 0\n")
        (common / "cmdline").write_bytes(b"/usr/bin/example\0--config\0file\0")
        (common / "exe").symlink_to(sys.executable)
        (common / "cgroup").write_text("0::/system.slice/test.service\n")
        (common / "fd").mkdir()
        (common / "fd/10").symlink_to("socket:[86]")
        (common / "ns").mkdir()
        (common / "ns/pid").symlink_to("pid:[4026531836]")
        (common / "ns/cgroup").symlink_to("cgroup:[4026531835]")
        for name in ["net", "mnt"]:
            (common / "ns" / name).symlink_to(f"{name}:[89]")
        (common / "net").mkdir()
        for name in ["tcp", "tcp6", "udp", "udp6", "unix", "raw", "raw6"]:
            (common / "net" / name).touch()
        (common / "net/tcp").write_text("0: 00000000:1234 00000000:0000 0A 0:0 0:0 0 0 0 86\n")
        row = "1000-2000 r-xp 0 08:00 50 /opt/example.so.1\n"
        (common / "maps").write_text(row * 40)
        for pid in range(1, 5001):
            proc = root / str(pid)
            proc.mkdir()
            for path in common.iterdir():
                if path.name == "maps" and pid == 2:
                    (proc / "maps").write_text(row * 50000)
                else:
                    (proc / path.name).symlink_to(path)
            (proc / "stat").write_text(f"{pid} (worker) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 {pid}\n")
            if pid in (300, 5000):
                scan(binary, root, pid)


if __name__ == "__main__":
    main(sys.argv[1])
