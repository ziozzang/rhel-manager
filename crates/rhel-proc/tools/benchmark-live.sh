#!/usr/bin/env bash
# PROC-13. A fixed population of idle fixture tasks inside a disposable
# container. The kernel removes the tasks when the collector (PID 1) exits.
set -euo pipefail
binary=$(realpath "${1:?pass the static proc-oracle example path}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/tasks.c" <<'C'
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) return 1;
    int n = atoi(argv[1]);
    if (n != 300 && n != 5000) return 1;
    for (int i = 1; i < n; ++i) {
        pid_t pid = fork();
        if (pid < 0) return 2;
        if (pid == 0) { for (;;) pause(); }
    }
    execl("/proc-oracle", "proc-oracle", "--benchmark", (char *)NULL);
    return 3;
}
C
musl-gcc -O2 -static -o "$tmp/tasks" "$tmp/tasks.c"
for count in 300 5000; do
    line=$(sudo -n docker run --rm --network none --cpus 4 --memory 2g --pids-limit "$((count+8))" \
        --cap-add SYS_PTRACE -v "$tmp/tasks:/tasks:ro" -v "$binary:/proc-oracle:ro" \
        rhm-proc-oracle:test /tasks "$count")
    [[ "$line" == "$count PIDs:"* ]]
    echo "$line"
done
