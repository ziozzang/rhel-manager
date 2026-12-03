"""Run inside the disposable container from RESULT.md. Print status only."""
import http.client
import json
import os
import secrets
import subprocess
import tempfile
import time


with tempfile.TemporaryDirectory() as work:
    admin = secrets.token_hex(32)
    env = dict(os.environ, RHEL_SUPER_ADMIN_USER="bench@example.invalid",
               RHEL_SUPER_ADMIN_TOKEN=admin, RHEL_RELOAD_TOKEN=secrets.token_hex(32))
    server = subprocess.Popen(
        ["/measure/rhel-sec-server", "--addr", "127.0.0.1:18880", "--no-replace",
         "--skip-update-check", "--repos", "/inputs/repos", "--secdb",
         "/inputs/sec-db/rhel9-sec-db.json"], cwd=work, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            conn = http.client.HTTPConnection("127.0.0.1", 18880, timeout=5)
            try:
                conn.connect()
                break
            except ConnectionRefusedError:
                if server.poll() is not None:
                    raise RuntimeError(f"server exited with status {server.returncode}")
                time.sleep(0.05)
        conn.request("POST", "/api/v1/tokens/enrollment", '{"max_uses":1}',
                     {"Authorization": "Bearer " + admin, "Content-Type": "application/json"})
        reply = conn.getresponse()
        body = json.loads(reply.read())
        print("POST /api/v1/tokens/enrollment", reply.status,
              "credential issued" if "enrollment_token" in body else body.get("error", ""))
        conn.close()
    finally:
        server.terminate()
        server.wait(timeout=5)
