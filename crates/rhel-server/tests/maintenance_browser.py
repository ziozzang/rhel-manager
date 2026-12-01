"""Run against a fresh, disposable server and its embedded HTML using Chromium."""

from contextlib import contextmanager
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from playwright.sync_api import expect, sync_playwright


def exercise(origin):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page()
        errors = []
        dialogs = []
        page.on("pageerror", lambda error: errors.append(str(error)))

        def handle_dialog(dialog):
            dialogs.append(dialog.message)
            dialog.accept()

        page.on("dialog", handle_dialog)
        page.goto(origin)
        expect(page.locator("#daemonBadge")).to_contain_text("v0.")
        page.locator('[data-tab="hosts"]').click()
        page.locator("#adminCredential").fill("fixture-admin")
        page.get_by_role("button", name="관리자 목록 조회").click()
        expect(page.locator("#adminsBody")).to_contain_text("ziozzang")
        page.locator("#admUsername").fill("ui-fixture")
        page.locator("#adminCredential").fill("fixture-admin")
        page.get_by_role("button", name="+ 관리자 추가").click()
        row = page.locator("#adminsBody tr", has_text="ui-fixture")
        expect(row).to_be_visible()
        expect(page.locator("#adminCredential")).to_have_value("")
        page.locator("#adminCredential").fill("fixture-admin")
        row.get_by_role("button", name="비활성화").click()
        expect(row.get_by_role("button")).to_have_count(0)

        page.locator('[data-tab="system"]').click()
        page.locator("#updateCredential").fill("fixture-admin")
        page.get_by_role("button", name="상태 새로고침").click()
        expect(page.locator("#sysStatusSteps")).to_contain_text("PID")
        page.locator("#updProxyUrl").fill("http://fixture:example@proxy.invalid:8080")
        page.locator("#updateCredential").fill("fixture-admin")
        save = page.get_by_role("button", name="릴리스 확인 설정 저장")
        save.click()
        expect(page.locator("#updProxyUrl")).to_have_value("http://********@proxy.invalid:8080/")
        page.locator("#updateCredential").fill("fixture-admin")
        with page.expect_response(lambda r: r.url.endswith("/system/update/config")) as saved:
            save.click()
        assert saved.value.status == 200

        page.locator('[data-tab="secdb"]').click()
        page.locator("#repoCredential").fill("fixture-reload")
        page.get_by_role("button", name="저장소 설정 조회").click()
        repo = page.locator("#repoSourcesBody tr", has_text="ubi9-baseos")
        checkbox = repo.get_by_role("checkbox")
        expect(checkbox).not_to_be_checked()
        with page.expect_response(lambda r: r.url.endswith("/ubi9-baseos/toggle")) as denied:
            checkbox.click()
        assert denied.value.status == 401
        expect(checkbox).not_to_be_checked()
        assert "maintenance access denied" in dialogs
        page.locator("#repoCredential").fill("fixture-reload")
        with page.expect_response(lambda r: r.url.endswith("/ubi9-baseos/toggle")) as toggle:
            checkbox.click()
        assert toggle.value.status == 200
        expect(checkbox).to_be_checked()
        page.locator("#repoCredential").fill("fixture-reload")
        repo.get_by_role("button", name="삭제").click()
        expect(repo).to_have_count(0)
        assert not errors, errors
        browser.close()


@contextmanager
def test_server(binary, root, tmp, admin_token):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        addr = f"127.0.0.1:{reservation.getsockname()[1]}"
    env = dict(os.environ, RHEL_RELOAD_TOKEN="fixture-reload",
               RHEL_SUPER_ADMIN_TOKEN=admin_token, RHEL_SUPER_ADMIN_USER="ziozzang")
    command = [binary, "--addr", addr, "--skip-update-check", "--no-replace",
               "--secdb", root / "data/sec-db/rhel9-sec-db.json", "--repos", root / "data/repos"]
    with open(Path(tmp) / "server.log", "w") as log, subprocess.Popen(
        command, cwd=tmp, env=env, stdout=log, stderr=subprocess.STDOUT
    ) as server:
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError("test server stopped before listening")
                try:
                    with urlopen(f"http://{addr}/api/v1/health", timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("test server did not become ready")
            yield f"http://{addr}"
        finally:
            server.terminate()


def main():
    binary = Path(sys.argv[1]).resolve()
    root = Path(__file__).resolve().parents[3]
    with tempfile.TemporaryDirectory() as tmp:
        with test_server(binary, root, tmp, "fixture-admin") as origin:
            exercise(origin)
        with test_server(binary, root, tmp, " fixture-reload ") as origin:
            for path in ["repos/reload", "system/update/apply"]:
                req = Request(f"{origin}/api/v1/{path}", data=b"",
                              headers={"Authorization": "Bearer fixture-reload"})
                try:
                    urlopen(req, timeout=2)
                except HTTPError as error:
                    assert error.code == 401
                else:
                    raise AssertionError("expected both maintenance roles to be disabled")
        assert "WARNING: maintenance roles share a token; both roles disabled" in (
            Path(tmp) / "server.log"
        ).read_text()
    print("Chromium controls and startup warning passed")


if __name__ == "__main__":
    main()
