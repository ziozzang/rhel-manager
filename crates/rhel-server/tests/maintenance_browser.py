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
        for tab in ["repo", "secdb", "vuln", "graph", "rollout", "hosts", "audit", "system"]:
            page.locator(f'[data-tab="{tab}"]').click()
            expect(page.locator(f"#tab-{tab}")).to_be_visible()

        page.locator('[data-tab="hosts"]').click()
        page.locator("#adminCredential").fill("fixture-admin")
        page.get_by_role("button", name="관리자 목록 조회").click()
        expect(page.locator("#adminsBody")).to_contain_text("ziozzang")
        page.locator("#admUsername").fill("ui-fixture")
        page.get_by_role("button", name="+ 관리자 추가").click()
        row = page.locator("#adminsBody tr", has_text="ui-fixture")
        expect(row).to_be_visible()
        expect(page.locator("#adminCredential")).to_have_value("fixture-admin")
        row.get_by_role("button", name="비활성화").click()
        expect(row.get_by_role("button")).to_have_count(0)

        page.locator('[data-tab="system"]').click()
        expect(page.locator("#updateCredential")).to_have_value("fixture-admin")
        expect(page.locator("#sysStatusSteps")).to_contain_text("PID")
        with page.expect_response(lambda r: r.url.endswith("/system/status")):
            page.get_by_role("button", name="상태 새로고침").click()
        page.locator("#updProxyUrl").fill("http://fixture:example@proxy.invalid:8080")
        save = page.get_by_role("button", name="릴리스 확인 설정 저장")
        save.click()
        expect(page.locator("#updProxyUrl")).to_have_value("http://********@proxy.invalid:8080/")
        with page.expect_response(lambda r: r.url.endswith("/system/update/config")) as saved:
            save.click()
        assert saved.value.status == 200
        page.locator("#updClearProxyUrl").check()
        with page.expect_response(lambda r: r.url.endswith("/system/update/config")) as cleared:
            save.click()
        assert cleared.value.status == 200
        expect(page.locator("#updProxyUrl")).to_have_value("")

        page.locator('[data-tab="rollout"]').click()
        expect(page.locator("#campaignsBox")).to_contain_text("rhel-node-server")

        page.locator('[data-tab="secdb"]').click()
        expect(page.locator("#secdbPackageFile")).to_be_visible()
        expect(page.locator("#secdbEditions")).to_be_visible()

        page.locator('[data-tab="repo"]').click()
        creds = page.locator("details.credentials")
        creds.locator("summary").click()
        page.locator("#repoCredential").fill("fixture-reload")
        creds.locator("summary").click()
        page.get_by_role("button", name="목록 조회").click()
        repo = page.locator("#repoSourcesBody tr", has_text="ubi9-baseos")
        checkbox = repo.get_by_role("checkbox")
        expect(checkbox).not_to_be_checked()
        page.evaluate("sessionStorage.setItem('rhelmgr.token.reload', 'wrong-token')")
        with page.expect_response(lambda r: r.url.endswith("/ubi9-baseos/toggle")) as denied:
            checkbox.click()
        assert denied.value.status == 401
        expect(checkbox).not_to_be_checked()
        expect(page.locator("#toast")).to_contain_text("401")
        page.evaluate("sessionStorage.setItem('rhelmgr.token.reload', 'fixture-reload')")
        with page.expect_response(lambda r: r.url.endswith("/ubi9-baseos/toggle")) as toggle:
            checkbox.click()
        assert toggle.value.status == 200
        expect(checkbox).to_be_checked()
        repo.get_by_role("button", name="삭제").click()
        expect(repo).to_have_count(0)
        assert not errors, errors
        browser.close()


@contextmanager
def test_server(binary, root, tmp, admin_token, extra_env=None):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        addr = f"127.0.0.1:{reservation.getsockname()[1]}"
    env = dict(os.environ, RHEL_RELOAD_TOKEN="fixture-reload",
               RHEL_SUPER_ADMIN_TOKEN=admin_token, RHEL_SUPER_ADMIN_USER="ziozzang")
    if extra_env:
        env.update(extra_env)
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


def exercise_session_login(origin):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(origin)
        expect(page.locator("#loginOverlay")).to_be_visible()
        page.locator("#loginUser").fill("admin")
        page.locator("#loginPass").fill("wrong-pass")
        page.locator("#loginOverlay").get_by_role("button", name="로그인").click()
        expect(page.locator("#loginError")).to_contain_text("올바르지 않습니다")

        page.locator("#loginPass").fill("fixture-web-pass")
        page.locator("#loginOverlay").get_by_role("button", name="로그인").click()
        expect(page.locator("#loginOverlay")).to_be_hidden()
        expect(page.locator("#sessionUserLabel")).to_contain_text("admin")
        expect(page.locator("#repoSourcesBody")).to_contain_text("ubi9-baseos")

        # Reloading the page keeps the HttpOnly session without asking again.
        page.reload()
        expect(page.locator("#loginOverlay")).to_be_hidden()
        expect(page.locator("#sessionUserLabel")).to_contain_text("admin")

        # Both SuperAdmin and Reload tabs work under the single session.
        page.locator('[data-tab="system"]').click()
        expect(page.locator("#sysStatusSteps")).to_contain_text("PID")
        page.locator('[data-tab="hosts"]').click()
        expect(page.locator("#adminsBody")).to_contain_text("admin")

        # Standalone fuzzy search & candidate picker works in #tab-graph with 0 scans.
        page.locator('[data-tab="graph"]').click()
        page.locator("#standalonePkgInput").fill("ossl")
        page.locator("#standaloneOsVer").fill("9.4")
        cand = page.locator("#standaloneCandidates .candidate-row", has_text="openssl").first
        expect(cand).to_be_visible()
        cand.get_by_role("button", name="바로 분석").click()
        expect(page.locator("#impactPanel")).to_contain_text("RHEL 9.4")
        expect(page.locator("#impactPanel")).to_contain_text("빌드·설치 범위")
        expect(page.locator("#graphStatus")).not_to_contain_text("표시할 패키지가 없습니다.")

        page.get_by_role("button", name="로그아웃").click()
        expect(page.locator("#loginOverlay")).to_be_visible()
        assert not errors, errors
        browser.close()


def main():
    binary = Path(sys.argv[1]).resolve()
    root = Path(__file__).resolve().parents[3]
    with tempfile.TemporaryDirectory() as tmp:
        with test_server(binary, root, tmp, "fixture-admin") as origin:
            exercise(origin)
    with tempfile.TemporaryDirectory() as tmp:
        with test_server(
            binary, root, tmp, "fixture-admin",
            extra_env={"RHEL_WEB_USER": "admin", "RHEL_WEB_PASSWORD": "fixture-web-pass"},
        ) as origin:
            exercise_session_login(origin)
    with tempfile.TemporaryDirectory() as tmp:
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
