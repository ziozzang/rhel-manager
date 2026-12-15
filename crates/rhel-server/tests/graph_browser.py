"""Exercise the embedded console with synthetic graph API responses. Pass the rhel-sec-server binary."""

from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright

from maintenance_browser import test_server


def graph_responses():
    """A deterministic graph API fixture; the server supplies the actual console assets."""
    nodes, edges = [], []
    for column in range(20):
        for row in range(100):
            i = column * 100 + row
            name = f"pkg-{i:04}"
            nodes.append({"id": name, "name": name, "layer": column, "evr": "1-1", "severity": "Safe"})
            if column:
                for dep in [i - 100, (column - 1) * 100 + (row + 1) % 100]:
                    edges.append({"from": name, "to": f"pkg-{dep:04}"})
    scans = [{"scan_id": name, "hostname": name, "vulnerable_packages": 0} for name in ["empty", "large"]]

    def respond(route):
        path = route.request.url.split("/api/v1/scans", 1)[1]
        if not path:
            data = scans
        else:
            _, scan, action = path.split("/")
            if action == "graph":
                data = {"scan_id": scan, "nodes": nodes if scan == "large" else [],
                        "edges": edges if scan == "large" else []}
            elif action == "summary":
                data = {"hostname": scan, "findings": [], "total_packages": len(nodes) if scan == "large" else 0}
            elif action == "impact":
                data = {"target_packages": route.request.post_data_json["packages"], "reverse_dependents": [],
                        "risk_level": "low", "summary": "시험용 영향도"}
            else:
                raise AssertionError(path)
        route.fulfill(json=data)

    return respond


def frame_timings(canvas, operation, x, y):
    # Alternate directions while the real mouse button is captured for the drag run.
    # One input per animation frame; sample frame intervals including rendering.
    return canvas.evaluate("""(canvas, { operation, x, y }) => new Promise(resolve => {
      const intervals = [], drawing = [];
      const raf = window.requestAnimationFrame.bind(window);
      const original = window.requestAnimationFrame;
      // Time the console's synchronous animation callbacks separately from the
      // frame interval, which also includes painting and host scheduling.
      window.requestAnimationFrame = callback => raf(t => {
        const start = performance.now();
        callback(t);
        if (step > 10) drawing.push(performance.now() - start);
      });
      let step = 0, previous;
      function tick(now) {
        if (step > 10) intervals.push(now - previous);
        if (intervals.length === 120) {
          intervals.sort((a, b) => a - b);
          window.requestAnimationFrame = original;
          drawing.sort((a, b) => a - b);
          resolve({ draws: drawing.length, draw_p95_ms: drawing[Math.floor(drawing.length * .95)] || 0,
                    median_ms: intervals[59], p95_ms: intervals[113],
                    max_ms: intervals[119], over_33ms: intervals.filter(t => t > 33.4).length });
          return;
        }
        const phase = step % 40;
        if (operation === 'drag') {
          canvas.dispatchEvent(new PointerEvent('pointermove', {
            pointerId: 1, isPrimary: true, clientX: x + Math.min(phase, 40 - phase) * 3,
            clientY: y, buttons: 1, pointerType: 'mouse'
          }));
        } else if (operation === 'wheel') {
          canvas.dispatchEvent(new WheelEvent('wheel', { clientX: x, clientY: y,
            deltaY: phase < 20 ? -12 : 12, cancelable: true }));
        }
        previous = now;
        step++;
        raf(tick);
      }
      raf(tick);
    })""", {"operation": operation, "x": x, "y": y})


def exercise(origin):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 960})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/api/v1/scans**", graph_responses())
        page.goto(origin)
        host = page.locator("#hostSelect")
        expect(host.locator("option")).to_have_count(2)
        graph_tab = page.get_by_role("button", name="의존성 분석", exact=True)
        graph_tab.focus()
        graph_tab.press("Enter")
        host.select_option("large")
        canvas = page.get_by_role("group", name="패키지 의존성 그래프")
        status = page.locator("#graphStatus")
        zoom = page.locator("#graphZoom")
        visible = page.locator("#graphRange")
        clear = page.get_by_role("button", name="선택 해제", exact=True)
        expect(status).to_contain_text("2,000개 · 연결 3,800개")
        expect(zoom).to_have_text("100%")
        page.get_by_role("button", name="확대", exact=True).click()
        expect(zoom).to_have_text("125%")
        page.get_by_role("button", name="축소", exact=True).click()
        expect(zoom).to_have_text("100%")
        canvas.press("+")
        expect(zoom).to_have_text("125%")
        canvas.press("-")
        expect(zoom).to_have_text("100%")
        page.get_by_role("button", name="화면에 맞추기").click()
        expect(visible).to_have_text("보기 범위 · 가로 0–100% · 세로 0–100%")
        expect(zoom).not_to_have_text("100%")

        search = page.get_by_label("그래프 패키지 이름", exact=True)
        search.fill("absent")
        search.press("Enter")
        expect(status).to_have_text("일치하는 패키지가 없습니다.")
        search.fill("PKG-1050")
        search.press("Enter")
        expect(status).to_contain_text("pkg-1050")
        expect(status).to_contain_text("직접 연결 4개")
        expect(zoom).to_have_text("100%")
        expect(canvas).to_be_focused()
        names = page.locator("#graphNeighbors")
        names.locator("summary").click()
        assert set(names.locator("p").inner_text().split(", ")) == {
            "pkg-0950", "pkg-0951", "pkg-1150", "pkg-1149",
        }
        canvas.scroll_into_view_if_needed()
        box = canvas.bounding_box()
        x = box["x"] + box["width"] / 2
        y = box["y"] + box["height"] / 2

        # The searched card is centred. Sample its interior, a neighbor one column
        # left and an unrelated card one row down. All three remain in the viewport.
        def card_alpha():
            return canvas.evaluate("""view => new Promise(resolve => requestAnimationFrame(() => {
              const c = view.querySelector('canvas'), ctx = c.getContext('2d');
              const rect = c.getBoundingClientRect(), v = view.getBoundingClientRect();
              resolve([[0, 0], [-292, 0], [0, 86]].map(([dx, dy]) =>
                ctx.getImageData((v.left + v.width / 2 + dx + 40 - rect.left) * c.width / rect.width,
                                 (v.top + v.height / 2 + dy + 10 - rect.top) * c.height / rect.height, 1, 1).data[3]));
            }))""")

        selected, neighbor, unrelated = card_alpha()
        assert selected == neighbor == 255 and unrelated < 128
        page.mouse.click(x, y)
        expect(page.locator("#impactPanel")).to_contain_text("pkg-1050")
        expect(page.locator("#kpiSelected")).to_have_text("1")
        clear.click()
        expect(clear).to_be_disabled()
        expect(page.locator("#kpiSelected")).to_have_text("0")
        expect(page.locator("#impactPanel")).not_to_contain_text("pkg-1050")
        assert card_alpha() == [255, 255, 255]

        before = visible.inner_text()
        canvas.press("ArrowRight")
        expect(visible).not_to_have_text(before)
        canvas.press("ArrowLeft")
        expect(visible).to_have_text(before)
        canvas.press("ArrowDown")
        expect(visible).not_to_have_text(before)
        canvas.press("ArrowUp")
        expect(visible).to_have_text(before)
        canvas.scroll_into_view_if_needed()
        box = canvas.bounding_box()
        x = box["x"] + box["width"] / 2 + 130  # gutter between cards
        y = box["y"] + box["height"] / 2
        page.mouse.move(x, y)
        assert canvas.evaluate("c => getComputedStyle(c).cursor") == "grab"
        page.mouse.down()
        assert canvas.evaluate("c => getComputedStyle(c).cursor") == "grabbing"
        page.mouse.move(x + 32, y + 30, steps=4)
        expect(visible).not_to_have_text(before)
        idle = frame_timings(canvas, "idle", x, y)
        drag = frame_timings(canvas, "drag", x, y)
        page.mouse.up()
        expect(clear).to_be_disabled()
        page.mouse.wheel(0, -100)
        expect(zoom).not_to_have_text("100%")
        wheel = frame_timings(canvas, "wheel", x, y)
        page.get_by_role("button", name="원래 크기").click()
        expect(zoom).to_have_text("100%")
        page.get_by_role("button", name="화면에 맞추기").click()
        expect(visible).to_contain_text("가로 0–100%")
        overview = frame_timings(canvas, "wheel", x, y)

        search.fill("pkg-1999")
        search.press("Enter")
        expect(status).to_contain_text("pkg-1999")
        canvas.press("Enter")
        expect(page.locator("#impactPanel")).to_contain_text("pkg-1999")
        canvas.press("Escape")
        expect(clear).to_be_disabled()
        expect(status).to_contain_text("2,000개")

        # Exercise dependency graph fullscreen toggle (button, F shortcut, and Escape).
        search.fill("pkg-1999")
        search.press("Enter")
        canvas.press("Enter")
        expect(page.locator("#kpiSelected")).to_have_text("1")

        fs_btn = page.locator("#graphFullscreen")
        graph_card = page.locator("#graphCard")
        expect(fs_btn).to_have_attribute("aria-pressed", "false")
        expect(fs_btn).to_have_text("전체 화면")
        normal_height = canvas.bounding_box()["height"]

        fs_btn.click()
        expect(fs_btn).to_have_attribute("aria-pressed", "true")
        expect(fs_btn).to_have_text("전체 화면 닫기")
        expect(graph_card).to_have_class(re.compile(r"graph-card-fullscreen"))
        fs_height = canvas.bounding_box()["height"]
        assert fs_height > normal_height, f"expected fullscreen viewport height > {normal_height}, got {fs_height}"

        # Escape closes fullscreen first without clearing the active selection.
        page.keyboard.press("Escape")
        expect(fs_btn).to_have_attribute("aria-pressed", "false")
        expect(fs_btn).to_have_text("전체 화면")
        expect(graph_card).not_to_have_class(re.compile(r"graph-card-fullscreen"))
        expect(page.locator("#kpiSelected")).to_have_text("1")
        canvas.press("Escape")
        expect(clear).to_be_disabled()

        canvas.focus()
        canvas.press("f")
        expect(fs_btn).to_have_attribute("aria-pressed", "true")
        canvas.press("f")
        expect(fs_btn).to_have_attribute("aria-pressed", "false")

        page.set_viewport_size({"width": 420, "height": 800})
        page.emulate_media(color_scheme="dark")
        page.get_by_role("button", name="화면에 맞추기").click()
        expect(visible).to_have_text("보기 범위 · 가로 0–100% · 세로 0–100%")
        search.fill("pkg-0000")
        page.get_by_role("button", name="찾아가기").click()
        expect(status).to_contain_text("pkg-0000")
        expect(canvas).to_be_focused()
        host.select_option("empty")
        expect(status).to_contain_text("표시할 패키지가 없습니다.")
        expect(visible).to_be_empty()
        assert not errors, errors
        print(f"Chromium {browser.version}, 2,000 nodes / 3,800 links")
        assert all(stats["draws"] >= 119 for stats in [drag, wheel, overview])
        for name, stats in [("idle", idle), ("drag", drag), ("wheel", wheel), ("overview wheel", overview)]:
            print(name, {key: round(value, 2) for key, value in stats.items()})
        browser.close()


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[3]
    with TemporaryDirectory() as tmp:
        with test_server(Path(sys.argv[1]).resolve(), root, tmp, "fixture-admin") as origin:
            exercise(origin)
