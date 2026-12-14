"""Exercise Home Network mode with an in-memory account and a simulated gateway."""

from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import tempfile
from playwright.sync_api import sync_playwright, expect

root = Path(__file__).resolve().parents[1]
shots = Path(os.environ.get("NETSCOPE_SCREENSHOTS", tempfile.gettempdir()))
shots.mkdir(exist_ok=True, parents=True)


@contextmanager
def fixture(binary):
    proc = subprocess.Popen(
        [str(binary), "-test.run=^TestHomeLoopback$", "-test.timeout=90s"],
        cwd=root,
        env={**os.environ, "NETSCOPE_PRIVATE_TEST": "1"},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        line = proc.stdout.readline().strip()
        assert line.startswith("HomeTest http://127.0.0.1:")
        yield line.split()[1]
    finally:
        if proc.poll() is None:
            proc.stdin.write("done\n")
            proc.stdin.flush()
        assert proc.wait(timeout=10) == 0


def button(locator, name):
    return locator.get_by_role("button", name=name, exact=True)


def test_network(browser, url, fail):
    page = browser.new_page(
        device_scale_factor=1 if fail else 2,
        viewport={"width": 390 if fail else 1440, "height": 844 if fail else 900},
    )
    page.set_default_timeout(6000)
    rooturl = url.split("/#")[0]
    outside = []
    errors = []

    def local(route):
        if route.request.url.startswith(rooturl + "/"):
            route.continue_()
        else:
            outside.append("unexpected request")
            route.abort()

    page.route("**/*", local)
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        page.goto(url)
        expect(page.locator("h1")).to_have_text("Home network")
        expect(page.locator(".lan-device")).to_have_count(5)
        assert page.url == rooturl + "/#/devices"
        expect(page.get_by_role("link", name="Open router settings")).to_have_attribute(
            "href", "https://192.168.1.1/"
        )
        expect(button(page, "Pause")).to_have_count(0)
        dialog = page.get_by_role("dialog")
        button(page, "Router setup").click()
        expect(dialog).to_contain_text("Router found")
        if not fail:
            page.evaluate("document.fonts.ready")
            page.mouse.move(0, 0)
            dialog.screenshot(path=shots / "router-wizard.png", animations="disabled")
        button(dialog, "Show me how").click()
        expect(dialog).to_contain_text("Find the box")
        expect(dialog).to_contain_text("official app")
        expect(dialog.locator("input[type=password]")).to_have_count(0)
        if not fail:
            page.mouse.move(0, 0)
            page.screenshot(path=shots / "router-guide.png")
        button(dialog, "Back").click()
        page.get_by_label("Router type").select_option("unifi" if fail else "fritz")
        button(dialog, "Show me how").click()
        button(dialog, "Connect UniFi" if fail else "Connect FRITZ!Box").click()
        expect(dialog).to_contain_text("Create a parent PIN")
        expect(dialog.get_by_label("Router password")).to_have_count(0)
        dialog.get_by_label("New parent PIN").fill("896322")
        dialog.get_by_label("Confirm PIN").fill("891122")
        button(dialog, "Create PIN").click()
        expect(dialog).to_contain_text("Both PIN entries must match")
        dialog.get_by_label("Confirm PIN").fill("896322")
        button(dialog, "Create PIN").click()
        connect = button(dialog, "Connect securely")
        expect(connect).to_be_disabled()
        if fail:
            expect(dialog).to_contain_text("read-only")
            dialog.get_by_label("Local API key").fill("fixture-failure")
        else:
            dialog.get_by_label("Router username").fill("fixture")
            dialog.get_by_label("Router password").fill("test-only")
        expect(connect).to_be_disabled()
        dialog.locator("summary").click()
        cert = dialog.get_by_label("Public router certificate")
        cert.set_input_files(
            {
                "name": "invalid.pem",
                "mimeType": "text/plain",
                "buffer": b"PRIVATE KEY (invalid public certificate)",
            }
        )
        expect(dialog).to_contain_text("Never choose a private key")
        cert.set_input_files([])
        dialog.get_by_role("checkbox").check()
        connect.click()
        if fail:
            expect(dialog).to_contain_text("router session rejected")
            expect(dialog.get_by_label("Local API key")).to_have_value("")
            expect(page.locator(".lan-device")).to_have_count(5)
            assert "fixture-failure" not in page.locator("body").text_content()
            print(
                "ok  mobile local-only credentials, invalid certificate and pairing failure"
            )
        else:
            expect(dialog).to_have_count(0)
            expect(page.locator(".lan-device")).to_have_count(6)
            expect(page.locator(".lan-summary")).to_contain_text("Router paired")
            button(page, "Lock controls").click()
            button(page, "End pairing").click()
            expect(button(dialog, "End pairing")).to_have_count(0)
            expect(dialog).to_contain_text("Unlock with your parent PIN")
            page.keyboard.press("Escape")
            page.get_by_label("Find device").fill("Family tablet")
            button(page, "Pause").click()
            expect(dialog).to_contain_text("Unlock with your parent PIN")
            expect(button(dialog, "Pause internet")).to_have_count(0)
            dialog.get_by_label("Parent PIN", exact=True).fill("896322")
            button(dialog, "Unlock controls").click()
            button(dialog, "Pause internet").click()
            button(page, "Resume").click()
            button(dialog, "Resume internet").click()
            expect(button(page, "Pause")).to_be_visible()
            button(page, "End pairing").click()
            button(dialog, "End pairing").click()
            expect(dialog).to_have_count(0)
            expect(button(page, "End pairing")).to_have_count(0)
            button(page, "Clear device search").click()
            expect(page.get_by_label("Find device")).to_have_value("")
            expect(page.locator(".lan-device")).to_have_count(5)
            expect(button(page, "Pause")).to_have_count(0)
            assert "test-only" not in page.evaluate(
                "JSON.stringify([localStorage,sessionStorage])"
            )
            print(
                "ok  private dashboard, PIN creation and re-lock, paired controls and recovery"
            )
        assert not outside and not errors, (outside, errors)
    finally:
        page.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp, sync_playwright() as p:
        binary = Path(temp) / "netscope-test"
        subprocess.run(
            ["go", "test", "-c", "-o", str(binary), "."], cwd=root, check=True
        )
        browser = p.chromium.launch(
            executable_path=os.environ.get("CHROMIUM", "/usr/bin/chromium"),
            args=["--disable-dev-shm-usage"],
        )
        try:
            for fail in (False, True):
                with fixture(binary) as url:
                    test_network(browser, url, fail)
        finally:
            browser.close()
