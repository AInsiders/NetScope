"""Exercise the built app with generated traffic and offline PCAP only.

Run from the source root after building. Requires Playwright + Chromium.
"""

import csv
import io
import os
import signal
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

root = Path(__file__).resolve().parents[1]
binary = Path(
    os.environ.get("NETSCOPE_BIN", root / "build" / "linux" / "netscope")
).resolve()
shots = Path(os.environ.get("NETSCOPE_SCREENSHOTS", tempfile.gettempdir()))
shots.mkdir(exist_ok=True, parents=True)


@contextmanager
def server(*args):
    proc = subprocess.Popen(
        [str(binary), "--port", "0", *args],
        stdout=subprocess.PIPE,
        text=True,
        cwd=root,
    )
    try:
        for line in proc.stdout:
            if line.startswith("http://127.0.0.1:"):
                yield line.strip()
                return
        raise RuntimeError("test server failed to start")
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
        proc.wait(timeout=10)


def button(page, name):
    return page.get_by_role("button", name=name, exact=True)


def nav(page, name):
    if button(page, "Open menu").is_visible():
        button(page, "Open menu").click()
    page.locator("nav a").filter(has_text=name).click()
    expect(page.get_by_role("heading", level=1)).to_contain_text(name)


def verify_window(page, name):
    page.evaluate("document.fonts.ready")
    width = page.evaluate("innerWidth")
    assert page.evaluate("document.documentElement.scrollWidth") <= width, (
        name + " page overflow"
    )
    assert not page.locator(".metric,.panel,.topbar").evaluate_all(
        """els=>els.some(e=>e.getBoundingClientRect().right>innerWidth+1)"""
    ), name + " panel overflow"


def check(page, url):
    page.goto(url)
    expect(page.locator(".flow-table tbody tr")).to_have_count(8)
    expect(page.locator(".metric")).to_have_count(4)
    page.evaluate("document.fonts.ready")
    page.mouse.move(0, 0)
    page.screenshot(path=shots / "overview.png", full_page=True)
    assert page.locator(".map-pin").count() >= 10
    expect(page.locator(".demo-tag")).to_have_text("Demo")
    page.locator(".plot").hover()
    expect(page.locator(".graph-tip")).to_be_visible()
    button(page, "Outbound").click()
    expect(button(page, "Outbound")).to_have_attribute("aria-pressed", "false")
    button(page, "Outbound").click()
    button(page, "Mbps").click()
    expect(button(page, "MB/s")).to_be_visible()
    page.get_by_label("Time range", exact=True).select_option("900")
    page.get_by_label("Time range", exact=True).select_option("3600")
    button(page, "Device and data source").click()
    expect(page.get_by_role("dialog")).to_contain_text("Demo mode")
    page.keyboard.press("Escape")
    button(page, "Notifications").click()
    expect(page.locator(".popover")).to_be_visible()
    expect(page.locator(".device-notification")).to_contain_text(
        "1 device needs review"
    )
    page.keyboard.press("Escape")
    button(page, "Pause live updates").click()
    expect(button(page, "Resume live updates")).to_be_visible()
    first = page.locator(".stamp").first.inner_text()
    page.wait_for_timeout(3450)
    assert page.locator(".stamp").first.inner_text() == first
    button(page, "Resume live updates").click()
    print("ok  overview, map, chart, time range, device, notifications and pause")
    button(page, "Filters").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("Direction", exact=True).select_option("inbound")
    dialog.get_by_label("Status", exact=True).select_option("blocked")
    dialog.get_by_label("Destination IP or CIDR").fill("192.168.1.0/24")
    dialog.get_by_label("Port or range").fill("70000")
    button(page, "Apply filters").click()
    expect(dialog.get_by_role("alert")).to_be_visible()
    dialog.get_by_label("Port or range").fill("22,443,1000-65535")
    page.screenshot(path=shots / "filters.png", animations="disabled")
    button(page, "Save filter").click()
    dialog.get_by_label("Filter name").fill("Local blocked traffic")
    button(page, "Save & apply").click()
    expect(dialog).to_have_count(0)
    expect(page.locator(".flow-table .badge.blocked")).to_have_count(8)
    assert set(page.locator("td .direction").all_inner_texts()) == {"Inbound"}
    with page.expect_download() as dl:
        button(page, "Export CSV").click()
    rows = list(csv.DictReader(io.StringIO(dl.value.path().read_text())))
    assert rows and all(
        r["Direction"] == "inbound"
        and r["Status"] == "blocked"
        and r["Destination"] == "192.168.1.24"
        for r in rows
    )
    button(page, "Clear all").click()
    button(page, "Filters").click()
    dialog.get_by_label("Load saved filter").select_option("Local blocked traffic")
    expect(dialog.get_by_label("Destination IP or CIDR")).to_have_value(
        "192.168.1.0/24"
    )
    button(page, "Delete saved filter").click()
    button(page, "Delete filter").click()
    expect(dialog).to_contain_text("No saved filters")
    button(page, "Apply filters").click()
    expect(page.locator(".flow-table .badge.blocked")).to_have_count(8)
    button(page, "Clear all").click()
    page.get_by_label("Search traffic").fill("8.8.8.8")
    expect(page.locator("tbody tr").first).to_contain_text("8.8.8.8")
    button(page, "Clear search").click()
    print(
        "ok  invalid and valid filters, saved filters, search, CIDR and matching CSV export"
    )
    nav(page, "Traffic log")
    expect(page.locator("tbody tr")).to_have_count(25)
    button(page, "Next page").click()
    expect(page.locator(".table-foot")).to_contain_text("26–50")
    button(page, "Previous page").click()
    page.get_by_label("Rows per page").select_option("10")
    expect(page.locator("tbody tr")).to_have_count(10)
    nav(page, "Threats")
    item = page.locator(".alert-table tbody tr").first
    item.wait_for()
    page.set_viewport_size({"width": 1440, "height": 1080})
    if button(page, "Dismiss").is_visible():
        button(page, "Dismiss").click()
    item.click()
    expect(dialog).to_contain_text("Analyst review")
    page.mouse.move(0, 0)
    page.screenshot(path=shots / "review.png", animations="disabled")
    button(page, "Mark safe").click()
    expect(dialog).to_contain_text("Your decision is recorded.")
    expect(dialog.locator(".training-result")).to_contain_text("reward")
    expect(dialog).to_contain_text("original score stays")
    dialog.locator(".training-result").scroll_into_view_if_needed()
    page.screenshot(path=shots / "reward-in-context.png", animations="disabled")
    page.keyboard.press("Escape")
    page.set_viewport_size({"width": 1440, "height": 900})
    nav(page, "AI engine")
    expect(page.locator(".rewards")).to_contain_text("1 scored")
    expect(page.locator(".reward-track .match,.reward-track .miss")).to_have_count(1)
    page.get_by_label("Detection sensitivity").select_option("high")
    expect(page.get_by_text("Sensitivity · High", exact=True)).to_be_visible()
    expect(page.locator(".rewards")).to_contain_text("1 scored")
    button(page, "Remove label").click()
    button(dialog, "Remove label").click()
    expect(page.get_by_text("No labeled traffic", exact=True)).to_be_visible()
    print("ok  paging, feedback, reward, independent preference change and forgetting")
    nav(page, "Snort IDS")
    button(page, "Import log").click()
    dialog.get_by_label("Log entries").fill(
        (root / "examples" / "snort3.ndjson").read_text()
        + (root / "examples" / "alerts.ndjson").read_text()
        + "invalid line"
    )
    button(page, "Import alerts").click()
    expect(dialog).to_contain_text("3 alerts imported")
    expect(dialog).to_contain_text("1 invalid")
    button(page, "Done").click()
    page.get_by_label("Search traffic").fill("NetScope offline")
    expect(page.locator("tbody")).to_contain_text("NetScope offline DNS check")
    page.locator("tbody tr").first.click()
    expect(dialog).to_contain_text("1:1001001:1")
    page.keyboard.press("Escape")
    print("ok  real Snort 3 output, Suricata import and invalid-line reporting")
    nav(page, "Firewall")
    button(page, "Add rule").click()
    dialog.get_by_label("Remote IP address").fill("127.0.0.1")
    button(dialog, "Block IP").click()
    expect(dialog.get_by_role("alert")).to_be_visible()
    dialog.get_by_label("Remote IP address").fill("192.0.2.19")
    dialog.get_by_label("Reason (optional)").fill("Offline demonstration")
    button(dialog, "Block IP").click()
    row = page.locator("tr").filter(has_text="192.0.2.19")
    expect(row).to_contain_text("Blocked")
    button(row, "Unblock").click()
    button(dialog, "Unblock IP").click()
    expect(row).to_have_count(0)
    print("ok  protected address, simulated block and removal")
    nav(page, "Network map")
    page.locator(".locations tbody tr").first.click()
    expect(page.locator("h1")).to_have_text("Traffic log")
    expect(page.locator(".chips")).to_contain_text("Country code")
    page.locator(".sidebar-foot a").click()
    expect(page.locator(".requirements")).to_contain_text("Windows and Linux x64")
    expect(page.locator(".requirements")).to_contain_text("nftables")
    button(page, "Recheck").click()
    button(page, "Run checks").click()
    expect(page.locator(".check-list")).to_contain_text("14 passed")
    page.locator(".quick-wrap").get_by_role("switch", name="Traffic capture").click()
    expect(page.locator(".live-tag")).to_have_text("Paused")
    page.locator(".quick-wrap").get_by_role("switch", name="Traffic capture").click()
    expect(page.locator(".live-tag")).to_have_text("Simulated")
    print("ok  map drill-down, self-test, capture controls")


def protection(page):
    dialog = page.get_by_role("dialog")
    nav(page, "Threat library")
    expect(page.locator(".ref-item")).to_have_count(10)
    expect(page.locator(".library-page .info-card")).to_have_count(4)
    page.mouse.move(0, 0)
    page.screenshot(path=shots / "library.png", full_page=True)
    button(page, "Try a test hash").click()
    expect(page.locator(".lookup-result")).to_contain_text("Harmless test match")
    page.get_by_label("IP, domain or SHA-256").fill("unknown.netscope.invalid")
    button(page, "Check").click()
    expect(page.locator(".lookup-result")).to_contain_text("No match in this snapshot")
    button(page, "Close result").click()
    button(page, "Sources & updates").click()
    expect(dialog).to_contain_text("HaGeZi TIF")
    page.keyboard.press("Escape")
    button(page, "Next catalog page").click()
    expect(page.locator(".catalog-pages")).to_contain_text("11–20")
    button(page, "Previous catalog page").click()
    page.get_by_label("Filter catalog").select_option("ELF")
    page.get_by_label("Search catalog").fill("mirai")
    expect(page.locator(".ref-item").first).to_contain_text("mirai")
    page.locator(".ref-item").first.click()
    expect(dialog).to_contain_text("File fingerprints")
    page.keyboard.press("Escape")
    page.locator(".choice-tabs button").filter(has_text="Known issues").click()
    page.get_by_label("Search catalog").fill("CVE-2021-44228")
    expect(page.locator(".ref-item")).to_have_count(1)
    page.locator(".ref-item").click()
    expect(dialog).to_contain_text("CVE-2021-44228")
    page.keyboard.press("Escape")
    page.locator(".choice-tabs button").filter(has_text="Malware profiles").click()
    page.get_by_label("Search catalog").fill("WannaCry")
    expect(page.locator(".ref-item").first).to_be_visible()
    toggle = page.get_by_role("switch", name="Database matching")
    toggle.click()
    expect(toggle).to_have_attribute("aria-checked", "false")
    toggle.click()
    expect(toggle).to_have_attribute("aria-checked", "true")
    print(
        "ok  database, safe test fingerprint, case search, catalog paging, matching toggle"
    )
    nav(page, "Decision lists")
    button(page, "Add entry").click()
    dialog.get_by_label("IP address, domain or SHA-256").fill("console.example.invalid")
    dialog.get_by_label("Reason (optional)").fill("Training example")
    button(dialog, "Whitelist").click()
    button(dialog, "Add to whitelist").click()
    expect(page.locator(".decision-entry")).to_contain_text("console.example.invalid")
    button(page, "Run simulation").click()
    button(page, "Review test alert").click()
    button(dialog, "Confirm threat").click()
    expect(dialog.locator(".training-result")).to_contain_text("+1 reward")
    button(dialog, "View blacklist").click()
    expect(page.locator(".decision-entry")).to_have_count(1)
    page.locator(".choice-tabs button").filter(has_text="All entries").click()
    expect(page.locator(".decision-entry")).to_have_count(2)
    page.mouse.move(0, 0)
    page.screenshot(path=shots / "decision-lists.png", full_page=True)
    nav(page, "Firewall")
    expect(page.locator(".rule-expiry")).to_contain_text("TCP/443")
    page.screenshot(path=shots / "temporary-rule.png")
    nav(page, "Decision lists")
    button(page, "Move to whitelist").click()
    button(dialog, "Move to whitelist").click()
    expect(page.locator(".decision-entry .badge.safe")).to_have_count(2)
    button(page, "Run simulation").click()
    expect(page.locator(".drill")).to_contain_text("whitelist excluded")
    nav(page, "Firewall")
    expect(page.locator(".rule-expiry")).to_have_count(0)
    nav(page, "Decision lists")
    page.get_by_label("Search decisions").fill("Training example")
    expect(page.locator(".decision-entry")).to_have_count(1)
    button(page, "Remove console.example.invalid").click()
    button(dialog, "Remove decision").click()
    expect(page.locator(".decision-entry")).to_have_count(0)
    nav(page, "Threat library")
    button(page, "Matches").click()
    expect(page.locator(".chips")).to_contain_text("Database match")
    expect(page.locator("tbody tr").first).to_be_visible()
    page.locator("tbody tr").first.click()
    expect(dialog).to_contain_text("Harmless domain test")
    page.keyboard.press("Escape")
    print(
        "ok  manual list entries, simulated TCP block, correction, whitelist precedence and matches"
    )


def family(page):
    nav(page, "Parental controls")
    expect(page.locator(".family-category")).to_have_count(5)
    button(page, "Try sample PIN").click()
    toggle = lambda name: page.get_by_role("switch", name=name, exact=True)
    expect(toggle("Threat site blocking")).to_have_attribute("aria-checked", "true")
    toggle("Threat site blocking").click()
    expect(toggle("Threat site blocking")).to_have_attribute("aria-checked", "false")
    toggle("Threat site blocking").click()
    toggle("Website restrictions").click()
    toggle("Gambling").click()
    toggle("Adult content").click()
    toggle("Social networks").click()
    page.get_by_label("Restricted sites").fill("example.invalid")
    page.get_by_label("Always allowed").fill("study.example.invalid")
    toggle("Use schedule").click()
    button(page, "Add time window").click()
    button(page, "Remove window 2").click()
    button(page, "Friday").click()
    expect(button(page, "Friday")).to_have_attribute("aria-pressed", "true")
    site = page.get_by_label("Test hostname")
    site.fill("game.example.invalid")
    page.get_by_label("Test day").select_option("1")
    page.get_by_label("Time", exact=True).fill("01:30")
    button(page, "Check family rules").click()
    expect(page.locator(".lookup-result")).to_contain_text("Would restrict")
    page.get_by_label("Time", exact=True).fill("09:30")
    button(page, "Check family rules").click()
    expect(page.locator(".lookup-result")).to_contain_text(
        "outside the selected schedule"
    )
    site.fill("study.example.invalid")
    page.get_by_label("Time", exact=True).fill("22:15")
    button(page, "Check family rules").click()
    expect(page.locator(".lookup-result")).to_contain_text("allowed site")
    button(page, "Save changes").click()
    expect(button(page, "Save changes")).to_be_disabled()
    expect(page.locator(".family-master")).to_contain_text("Scheduled")
    page.mouse.move(0, 0)
    page.evaluate("window.scrollTo(0,0)")
    if button(page, "Dismiss").is_visible():
        button(page, "Dismiss").click()
    page.screenshot(path=shots / "family-controls.png", full_page=True)
    button(page, "Setup guide").click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_contain_text("Load the extension")
    expect(button(dialog, "Download companion")).to_have_count(0)
    page.keyboard.press("Escape")
    page.locator(".family-actions .button").click()
    button(page, "Try sample PIN").click()
    expect(toggle("Gambling")).to_have_attribute("aria-checked", "true")
    expect(page.get_by_label("Restricted sites")).to_have_value("example.invalid")
    toggle("Gambling").click()
    button(page, "Discard").click()
    expect(toggle("Gambling")).to_have_attribute("aria-checked", "true")
    page.locator(".family-actions .button").click()
    print(
        "ok  family access, categories, custom sites, exceptions, overnight schedule and lock"
    )


def network(page):
    nav(page, "Home network")
    devices = page.locator(".lan-device")
    dialog = page.get_by_role("dialog")
    expect(devices).to_have_count(6)
    expect(page.locator(".lan-hint")).to_contain_text("1 device needs review")
    page.mouse.move(0, 0)
    page.evaluate("window.scrollTo(0,0)")
    page.screenshot(path=shots / "home-network.png", full_page=True)
    button(page, "Router setup").click()
    selector = page.get_by_label("Router type")
    expect(selector).to_have_value("unknown")
    button(dialog, "Show me how").click()
    expect(dialog).to_contain_text("Find the box")
    button(dialog, "Back").click()
    selector.select_option("isp")
    button(dialog, "Show me how").click()
    expect(dialog).to_contain_text("provider")
    button(dialog, "Back").click()
    selector.select_option("fritz")
    button(dialog, "Show me how").click()
    expect(dialog).to_contain_text("TR-064")
    expect(dialog.locator("input[type=password]")).to_have_count(0)
    page.keyboard.press("Escape")
    query = page.get_by_label("Find device")
    query.fill("Family tablet")
    expect(devices).to_have_count(1)
    button(page, "Pause").click()
    expect(dialog).to_contain_text("Simulation only")
    button(dialog, "Cancel").click()
    button(page, "Pause").click()
    button(dialog, "Pause internet").click()
    button(page, "Resume").click()
    button(dialog, "Resume internet").click()
    button(page, "Manage Family tablet").click()
    dialog.get_by_label("Device name").fill("Homework tablet")
    dialog.get_by_role("switch", name="Keep connected").click()
    button(dialog, "Save device").click()
    expect(dialog).to_have_count(0)
    query.fill("Homework")
    expect(devices).to_have_count(1)
    expect(button(page, "Pause")).to_have_count(0)
    query.fill("")
    button(page, "Manage Device 26:31").click()
    dialog.get_by_role("switch", name="Known device").click()
    button(dialog, "Save device").click()
    expect(page.locator(".lan-hint")).to_contain_text("No pending devices")
    watch = page.get_by_role("switch", name="Device watch")
    watch.click()
    button(dialog, "Pause device watch").click()
    expect(watch).to_have_attribute("aria-checked", "false")
    watch.click()
    button(dialog, "Enable device watch").click()
    expect(watch).to_have_attribute("aria-checked", "true")
    button(page, "End pairing").click()
    button(dialog, "End pairing").click()
    expect(devices).to_have_count(5)
    expect(devices.first).to_contain_text("Seen here")
    expect(button(page, "Pause")).to_have_count(0)
    button(page, "Router setup").click()
    button(dialog, "Show me how").click()
    button(dialog, "Pair sample router").click()
    button(dialog, "Connect sample").click()
    expect(devices).to_have_count(6)
    expect(page.get_by_role("link", name="Open router settings")).to_have_count(0)
    print(
        "ok  guided router setup, review, pause, resume, device protection, watch and reconnection"
    )


def sweep(page, url):
    for width, height in [
        (1920, 1080),
        (1440, 900),
        (1280, 720),
        (1150, 800),
        (1024, 768),
        (860, 920),
        (768, 1024),
        (430, 880),
        (390, 844),
        (360, 800),
        (320, 700),
    ]:
        page.set_viewport_size({"width": width, "height": height})
        expect(page.locator(".flow-table tbody tr")).to_have_count(8)
        verify_window(page, "overview " + str(width))
    page.set_viewport_size({"width": 390, "height": 844})
    button(page, "Open menu").click()
    page.locator("nav a").filter(has_text="Threats").click()
    expect(page.locator("h1")).to_have_text("Threats")
    for name in [
        "alerts",
        "devices",
        "library",
        "lists",
        "family",
        "ids",
        "firewall",
        "settings",
        "ai",
        "map",
        "help",
        "traffic",
    ]:
        page.goto(url + "#/" + name)
        page.wait_for_timeout(175)
        verify_window(page, name)
        if name in ("alerts", "settings", "firewall", "ai", "library", "lists"):
            page.screenshot(path=shots / ("mobile-" + name + ".png"))
    page.goto(url + "#/devices")
    for width in [1440, 1280, 1150, 1024, 768, 430, 390, 320]:
        page.set_viewport_size({"width": width, "height": 844})
        expect(page.locator(".lan-device")).to_have_count(6)
        verify_window(page, "home network " + str(width))
        button(page, "Router setup").click()
        dialog = page.get_by_role("dialog")
        expect(dialog).to_be_visible()
        button(dialog, "Show me how").click()
        assert dialog.evaluate(
            "d=>d.scrollWidth<=d.clientWidth+1 && d.getBoundingClientRect().bottom<=innerHeight+1"
        )
        page.keyboard.press("Escape")
        expect(dialog).to_have_count(0)
        if width == 390:
            page.screenshot(path=shots / "mobile-devices.png", full_page=True)
    page.goto(url + "#/family")
    button(page, "Try sample PIN").click()
    for width in [390, 320, 768, 1024, 1280]:
        page.set_viewport_size({"width": width, "height": 844})
        expect(page.locator(".family-week")).to_be_visible()
        verify_window(page, "mobile parent editor " + str(width))
        if width == 390:
            page.screenshot(path=shots / "mobile-family.png", full_page=True)
    print("ok  11 viewports from 320 to 1920 px and all mobile pages")


def replay(page, url):
    page.goto(url)
    expect(page.locator(".demo-tag")).to_have_text("Replay")
    nav(page, "Home network")
    expect(page.locator("main")).to_contain_text("Router access is off during replay")
    page.locator("nav a").filter(has_text="Overview").click()
    expect(page.locator("h1")).to_have_text("Network overview")
    expect(page.locator(".system-warning")).to_contain_text("86 device packets")
    assert "key=" not in page.url
    button(page, "Device and data source").click()
    expect(page.get_by_role("dialog")).to_contain_text("192.0.2.25, 2001:db8::25")
    page.keyboard.press("Escape")
    expect(page.locator(".metric-number").nth(0)).not_to_have_text("0 B")
    nav(page, "Traffic log")
    page.get_by_label("Search traffic").fill("verify-account-login")
    expect(page.locator("tbody tr")).to_have_count(2)
    page.locator("tbody tr").first.click()
    expect(page.get_by_role("dialog")).to_contain_text("Possible phishing domain")
    button(page, "Block IP").click()
    expect(page.get_by_role("dialog").last).to_contain_text("Firewall control is off")
    expect(button(page.get_by_role("dialog").last, "Block IP")).to_be_disabled()
    page.keyboard.press("Escape")
    page.keyboard.press("Escape")
    nav(page, "Threat library")
    page.get_by_label("Select a local file").set_input_files(
        str(root / "examples" / "test-fingerprint.txt")
    )
    expect(page.locator(".lookup-result")).to_contain_text("Harmless test match")
    page.get_by_label("Select a local file").set_input_files(
        str(root / "examples" / "offline.pcap")
    )
    expect(page.locator(".lookup-result")).to_contain_text("No match in this snapshot")
    print(
        "ok  authenticated PCAP session, domain evidence, browser SHA-256 check and no firewall access"
    )


if __name__ == "__main__":
    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path=os.environ.get("CHROMIUM", "/usr/bin/chromium"),
            args=["--disable-dev-shm-usage"],
        )
        errors = []
        page = browser.new_page(
            viewport={"width": 1440, "height": 900}, timezone_id="America/Los_Angeles"
        )
        page.set_default_timeout(5000)
        page.on("pageerror", lambda e: errors.append(str(e)))
        try:
            with server() as url:
                check(page, url)
                protection(page)
                family(page)
                network(page)
                page.goto(url + "#/overview")
                sweep(page, url)
            with server(
                "--pcap",
                "examples/offline.pcap",
                "--local-ip",
                "192.0.2.25,2001:db8::25",
            ) as url:
                replay(page, url)
            snort = os.environ.get("NETSCOPE_TEST_SNORT")
            config = os.environ.get("NETSCOPE_TEST_SNORT_CONFIG")
            if snort and config:
                page.set_viewport_size({"width": 1440, "height": 900})
                with server(
                    "--pcap",
                    "examples/offline.pcap",
                    "--local-ip",
                    "192.0.2.25,2001:db8::25",
                    "--snort-bin",
                    snort,
                    "--snort-config",
                    config,
                    "--snort-rules",
                    "examples/offline.rules",
                ) as url:
                    page.goto(url)
                    nav(page, "Snort IDS")
                    expect(page.locator(".source-banner")).to_contain_text(
                        "returned 1 alert.", timeout=20000
                    )
                    expect(page.locator("tbody tr")).to_have_count(1)
                    expect(page.locator("tbody")).to_contain_text(
                        "NetScope offline DNS check"
                    )
                    expect(page.locator(".table-foot")).to_contain_text("1 record")
                    expect(page.locator(".sub-tools .muted")).to_have_text("1 alert")
                    page.mouse.move(0, 0)
                    page.screenshot(path=shots / "snort-box.png")
                    page.locator("tbody tr").first.click()
                    expect(page.get_by_role("dialog")).to_contain_text("1:1001001:1")
                    print("ok  managed Snort 3 offline replay in the browser")
            assert not errors, errors
        except Exception:
            page.screenshot(path=shots / "e2e-failure.png")
            print("page errors", errors)
            raise
        finally:
            browser.close()
