"""Test the actual exported add-on in a clean disposable Chromium profile.

Uses only a loopback simulated NetScope server, local rule diagnostics, and
reserved .invalid names. No real browsing, DNS changes or OS filters.
"""

from pathlib import Path
import json
import gzip
import os
import subprocess
import tempfile
import urllib.request
from zipfile import ZipFile
from io import BytesIO
from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parents[1]


def main(tmp, p):
    binary = tmp / "netscope-test"
    subprocess.run(["go", "test", "-c", "-o", str(binary), "."], cwd=root, check=True)
    proc = subprocess.Popen(
        [str(binary), "-test.run=^TestCompanionLoopback$", "-test.timeout=100s"],
        cwd=root,
        env={**os.environ, "NETSCOPE_COMPANION_TEST": "1"},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        line = proc.stdout.readline().strip()
        assert line.startswith("FamilyTest http://127.0.0.1:"), line
        url, key = line.split()[1].split("/#key=")

        def request(data=None, bundle=False, path="/api/family"):
            req = urllib.request.Request(
                url + path + ("/bundle" if bundle else ""),
                data=json.dumps(data).encode() if data else None,
                headers={
                    "Authorization": "Bearer " + key,
                    "X-NetScope": "1",
                    "Content-Type": "application/json",
                },
            )
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.read() if bundle else json.load(r)

        setup = request({"action": "setup", "newPin": "721651"})
        session = setup["session"]
        policy = setup["policy"]
        assert policy["webGuard"]
        request(
            {"choice": "threat", "target": "blocked.example.invalid"}, path="/api/list"
        )
        request(
            {"choice": "safe", "target": "school.blocked.example.invalid"},
            path="/api/list",
        )
        request({"choice": "threat", "target": "another.invalid"}, path="/api/list")
        policy.update(
            enabled=True,
            categories=["games", "social", "gambling", "video", "adult"],
            allow=["study.example.invalid", "use.blocked.example.invalid"],
            deny=["example.invalid"],
        )
        first = request({"action": "save", "session": session, "policy": policy})
        data = request({"session": session}, True)
        folder = tmp / "extension"
        with ZipFile(BytesIO(data)) as z:
            assert not z.testzip()
            z.extractall(folder)
        profile = tmp / "profile"
        chrome = p.chromium.launch_persistent_context(
            user_data_dir=str(profile),
            executable_path=os.environ.get("CHROMIUM", p.chromium.executable_path),
            headless=True,
            ignore_default_args=["--disable-extensions"],
            args=[
                "--disable-dev-shm-usage",
                "--disable-extensions-except=" + str(folder),
                "--load-extension=" + str(folder),
            ],
            timeout=20000,
        )
        try:
            worker = (
                chrome.service_workers[0]
                if chrome.service_workers
                else chrome.wait_for_event("serviceworker", timeout=15000)
            )
            assert worker.url.startswith("chrome-extension://")
            page = chrome.new_page()
            page.goto(worker.url.replace("worker.js", "status.html"))
            page.locator("#refresh").click()
            page.locator("#refresh:enabled").wait_for()
            assert page.locator("#state").inner_text() == "Restrictions active", (
                page.locator("body").inner_text()
            )
            state = request()
            assert (
                state["enabled"]
                and state["paired"]
                and state["applied"] == 2
                and not state["problem"]
            ), state
            assert (
                state["webReady"]
                and state["webCurrent"]
                and state["webCount"] >= 800000
            )
            assert "Threat blocking on" in page.locator("#web").inner_text()
            active = worker.evaluate(
                "chrome.declarativeNetRequest.getEnabledRulesets()"
            )
            assert len(active) == 5, active

            def matching(host):
                return worker.evaluate(
                    """async site=> (await chrome.declarativeNetRequest.testMatchOutcome({type:"main_frame",url:"https://"+site+"/"})).matchedRules""",
                    host,
                )

            # testMatchOutcome evaluates local rule data and never visits a site.
            assert matching("example.invalid")[0]["ruleId"] == 2
            assert matching("study.example.invalid")[0]["ruleId"] == 1
            assert not matching("different.invalid")
            assert any(m["rulesetId"] == "games" for m in matching("www.roblox.com"))
            with gzip.open(root / "threatdb/data/tif.txt.gz", "rt") as src:
                listed = next(
                    line.strip()[2:]
                    for line in src
                    if line.startswith("*.") and line[2].isalpha() and len(line) < 45
                )
            assert matching(listed)[0]["ruleId"] >= 40000
            assert matching("use.blocked.example.invalid")[0]["ruleId"] >= 100
            assert matching("school.blocked.example.invalid")[0]["ruleId"] == 2
            print(
                "ok  complete signed threat list loaded, family exceptions cannot disable threat blocks and vice versa",
                flush=True,
            )
            print(
                "ok  installed family companion, signed local sync and all five category rulesets",
                flush=True,
            )
            print(
                "ok  custom restrictions, subdomain exception and unrelated hostname",
                flush=True,
            )
            second = first["policy"]
            second.update(enabled=False)
            request({"action": "save", "session": session, "policy": second})
            page.locator("#refresh").click()
            page.locator("#refresh:enabled").wait_for()
            assert page.locator("#state").inner_text() == "Restrictions off"
            assert not worker.evaluate(
                "chrome.declarativeNetRequest.getEnabledRulesets()"
            )
            assert not matching("example.invalid")
            assert request()["applied"] == 3
            assert (
                matching(listed)
                and matching("use.blocked.example.invalid")
                and not matching("school.blocked.example.invalid")
            )
            print(
                "ok  disabling family restrictions left threat blocking active",
                flush=True,
            )
            entries = request(path="/api/lists")
            item = next(
                e for e in entries if e["key"] == "domain blocked.example.invalid"
            )
            request(
                {"choice": "safe", "key": item["key"], "ts": item["ts"]},
                path="/api/list",
            )
            assert not request()["webReady"]
            page.locator("#refresh").click()
            page.locator("#refresh:enabled").wait_for()
            assert request()["webReady"]
            assert not matching("use.blocked.example.invalid") and matching(
                "another.invalid"
            )
            print(
                "ok  corrected browser blacklist entry released just that domain",
                flush=True,
            )
            proc.stdin.write("stale\n")
            proc.stdin.flush()
            assert proc.stdout.readline().strip() == "fixture expired"
            page.locator("#refresh").click()
            page.locator("#refresh:enabled").wait_for()
            assert not request()["webCurrent"]
            assert "Personal blacklist only" in page.locator("#web").inner_text()
            assert not matching(listed) and matching("another.invalid")
            print(
                "ok  expired threat feed removed from browser with manual rule retained",
                flush=True,
            )
            second.update(webGuard=False, version=3)
            request({"action": "save", "session": session, "policy": second})
            page.locator("#refresh").click()
            page.locator("#refresh:enabled").wait_for()
            assert request()["applied"] == 4
            assert not matching("another.invalid")
            assert (
                worker.evaluate("chrome.declarativeNetRequest.getDynamicRules()") == []
            )
            print(
                "ok  disabling threat site blocking cleared remaining browser rules",
                flush=True,
            )
        finally:
            chrome.close()
    finally:
        if proc.poll() is None:
            proc.stdin.write("stop\n")
            proc.stdin.flush()
        assert proc.wait(timeout=10) == 0


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as p:
        main(Path(tmp), p)
