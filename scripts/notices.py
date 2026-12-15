"""Collect third-party notices for the libraries bundled into both binaries."""

import json
import os
from pathlib import Path
import subprocess

root = Path(__file__).resolve().parents[1]
os.chdir(root)
records = []


def add(title, content):
    records.append(title + "\n" + "-" * len(title) + "\n\n" + content.strip())


def go(*args, platform="linux"):
    return subprocess.check_output(
        ["go", *args],
        text=True,
        env={**os.environ, "CGO_ENABLED": "0", "GOARCH": "amd64", "GOOS": platform},
    ).strip()


def notices(path):
    files = [
        f
        for f in sorted(path.iterdir())
        if f.is_file()
        and (
            f.name.upper().startswith(("LICENSE", "NOTICE", "COPYING", "COPYRIGHT"))
            or (path.name.startswith("gopacket@") and f.name == "AUTHORS")
        )
    ]
    if not files:
        raise RuntimeError(f"Cannot find notices for {path.name}")
    return "\n\n".join(
        f.name + "\n\n" + f.read_text(encoding="utf-8", errors="replace").strip()
        for f in files
    )


add(
    "Go runtime and standard library " + go("env", "GOVERSION"),
    (Path(go("env", "GOROOT")) / "LICENSE").read_text(),
)
modules = {}
for platform in ["windows", "linux"]:
    listing = go(
        "list",
        "-deps",
        "-tags=desktop,production",
        "-buildvcs=false",
        "-f",
        "{{if .Module}}{{.Module.Path}}|{{.Module.Version}}|{{.Module.Dir}}{{end}}",
        ".",
        platform=platform,
    )
    for line in listing.splitlines():
        if line:
            name, version, folder = line.split("|")
            if name != "netscope":
                modules[f"{name} {version}"] = Path(folder)
for name, directory in sorted(modules.items()):
    add(name, notices(directory))
for module in (
    "react",
    "react-dom",
    "scheduler",
    "lucide-react",
    "flag-icons",
    "@fontsource-variable/inter",
    "@fontsource/jetbrains-mono",
    "world-atlas",
):
    directory = root / "web" / "node_modules" / module
    version = json.loads((directory / "package.json").read_text())["version"]
    add(f"{module} {version}", notices(directory))
add(
    "Map data",
    "The offline land mask was generated from Natural Earth public domain data via world-atlas. https://www.naturalearthdata.com/",
)
add(
    "Threat and category data",
    (root / "docs" / "DATA-SOURCES.md").read_text(encoding="utf-8"),
)
for notice in sorted((root / "threatdb" / "licenses").glob("*.txt")):
    add(notice.name, notice.read_text(encoding="utf-8"))
version = json.loads((root / "web" / "package.json").read_text(encoding="utf-8"))["version"]
text = f"NetScope Desktop {version}\nThird-party notices\n\n" + "\n\n".join(records) + "\n"
(root / "THIRD_PARTY_NOTICES.txt").write_text(text, encoding="utf-8")
print("Collected", len(records), "notices and attributions")
