"""Create per-platform release archives using explicit file allowlists."""

from __future__ import annotations

import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import shutil
import subprocess
import tempfile
import os
import gzip
import tarfile
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

os.umask(0o022)
root = Path(__file__).resolve().parents[1]
build = root / "build"
cli = argparse.ArgumentParser()
cli.add_argument("--out", type=Path, default=build / "release")
cli.add_argument("--snort-sources", type=Path)
args = cli.parse_args()
out = args.out.resolve()
out.mkdir(exist_ok=True, parents=True)
artifacts = []


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def archive(filename, base, files):
    target = out / filename
    items = []
    for name, src in sorted(files.items()):
        data = src if isinstance(src, bytes) else src.read_bytes()
        mode = 0o755 if name.endswith((".sh", ".exe")) or name == "netscope" else 0o644
        items.append((base + "/" + name, data, mode))
    if filename.endswith(".zip"):
        with ZipFile(target, "w", compression=ZIP_DEFLATED, compresslevel=8) as z:
            for name, data, mode in items:
                entry = ZipInfo(name, (2026, 12, 13, 0, 0, 0))
                entry.create_system = 3
                entry.external_attr = (0o100000 | mode) << 16
                z.writestr(entry, data, compress_type=ZIP_DEFLATED)
        with ZipFile(target) as z:
            assert z.testzip() is None
    else:
        with tarfile.open(target, "w:gz", compresslevel=8) as tar:
            for name, data, mode in items:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = mode
                info.mtime = 1797120000
                tar.addfile(info, BytesIO(data))
        with tarfile.open(target) as tar:
            for name, data, _ in items:
                assert tar.extractfile(name).read() == data
    artifacts.append(target)
    print(filename, len(items), "files")


def tree(*directories):
    return {
        p.relative_to(root).as_posix(): p
        for sub in directories
        for p in (root / sub).rglob("*")
        if p.is_file()
        and not p.is_symlink()
        and "__pycache__" not in p.parts
        and p.suffix not in {".pyc", ".log", ".sqlite", ".db", ".env"}
    }


def copy(name, origin):
    target = out / name
    shutil.copyfile(origin, target)
    assert digest(target) == digest(origin)
    artifacts.append(target)


subprocess.run(["python3", "scripts/verify_snapshot.py"], cwd=root, check=True)
copy("NetScope-Setup-x64.msi", build / "NetScope-Setup-x64.msi")
copy("NetScope-Quick-Start.pdf", root / "docs/NetScope-Quick-Start.pdf")
docs = tree("docs")
docs.update(
    {
        n: root / n
        for n in [
            "README.md",
            "THIRD_PARTY_NOTICES.txt",
            "packaging/snort-box/README.md",
        ]
    }
)
samples = tree("examples")
archive(
    "NetScope-Windows-x64.zip",
    "NetScope-Windows-x64",
    {
        **docs,
        "NetScope.exe": build / "windows/NetScope.exe",
        "Getting started.txt": build / "windows/Getting started.txt",
        "System check.cmd": b'@echo off\r\n"%~dp0NetScope.exe" --doctor --save-report --open\r\n',
        "Protection.cmd": b'@echo off\r\n"%~dp0NetScope.exe" --autopilot --open\r\n',
        "Demo.cmd": b'@echo off\r\n"%~dp0NetScope.exe" --port 0 --open\r\n',
        "Offline checks.cmd": b'@echo off\r\n"%~dp0NetScope.exe" --self-test --save-report --open\r\n',
        "Home Network.cmd": b'@echo off\r\n"%~dp0NetScope.exe" --home --open\r\n',
        "Monitor.cmd": b'@echo off\r\n"%~dp0NetScope.exe" --observe --open\r\n',
        "Offline replay.cmd": b'@echo off\r\n"%~dp0NetScope.exe" --pcap "%~dp0offline.pcap" --local-ip 192.0.2.25,2001:db8::25 --port 0 --open\r\n',
        **{Path(n).name: v for n, v in samples.items()},
    },
)
archive(
    "NetScope-Linux-x64.tar.gz",
    "NetScope-Linux-x64",
    {
        **docs,
        **samples,
        "netscope": build / "linux/netscope",
        "start.sh": root / "packaging/linux/start.sh",
        "install.sh": root / "packaging/linux/install.sh",
        "uninstall.sh": root / "packaging/linux/uninstall.sh",
        "netscope.svg": root / "web/public/netscope.svg",
        "Getting started.txt": root / "packaging/linux/start.txt",
    },
)
# Use exactly the same tested Linux payload in the portable and setup files.
linux = out / "NetScope-Linux-x64.tar.gz"
run = out / "NetScope-Setup-Linux-x64.run"
header = (root / "packaging/linux/setup-header.sh").read_bytes()
assert header.count(b"@SHA256@") == 1
run.write_bytes(
    header.replace(b"@SHA256@", digest(linux).encode("ascii")) + linux.read_bytes()
)
run.chmod(0o755)
artifacts.append(run)

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    dest = path / "package"
    dest.mkdir()
    with tarfile.open(linux) as payload:
        payload.extractall(path, filter="data")
    folder = path / "NetScope-Linux-x64"
    subprocess.run(["sh", "install.sh", "--stage", str(dest)], check=True, cwd=folder)
    if shutil.which("desktop-file-validate"):
        subprocess.run(
            [
                "desktop-file-validate",
                *map(str, (dest / "usr/share/applications").glob("*.desktop")),
            ],
            check=True,
        )
    docsdir = dest / "usr/share/doc/netscope"
    docsdir.mkdir(parents=True)
    shutil.copyfile(root / "THIRD_PARTY_NOTICES.txt", docsdir / "copyright")
    for d in ("README.md", "docs/OPERATIONS.md", "docs/DATA-SOURCES.md"):
        (docsdir / (Path(d).name + ".gz")).write_bytes(
            gzip.compress((root / d).read_bytes(), mtime=0)
        )
    kb = sum((f.stat().st_size + 1023) // 1024 for f in dest.rglob("*") if f.is_file())
    control = dest / "DEBIAN"
    control.mkdir()
    (control / "control").write_text(
        f"""Package: netscope
Version: 1.1.0-1
Architecture: amd64
Section: net
Priority: optional
Maintainer: NetScope local build <netscope@example.invalid>
Installed-Size: {kb}
Recommends: xdg-utils, x-www-browser
Suggests: nftables, iptables
Description: Local traffic and intrusion detection dashboard
 Monitor host traffic and IDS records, check local threat indicators
 and learn from user reviews. Includes desktop launchers and offline tests.
 The package does not enable network services, filters or capture permissions.
""",
        encoding="utf-8",
    )
    deb = out / "NetScope-Setup-Linux-x64.deb"
    subprocess.run(
        [
            "dpkg-deb",
            "--build",
            "--root-owner-group",
            "-Zgzip",
            "-z6",
            str(dest),
            str(deb),
        ],
        check=True,
        env={**os.environ, "SOURCE_DATE_EPOCH": "1797120000"},
    )
    artifacts.append(deb)
source = {
    **docs,
    **samples,
    **tree(
        "home",
        "threatdb",
        "companion",
        "web/src",
        "web/scripts",
        "web/public",
        "web/dist",
        "packaging",
        "scripts",
        "tests",
    ),
}
source.update({f.name: f for f in root.glob("*.go")})
source.update(
    {
        n: root / n
        for n in [
            ".gitignore",
            "go.mod",
            "go.sum",
            "rsrc_windows_amd64.syso",
            "web/package.json",
            "web/package-lock.json",
            "web/tsconfig.json",
            "web/vite.config.mjs",
            "web/index.html",
            "web/.prettierrc.json",
        ]
    }
)
archive("NetScope-source.zip", "NetScope", source)
if args.snort_sources:
    lab = root / "packaging/snort-box"
    package = {f.name: f for f in lab.iterdir() if f.is_file()}
    package.update(samples)
    package.update(
        {
            "netscope": build / "linux/netscope",
            "THIRD_PARTY_NOTICES.txt": root / "THIRD_PARTY_NOTICES.txt",
        }
    )
    for line in (lab / "SHA256SUMS").read_text().splitlines():
        sha, name = line.split()
        f = args.snort_sources / name
        if digest(f) != sha:
            raise RuntimeError(f"Source hash differs for {name}")
        package[name] = f
        with tarfile.open(f, "r:gz") as tar:
            path = next(
                member
                for member in tar.getnames()
                if member.count("/") == 1 and member.endswith("/LICENSE")
            )
            package[name.split(".")[0] + "-LICENSE.txt"] = tar.extractfile(path).read()
    archive("NetScope-Snort-Lab-x64.tar.gz", "NetScope-Snort-Lab", package)
(out / "SHA256SUMS.txt").write_text(
    "".join(f"{digest(f)}  {f.name}\n" for f in sorted(artifacts)), encoding="ascii"
)
