"""Optional maintainer step. Fetch only pinned EMBER2024 feature/label metadata.

No malware, original files, content or executable code are fetched. The release
includes the output index, so normal builds and clients never run this script.
Intermediate JSONL files keep only a SHA-256 digest and defensive labels.
"""

import argparse
import hashlib
import json
from pathlib import Path
import re
import tempfile
import urllib.request
import zipfile


FILES = json.loads(Path(__file__).with_name("ember2024.json").read_text())
SOURCE = "https://huggingface.co/datasets/joyce8/EMBER2024/resolve/main/"


def extract(z, target):
    total, kept = 0, 0
    with (
        target.open("w", encoding="utf-8", newline="\n") as out,
        zipfile.ZipFile(z) as data,
    ):
        for name in data.namelist():
            if not name.endswith(".jsonl"):
                raise ValueError("Unexpected archive member")
            with data.open(name) as stream:
                for line in stream:
                    # Ignore feature arrays, function attributes and other annotations.
                    start, sep, _ = line.partition(b', "histogram":')
                    row = json.loads(start + b"}" if sep else line)
                    total += 1
                    if row["label"] != 1:
                        continue
                    digest = row["sha256"].lower()
                    if not re.fullmatch(r"[0-9a-f]{64}", digest):
                        raise ValueError("Malformed SHA-256")
                    family = (
                        row.get("family")
                        if (row.get("family_confidence") or 0) >= 0.5
                        else ""
                    )
                    data_row = [
                        digest,
                        row["file_type"],
                        family or "",
                        row.get("behavior") or [],
                        row.get("detection_ratio") or "",
                    ]
                    out.write(json.dumps(data_row, separators=(",", ":")) + "\n")
                    kept += 1
    print(target.stem, kept, "malicious labels out of", total, flush=True)


def fetch(workdir, name):
    target = workdir / (name + ".jsonl")
    if target.exists():
        return
    print("Preparing", name, flush=True)
    with tempfile.TemporaryFile(dir=workdir) as tmp:
        buf = workdir / name
        if buf.is_file():
            with buf.open("rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() != FILES[name]:
                    raise ValueError("Unexpected source digest for " + name)
            source = buf
        else:
            h = hashlib.sha256()
            with urllib.request.urlopen(SOURCE + name, timeout=180) as r:
                while b := r.read(2**20):
                    tmp.write(b)
                    h.update(b)
                    if tmp.tell() > 13_000_000_000:
                        raise ValueError("File exceeds expected size")
                    if tmp.tell() % (512 * 2**20) == 0:
                        print(name, tmp.tell() // 2**20, "MiB", flush=True)
            if h.hexdigest() != FILES[name]:
                raise ValueError("Unexpected source digest for " + name)
            tmp.seek(0)
            source = tmp
        temp = target.with_suffix(".part")
        extract(source, temp)
        temp.replace(target)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("workdir", type=Path)
    p.add_argument("--only", nargs="+", choices=FILES)
    args = p.parse_args()
    args.workdir.mkdir(parents=True, exist_ok=True)
    for archive in args.only or FILES:
        fetch(args.workdir, archive)
