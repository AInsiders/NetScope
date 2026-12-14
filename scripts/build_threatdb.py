"""Build the embedded non-executable threat library from verified metadata only."""

import argparse
from collections import Counter, defaultdict
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import urllib.request

from extract_ember import FILES

ROOT = Path(__file__).resolve().parents[1] / "threatdb"
SOURCES = json.loads((ROOT / "sources.json").read_text())
SNAPSHOT = "2026-12-13"


def load(work, key, fetch):
    file = work / key
    spec = SOURCES[key]
    if not file.exists() and fetch:
        with urllib.request.urlopen(spec["url"], timeout=90) as r:
            file.write_bytes(r.read(128 << 20))
    raw = file.read_bytes()
    if hashlib.sha256(raw).hexdigest() != spec["sha256"]:
        raise ValueError(
            f"{key} has changed. Review and pin the new upstream snapshot first."
        )
    return raw


def encode(obj):
    return json.dumps(
        obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode()


def clean(name):
    return " ".join(name.split())[:240]


def profile(row):
    # Keep factual identifiers only. Do not bundle links, techniques or sample contents.
    code = next(
        x["external_id"]
        for x in row["external_references"]
        if x.get("source_name", "").startswith("mitre-") and "external_id" in x
    )
    return {
        "name": clean(row["name"]),
        "id": code,
        "source": "MITRE ATT&CK",
        "aliases": sorted(
            {
                clean(x)
                for x in row.get("x_mitre_aliases", [])
                if x.lower() != row["name"].lower()
            }
        ),
        "platforms": sorted(row.get("x_mitre_platforms", [])),
        "updated": row["modified"][:10],
    }


def build_catalog(source):
    mitre = {}
    for key in ["mitre.json", "mitre-mobile.json", "mitre-ics.json"]:
        for row in json.loads(source(key))["objects"]:
            if (
                row["type"] != "malware"
                or row.get("revoked")
                or row.get("x_mitre_deprecated")
            ):
                continue
            p = profile(row)
            if p["id"] in mitre:
                old = mitre[p["id"]]
                for field in ["platforms", "aliases"]:
                    p[field] = sorted(set(p[field] + old[field]))
                p["updated"] = max(old["updated"], p["updated"])
            mitre[p["id"]] = p
    # MISP Galaxy contributes defensive family names and synonyms under CC0.
    misp = []
    for v in json.loads(source("malpedia.json"))["values"]:
        aliases = sorted(
            {
                clean(s)
                for s in v.get("meta", {}).get("synonyms", [])
                if s and s.casefold() != v["value"].casefold()
            }
        )
        misp.append(
            {
                "name": clean(v["value"]),
                "aliases": aliases,
                "id": v["uuid"],
                "source": "MISP Galaxy",
                "platforms": [],
            }
        )
    malware = sorted(
        list(mitre.values()) + misp, key=lambda x: (x["name"].casefold(), x["source"])
    )
    kev = json.loads(source("cisa.json"))
    issues = []
    for row in kev["vulnerabilities"]:
        issues.append(
            {
                "id": row["cveID"],
                "name": clean(row["vulnerabilityName"]),
                "vendor": clean(row["vendorProject"]),
                "product": clean(row["product"]),
                "updated": row["dateAdded"],
                "ransomware": row["knownRansomwareCampaignUse"] == "Known",
                "source": "CISA KEV",
            }
        )
    if len({i["id"] for i in issues}) != kev["count"]:
        raise ValueError("Invalid CISA issue count")
    return {
        "malware": malware,
        "issues": sorted(issues, key=lambda x: x["updated"], reverse=True),
        "cisaVersion": kev["catalogVersion"],
    }


def build_files(work, output, manifest, partial):
    rows = {}
    tags = {}
    included = []
    for name in FILES:
        labels = work / (name + ".jsonl")
        if partial and not labels.exists():
            continue
        included.append(name)
        with labels.open(encoding="utf-8") as f:
            for line in f:
                hexhash, kind, family, behavior, ratio = json.loads(line)
                digest = bytes.fromhex(hexhash)
                if len(digest) != 32 or kind not in {
                    "Win32",
                    "Win64",
                    "ELF",
                    "PDF",
                    "Dot_Net",
                    "APK",
                }:
                    raise ValueError(f"Invalid metadata for {name}")
                if digest in rows:
                    continue
                if not re.fullmatch(r"[a-zA-Z0-9 _.-]{1,55}", family):
                    family = ""
                behavior = tuple(
                    sorted({s for s in behavior if re.fullmatch("[a-z0-9_-]{1,45}", s)})
                )
                tag = (family, kind, behavior)
                rows[digest] = tags.setdefault(tag, len(tags))
    if not rows:
        raise ValueError("Empty malware file index")
    with (output / "files.bin").open("wb") as out:
        for digest in sorted(rows):
            out.write(digest + struct.pack("<I", rows[digest]))
    totals = Counter(rows.values())
    families = defaultdict(Counter)
    kinds = Counter()
    behaviors = defaultdict(Counter)
    metadata = []
    for (family, kind, behavior), ident in tags.items():
        kind = {"Dot_Net": ".NET"}.get(kind, kind)
        metadata.append({"family": family, "platform": kind, "tags": behavior})
        kinds[kind] += totals[ident]
        if family:
            families[family][kind] += totals[ident]
            behaviors[family].update({b: totals[ident] for b in behavior})
    manifest.update(
        {
            "files": len(rows),
            "kinds": kinds,
            "families": len(families),
            "ember": included,
        }
    )
    profiles = [
        {
            "name": family,
            "count": sum(counts.values()),
            "platforms": sorted(counts),
            "tags": [k for k, _ in behaviors[family].most_common(5)],
            "source": "EMBER2024",
        }
        for family, counts in families.items()
    ]
    profiles.sort(key=lambda x: (-x["count"], x["name"]))
    return {"labels": metadata, "families": profiles}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("workdir", type=Path)
    p.add_argument("--fetch", action="store_true")
    p.add_argument(
        "--partial",
        action="store_true",
        help="Use available metadata during development only",
    )
    args = p.parse_args()
    work = args.workdir
    output = ROOT / "data"
    output.mkdir(exist_ok=True)

    def read(key):
        return load(work, key, args.fetch)

    def save(name, raw):
        (output / name).write_bytes(gzip.compress(raw, compresslevel=9, mtime=0))

    manifest = {"version": 1, "snapshot": SNAPSHOT}
    for key in ("tif.txt", "tif-ips.txt"):
        raw = read(key)
        save(key + ".gz", raw)
        manifest["domains" if key == "tif.txt" else "addresses"] = sum(
            bool(line) and not line.startswith(b"#") for line in raw.splitlines()
        )
    for key in ("nsfw.txt", "gambling.medium.txt", "social.txt"):
        save(key + ".gz", read(key))
    catalog = build_catalog(read)
    manifest["malware"] = len(catalog["malware"])
    manifest["issues"] = len(catalog["issues"])
    manifest["cisaVersion"] = catalog["cisaVersion"]
    catalog.update(build_files(work, output, manifest, args.partial))
    save("catalog.json.gz", encode(catalog))
    manifest["checksums"] = {
        key: hashlib.sha256((output / key).read_bytes()).hexdigest()
        for key in ["tif.txt.gz", "tif-ips.txt.gz", "catalog.json.gz", "files.bin"]
    }
    (output / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    )
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
