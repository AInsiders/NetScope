"""Build the passive reference supplement from checksum-pinned metadata only.

For maintainers. No executables, samples, instructions, contact data, payment
details, ransom-note contents, live indicators or third-party links are copied.
An ordinary build and all lookups use the bundled result offline.
"""
import argparse
import collections
import gzip
import hashlib
import json
from pathlib import Path
import re
import unicodedata
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1] / "threatdb"
SOURCES = json.loads((ROOT / "research-sources.json").read_bytes())
CATEGORIES = {
    "ransomware": "Ransomware", "rat": "Remote access",
    "stealer": "Information theft", "banker": "Banking threats",
    "botnet": "Botnet", "wiper": "Data destruction",
    "backdoor": "Backdoor", "android": "Android threats",
}
ROLES = {
    "T1486": "File encryption for impact", "T1490": "Recovery disruption",
    "T1485": "Data destruction", "T1561": "Data destruction",
    "T1489": "Service disruption", "T1555": "Information theft",
    "T1539": "Information theft", "T1003": "Credential theft",
    "T1113": "Screen capture", "T1056": "Input capture",
    "T1123": "Microphone access", "T1496": "Resource abuse",
    "T1021": "Remote access", "T1090": "Proxy traffic",
    "T1566": "Phishing", "T1041": "Data transfer", "T1567": "Data transfer",
    "T1105": "File transfer", "T1071": "Remote communication",
    "T1110": "Login attempts", "T1083": "File discovery",
    "T1135": "Network share discovery", "T1046": "Network discovery",
    "T1657": "Financial theft", "T1513": "Screen capture",
    "T1471": "File encryption for impact",
}


def checked(cache, name, fetch):
    source = SOURCES[name]
    dest = cache / name
    if not re.fullmatch(r"[\w.-]+", name) or ".." in name:
        raise ValueError("invalid input name")
    if not dest.is_file() and fetch:
        repo, rev, path = source["repo"], source["commit"], source["path"]
        if (repo not in ("MISP/misp-galaxy", "mitre-attack/attack-stix-data", "eset/malware-ioc")
                or not re.fullmatch("[a-f0-9]{40}", rev) or ".." in path
                or not path.endswith((".sha256", ".json", "LICENSE", "LICENSE.md"))):
            raise ValueError("unexpected metadata source")
        url = f"https://raw.githubusercontent.com/{repo}/{rev}/" + urllib.parse.quote(path)
        with urllib.request.urlopen(url, timeout=120) as r:
            if r.geturl() != url:
                raise ValueError("unexpected redirect")
            b = r.read(source["bytes"] + 1)
    else:
        b = dest.read_bytes()
    if len(b) != source["bytes"] or hashlib.sha256(b).hexdigest() != source["sha256"]:
        raise ValueError(f"unexpected data for {name}")
    if not dest.exists():
        dest.write_bytes(b)
    return b


def clean(value, limit=100):
    if not isinstance(value, str):
        return ""
    s = " ".join(unicodedata.normalize("NFC", value).split())
    if (not s or len(s) > limit or not s.isprintable() or
        re.search(r"(?i)(?:[@<>/\\]|www\.|\.onion|https?:|\.com\b|\.net\b|\.org\b|\.ru\b|\.xyz\b|\b[0-9a-f]{24,})", s)):
        return ""
    return s


def select(meta, keys, pattern=None):
    result = set()
    for k in keys:
        values = meta.get(k, [])
        if not isinstance(values, list):
            values = [values]
        for v in values:
            s = clean(v)
            if s and (not pattern or re.fullmatch(pattern, s, re.IGNORECASE)):
                result.add(s)
    return sorted(result)[:32]


def clusters(load):
    groups = {"ransomware": [], "additional": []}
    for code, label in CATEGORIES.items():
        for item in json.loads(load(code + ".json"))["values"]:
            meta = item.get("meta") or {}
            name = clean(item["value"])
            if not name:
                # Keep the MISP reference but omit contact-based identifiers.
                name = label + " (identifier withheld)"
            row = {"id": item["uuid"], "name": name, "source": "MISP Galaxy",
                   "tags": [label], "aliases": select(meta, ["synonyms"])}
            if code == "ransomware":
                row["ransomware"] = True
                row["extensions"] = select(meta, ["extensions", "extension"],
                                           r"\.[\w-]{1,24}(?:\.[\w-]{1,24}){0,2}")
                row["notes"] = select(meta, ["ransomnotes-filenames", "ransomnotes-filesnames",
                                             "ransomenotes-files", "ransomnotes-files"],
                                      r"[\w \-~.,#!_()+]{1,90}\.(?:txt|html?|hta|rtf|pdf|url|png|bmp|jpg|vbs)")
                groups["ransomware"].append(row)
            else:
                if code == "android":
                    row["platforms"] = ["Android"]
                groups["additional"].append(row)
    for records in groups.values():
        records.sort(key=lambda r: (r["name"].casefold(), r["id"]))
    return groups


def ext(obj, pattern):
    for ref in obj.get("external_references", []):
        ident = ref.get("external_id", "")
        if re.fullmatch(pattern, ident):
            return ident
    return ""


def behavior_links(load):
    links = collections.defaultdict(set)
    for name in ("mitre.json", "mitre-mobile.json", "mitre-ics.json"):
        entries = [i for i in json.loads(load(name))["objects"]
                   if not i.get("revoked") and not i.get("x_mitre_deprecated")]
        software = {i["id"]: ext(i, r"S\d{4,6}") for i in entries if i["type"] == "malware"}
        patterns = {i["id"]: (ext(i, r"T\d{4}(?:\.\d{3})?"), i["name"])
                    for i in entries if i["type"] == "attack-pattern"}
        for i in entries:
            if i["type"] != "relationship" or i.get("relationship_type") != "uses":
                continue
            sid = software.get(i["source_ref"])
            target = patterns.get(i["target_ref"])
            if sid and target and target[0]:
                links[sid].add(target)
        del entries
    existing = json.loads(gzip.decompress((ROOT / "data/catalog.json.gz").read_bytes()))
    known = {i["id"] for i in existing["malware"] if i["source"] == "MITRE ATT&CK"}
    out = {}
    for sid, items in sorted(links.items()):
        if sid not in known:
            continue
        tags = sorted({ROLES[t] for technique, _ in items
                       if (t := technique.split(".")[0]) in ROLES})
        out[sid] = {"tags": tags, "techniques": sorted({k + " · " + v for k, v in items})}
    return out


def research_hashes(load):
    hits = collections.defaultdict(set)
    for name, source in sorted(SOURCES.items()):
        if not name.endswith(".sha256"):
            continue
        report = source["path"].split("/")[0].replace("_", " ")
        if not clean(report):
            raise ValueError("invalid report name")
        for raw in load(name).splitlines():
            digest = raw.strip().decode("ascii").lower()
            if not digest:
                continue
            if not re.fullmatch("[a-f0-9]{64}", digest) or len(set(digest)) < 8:
                raise ValueError("invalid indicator")
            hits[bytes.fromhex(digest)].add(report)
    # Count only hashes absent from the original EMBER binary index.
    base = (ROOT / "data/files.bin").read_bytes()
    for pos in range(0, len(base), 36):
        hits.pop(base[pos:pos + 32], None)
    return {key.hex(): sorted(val) for key, val in sorted(hits.items())}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("cache", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--fetch", action="store_true")
    args = p.parse_args()
    args.cache.mkdir(exist_ok=True)
    args.output.mkdir(exist_ok=True)
    def load(name):
        return checked(args.cache, name, args.fetch)
    for source, name in [("eset-LICENSE.txt", "ESET-indicators.txt"),
                         ("misp-LICENSE.md", "MISP-indicators.txt")]:
        if load(source) != (ROOT / "licenses" / name).read_bytes():
            raise ValueError("attribution mismatch")
    result = clusters(load)
    result["behavior"] = behavior_links(load)
    result["indicators"] = research_hashes(load)
    info = {k: len(v) for k, v in result.items()}
    info["links"] = sum(len(i["techniques"]) for i in result["behavior"].values())
    info["extensions"] = sum(len(i["extensions"]) for i in result["ransomware"])
    info["notes"] = sum(len(i["notes"]) for i in result["ransomware"])
    info["snapshot"] = "2026-12-15"
    info["schema"] = 1
    body = json.dumps(result, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    dst = args.output / "research.json.gz"
    with dst.open("wb") as f, gzip.GzipFile(filename="", fileobj=f, mode="wb", mtime=0) as gz:
        gz.write(body)
    info["sha256"] = hashlib.sha256(dst.read_bytes()).hexdigest()
    (args.output / "research.json").write_bytes((json.dumps(info, sort_keys=True, indent=2) + "\n").encode())
    print(info)


if __name__ == "__main__":
    main()
