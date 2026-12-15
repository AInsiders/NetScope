"""Refuse to emit a release with a partial or altered metadata snapshot."""

import json
import hashlib
import gzip
from pathlib import Path

root = Path(__file__).resolve().parents[1]
data = root / "threatdb" / "data"
source = json.loads((data.parent / "sources.json").read_text())
manifest = json.loads((data / "manifest.json").read_text())
expected = json.loads((root / "scripts" / "ember2024.json").read_text())


def require(ok, name):
    if not ok:
        raise ValueError(
            f"Snapshot mismatch for {name}. Review the data before packaging."
        )


require(sorted(manifest["ember"]) == sorted(expected), "EMBER2024 archives")
require(
    manifest["files"] == 1622315 == sum(manifest["kinds"].values()),
    "all six file formats",
)
require(
    (data / "files.bin").stat().st_size == manifest["files"] * 36, "fingerprint index"
)
for name, digest in manifest["checksums"].items():
    require(hashlib.sha256((data / name).read_bytes()).hexdigest() == digest, name)
for name in ("tif.txt", "tif-ips.txt", "gambling.medium.txt", "nsfw.txt", "social.txt"):
    require(
        hashlib.sha256(
            gzip.decompress((data / (name + ".gz")).read_bytes())
        ).hexdigest()
        == source[name]["sha256"],
        name,
    )
# Supplier snapshots, licensing and fitted parameters are immutable release
# inputs. Verify the reports too, so changed numbers cannot pass by keeping
# the same model payload.
pinned = {
    "scripts/ember2024.json": "2458ebce205d0042af2772e5267d4097bf8537e1c1cddcb1d32b3747a5018c02",
    "threatdb/licenses/ESET-indicators.txt": "995182e185856186fbbe49f150409ae026aa4cda7e94f83c6ed737cbb77fa9c7",
    "threatdb/data/research.json.gz": "371be5dd6a1ab0f6301fa029a570b6bdad823dff4fc418b3c5cd13d3f4eb1fc6",
    "threatdb/data/file-model.json.gz": "95b1944cd80f28e4810c62b953fb9f7ded118b2ae1091643cd860f9b7da2997b",
    "threatdb/licenses/MISP-indicators.txt": "0be58f55c1ba6b79f86e82401aa00f7394ddd75f846342149013edcf9a3f69fa",
    "threatdb/data/research.json": "69409ad1831c3a4d40ab84a2f4b8e572c542e1ec32c7c78f0008de3cd5cfa5ef",
    "threatdb/research-sources.json": "4bba5c1fa3f462c63f93989fe74f03a2f7aa206558ab340f53cdbb33b990da88",
    "threatdb/data/file-model.json": "a25b8c26ae314a20c77deab3dd8fe5e81519e665f0f6d27ecdcc035850faef4e"
}
for name, digest in pinned.items():
    require(hashlib.sha256((root / name).read_bytes()).hexdigest() == digest, name)
suppliers = json.loads((data.parent / "research-sources.json").read_bytes())
require(len(suppliers) == 165, "research provenance")
for name in ("research", "file-model"):
    report = json.loads((data / (name + ".json")).read_bytes())
    raw = (data / (name + ".json.gz")).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == report["sha256"], name)
    payload = json.loads(gzip.decompress(raw))
    if name == "research":
        for field in ("ransomware", "additional", "behavior", "indicators"):
            require(len(payload[field]) == report[field], field)
        require(manifest["files"] + report["indicators"] == 1628429, "file digests")
        require(sum(len(r["techniques"]) for r in payload["behavior"].values())
                == report["links"], "behavior references")
    else:
        require(len(payload["nodes"]) == report["nodes"]
                and len(payload["roots"]) == report["trees"]
                and payload["width"] == report["width"] == len(report["fields"])
                and payload["cutoff"] == report["cutoff"] > report["sensitive"],
                "file model")
print("Verified threat indexes, website lists, research metadata and local file model.")
