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
print("Verified all threat index files and website lists.")
