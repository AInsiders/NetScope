"""Maintainer-only Windows training data preparation for NetScope.

Reads the seven pinned EMBER2024 metadata ZIPs directly, never extracts files
or reads executable samples. This is independent of the SHA-256 lookup table.
Run each archive once. Outputs are private build intermediates, never shipped.
"""
import argparse
import collections
import contextlib
import hashlib
import json
import math
from pathlib import Path
import struct
import sys
import zipfile

import orjson

SHARDS = 24
ARCHIVES = [f"{kind}_{phase}.zip" for kind in ("Win32", "Win64", "Dot_Net")
            for phase in ("train", "test")] + ["challenge.zip"]
PINS = json.loads(Path(__file__).with_name("ember2024.json").read_bytes())
OPTIONAL = ("major_linker_version", "minor_linker_version", "sizeof_code",
            "sizeof_initialized_data", "sizeof_uninitialized_data",
            "address_of_entrypoint", "base_of_code", "section_alignment",
            "major_operating_system_version", "minor_operating_system_version",
            "major_image_version", "minor_image_version",
            "major_subsystem_version", "minor_subsystem_version",
            "sizeof_image", "sizeof_headers", "sizeof_stack_reserve", "sizeof_stack_commit",
            "sizeof_heap_reserve", "sizeof_heap_commit", "number_of_rvas_and_sizes")
FLAGS = ("RELOCS_STRIPPED", "LINE_NUMS_STRIPPED", "LOCAL_SYMS_STRIPPED",
         "LARGE_ADDRESS_AWARE", "32BIT_MACHINE", "DEBUG_STRIPPED", "DLL")
DLL = ("HIGH_ENTROPY_VA", "DYNAMIC_BASE", "NX_COMPAT", "NO_SEH",
       "GUARD_CF", "TERMINAL_SERVER_AWARE")
DIRS = ("EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG",
        "TLS", "LOAD_CONFIG", "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR")
BYTES = (0, 1, 2, 3, 4, 8, 10, 13, 16, 32, 46, 48, 64, 65, 77, 80, 85, 90, 97,
         101, 111, 116, 127, 128, 144, 195, 204, 232, 233, 255)
FIELDS = ("file_size", "entropy", "byte_values", "dos_offset", "sections",
          "is64", "is_gui", "is_console", "is_native", "has_checksum",
          *OPTIONAL, *FLAGS, *DLL, *DIRS, "code_fraction", "image_ratio",
          "initialized_fraction", "entry_fraction", "largest_raw_fraction",
          "largest_virtual_fraction", "write_execute", "executable", "writable",
          "unnamed", "text", "resource", "data", "packed_names",
          *(f"band{i}" for i in range(32)), *(f"frequency{i}" for i in BYTES))
FORMAT = struct.Struct("<32sBBBB" + "f" * len(FIELDS))


def features(row):
    # Contract with web/src/fileFeatures.ts. No labels, signatures, time,
    # identity, strings, file hashes or family names enter the model.
    g, hist = row["general"], row["histogram"]
    c, o = row["header"]["coff"], row["header"]["optional"]
    s = row["section"]["sections"]
    size = g["size"]
    if (not g["is_pe"] or not 512 <= size <= 256 * 1024 * 1024 or
            len(hist) != 256 or sum(hist) != size or min(hist) < 0 or
            not 1 <= len(s) <= 96 or len(s) != c["number_of_sections"] or
            (c["machine"], o["magic"]) not in (("IMAGE_FILE_MACHINE_I386", 267),
                                              ("IMAGE_FILE_MACHINE_AMD64", 523))):
        return None
    pe = row["header"]["dos"]["e_lfanew"]
    opt = c["sizeof_optional_header"]
    if (pe < 64 or pe + 24 + opt + 40 * len(s) > size or
            opt < (112 if o["magic"] == 523 else 96) or not o["sizeof_image"] or
            any(i["size"] > size for i in s)):
        return None
    dirs = {d["name"]: d["size"] for d in row["datadirectories"] if d.get("name")}
    names = [i["name"].lower() for i in s]
    values = [
        size, round(g["entropy"], 5), sum(v > 0 for v in hist), pe, len(s),
        o["magic"] == 523,
        *(o["subsystem"] == "IMAGE_SUBSYSTEM_WINDOWS_" + x for x in ("GUI", "CUI")),
        o["subsystem"] == "IMAGE_SUBSYSTEM_NATIVE", o["checksum"] != 0,
        *(o[k] for k in OPTIONAL), *(k in c["characteristics"] for k in FLAGS),
        *(k in o["dll_characteristics"] for k in DLL), *(dirs.get(k, 0) for k in DIRS),
        o["sizeof_code"] / size, o["sizeof_image"] / size, o["sizeof_initialized_data"] / size,
        o["address_of_entrypoint"] / o["sizeof_image"], max(i["size"] for i in s) / size,
        max(i["vsize"] for i in s) / o["sizeof_image"],
        sum("MEM_EXECUTE" in i["props"] and "MEM_WRITE" in i["props"] for i in s),
        sum("MEM_EXECUTE" in i["props"] for i in s),
        sum("MEM_WRITE" in i["props"] for i in s),
        *(name in names for name in ("", ".text", ".rsrc", ".data")),
        any(n.startswith(("upx", ".upx", ".aspack", ".vmp")) for n in names),
        *(sum(hist[i:i+8]) / size for i in range(0, 256, 8)),
        *(hist[i] / size for i in BYTES),
    ]
    if len(values) != len(FIELDS):
        raise RuntimeError("feature schema mismatch")
    if any(not math.isfinite(v) or v < 0 or v > 2**64 for v in values):
        return None
    return values


def prepare(src, out):
    name = src.name
    if name not in ARCHIVES or sys.byteorder != "little":
        raise ValueError("expected a pinned Windows metadata archive on a little-endian host")
    with src.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != PINS[name]:
            raise ValueError("archive checksum mismatch")
    target = out / name[:-4]
    target.mkdir(exist_ok=False)
    counts = collections.Counter()
    with contextlib.ExitStack() as stack, zipfile.ZipFile(src) as z:
        parts = [stack.enter_context((target / f"{n:02}.bin").open("xb", buffering=131072))
                 for n in range(SHARDS)]
        for member in sorted(z.namelist()):
            if not member.endswith(".jsonl"):
                raise ValueError("unexpected metadata archive entry")
            with z.open(member) as stream:
                for line in stream:
                    row = orjson.loads(line)
                    counts["total"] += 1
                    if row["file_type"] not in ("Win32", "Win64", "Dot_Net"):
                        counts["other"] += 1
                        continue
                    try:
                        x = features(row)
                    except (KeyError, ValueError, TypeError, ZeroDivisionError, AttributeError):
                        x = None
                    if x is None:
                        counts["unsupported"] += 1
                        continue
                    key = bytes.fromhex(row["sha256"])
                    label = row["label"]
                    week = row["week_id"]
                    if len(key) != 32 or label not in (0, 1) or not 0 <= week < 64:
                        raise ValueError("invalid metadata")
                    if name != "challenge.zip" and (week < 52) != name.endswith("_train.zip"):
                        raise ValueError("unexpected time split")
                    category = ("Win32", "Win64", "Dot_Net").index(row["file_type"])
                    flags = int("ransom" in (row.get("behavior") or []))
                    parts[int.from_bytes(key[:4], "little") % SHARDS].write(
                        FORMAT.pack(key, label, week, category, flags, *x))
                    counts["malicious" if label else "benign"] += 1
    counts["width"] = len(FIELDS)
    print(name, dict(counts), flush=True)
    (target / "counts.json").write_text(json.dumps(counts, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("names", nargs="+", choices=ARCHIVES)
    args = parser.parse_args()
    for filename in args.names:
        prepare(args.source / filename, args.output)
