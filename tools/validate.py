"""Validate the published records, optionally against every cached input and code image."""

import argparse
import csv
import gzip
import json
import re
import struct
import subprocess
from collections import Counter
from itertools import combinations
from pathlib import Path

from common import ROOT, SOURCES, blob, checksum, directory, raw, read, records, sha


def check(value, reason):
    if not value:
        raise ValueError(reason)


def csv_parity(path, items):
    with gzip.open(str(path) + ".csv.gz", "rt", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for item in items:
            line = next(reader)
            for key, v in item.items():
                if isinstance(v, (dict, list, bool)):
                    check(json.loads(line[key]) == v, (path, key))
                else:
                    check(line[key] == ("" if v is None else str(v)), (path, key))
        check(next(reader, None) is None, "extra CSV rows")


def verify_site(f, info, d):
    pos = f["file_offset"]
    check(
        sha(d[pos : pos + f["prefix_bytes"]])[:32] == f["prefix_hash"], ("prefix", f["function_id"])
    )
    for e in f["evidence"]:
        if "unwind_record_offset" in e:
            off = e["unwind_record_offset"]
            a, b = struct.unpack_from("<II", d, off)
            delta = (a << 1) & 0xFFFFFFFF
            delta = struct.unpack("<i", struct.pack("<I", delta))[0] // 2
            dest = off + delta
            if info["format"] == "elf":
                sec = next(s for s in info["sections"] if s["name"] == ".ARM.exidx")
                dest += sec["va"] - sec["file_offset"]
            check(
                b != 1 and dest == (pos if info["format"] != "elf" else f["static_va"]),
                "unwind mismatch",
            )
        if "thumb_pointer_offset" in e or "registration_slot_offset" in e:
            off = (
                e["thumb_pointer_offset"]
                if "thumb_pointer_offset" in e
                else e["registration_slot_offset"] + 4
            )
            check(
                struct.unpack_from("<I", d, off)[0] == info["exec_base_hypothesis"] + pos + 1,
                "pointer mismatch",
            )
        if "thumb_bl_offset" in e:
            site = e["thumb_bl_offset"]
            check(bl_target(d, site) == pos, "BL target mismatch")
    for site, target in f["calls"]:
        check(pos <= site < pos + f["prefix_bytes"] and bl_target(d, site) == target, "prefix call")


def bl_target(d, site):
    a, b = struct.unpack_from("<HH", d, site)
    check(a & 0xF800 == 0xF000 and b & 0xD000 == 0xD000, "BL encoding")
    s = (a >> 10) & 1
    bits = f"{s}{int((b >> 13) & 1 == s)}{int((b >> 11) & 1 == s)}{a & 1023:010b}{b & 2047:011b}0"
    return site + 4 + int(bits, 2) - (s << 25)


def verify_one(row, deep=False):
    p = directory(row)
    digest = row["sha256"]
    mods = list(records(p / "modules"))
    index = {}
    check(row == read(p / "metadata.json"), "firmware metadata")
    if deep:
        check(checksum(raw(row)) == digest, "raw file")
    for o in mods:
        k = o["binary"]
        check(
            k not in index
            and o["firmware_sha256"] == digest
            and o["method"]
            and re.fullmatch("[0-9a-f]{64}", o["sha256"]),
            k,
        )
        if o["depth"] == 0:
            check(o["sha256"] == digest and k == row["filename"], "wrong root")
        else:
            parent = index[o["parent"]]
            check(parent["depth"] + 1 == o["depth"], "depth")
            if "parent_offset" in o:
                check(0 <= o["parent_offset"] <= parent["size_bytes"] - o["size_bytes"], k)
            if deep:
                obj = blob(o["sha256"])
                check(obj.stat().st_size == o["size_bytes"] and checksum(obj) == o["sha256"], k)
        index[k] = o
    check(len(mods) - 1 == row["counts"]["objects"] and len(mods) > 1, "empty module index")
    codes = {o["binary"]: o for o in read(p / "code.json")}
    check(len(codes) == row["counts"]["code_modules"] > 0, "empty code index")
    codebytes = {}
    for k, c in codes.items():
        check(
            index[k]["format"] == c["format"]
            and c["binary_sha256"] == index[k]["sha256"]
            and c["firmware_sha256"] == digest,
            k,
        )
        iself = c["format"] == "elf"
        check(iself == ("sections" in c) and bool(c["architecture"]), "architecture")
        for alias in c["aliases"]:
            check(index[alias]["sha256"] == index[k]["sha256"], "duplicate content")
        if deep:
            data = blob(c["binary_sha256"]).read_bytes()
            codebytes[k] = data
            check(data.startswith(b"\x7fELF") == iself, "ELF magic")
            if iself:
                out = subprocess.check_output(
                    ["readelf", "-h", "-W", "-S", "-s", str(blob(c["binary_sha256"]))],
                    text=True,
                    timeout=25,
                )
                check("ARM" in out and hex(c["e_flags"]) in out, "ELF header")
                if not c["symbol_tables"]:
                    check(".symtab" not in out and ".dynsym" not in out, "missed symbols")
            for key, val in c["build"].items():
                check(
                    data.startswith((key + "=" + val["value"]).encode(), val["file_offset"]),
                    "build field",
                )

    def origin(item):
        c = codes[item["binary"]]
        check(
            c["binary_sha256"] == item["binary_sha256"] and item["firmware_sha256"] == digest,
            "version mix",
        )
        check(item["address_basis"] and 0 <= item["file_offset"] < c["size_bytes"], "range")
        return c

    fs = {}
    by_module = Counter()
    for f in records(p / "functions"):
        c = origin(f)
        pos = f["file_offset"]
        key = f["function_id"]
        check(
            pos % 2 == 0 and f["prefix_bytes"] > 0 and pos + f["prefix_bytes"] <= c["size_bytes"],
            "prefix range",
        )
        check(
            key == f["binary_sha256"][:16] + f"+{pos:08x}" and key not in fs and f["evidence"],
            "function ID",
        )
        check(
            f["rva"] is None
            and f["size"] is None
            and f["confidence"] in ("candidate", "cross_validated"),
            "unknown address or size",
        )
        if f["address_basis"] == "ELF_SHF_EXECINSTR":
            sec = next(x for x in c["code_maps"] if x["name"] == f["section"])
            check(
                0 <= pos - sec["file_offset"] == f["section_relative_offset"] < sec["size"]
                and f["static_va"] == sec["va"] + f["section_relative_offset"],
                "section/VA",
            )
        elif f["address_basis"] == "inferred_AP_Thumb_alias":
            check(
                c["format"] == "bes-image"
                and c["ap_text_start"] <= pos < c["ap_text_end"]
                and f["static_va"] == c["exec_base_hypothesis"] + pos,
                "raw alias",
            )
        else:
            check(
                f["static_va"] is None and f["address_basis"] == "binary_file_offset", "unmapped VA"
            )
        if deep:
            verify_site(f, c, codebytes[f["binary"]])
        fs[key] = (pos, f["normalized_hash"], f["static_va"], f["binary"])
        by_module[f["binary"]] += 1
    for k, c in codes.items():
        check(by_module[k] == c["function_candidates"], k)
    check(len(fs) == row["counts"]["functions"] > 0, "function count")
    syms = list(records(p / "symbols"))
    slots = {}
    for s in syms:
        c = origin(s)
        check(
            s["symbol_name"]
            and s["evidence"]
            and s["firmware"] == row["version"]
            and s["device"] == row["device"],
            "symbol provenance",
        )
        if s["source"] != "name_pointer_array":
            continue
        f = fs[s["function_id"]]
        check(
            (f[0], f[2], f[3]) == (s["file_offset"], s["static_va"], s["binary"]), "symbol target"
        )
        ev = s["evidence"][0]
        slot = ev["slot_offset"]
        off = ev["string_offset"]
        check(
            (slot - ev["table_offset"]) % ev["stride"] == 0
            and 0 <= off < c["size_bytes"]
            and 0 <= slot <= c["size_bytes"] - 8,
            "bad slot",
        )
        if deep:
            d = codebytes[s["binary"]]
            name_addr, func = struct.unpack_from("<II", d, slot)
            check(d.startswith(s["symbol_name"].encode() + b"\0", off), "missing original name")
            check(
                any(
                    m["va"] <= name_addr < m["va"] + m["size"]
                    and name_addr - m["va"] + m["file_offset"] == off
                    for m in c["data_maps"]
                ),
                "name pointer",
            )
            check(func & 1 and func - 1 == s["static_va"], "static callback target")
            if ev["null_pair_after"]:
                check(
                    d.startswith(b"\0" * 8, ev["table_offset"] + ev["table_length"] * ev["stride"]),
                    "table end",
                )
        slots[(s["binary"], slot)] = s
    check(len(slots) == row["counts"]["registration_names"], "registration count")
    hooks = read(p / "hook_candidates.json")
    check(
        hooks == list(records(p / "hook_candidates"))
        and len(hooks) == row["counts"]["hook_candidates"],
        "hook counts",
    )
    for h in hooks:
        origin(h)
        s = slots[(h["binary"], h["evidence"][0]["slot_offset"])]
        check(
            s["confidence"] == "cross_validated"
            and s["symbol_name"] == h["symbol"]
            and s["evidence"][0] == h["evidence"][0],
            "hook evidence",
        )
        check(
            all(
                h[k] == s[k]
                for k in (
                    "static_va",
                    "file_offset",
                    "table_id",
                    "function_id",
                    "address_basis",
                    "firmware",
                    "device",
                )
            ),
            "hook location",
        )
        check(
            h["runtime_verified"] is False
            and h["interceptable"] is None
            and h["signature"] is None
            and h["confidence"] == "candidate",
            "unverified claim",
        )
    csv_parity(p / "symbols", syms)
    csv_parity(p / "hook_candidates", hooks)
    for s in records(p / "strings_index"):
        origin(s)
        if deep:
            check(
                codebytes[s["binary"]].startswith(s["name"].encode() + b"\0", s["file_offset"]),
                "string offset",
            )
    for name in ("services", "apps", "build_properties"):
        for rec in read(p / (name + ".json")):
            check(
                index[rec["binary"]]["sha256"] == rec["binary_sha256"]
                and rec["firmware_sha256"] == digest,
                "component",
            )
    return fs, hooks


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--manifest", type=Path, default=SOURCES)
    args = ap.parse_args()
    sources = read(args.manifest)
    locks = read(ROOT / "manifests/firmware_checksums.json")
    rows = read(ROOT / "database/firmwares.json")
    check(
        rows == read(ROOT / "manifests/processing_status.json")
        and len(sources) == len(locks) == len(rows) >= 9,
        "manifest coverage",
    )
    for folder in ("manifests", "reports", "devices", "database", "comparisons"):
        for path in (ROOT / folder).rglob("*.json"):
            read(path)
    indexes = {}
    links = {}
    counts = Counter()
    for src, lock, row in zip(sources, locks, rows, strict=True):
        check(
            src.items() <= lock.items()
            and lock.items() <= row.items()
            and row["source_url"].startswith("https://github.com/"),
            "source",
        )
        check(
            row["verified"]
            and row["sha256"] == row["release_sha256"]
            and row["size_bytes"] == row["release_size"] > 0,
            "release pin",
        )
        check(row["analyzed"] and not row["errors"], row["filename"])
        ix, hooks = verify_one(row, args.raw)
        key = (row["device"], row["version"])
        check(key not in indexes, "duplicate sample")
        indexes[key] = (row["sha256"], ix)
        counts.update(row["counts"])
        for h in hooks:
            check(h["hook_id"] not in links, "duplicate hook")
            links[h["hook_id"]] = h
        print("OK", *key, len(ix), len(hooks), flush=True)
    for key, h in links.items():
        for match in h["cross_version_match"]:
            other = links[match["hook_id"]]
            check(
                other["device"] == h["device"]
                and other["firmware"] != h["firmware"]
                and other["symbol"] == h["symbol"]
                and other["table_id"] == h["table_id"],
                "cross-hook",
            )
            check(any(m["hook_id"] == key for m in other["cross_version_match"]), "asymmetric link")
    pairs = read(ROOT / "database/comparisons.json")
    cross = read(ROOT / "comparisons/cross_device/matrix.json")
    check(
        len(cross) + len(pairs) == len(rows) * (len(rows) - 1) // 2
        and len(pairs) == sum(a[0] == b[0] for a, b in combinations(indexes, 2)),
        "pair coverage",
    )
    matched = 0
    for s in pairs:
        folder = ROOT / "comparisons" / s["device"] / (s["from"] + "--" + s["to"])
        check(read(folder / "summary.json") == s, "summary")
        x, fa = indexes[(s["device"], s["from"])]
        y, fb = indexes[(s["device"], s["to"])]
        check((x, y) == (s["from_sha256"], s["to_sha256"]), "pair source")
        left = set()
        right = set()
        for m in records(folder / "function_matches"):
            a, b = fa[m["from_id"]], fb[m["to_id"]]
            check(
                a[0] == m["from_offset"]
                and b[0] == m["to_offset"]
                and a[3] == b[3] == m["binary"]
                and m["normalized_changed"] == (a[1] != b[1]),
                "match",
            )
            check(m["from_id"] not in left and m["to_id"] not in right, "ambiguous match")
            left.add(m["from_id"])
            right.add(m["to_id"])
        check(len(left) == s["matched"], "match count")
        matched += len(left)
        for u in records(folder / "unmatched_functions"):
            idx, seen = (fa, left) if u["side"] == "from_only" else (fb, right)
            check(
                idx[u["function_id"]][0] == u["file_offset"] and u["function_id"] not in seen,
                "unmatched index",
            )
            seen.add(u["function_id"])
        check(len(left) == len(fa) and len(right) == len(fb), "coverage")
        for m in read(folder / "interfaces.json")["matches"]:
            a, b = fa[m["before"]["function_id"]], fb[m["after"]["function_id"]]
            check(
                a[0] == m["before"]["file_offset"]
                and b[0] == m["after"]["file_offset"]
                and (a[1] == b[1]) == m["prefix_stable"],
                "interface match",
            )
        check(
            Counter(m["status"] for m in records(folder / "modules")) == s["module_changes"],
            "module changes",
        )
    totals = read(ROOT / "reports/coverage.json")["totals"]
    check(
        all(totals[k] == v for k, v in counts.items()) and matched == totals["matched_pairs"],
        "totals",
    )
    print(
        "PASS",
        len(rows),
        "firmwares",
        len(links),
        "hooks",
        matched,
        "function matches",
        "raw" if args.raw else "published",
    )


if __name__ == "__main__":
    main()
