"""Version comparisons and compact immutable links to the evidence in per-build shards."""

import re
from collections import Counter, defaultdict
from itertools import combinations

import abi
from common import ROOT, directory, pack, read, records, sha, write


def pair_dir(dev, a, b):
    return ROOT / "comparisons" / dev / f"{a}--{b}"


def symbol_key(s):
    return (s["binary"], s["table_id"], s.get("symbol_name", s.get("symbol")))


def unique(items, key):
    index = {}
    for v in items:
        k = key(v)
        index[k] = v if k not in index else None
    return {k: v for k, v in index.items() if v is not None}


def inventory(row):
    path = directory(row)
    modules = {
        re.sub("!romfs@[0-9a-f]+", "!romfs", o["binary"]): o
        for o in records(path / "modules")
        if o["depth"] > 0
    }
    symbols = list(records(path / "symbols"))
    hooks = read(path / "hook_candidates.json")
    for h in hooks:
        h["cross_version_match"] = []
    return dict(
        row=row,
        modules=modules,
        abi=read(path / "abi.json"),
        symbols=symbols,
        hooks=hooks,
        interfaces=unique(symbols, symbol_key),
        hook_index=unique(hooks, symbol_key),
    )


def slim(path):
    fields = (
        "binary",
        "function_id",
        "file_offset",
        "static_va",
        "prefix_hash",
        "normalized_hash",
        "instruction_count",
        "confidence",
    )
    return {f["function_id"]: {k: f[k] for k in fields} for f in records(path / "functions")}


def fingerprint_key(f):
    return f["binary"], f["normalized_hash"]


def ident(key):
    return sha(repr(key).encode())[:24]


def location(f):
    return {
        k: f[k]
        for k in ("function_id", "file_offset", "static_va", "normalized_hash", "prefix_hash")
    }


def compare(a, b, fa, fb):
    ra, rb = a["row"], b["row"]
    dev = ra["device"]
    folder = pair_dir(dev, ra["version"], rb["version"])
    head = {
        "device": dev,
        "from": ra["version"],
        "to": rb["version"],
        "from_sha256": ra["sha256"],
        "to_sha256": rb["sha256"],
    }
    akeys, bkeys = set(a["interfaces"]), set(b["interfaces"])
    regpairs = {}
    linkrows = []
    for key in sorted(akeys & bkeys):
        old = a["interfaces"][key]
        new = b["interfaces"][key]
        left = fa[old["function_id"]]
        right = fb[new["function_id"]]
        sid = ident(("registration", *key))
        equal = left["normalized_hash"] == right["normalized_hash"]
        ev = dict(
            stable_id=sid,
            binary=key[0],
            table_id=key[1],
            symbol_name=key[2],
            before=location(left),
            after=location(right),
            prefix_stable=equal,
            raw_prefix_changed=left["prefix_hash"] != right["prefix_hash"],
            offset_changed=left["file_offset"] != right["file_offset"],
            signature_change=None,
            confidence="cross_validated"
            if equal and old["confidence"] == new["confidence"] == "cross_validated"
            else "candidate",
        )
        linkrows.append(ev)
        regpairs.setdefault(left["function_id"], []).append((right["function_id"], ev))
        if key in a["hook_index"] and key in b["hook_index"]:
            for source, target in [(a, b), (b, a)]:
                h = source["hook_index"][key]
                other = target["hook_index"][key]
                h["cross_version_match"].append(
                    dict(hook_id=other["hook_id"], stable_id=sid, prefix_stable=equal)
                )
    # Avoid pairing one function to multiple addresses when several labels alias it.
    reverse = Counter(i for v in regpairs.values() for i in {x[0] for x in v})
    matches = []
    used_a = set()
    used_b = set()

    def add(left, right, method, sid, confidence):
        if left["function_id"] in used_a or right["function_id"] in used_b:
            return
        used_a.add(left["function_id"])
        used_b.add(right["function_id"])
        matches.append(
            dict(
                binary=left["binary"],
                stable_id=sid,
                from_id=left["function_id"],
                to_id=right["function_id"],
                from_offset=left["file_offset"],
                to_offset=right["file_offset"],
                address_basis="binary_file_offset",
                moved=left["file_offset"] != right["file_offset"],
                normalized_changed=left["normalized_hash"] != right["normalized_hash"],
                prefix_bytes_changed=left["prefix_hash"] != right["prefix_hash"],
                method=method,
                confidence=confidence,
            )
        )

    for fid, links in sorted(regpairs.items()):
        rid, ev = links[0]
        if len({x[0] for x in links}) == 1 and reverse[rid] == 1:
            add(fa[fid], fb[rid], "unique_table_and_name", ev["stable_id"], ev["confidence"])
    for fid in sorted(fa.keys() & fb.keys()):
        if (
            fa[fid]["binary"] == fb[fid]["binary"]
            and a["modules"][fa[fid]["binary"]]["sha256"]
            == b["modules"][fb[fid]["binary"]]["sha256"]
        ):
            add(
                fa[fid],
                fb[fid],
                "identical_module_and_offset",
                ident(("same", fid)),
                "cross_validated",
            )
    ua = unique(fa.values(), fingerprint_key)
    ub = unique(fb.values(), fingerprint_key)
    for k in sorted(ua.keys() & ub.keys()):
        x, y = ua[k], ub[k]
        if x["instruction_count"] >= 8 and x["confidence"] == y["confidence"] == "cross_validated":
            add(x, y, "unique_normalized_prefix", ident(("norm", *k)), "candidate")
    missing = [
        dict(
            side=side,
            binary=f["binary"],
            function_id=f["function_id"],
            file_offset=f["file_offset"],
            address_basis="binary_file_offset",
            confidence="unmatched",
        )
        for side, fs, used in (("from_only", fa, used_a), ("to_only", fb, used_b))
        for f in fs.values()
        if f["function_id"] not in used
    ]
    removed = [a["interfaces"][k] for k in sorted(akeys - bkeys)]
    added = [b["interfaces"][k] for k in sorted(bkeys - akeys)]
    old_by_norm = unique(removed, lambda s: fingerprint_key(fa[s["function_id"]]))
    new_by_norm = unique(added, lambda s: fingerprint_key(fb[s["function_id"]]))
    renames = []
    for k in sorted(old_by_norm.keys() & new_by_norm.keys()):
        m, n = old_by_norm[k], new_by_norm[k]
        if (
            m["symbol_name"] != n["symbol_name"]
            and k in ua
            and k in ub
            and ua[k]["instruction_count"] >= 8
        ):
            renames.append(
                dict(
                    before=m["symbol_name"],
                    after=n["symbol_name"],
                    from_id=m["function_id"],
                    to_id=n["function_id"],
                    normalized_hash=k[1],
                    confidence="candidate",
                )
            )
    ma, mb = a["modules"], b["modules"]
    module_changes = []
    for k in sorted(ma.keys() | mb.keys()):
        l = ma.get(k, {})
        r = mb.get(k, {})
        if l.get("sha256") != r.get("sha256"):
            module_changes.append(
                dict(
                    path=k,
                    before=l.get("sha256"),
                    after=r.get("sha256"),
                    status="added" if not l else "removed" if not r else "changed",
                )
            )
    differences = abi.diff(a["abi"], b["abi"])
    from_services = {i["command"] for i in read(directory(ra) / "services.json")}
    to_services = {i["command"] for i in read(directory(rb) / "services.json")}
    names_a = {i["symbol_name"] for i in a["symbols"]}
    names_b = {i["symbol_name"] for i in b["symbols"]}
    summary = dict(
        services_added=sorted(to_services - from_services),
        services_removed=sorted(from_services - to_services),
        registration_labels_added=sorted(names_b - names_a),
        registration_labels_removed=sorted(names_a - names_b),
        **head,
        functions_before=len(fa),
        functions_after=len(fb),
        matched=len(matches),
        moved=sum(m["moved"] for m in matches),
        match_methods=dict(Counter(m["method"] for m in matches)),
        unmatched_before=len(fa) - len(matches),
        unmatched_after=len(fb) - len(matches),
        interface_pairs=len(linkrows),
        stable_prefixes=sum(v["prefix_stable"] for v in linkrows),
        changed_prefixes=sum(not v["prefix_stable"] for v in linkrows),
        moved_interfaces=sum(v["offset_changed"] for v in linkrows),
        unique_keys_added=len(added),
        unique_keys_removed=len(removed),
        rename_candidates=len(renames),
        module_changes=dict(Counter(i["status"] for i in module_changes)),
        abi_differences=differences,
        shared_hook_keys=len(a["hook_index"].keys() & b["hook_index"].keys()),
        compatibility="unknown",
        signature_changes=None,
    )
    write(folder / "summary.json", summary)
    pack(folder / "function_matches", matches)
    pack(folder / "unmatched_functions", missing)
    pack(folder / "modules", module_changes)
    write(
        folder / "interfaces.json",
        dict(
            **head,
            matches=linkrows,
            added_keys=added,
            removed_keys=removed,
            rename_candidates=renames,
        ),
    )
    print(
        dev,
        ra["version"],
        rb["version"],
        len(matches),
        summary["stable_prefixes"],
        summary["changed_prefixes"],
        flush=True,
    )
    return summary


def process(rows):
    by_dev = defaultdict(list)
    data = [inventory(r) for r in rows]
    for d in data:
        by_dev[d["row"]["device"]].append(d)
    summaries = []
    for group in by_dev.values():
        if len(group) < 2:
            continue
        group.sort(key=lambda d: tuple(map(int, d["row"]["version"].split("."))))
        fs = {d["row"]["version"]: slim(directory(d["row"])) for d in group}
        for a, b in combinations(group, 2):
            summaries.append(compare(a, b, fs[a["row"]["version"]], fs[b["row"]["version"]]))
        del fs
    horizontal = []
    for a, b in combinations(data, 2):
        if a["row"]["device"] == b["row"]["device"]:
            continue
        horizontal.append(
            dict(
                from_device=a["row"]["device"],
                from_version=a["row"]["version"],
                to_device=b["row"]["device"],
                to_version=b["row"]["version"],
                from_sha256=a["row"]["sha256"],
                to_sha256=b["row"]["sha256"],
                chips=[a["abi"]["main_chip"], b["abi"]["main_chip"]],
                common_unique_registration_keys=len(
                    a["interfaces"].keys() & b["interfaces"].keys()
                ),
                common_hook_keys=len(
                    {k[1:] for k in a["hook_index"]} & {k[1:] for k in b["hook_index"]}
                ),
                same_table_and_name_ignoring_path=len(
                    {k[1:] for k in a["interfaces"]} & {k[1:] for k in b["interfaces"]}
                ),
                binary_compatibility="unknown",
            )
        )
    write(ROOT / "comparisons/cross_device/matrix.json", horizontal)
    write(ROOT / "database/comparisons.json", summaries)
    for d in data:
        root = directory(d["row"])
        write(root / "hook_candidates.json", d["hooks"])
        pack(root / "hook_candidates", d["hooks"], csv_copy=True)
    return summaries
