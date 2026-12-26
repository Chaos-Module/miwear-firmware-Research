"""Query published shards directly with the Python standard library."""

import argparse
import csv
import itertools
import json
import sys
from contextlib import nullcontext
from pathlib import Path

from common import ROOT, directory, read, records

COMMANDS = (
    "devices",
    "firmwares",
    "modules",
    "symbols",
    "api",
    "functions",
    "hooks",
    "strings",
    "abi",
    "compare",
    "matches",
    "interfaces",
    "unmatched",
    "changes",
    "services",
    "apps",
    "matrix",
)
PAIR = ("compare", "matches", "interfaces", "unmatched", "changes")


def lookup(args):
    if args.command == "devices":
        yield from read(ROOT / "database/devices.json")
        return
    if args.command == "matrix":
        yield from read(ROOT / "comparisons/cross_device/matrix.json")
        return
    if args.command in PAIR:
        for summary in read(ROOT / "database/comparisons.json"):
            if args.device and args.device != summary["device"]:
                continue
            if args.before and args.before != summary["from"]:
                continue
            if args.after and args.after != summary["to"]:
                continue
            if args.command == "compare":
                yield summary
                continue
            path = ROOT / "comparisons" / summary["device"] / f"{summary['from']}--{summary['to']}"
            if args.command == "interfaces":
                data = read(path / "interfaces.json")["matches"]
            else:
                data = records(
                    path
                    / {
                        "matches": "function_matches",
                        "unmatched": "unmatched_functions",
                        "changes": "modules",
                    }[args.command]
                )
            for obj in data:
                yield {
                    **{k: summary[k] for k in ("device", "from", "to", "from_sha256", "to_sha256")},
                    **obj,
                }
        return
    for r in read(ROOT / "database/firmwares.json"):
        if args.device and r["device"] != args.device:
            continue
        if args.version and r["version"] != args.version:
            continue
        if args.codename and r["codename"] != args.codename:
            continue
        if args.command == "firmwares":
            yield r
            continue
        if not r.get("analyzed"):
            continue
        folder = directory(r)
        if args.command == "abi":
            data = read(folder / "abi.json")["modules"]
        elif args.command in ("services", "apps"):
            data = read(folder / (args.command + ".json"))
        else:
            data = records(
                folder
                / {"hooks": "hook_candidates", "strings": "strings_index", "api": "symbols"}.get(
                    args.command, args.command
                )
            )
        for item in data:
            if args.command == "api" and item["source"] != "name_pointer_array":
                continue
            yield dict(
                {"device": r["device"], "version": r["version"], "firmware_sha256": r["sha256"]},
                **item,
            )


def select(args):
    for o in lookup(args):
        if args.device and args.device not in (
            o.get("device"),
            o.get("from_device"),
            o.get("to_device"),
        ):
            continue
        if args.codename and args.command == "devices" and args.codename != o.get("codename"):
            continue
        if args.module and args.module not in o.get("binary", o.get("path", "")):
            continue
        if args.name and args.name not in [
            o.get(k) for k in ("symbol_name", "symbol", "name", "command", "package")
        ]:
            continue
        if args.id and args.id not in [
            o.get(k)
            for k in ("function_id", "hook_id", "stable_id", "from_id", "to_id", "table_id")
        ] + [
            o.get(k, {}).get("function_id")
            for k in ("before", "after")
            if isinstance(o.get(k), dict)
        ]:
            continue
        if args.category and args.category != o.get("category"):
            continue
        if args.confidence and args.confidence != o.get("confidence"):
            continue
        if args.unknown and (args.unknown not in o or o[args.unknown] not in (None, "unknown")):
            continue
        if args.verified and o.get("runtime_verified") is not (args.verified == "true"):
            continue
        if args.changed and not (o.get("normalized_changed") or o.get("prefix_stable") is False):
            continue
        yield o


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=COMMANDS)
    p.add_argument("--device", type=str.upper)
    for key in ("version", "codename", "module", "name", "category", "confidence", "id", "unknown"):
        p.add_argument("--" + key)
    p.add_argument("--from", dest="before")
    p.add_argument("--to", dest="after")
    p.add_argument("--changed", action="store_true")
    p.add_argument("--verified", choices=["true", "false"], help="runtime verification")
    p.add_argument("--format", choices=("json", "csv"), default="json")
    p.add_argument("--limit", type=int)
    p.add_argument("--output", type=Path)
    args = p.parse_args(argv)
    if args.limit is not None and args.limit < 0:
        p.error("negative limit")
    if (args.before or args.after) and args.command not in PAIR:
        p.error("use compare, matches, interfaces, changes or unmatched")
    if args.command == "api" and not args.name:
        p.error("api requires --name")
    if args.command in PAIR and args.version:
        p.error("use --from and --to for pairs")
    stream = itertools.islice(select(args), args.limit)
    with (
        args.output.open("w", encoding="utf-8", newline="")
        if args.output
        else nullcontext(sys.stdout) as out
    ):
        if args.format == "csv":
            rows = list(stream)
            writer = csv.DictWriter(
                out, fieldnames=list(dict.fromkeys(k for row in rows for k in row))
            )
            writer.writeheader()
            for obj in rows:
                writer.writerow(
                    {
                        k: json.dumps(v, ensure_ascii=False)
                        if isinstance(v, (list, dict, bool))
                        else v
                        for k, v in obj.items()
                    }
                )
        else:
            out.write("[")
            for i, obj in enumerate(stream):
                if i:
                    out.write(",")
                out.write("\n" + json.dumps(obj, ensure_ascii=False))
            out.write("\n]\n")


if __name__ == "__main__":
    try:
        main()
    except BrokenPipeError:
        pass
