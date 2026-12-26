"""Materialize a standalone searchable SQLite file from the versioned data shards."""

import argparse
import json
import os
import sqlite3
from pathlib import Path

from common import ROOT, directory, read, records


def datasets():
    for r in read(ROOT / "database/firmwares.json"):
        p = directory(r)
        yield "firmwares", r, iter([r])
        if not r["analyzed"]:
            continue
        for table in ("symbols", "functions", "modules", "strings_index", "hook_candidates"):
            yield table, r, records(p / table)
        yield "abi", r, iter(read(p / "abi.json")["modules"])
        for name in ("apps", "services", "build_properties", "code"):
            yield name, r, iter(read(p / (name + ".json")))
    for r in read(ROOT / "database/comparisons.json"):
        p = ROOT / "comparisons" / r["device"] / (r["from"] + "--" + r["to"])
        yield "comparisons", r, iter([r])
        for table in ("function_matches", "unmatched_functions", "modules"):
            yield ("module_changes" if table == "modules" else table), r, records(p / table)
        yield "interfaces", r, iter(read(p / "interfaces.json")["matches"])
    for r in read(ROOT / "comparisons/cross_device/matrix.json"):
        yield "matrix", dict(device=r["from_device"], version=r["from_version"]), iter([r])


def build(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    work = path.with_suffix(".sqlite.part")
    db = sqlite3.connect(work)
    try:
        db.executescript("""
        DROP TABLE IF EXISTS evidence;
        CREATE TABLE evidence(kind TEXT NOT NULL,device TEXT NOT NULL,version TEXT NOT NULL,to_version TEXT,
         binary TEXT, name TEXT, id TEXT,confidence TEXT,file_offset INTEGER,static_va INTEGER,body TEXT NOT NULL);
        """)

        def encode(obj):
            return (
                kind,
                r["device"],
                r.get("version", r.get("from")),
                r.get("to"),
                obj.get("binary", obj.get("path")),
                obj.get("symbol_name")
                or obj.get("symbol")
                or obj.get("name")
                or obj.get("command")
                or obj.get("package"),
                obj.get("hook_id") or obj.get("function_id") or obj.get("stable_id"),
                obj.get("confidence"),
                obj.get("file_offset"),
                obj.get("static_va"),
                json.dumps(obj, ensure_ascii=False, separators=(",", ":")),
            )

        for kind, r, items in datasets():
            db.executemany(
                "INSERT INTO evidence VALUES (?,?,?,?,?,?,?,?,?,?,?)", map(encode, items)
            )
        db.executescript("""
        CREATE INDEX by_firmware ON evidence(kind,device,version,to_version,binary);
        CREATE INDEX by_name ON evidence(name,kind) WHERE name IS NOT NULL;
        CREATE INDEX by_id ON evidence(id) WHERE id IS NOT NULL;
        CREATE INDEX by_offset ON evidence(device,version,binary,file_offset) WHERE file_offset IS NOT NULL;
        CREATE VIEW IF NOT EXISTS api AS SELECT * FROM evidence WHERE kind='symbols';
        CREATE VIEW IF NOT EXISTS hooks AS SELECT * FROM evidence WHERE kind='hook_candidates';
        """)
        db.commit()
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("SQLite integrity")
        print(db.execute("SELECT kind,count(*) FROM evidence GROUP BY kind").fetchall(), flush=True)
    finally:
        db.close()
    os.replace(work, path)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, default=ROOT / "database/miwear.sqlite")
    build(p.parse_args().output)
