"""Rebuild from the pinned sources. A failed sample does not cancel the other jobs."""

import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from common import CACHE, ROOT, SOURCES, blob, checksum, directory, read, records, sha, write
from download import download

STAGES = dict(
    unpack=["modules.jsonl.gz", "partitions.json", "extraction.json", "services.json", "apps.json"],
    code=[
        "functions.jsonl.gz",
        "symbols.csv.gz",
        "symbols.jsonl.gz",
        "strings_index.jsonl.gz",
        "code.json",
        "build_properties.json",
        "analysis_errors.json",
        "abi.json",
        "hooks-base.json",
    ],
)
SCRIPTS = dict(
    unpack=["common", "unpack", "components", "resources"],
    code=["common", "unpack", "binary", "functions", "analyze", "symbols", "abi"],
)


def worker(stage, row):
    import resource

    resource.setrlimit(resource.RLIMIT_AS, (4 * 1024**3, 4 * 1024**3))
    if stage == "unpack":
        import components
        import unpack

        unpack.process(row)
        components.process(row)
    else:
        import abi
        import analyze

        analyze.process(row)
        abi.process(row)


def task(stage, row, force):
    digest = row["sha256"]
    path = directory(row)
    state = CACHE / "jobs" / digest / stage
    inputs = [checksum(ROOT / "tools" / (s + ".py")) for s in SCRIPTS[stage]] + [
        checksum(ROOT / "requirements.txt")
    ]
    if stage == "code":
        inputs.append(checksum(path / "modules.jsonl.gz"))
    key = sha(json.dumps([row, inputs], sort_keys=True).encode())

    def outputs():
        return {
            name: checksum(state / name if name == "hooks-base.json" else path / name)
            for name in STAGES[stage]
        }

    def check_objects():
        return all(
            blob(o["sha256"]).is_file()
            and blob(o["sha256"]).stat().st_size == o["size_bytes"]
            and checksum(blob(o["sha256"])) == o["sha256"]
            for o in records(path / "modules")
            if o["depth"]
        )

    try:
        if not force and (state / "done.json").exists():
            saved = read(state / "done.json")
            if (
                saved["key"] == key
                and saved["outputs"] == outputs()
                and (stage != "unpack" or check_objects())
            ):
                if stage == "code":
                    write(path / "hook_candidates.json", read(state / "hooks-base.json"))
                return "cached"
    except (ValueError, KeyError, OSError):
        pass
    state.mkdir(exist_ok=True, parents=True)
    with (state / "output.log").open("w") as f:
        subprocess.run(
            [sys.executable, __file__, "--worker", stage],
            input=json.dumps(row),
            text=True,
            cwd=ROOT,
            timeout=600,
            env=dict(os.environ, OPENBLAS_NUM_THREADS="1"),
            check=True,
            stdout=f,
            stderr=f,
        )
    if stage == "code":
        write(state / "hooks-base.json", read(path / "hook_candidates.json"))
    errors = (
        read(path / "extraction.json")["errors"]
        if stage == "unpack"
        else read(path / "analysis_errors.json")
    )
    if not errors:
        write(state / "done.json", dict(key=key, outputs=outputs()))
    return "partial" if errors else "done"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest", type=Path, default=SOURCES)
    p.add_argument("--offline", action="store_true")
    p.add_argument("--force", action="store_true")
    p.add_argument("--jobs", type=int, default=3, choices=range(1, 5))
    p.add_argument("--sqlite", action="store_true")
    p.add_argument("--worker", choices=STAGES, help=argparse.SUPPRESS)
    a = p.parse_args()
    if a.worker:
        return worker(a.worker, json.load(sys.stdin))
    import compare
    import report

    rows = download(read(a.manifest), a.offline)
    active = [r for r in rows if r["verified"]]
    errors = []
    log = []
    for stage in STAGES:
        ready = []
        with ThreadPoolExecutor(a.jobs) as pool:
            jobs = [(row, pool.submit(task, stage, row, a.force)) for row in active]
            for r, future in jobs:
                event = dict(
                    stage=stage, firmware=r["sha256"], device=r["device"], version=r["version"]
                )
                try:
                    event["status"] = future.result()
                    ready.append(r)
                except Exception as e:
                    event.update(status="failed", error=type(e).__name__)
                    errors.append(event)
                print(json.dumps(event), flush=True)
                log.append(event)
                write(CACHE / "last-run.json", log)
        active = ready
    compare.process(active)
    report.process(rows, errors)
    if a.sqlite:
        from build_db import build

        build(ROOT / "database/miwear.sqlite")
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools/validate.py"),
            "--raw",
            "--manifest",
            str(a.manifest.resolve()),
        ],
        check=True,
        timeout=1200,
    )


if __name__ == "__main__":
    main()
