"""Get release metadata and verify each full asset before accepting it into the cache."""

import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from common import ROOT, SOURCES, checksum, raw, read, write

LOCK = ROOT / "manifests/firmware_checksums.json"


def check_sources(rows):
    seen = set()
    for r in rows:
        u = urlsplit(r["source_url"])
        if (
            u.scheme != "https"
            or u.netloc != "github.com"
            or u.query
            or u.fragment
            or not re.fullmatch(
                r"/[\w.-]+/[\w.-]+/releases/download/[\w.-]+/[\w.-]+\.bin", u.path
            )
            or u.path.split("/")[-1] != r["filename"]
        ):
            raise ValueError("expected a GitHub release .bin asset")
        if not (
            re.fullmatch(r"[\w-]+", r["device"])
            and re.fullmatch(r"\d+(?:\.\d+)+", r["version"])
            and re.fullmatch(r"[\w-]+", r["codename"])
        ):
            raise ValueError("invalid device or version")
        for key in (r["filename"], (r["device"], r["version"])):
            if key in seen:
                raise ValueError(f"duplicate {key}")
            seen.add(key)


def pin(r):
    _, owner, repo, _, _, tag, name = urlsplit(r["source_url"]).path.split("/")
    endpoint = f"repos/{owner}/{repo}/releases/tags/{tag}"
    for i in range(3):
        p = subprocess.run(
            [
                "gh",
                "api",
                endpoint,
                "--jq",
                ".assets[] | [.name,.size,.digest,.id] | @tsv",
            ],
            capture_output=True,
            timeout=60,
            text=True,
        )
        if p.returncode == 0:
            for line in p.stdout.splitlines():
                n, size, digest, asset = line.split("\t")
                if n == name and re.fullmatch("sha256:[a-f0-9]{64}", digest):
                    return dict(
                        release_sha256=digest[7:],
                        release_size=int(size),
                        asset_id=int(asset),
                        metadata_url="https://api.github.com/" + endpoint,
                    )
        time.sleep(2**i)
    raise ValueError("no verifiable release metadata")


def get(r, pins, offline=False):
    path = raw(r)
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_suffix(".part")
    key = r["source_url"]
    record = dict(r)
    events = []
    try:
        fields = ("release_sha256", "release_size", "asset_id", "metadata_url")
        if key not in pins and offline:
            raise ValueError("missing checksum lock")
        meta = {k: pins[key][k] for k in fields} if key in pins else pin(r)
        record.update(meta)
        size, digest = meta["release_size"], meta["release_sha256"]
        if not 0 < size <= 1024**3:
            raise ValueError("asset size outside limits")
        if path.exists() and path.stat().st_size == size and checksum(path) == digest:
            events.append(dict(cache="verified"))
        else:
            if offline:
                raise ValueError("offline file missing or corrupt")
            for i in range(4):
                resume = part.exists() and 0 < part.stat().st_size < size
                args = [
                    "curl",
                    "-fsSL",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--connect-timeout",
                    "25",
                    "--max-time",
                    "300",
                    "--max-filesize",
                    str(size),
                    "-w",
                    "%{http_code}",
                    "-o",
                    str(part),
                ]
                if resume:
                    args += ["-C", "-"]
                p = subprocess.run(
                    args + [key], capture_output=True, text=True, timeout=315
                )
                count = part.stat().st_size if part.exists() else None
                events.append(
                    dict(
                        http=p.stdout,
                        exit_code=p.returncode,
                        bytes=count,
                        resume=resume,
                    )
                )
                if (
                    p.returncode == 0
                    and p.stdout in ("200", "206")
                    and count == size
                    and checksum(part) == digest
                ):
                    part.replace(path)
                    break
                if part.exists() and (
                    count == size or p.returncode == 33 or p.stdout == "416"
                ):
                    part.unlink()
                time.sleep(2**i)
            else:
                raise ValueError("download failed HTTP, length or digest check")
        record.update(
            size_bytes=path.stat().st_size, sha256=checksum(path), verified=True
        )
        print(
            r["device"],
            r["version"],
            record["size_bytes"],
            record["sha256"],
            flush=True,
        )
    except Exception as exc:
        record.update(verified=False, error=str(exc))
        print(r["filename"], record["error"], flush=True)
    write(path.with_suffix(".log.json"), dict(source_url=key, events=events))
    return record


def download(rows, offline=False):
    check_sources(rows)
    pins = (
        {r["source_url"]: r for r in read(LOCK) if r.get("release_sha256")}
        if LOCK.exists()
        else {}
    )
    with ThreadPoolExecutor(4) as pool:
        records = list(pool.map(lambda r: get(r, pins, offline), rows))
    write(LOCK, records)
    return records


if __name__ == "__main__":
    results = download(read(SOURCES))
    raise SystemExit(any(not r["verified"] for r in results))
