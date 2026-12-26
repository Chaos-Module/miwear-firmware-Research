import hashlib
import json
import os
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".cache"
SOURCES = ROOT / "manifests/firmware_sources.json"


def read(path):
    return json.loads(Path(path).read_text())


def write(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as f:
        json.dump(data, f, ensure_ascii=False, indent=2, allow_nan=False)
        f.write("\n")
    os.replace(f.name, path)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checksum(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def directory(row):
    return ROOT / "devices" / row["device"] / row["version"]


def raw(row):
    return CACHE / "downloads" / row["filename"]


def blob(digest):
    return CACHE / "objects" / digest[:2] / digest


def save_blob(data, digest):
    path = blob(digest)
    path.parent.mkdir(parents=True, exist_ok=True)
    if (
        not path.exists()
        or path.stat().st_size != len(data)
        or checksum(path) != digest
    ):
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            f.write(data)
        os.replace(f.name, path)


def pack(path, rows, *, csv_copy=False):
    import csv
    import gzip
    import io
    from contextlib import ExitStack

    path = Path(path)
    path.parent.mkdir(exist_ok=True, parents=True)
    with ExitStack() as stack:

        def stream(ext):
            target = path.with_name(path.name + ext + ".gz")
            out = stack.enter_context(target.open("wb"))
            gz = gzip.GzipFile(
                filename="", fileobj=out, mtime=0, mode="wb", compresslevel=5
            )
            return stack.enter_context(
                io.TextIOWrapper(gz, encoding="utf-8", newline="")
            )

        js = stream(".jsonl")
        csvfile = stream(".csv") if csv_copy else None
        writer = None
        for obj in rows:
            js.write(
                json.dumps(
                    obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False
                )
                + "\n"
            )
            if csvfile:
                if writer is None:
                    writer = csv.DictWriter(csvfile, fieldnames=list(obj))
                    writer.writeheader()
                writer.writerow(
                    {
                        k: json.dumps(v, ensure_ascii=False, separators=(",", ":"))
                        if isinstance(v, (list, dict, bool))
                        else v
                        for k, v in obj.items()
                    }
                )


def records(path):
    import gzip

    with gzip.open(str(path) + ".jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            yield json.loads(line)
