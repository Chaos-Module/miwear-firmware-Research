from pathlib import Path
import hashlib, json, os, tempfile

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
