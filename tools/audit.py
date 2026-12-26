"""Inspect the Git index, including compressed research tables, before publishing."""

import gzip
import re
import subprocess

from common import ROOT


def main():
    files = (
        subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
        .decode()
        .strip("\0")
        .split("\0")
    )
    sensitive = re.compile(
        rb"(?:-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[a-zA-Z0-9_]{50,}|AKIA[A-Z0-9]{16}|https://[^/\s]+:[^/\s]+@github\.com|[?&]X-Amz-Signature=|Authorization: Bearer [a-zA-Z0-9_.-]{15,})"
    )
    n = 0
    for name in files:
        path = ROOT / name
        if name not in ("LICENSE", ".gitignore") and not name.endswith(
            (".md", ".json", ".py", ".toml", ".yml", ".txt", ".jsonl.gz", ".csv.gz", ".sha256")
        ):
            raise ValueError("unexpected tracked file " + name)
        if path.is_symlink() or path.stat().st_size >= 50 * 1024**2:
            raise ValueError("unexpected link or size " + name)
        stream = gzip.open(path, "rb") if name.endswith(".gz") else path.open("rb")
        with stream:
            previous = b""
            while chunk := stream.read(1024 * 1024):
                if b"\x00" in chunk or sensitive.search(previous + chunk):
                    raise ValueError("possible binary or credential in " + name)
                previous = chunk[-256:]
                n += len(chunk)
        if name.endswith(".md"):
            for target in re.findall(r"\]\(([^)]+)\)", path.read_text()):
                if (
                    not target.startswith(("https://", "#"))
                    and not (path.parent / target.split("#")[0]).exists()
                ):
                    raise ValueError(f"broken link in {path.name} to {target}")
    print(
        f"PASS {len(files)} tracked paths, {n} uncompressed bytes. No unexpected payload, credential pattern or broken local Markdown link found."
    )


if __name__ == "__main__":
    main()
