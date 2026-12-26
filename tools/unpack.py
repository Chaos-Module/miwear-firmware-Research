"""Bounded, read-only traversal of the observed MiWear wrappers, ZIP and ROMFS."""

import hashlib
import io
import json
import math
import re
import struct
import zipfile
import zlib
from collections import Counter
from pathlib import PurePosixPath

from common import ROOT, directory, pack, raw, read, save_blob, sha, write

MAX_ITEM = 384 * 1024**2
MAX_BYTES = 1536 * 1024**2
MAX_OBJECTS = 65000
MAX_DEPTH = 8
MAX_RATIO = 512


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def u32(d, pos):
    return struct.unpack_from("<I", d, pos)[0]


def crc(d, start, end):
    require(
        0 <= start < end <= len(d) - 4 and zlib.crc32(d[start:end]) == u32(d, end),
        "CRC32 mismatch",
    )


def safe(name):
    p = PurePosixPath(name)
    require(
        name
        and not p.is_absolute()
        and ".." not in p.parts
        and "\\" not in name
        and "!" not in name
        and not any(ord(c) < 32 for c in name),
        "unsafe path",
    )
    return name


def romsize(data, start=0):
    if data[start : start + 8] != b"-rom1fs-" or start + 32 > len(data):
        return None
    size = struct.unpack_from(">I", data, start + 8)[0]
    if size % 16 or size < 64 or start + size > len(data):
        return None
    if sum(struct.unpack_from(f">{min(size, 512) // 4}I", data, start)) & 0xFFFFFFFF:
        return None
    return size


def romfs(data):
    size = romsize(data)
    require(size, "bad ROMFS size or checksum")

    def name_at(i):
        end = data.index(0, i, min(size, i + 256))
        return data[i:end].decode("utf-8"), (end + 16) & ~15

    volume, root = name_at(16)
    visited = set()

    def walk(i, prefix, depth):
        require(depth <= 40, "directory limit")
        while i:
            require(
                i % 16 == 0
                and root <= i <= size - 32
                and i not in visited
                and len(visited) < MAX_OBJECTS,
                "invalid inode or cycle",
            )
            visited.add(i)
            nxt, spec, length, check = struct.unpack_from(">4I", data, i)
            typ = nxt & 7
            name, j = name_at(i + 16)
            require(j + length <= size and "/" not in name, "inode exceeds volume")
            if name not in (".", ".."):
                path = prefix + safe(name)
                if typ == 1:
                    yield from walk(spec, path + "/", depth + 1)
                elif typ in (0, 2, 3):
                    yield (
                        path,
                        data[j : j + length],
                        dict(
                            method="romfs",
                            parent_offset=j,
                            inode=i,
                            inode_type=typ,
                            volume=volume,
                            link_inode=spec if typ == 0 else None,
                            executable=bool(nxt & 8),
                        ),
                    )
                else:
                    raise ValueError(f"unexpected inode type {typ}")
            i = nxt & ~15

    yield from walk(root, "", 0)


def classify(d, name):
    import resources

    kind = resources.resource_type(d)
    if kind:
        return kind
    if d.startswith(b"`ZZ~"):
        return "MiWear-outer"
    if d.startswith(b"ZZZ~"):
        return "MiWear-table"
    if d.startswith(b"PK\x03\x04"):
        return "zip"
    if d.startswith(b"-rom1fs-"):
        return "romfs"
    if (
        d.startswith(b"\x7fELF")
        and len(d) >= 52
        and d[4] in (1, 2)
        and d[5] in (1, 2)
        and d[6] == 1
    ):
        return "elf"
    if d.startswith(b"!<arch>\n"):
        return "ar"
    if d[:4] in (b"\xff" * 4, b"\x1c\xecW\xbe") and d[4:8] == b"\0\0\5\0" and b"CHIP=best" in d:
        return "bes-image"
    if d.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if d.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if d.startswith(b"RIFF") and d[8:12] in (b"WEBP", b"WAVE"):
        return d[8:12].decode().lower()
    if d[:4] in (b"OTTO", b"ttcf") or (d[:4] == b"\x00\x01\x00\x00" and b"cmap" in d[:1024]):
        return "font"
    if d.startswith(b"\x1f\x8b\x08"):
        return "gzip"
    if d.startswith(b"SQLite format 3\0"):
        return "sqlite"
    if not d:
        return "empty"
    if name.endswith(
        (
            ".json",
            ".prop",
            ".ini",
            ".conf",
            ".xml",
            ".sh",
            ".cfg",
            ".csv",
            ".js",
            ".txt",
            ".css",
            ".lua",
        )
    ) or name in ("version", "rcS", "init.rc"):
        if b"\0" not in d[:1024]:
            return "text"
    return "data"


def entropy(d):
    return round(-sum((n / len(d)) * math.log2(n / len(d)) for n in Counter(d).values()), 5)


def outer(d):
    require(len(d) >= 92, "outer header")
    a, na, b, nb = struct.unpack_from("<4I", d, 76)
    require(
        a == 92 and b == a + na + 4 and b + nb + 4 <= len(d) and d[b : b + 4] == b"ZZZ~",
        "outer lengths",
    )
    for name, start, size in [("segment-0", a, na), ("table", b, nb)]:
        crc(d, start, start + size)
        yield (
            name,
            d[start : start + size],
            dict(method="MiWear-outer", parent_offset=start, crc32=u32(d, start + size)),
        )
    end = b + nb + 4
    if end < len(d):
        yield (
            "trailer",
            d[end:],
            dict(method="MiWear-outer", parent_offset=end, interpretation="opaque"),
        )


def table(d):
    start = u32(d, 84)
    require(212 <= start <= len(d) and (start - 84) % 128 == 0, "table alignment")
    crc(d, 0, start - 4)
    count = (start - 84) // 128
    require(count <= MAX_OBJECTS, "table limit")
    next_off = start
    for i in range(count):
        idx = 80 + 128 * i
        kind, field, off, sz = struct.unpack_from("<HHII", d, idx)
        name = safe(d[idx + 12 : idx + 128].split(b"\0")[0].decode().lstrip("/"))
        require(off == next_off and sz > 0 and off + sz + 4 <= len(d), "table range")
        payload = d[off : off + sz]
        with zipfile.ZipFile(io.BytesIO(payload)) as z:
            require(
                len(z.filelist) == 1 and z.filelist[0].CRC == u32(d, off + sz),
                "ZIP table CRC",
            )
        yield (
            name,
            payload,
            dict(
                method="MiWear-table",
                parent_offset=off,
                entry_offset=idx,
                type_code=kind,
                field=field,
                crc32=u32(d, off + sz),
            ),
        )
        next_off = off + sz + 4
    require(next_off == len(d), "unaccounted table data")


def process(row):
    root = directory(row)
    objs = []
    errors = []
    seen = set()
    total = 0

    def fail(path, e):
        errors.append(dict(binary=path, error=f"{type(e).__name__}: {e}"[:300]))

    def visit(path, d, parent, depth, loc):
        nonlocal total
        require(
            len(objs) < MAX_OBJECTS and depth <= MAX_DEPTH and len(d) <= MAX_ITEM,
            "extraction limit",
        )
        total += len(d)
        require(total <= MAX_BYTES, "expanded bytes limit")
        require(path not in seen, "duplicate path")
        seen.add(path)
        name = path.split("!")[-1].split("/")[-1]
        kind = "image-data" if loc.get("method") == "lvgl" else classify(d, name)
        digest = sha(d)
        if depth:
            save_blob(d, digest)
        rec = dict(
            binary=path,
            parent=parent,
            firmware_sha256=row["sha256"],
            sha256=digest,
            size_bytes=len(d),
            format=kind,
            depth=depth,
            **loc,
        )
        if depth <= 1 or kind in ("bes-image", "elf", "romfs"):
            rec["entropy_first_65536"] = entropy(d[:65536])
        objs.append(rec)

        def child(n, data, meta):
            childpath = (path + "!" if depth else "") + safe(n)
            try:
                visit(childpath, data, path, depth + 1, meta)
            except Exception as e:
                fail(childpath, e)

        if kind in ("MiWear-outer", "MiWear-table", "romfs"):
            if kind == "romfs":
                rec["volume_bytes"] = romsize(d)
            else:
                rec["version_string"] = d[4:68].split(b"\0")[0].decode()
            for n, data, meta in {
                "MiWear-outer": outer,
                "MiWear-table": table,
                "romfs": romfs,
            }[kind](d):
                child(n, data, meta)
        elif kind in ("egmi", "watchface"):
            from resources import egmi, watchface

            for child_name, sub, entry in (egmi if kind == "egmi" else watchface)(d):
                child(child_name, sub, entry)
        elif kind == "lvgl-image":
            from resources import lvgl

            fields, pixels = lvgl(d, MAX_BYTES - total)
            rec["lvgl"] = fields
            if pixels is not None:
                child(
                    "decoded", pixels, dict(method="lvgl", compression=fields["compression_method"])
                )
        elif kind == "zip":
            with zipfile.ZipFile(io.BytesIO(d)) as z:
                require(len(z.filelist) <= MAX_OBJECTS, "ZIP count limit")
                manifest = {}
                if "ota.json" in z.namelist() and z.getinfo("ota.json").file_size < 65536:
                    try:
                        ota = json.loads(z.read("ota.json"))
                        rec["ota_version"] = ota.get("sw_version")
                        manifest = {s["location_path"]: s for s in ota["sections"]}
                    except Exception as exc:
                        fail(path + "!ota.json", exc)
                for zi in z.filelist:
                    if zi.is_dir():
                        continue
                    try:
                        require(
                            zi.file_size
                            <= min(
                                MAX_ITEM,
                                MAX_BYTES - total,
                                MAX_RATIO * max(zi.compress_size, 1),
                            ),
                            "ZIP expansion limit",
                        )
                        meta = dict(
                            method="zip",
                            zip_header_offset=zi.header_offset,
                            compression=zi.compress_type,
                            compressed_bytes=zi.compress_size,
                            crc32=zi.CRC,
                        )
                        data = z.read(zi)
                        require(
                            len(data) == zi.file_size and zlib.crc32(data) == zi.CRC,
                            "ZIP verification",
                        )
                        if zi.filename in manifest:
                            ent = manifest[zi.filename]
                            if ent.get("md5sum"):
                                require(
                                    hashlib.md5(data, usedforsecurity=False).hexdigest()
                                    == ent["md5sum"],
                                    "ota.json checksum",
                                )
                                meta["ota_md5_verified"] = True
                            meta["section_type"] = ent.get("section_type")
                        child(zi.filename, data, meta)
                    except Exception as e:
                        fail(path + "!" + zi.filename, e)
        elif kind == "gzip":
            import gzip

            with gzip.GzipFile(fileobj=io.BytesIO(d)) as f:
                limit = min(MAX_ITEM, MAX_RATIO * len(d), MAX_BYTES - total)
                payload = f.read(limit + 1)
                require(len(payload) <= limit, "gzip expansion limit")
                child("payload", payload, dict(method="gzip"))
        elif kind in ("bes-image", "elf", "data") and len(d) >= 64:
            for m in re.finditer(b"-rom1fs-", d):
                s = romsize(d, m.start())
                if s:
                    child(
                        f"romfs@{m.start():x}",
                        d[m.start() : m.start() + s],
                        dict(method="embedded-romfs", parent_offset=m.start()),
                    )
            rec["embedded_elf_ident_offsets"] = [
                m.start()
                for m in re.finditer(rb"\x7fELF[\x01\x02][\x01\x02]\x01", d)
                if m.start() != 0
            ]
            if not rec["embedded_elf_ident_offsets"]:
                rec.pop("embedded_elf_ident_offsets")

    data = raw(row).read_bytes()
    require(sha(data) == row["sha256"], "input SHA-256 mismatch")
    try:
        visit(row["filename"], data, None, 0, dict(method="release"))
    except Exception as e:
        fail(row["filename"], e)
    pack(root / "modules", objs)
    write(
        root / "partitions.json",
        [o for o in objs if o["depth"] == 1 or o["method"] == "MiWear-table"],
    )
    status = dict(
        container_format=objs[0]["format"],
        extracted_objects=len(objs) - 1,
        expanded_bytes=total,
        formats=dict(Counter(o["format"] for o in objs)),
        errors=errors,
    )
    write(root / "extraction.json", status)
    print(row["version"], status["formats"], errors[:3], flush=True)


if __name__ == "__main__":
    from concurrent.futures import ProcessPoolExecutor

    with ProcessPoolExecutor(3) as pool:
        list(
            pool.map(
                process,
                [r for r in read(ROOT / "manifests/firmware_checksums.json") if r["verified"]],
            )
        )
