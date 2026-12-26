"""Structural metadata, ranges and bounded decompression for resource partitions."""

import struct


def bound(ok, msg):
    if not ok:
        raise ValueError(msg)


def resource_type(d):
    if d.startswith(b"EGMI") and len(d) >= 16:
        return "egmi"
    if d.startswith(b"Z\xa54\x12") and len(d) >= 256 and d[17] in (8, 9):
        return "watchface"
    if d.startswith(b"TZif") and len(d) >= 44:
        return "tzif"
    if d[:4] in (b"\xde\x12\x04\x95", b"\x95\x04\x12\xde") and len(d) >= 28:
        return "gettext-mo"
    if d[:1] == b"\x19" and len(d) >= 12:
        fmt, flags, w, h, stride, res = struct.unpack_from("<BHHHHH", d, 1)
        if (
            fmt in (7, 8, 9, 10, 13, 14, 16, 17)
            and flags in (0, 8)
            and res == 0
            and 0 < w <= 8192
            and 0 < h <= 8192
            and stride
        ):
            palette = {7: 8, 8: 16, 9: 64, 10: 1024}.get(fmt, 0)
            if not flags and len(d) == 12 + stride * h + palette:
                return "lvgl-image"
            if flags and len(d) >= 24 and struct.unpack_from("<I", d, 16)[0] == len(d) - 24:
                return "lvgl-image"


def egmi(d):
    bound(resource_type(d) == "egmi", "EGMI header")
    count = struct.unpack_from("<I", d, 8)[0]
    pos = 16 + 12 * count
    bound(0 < count <= 65000 and pos <= len(d), "EGMI directory")
    for i in range(count):
        key, off, n = struct.unpack_from("<3I", d, 16 + i * 12)
        bound(off == pos and n > 0 and off + n <= len(d), "EGMI extent")
        yield (
            f"asset-{key:08x}",
            d[off : off + n],
            dict(method="egmi", entry_offset=16 + i * 12, parent_offset=off, resource_key=key),
        )
        pos += n
    bound(pos == len(d), "EGMI tail")


def watchface(d):
    # Field semantics other than range, group and resource ID are not assumed.
    bound(resource_type(d) == "watchface", "watchface header")
    step, classes = {8: (160, 10), 9: (176, 12)}[d[17]]
    base = 168 + 4 * d[29]
    groups = d[28]
    bound(
        1 <= groups <= 64 and base + (groups - 1) * step + 8 + classes * 8 <= len(d),
        "watchface directory",
    )
    cursor = struct.unpack_from("<I", d, base + 12)[0]
    bound(cursor >= base + (groups - 1) * step + 8 + classes * 8, "watchface index overlaps header")
    for g in range(groups):
        for k in range(classes):
            n, idx = struct.unpack_from("<II", d, base + g * step + 8 + 8 * k)
            bound(cursor == idx and idx + 16 * n <= len(d) and n <= 8192, "watchface range")
            for j in range(n):
                entry = idx + 16 * j
                rid, aux, start, size = struct.unpack_from("<4I", d, entry)
                bound(
                    rid >> 24 == k and start >= idx + 16 * n and 0 < size <= len(d) - start,
                    "watchface resource",
                )
                yield (
                    f"group-{g}/resource-{rid:08x}",
                    d[start : start + size],
                    dict(
                        method="watchface",
                        entry_offset=entry,
                        parent_offset=start,
                        resource_key=rid,
                        aux=aux,
                        group=g,
                    ),
                )
            cursor += n * 16


def rle(src, unit, limit):
    out = bytearray()
    cursor = 0
    while cursor < len(src):
        flag = src[cursor]
        cursor += 1
        count = flag & 127
        end = cursor + (count if flag & 128 else 1) * unit
        bound(end <= len(src) and len(out) + count * unit <= limit, "RLE bounds")
        block = src[cursor:end]
        out.extend(block if flag & 128 else block * count)
        cursor = end
    return bytes(out)


def lvgl(d, limit):
    fmt, flags, w, h, stride, _ = struct.unpack_from("<BHHHHH", d, 1)
    fields = dict(width=w, height=h, stride=stride, color_format=fmt, flags=flags)
    if not flags:
        return fields, None
    method, compressed, expanded = struct.unpack_from("<3I", d, 12)
    bound(
        0 < expanded <= min(limit, 64 * 1024**2, 512 * compressed) and compressed == len(d) - 24,
        "LVGL expansion",
    )
    if method == 1:
        unit = 4 if fmt in (16, 17) else 1
        raw = rle(d[24:], unit, expanded)
    elif method == 2:
        import lz4.block

        raw = lz4.block.decompress(d[24:], uncompressed_size=expanded)
    else:
        raise ValueError("LVGL compression type")
    bound(len(raw) == expanded, "LVGL decoded size")
    fields.update(compression_method=method, compressed_bytes=compressed, decoded_bytes=expanded)
    return fields, raw
