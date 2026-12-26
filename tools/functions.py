"""ARM EHABI PREL31, Thumb direct calls and bounded Capstone fingerprints."""

import hashlib
import struct

import numpy as np
from binary import address, resolve
from capstone import CS_ARCH_ARM, CS_MODE_MCLASS, CS_MODE_THUMB, Cs
from symbols import registrations


def prel31(word):
    return (word & 0x3FFFFFFF) - (word & 0x40000000)


def unwind(info, d):
    ranges = []
    if info["format"] == "elf":
        for sec in info["sections"]:
            if sec["name"] == ".ARM.exidx":
                ranges.append((sec["file_offset"], sec["size"] // 8, sec["va"]))
    else:
        a = np.frombuffer(d, dtype="<u4", count=len(d) // 4)
        for shift in (0, 1):
            y = a[shift + 1 :: 2]
            x = a[shift::2][: len(y)]
            ok = (
                (x >= 0x7E000000)
                & (x < 0x80000000)
                & (x % 2 == 0)
                & ((y == 1) | (y >> 24 == 128) | (y >> 24 == 127))
            )
            bounds = np.flatnonzero(np.diff(np.r_[False, ok, False])).reshape(-1, 2)
            for start, stop in bounds[bounds[:, 1] - bounds[:, 0] >= 128].tolist():
                off = start * 8 + shift * 4
                targets = (
                    x[start:stop].astype("int64") + np.arange(stop - start) * 8 + off - 0x80000000
                )
                if (
                    targets[0] >= 0
                    and targets[-1] < off
                    and np.all(np.diff(targets) > 0)
                    and np.any(y[start:stop] >> 24 == 128)
                ):
                    ranges.append((off, stop - start, None))
    found = {}
    info["unwind_tables"] = []
    for pos, count, va in ranges:
        accepted = []
        for idx in range(count):
            p = pos + 8 * idx
            word, desc = struct.unpack_from("<II", d, p)
            if word >> 31 or desc == 1:
                continue
            offset = prel31(word)
            target = (
                resolve(info["code_maps"], va + 8 * idx + offset) if va is not None else p + offset
            )
            if target is not None and 0 <= target < len(d) - 1 and target % 2 == 0:
                found[target] = p
                accepted.append(target)
        info["unwind_tables"].append(
            dict(
                file_offset=pos,
                records=count,
                static_va=va,
                usable=len(accepted),
                kind="ELF .ARM.exidx" if va is not None else "inferred PREL31 run",
                first_offset=min(accepted, default=None),
                last_offset=max(accepted, default=None),
            )
        )
    return found


def direct_calls(info, d):
    hw = np.frombuffer(d, dtype="<u2", count=len(d) // 2)
    ix = np.flatnonzero((hw[:-1] & 0xF800 == 0xF000) & (hw[1:] & 0xD000 == 0xD000))
    a, b = hw[ix].astype("int64"), hw[ix + 1].astype("int64")
    sign = a >> 10 & 1
    delta = (
        -(sign << 24)
        | ((~((b >> 13) ^ sign) & 1) << 23)
        | ((~((b >> 11) ^ sign) & 1) << 22)
        | ((a & 1023) << 12)
        | ((b & 2047) << 1)
    )
    src = ix * 2
    dst = src + 4 + delta
    valid = (dst >= 0) & (dst < len(d) - 4)
    if info["format"] == "elf":
        same = np.zeros(len(src), dtype=bool)
        for r in info["code_maps"]:
            lo = r["file_offset"]
            hi = lo + r["size"]
            same |= (src >= lo) & (src + 4 <= hi) & (dst >= lo) & (dst + 2 <= hi)
        valid &= same
    src = src[valid]
    dst = dst[valid]
    p = dst // 2
    push = (hw[p] >> 8 == 0xB5) | ((hw[p] == 0xE92D) & (hw[p + 1] & 0x4000 != 0))
    # Code density check reduces incidental pairs in strings and images.
    occupied = np.flatnonzero(np.bincount(src[push] // 16384) >= 10)
    info["thumb_blocks"] = occupied.tolist()
    mask = np.isin(src // 16384, occupied) & np.isin(dst // 16384, occupied)
    calls = {}
    for site, target, has_push in zip(
        src[mask].tolist(), dst[mask].tolist(), push[mask].tolist(), strict=True
    ):
        if target not in calls:
            calls[target] = [0, site, has_push]
        calls[target][0] += 1
    return calls


def push_lr(d, pos):
    h = struct.unpack_from("<H", d, pos)[0]
    return h >> 8 == 0xB5 or (h == 0xE92D and pos + 4 <= len(d) and bool(d[pos + 3] & 0x40))


def fingerprint(cs, d, pos, stop):
    canonical = []
    branches = []
    end = pos
    for at, size, mn, op in cs.disasm_lite(d[pos : min(stop, pos + 128)], pos, 32):
        if mn.startswith(("udf", "bkpt", "svc")):
            break
        if not canonical and (
            mn.startswith(("b.", "pop", "stmia", "vstmia")) or mn in ("movs",) and op == "r0, r0"
        ):
            break
        if mn in ("bl", "blx", "b", "b.w", "beq", "bne", "cbz", "cbnz") or (
            mn.startswith("b") and op.startswith("#")
        ):
            if mn == "bl" and op.startswith("#"):
                target = int(op[1:], 0)
                if 0 <= target < len(d):
                    branches.append([at, target])
            op = op.split("#")[0] + "rel" if "#" in op else op
        elif "[pc" in op:
            op = op.split("[pc")[0] + "[pc,rel]"
        canonical.append(mn + " " + op)
        end = at + size
        if (
            mn in ("b", "b.w", "bx", "bxns", "tbb", "tbh")
            or (mn.startswith(("pop", "ldm")) and "pc" in op)
            or (mn.startswith("ldr") and op.startswith("pc,"))
        ):
            break
    if not canonical:
        return None
    norm = hashlib.sha256("\n".join(canonical).encode()).hexdigest()[:32]
    return len(canonical), norm, hashlib.sha256(d[pos:end]).hexdigest()[:32], end - pos, branches


def pointer_entries(info, d):
    # Independent aligned data reference to a prologue in a dense AP code block.
    if not info.get("ap_text_start"):
        return {}
    base = info["exec_base_hypothesis"]
    a = np.frombuffer(d, dtype="<u4", count=len(d) // 4)
    inside = (a & 1 == 1) & (a > base + info["ap_text_start"]) & (a < base + info["ap_text_end"])
    blocks = set(info["thumb_blocks"])
    entries = {}
    for idx in np.flatnonzero(inside).tolist():
        off = int(a[idx]) - base - 1
        if off // 16384 in blocks and push_lr(d, off):
            entries.setdefault(off, idx * 4)
    return entries


def analyze_functions(info, d):
    ex = unwind(info, d)
    calls = direct_calls(info, d)
    if not info["architecture"] and len(ex) > 128 and len(calls) > 128:
        info.update(
            architecture="ARM", mode="Thumb", byte_order="little", bits=32, confidence="inferred"
        )
        info["evidence"] += ["monotonic ARM unwind run and dense Thumb BL to PUSH LR"]
    if info["architecture"] != "ARM" or info["mode"] != "Thumb":
        return [], []
    bindings = registrations(info, d)
    refs = {b["target"]: b["slot_offset"] for b in bindings}
    if info["binary"].endswith("vela_ap.bin") and ex and info.get("exec_base_hypothesis"):
        first = min(ex)
        # Short unwind runs may cover only a subrange of a much larger image.
        if len(ex) < 1000:
            copies = [m for m in info["data_maps"] if m.get("descriptor_offset") is not None]
            first = max((m["file_offset"] + m["size"] for m in copies), default=first)
        info.update(
            ap_text_start=first, ap_text_end=min(t["file_offset"] for t in info["unwind_tables"])
        )
    pointers = pointer_entries(info, d)
    hits = (
        set(ex)
        | set(refs)
        | set(pointers)
        | {t for t, (n, _, push) in calls.items() if push or n >= 2}
    )
    entry = None
    if info["format"] == "elf" and info["entry_point"]:
        entry = resolve(info["code_maps"], info["entry_point"] & ~1)
        if entry is not None:
            hits.add(entry)
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    rows = []
    offsets = sorted(hits)
    for pos, stop in zip(offsets, offsets[1:] + [len(d)], strict=True):
        sig = fingerprint(cs, d, pos, stop)
        if not sig:
            continue
        count, norm, bytehash, span, branches = sig
        if info["format"] == "elf":
            region = next(
                r
                for r in info["code_maps"]
                if r["file_offset"] <= pos < r["file_offset"] + r["size"]
            )
            branches = [
                [site, to]
                for site, to in branches
                if region["file_offset"] <= to < region["file_offset"] + region["size"]
            ]
        ev = []
        if pos in ex:
            ev.append({"unwind_record_offset": ex[pos]})
        if pos == entry:
            ev.append({"ELF_entry": info["entry_point"]})
        if pos in refs:
            ev.append({"registration_slot_offset": refs[pos]})
        if pos in pointers and pos not in refs:
            ev.append({"thumb_pointer_offset": pointers[pos]})
        if pos in calls:
            n, site, _ = calls[pos]
            ev.append(dict(thumb_bl_offset=site, incoming_bl_candidates=n))
        if push_lr(d, pos):
            ev.append({"saves_lr_at_entry": True})
        elif pos in refs:
            heads = list(cs.disasm_lite(d[pos : pos + 16], pos, 4))
            if any(m.startswith("push") and "r7" in op for _, _, m, op in heads[:2]) and any(
                m == "add" and op.startswith("r7, sp") for _, _, m, op in heads
            ):
                ev.append({"frame_pointer_setup": "push r7, then add r7, sp"})
        if count < 2 and len(ev) < 2 and pos not in ex:
            continue
        va, rel, section, basis = address(info, pos)
        rows.append(
            dict(
                binary=info["binary"],
                binary_sha256=info["binary_sha256"],
                firmware_sha256=info["firmware_sha256"],
                function_id=info["binary_sha256"][:16] + f"+{pos:08x}",
                file_offset=pos,
                section_relative_offset=rel,
                section=section,
                static_va=va,
                rva=None,
                address_basis=basis,
                architecture="ARM",
                mode="Thumb",
                size=None,
                instruction_count=count,
                prefix_bytes=span,
                normalized_hash=norm,
                prefix_hash=bytehash,
                calls=branches,
                confidence="cross_validated" if len(ev) > 1 else "candidate",
                evidence=ev,
            )
        )
    return rows, bindings
