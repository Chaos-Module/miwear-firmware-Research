"""Recover registration names separately from ELF symbols and plain string literals."""

import re
import subprocess
from collections import defaultdict

import numpy as np
from binary import resolve
from common import sha

# This is a filter for observations, never a source of symbol names.
IDENT = re.compile(rb"[A-Za-z_][A-Za-z_0-9.]{0,126}\Z")
HINT = re.compile(
    rb"(?:lv_|uv_|vg_lite_|luaL?_|napi_|sensor_|app_|bt_|ble_|audio_|vibra|vfs_|fs_|pthread_|sched_|timer_|touch_|input_|display_|screen_|event_|msg_|ui_|resource_|watchface_|quickapp_|on[A-Z]|set[A-Z]|get[A-Z]|_Z)[A-Za-z0-9_]{2,120}\Z"
)


def strings(d):
    for m in re.finditer(rb"(?<=\x00)[a-zA-Z_][A-Za-z0-9_]{3,125}(?=\x00)", d):
        if HINT.fullmatch(m[0]):
            yield m.start(), m[0].decode()


def registrations(info, d):
    if not info["binary"].endswith("vela_ap.bin") or not info.get("exec_base_hypothesis"):
        return []
    base = info["exec_base_hypothesis"]
    a = np.frombuffer(d[: len(d) // 4 * 4], dtype="<u4")
    # Require the odd pointer to land in a block independently showing Thumb callers.
    ix = np.where((a[1:] & 1 == 1) & (a[1:] >= base + 16) & (a[1:] < base + len(d)))[0]
    candidates = {}
    blocks = set(info["thumb_blocks"])
    for i in ix.tolist():
        target = int(a[i + 1]) - base - 1
        if target // 16384 not in blocks or i * 4 // 16384 in blocks:
            continue
        name_at = resolve(info["data_maps"], int(a[i]))
        if name_at is None:
            continue
        end = d.find(b"\0", name_at, name_at + 128)
        if end < 0:
            continue
        name = d[name_at:end]
        if IDENT.fullmatch(name):
            candidates[i * 4] = (name.decode(), name_at, target)
    out = []
    used = set()
    for stride in (8, 12, 16, 20, 24, 28, 32):
        for start in sorted(candidates):
            if start in used or start - stride in candidates:
                continue
            entries = []
            pos = start
            while pos in candidates and pos not in used:
                entries.append(pos)
                pos += stride
            terminated = d[pos : pos + 8] == b"\0" * 8
            if len(entries) < (2 if stride == 8 and terminated else 3 if stride == 8 else 5):
                continue
            names = [candidates[p][0] for p in entries]
            if len(set(names)) != len(names):
                continue
            table_id = sha(("\n".join(sorted(names)) + "@" + str(stride)).encode())[:16]
            for p in entries:
                name, n, target = candidates[p]
                out.append(
                    dict(
                        name=name,
                        table_offset=start,
                        slot_offset=p,
                        string_offset=n,
                        target=target,
                        table_id=table_id,
                        stride=stride,
                        table_length=len(entries),
                        null_pair_after=terminated,
                    )
                )
                used.add(p)
    info["binding_count"] = len(out)
    return sorted(out, key=lambda r: r["slot_offset"])


def demangle(names):
    names = sorted({s for s in names if s.startswith("_Z")})
    if not names:
        return {}
    result = subprocess.run(
        ["c++filt"],
        input="\n".join(names) + "\n",
        text=True,
        capture_output=True,
        timeout=15,
        check=True,
    )
    return {a: b for a, b in zip(names, result.stdout.splitlines(), strict=True) if a != b}


def symbol_rows(row, info, bindings, by_off):
    names = demangle([x["name"] for x in bindings + info.get("symbols", [])])

    def common(name):
        return dict(
            device=row["device"],
            firmware=row["version"],
            firmware_sha256=row["sha256"],
            binary=info["binary"],
            binary_sha256=info["binary_sha256"],
            architecture=info["architecture"],
            symbol_name=name,
            demangled_name=names.get(name),
            symbol_type=None,
            binding=None,
            file_offset=None,
            section_relative_offset=None,
            section=None,
            rva=None,
            static_va=None,
            address_basis=None,
            size=None,
            source=None,
            confidence=None,
            function_id=None,
            table_id=None,
            evidence=[],
        )

    for item in info.get("symbols", []):
        s = common(item["name"])
        section = item["section"]
        s.update(
            symbol_type=item["type"],
            binding=item["binding"],
            size=item["size"],
            source=item["table"],
            confidence="confirmed",
            evidence=[item],
            address_basis="ELF symbol value",
        )
        if isinstance(section, int):
            sec = info["sections"][section]
            value = item["value"] & (~1 if item["type"] == "STT_FUNC" else -1)
            delta = value - sec["va"]
            if 0 <= delta < sec["size"]:
                s.update(section=sec["name"], section_relative_offset=delta, static_va=value)
                if sec["file_offset"] is not None:
                    s["file_offset"] = sec["file_offset"] + delta
        yield s
    for item in bindings:
        f = by_off.get(item["target"])
        if f is None:
            continue
        s = common(item["name"])
        e = {k: v for k, v in item.items() if k not in ("name", "target", "table_id")}
        strong = (
            item["stride"] == 8 and item["null_pair_after"] and f["confidence"] == "cross_validated"
        )
        s.update(
            symbol_type="registration_name",
            source="name_pointer_array",
            function_id=f["function_id"],
            confidence="cross_validated" if strong else "candidate",
            file_offset=f["file_offset"],
            static_va=f["static_va"],
            address_basis=f["address_basis"],
            table_id=item["table_id"],
            evidence=[e],
        )
        yield s


def hook_category(names, name):
    # Group labels are inferred from the observed neighbours in a table.
    tests = [
        ({"get_layer_top", "get_res"}, "display"),
        ({"load_scr", "get_scr_act"}, "display"),
        ({"set_style", "align_to"}, "ui"),
        ({"Object", "Label"}, "ui"),
        ({"Timer", "Font"}, "resource"),
        ({"get_point", "get_key"}, "input"),
        ({"get_obj_act", "get_act"}, "input"),
        ({"focus_next", "focus_prev"}, "input"),
        ({"create", "focus_obj"}, "input"),
        ({"ready", "pause", "delete"}, "timer"),
        ({"get_options", "get_selected"}, "ui"),
        ({"set_src", "get_img_size"}, "resource"),
        ({"ins_text", "cut_text"}, "ui"),
        ({"add_btn", "get_btn_text"}, "ui"),
        ({"toggle", "get_brightness"}, "ui"),
        ({"add_option", "is_open"}, "ui"),
        ({"get_showed", "get_today"}, "ui"),
        ({"remove_prop", "set"}, "ui"),
        ({"open_dir", "open_file"}, "storage"),
        ({"seek", "read", "write"}, "storage"),
        ({"read", "lines", "open"}, "storage"),
        ({"subscribe", "pause", "resume"}, "event"),
        ({"frequency", "unsubscribe"}, "event"),
        ({"start", "stop", "delete", "set"}, "animation"),
        ({"BATTERY_CHANGED", "CHARGING"}, "device_state"),
    ]
    if {"miwear", "lvgl"} <= names:
        return {
            "miwear": "framework",
            "lvgl": "ui",
            "activity": "lifecycle",
            "vibrator": "vibration",
            "screen": "display",
            "navigator": "lifecycle",
            "animengine": "animation",
            "topic": "event",
            "dataman": "framework",
        }.get(name)
    for needed, category in tests:
        if needed <= names:
            return category
    if name.startswith("usual.event.") and "BATTERY" in name:
        return "device_state"
    return None


def hooks(row, symbols, functions):
    tables = defaultdict(set)
    for s in symbols:
        if s["source"] == "name_pointer_array":
            tables[s["evidence"][0]["table_offset"]].add(s["symbol_name"])
    for s in symbols:
        if s["source"] != "name_pointer_array":
            continue
        ev = s["evidence"][0]
        if ev["stride"] != 8 or not ev["null_pair_after"]:
            continue
        category = hook_category(tables[ev["table_offset"]], s["symbol_name"])
        f = functions[s["file_offset"]]
        if not category or f["confidence"] != "cross_validated" or f["instruction_count"] < 2:
            continue
        h = {
            k: s[k]
            for k in (
                "device",
                "firmware",
                "firmware_sha256",
                "binary",
                "binary_sha256",
                "architecture",
                "file_offset",
                "rva",
                "static_va",
                "address_basis",
                "function_id",
                "table_id",
            )
        }
        h.update(
            hook_id=f"{row['device']}-{row['version']}-{ev['slot_offset']:08x}",
            symbol=s["symbol_name"],
            category=category,
            hook_kind="registration_callback_candidate",
            calling_convention=None,
            signature=None,
            signature_status="unknown",
            cross_version_match=[],
            confidence="candidate",
            runtime_verified=False,
            interceptable=None,
            evidence=[ev, *f["evidence"]],
            notes="Observed label in a paired table. Category inferred. Native name, prototype and runtime mapping unknown.",
        )
        yield h
