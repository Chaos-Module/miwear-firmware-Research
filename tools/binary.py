"""Static image layouts. Keep storage offsets, execution and data addresses distinct."""

import io
import re
import struct
import subprocess

from common import blob
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection
from unpack import require, u32


def build_fields(data):
    keys = rb"CHIP|CHIP_ROLE|CHIP_SUBSYS|KERNEL|FLASH_BASE|FLASH_NC_BASE|FLASH_SIZE|OTA_CODE_OFFSET|BUILD_DATE|REV_INFO"
    return {
        m[1].decode(): dict(value=m[2].decode(), file_offset=m.start(1))
        for m in re.finditer(rb"(?:^|[\n\x00])(" + keys + rb")=([ -~]{1,120})(?=[\n\x00])", data)
    }


def layout(o, d):
    result = dict(
        binary=o["binary"],
        binary_sha256=o["sha256"],
        firmware_sha256=o["firmware_sha256"],
        format=o["format"],
        size_bytes=len(d),
        build=build_fields(d),
        architecture=None,
        byte_order=None,
        bits=None,
        mode=None,
        confidence=None,
        evidence=[],
        code_maps=[],
        data_maps=[],
        entry_point=None,
        vector_table=None,
    )
    if o["format"] == "elf":
        parse_elf(result, d, blob(o["sha256"]))
    else:
        parse_raw(result, d)
    return result


def parse_elf(info, d, path):
    elf = ELFFile(io.BytesIO(d))
    require(
        elf["e_machine"] == "EM_ARM" and elf.little_endian and elf.elfclass == 32,
        "unsupported ELF architecture",
    )
    flags = elf["e_flags"]
    entry = elf["e_entry"]
    info.update(
        architecture="ARM",
        mode="Thumb" if entry & 1 else None,
        byte_order="little",
        bits=32,
        confidence="confirmed",
        entry_point=entry,
        elf_type=elf["e_type"],
        e_flags=flags,
        eabi_version=flags >> 24 or None,
        float_abi={0x400: "hard", 0x200: "soft"}.get(flags & 0x600),
        evidence=["ELF header", "section and program headers", "GNU readelf -A -n"],
        loads=[],
        sections=[],
        needed=[],
        dynamic={},
        arm_attributes={},
        symbol_tables=[],
        symbols=[],
        relocations=[],
        version_sections=[],
        debug_sections=[],
        build_id=None,
    )
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            info["loads"].append(
                {
                    key: seg["p_" + key]
                    for key in ("offset", "vaddr", "paddr", "filesz", "memsz", "flags", "align")
                }
            )
    for sec in elf.iter_sections():
        size = sec["sh_size"]
        region = dict(
            name=sec.name,
            va=sec["sh_addr"],
            file_offset=sec["sh_offset"] if sec["sh_type"] != "SHT_NOBITS" else None,
            size=size,
            type=sec["sh_type"],
            flags=sec["sh_flags"],
            alignment=sec["sh_addralign"],
        )
        info["sections"].append(region)
        if sec.name == ".vector_table":
            info["vector_table"] = region
        if region["file_offset"] is not None and size:
            require(region["file_offset"] + size <= len(d), "ELF section range")
            if sec["sh_flags"] & 2:
                info["code_maps" if sec["sh_flags"] & 4 else "data_maps"].append(region)
        if isinstance(sec, SymbolTableSection):
            info["symbol_tables"].append(sec.name)
            for i, s in enumerate(sec.iter_symbols()):
                if not s.name:
                    continue
                info["symbols"].append(
                    dict(
                        name=s.name,
                        table=sec.name,
                        index=i,
                        binding=s["st_info"]["bind"],
                        type=s["st_info"]["type"],
                        section=s["st_shndx"],
                        value=s["st_value"],
                        size=s["st_size"] or None,
                    )
                )
        if isinstance(sec, DynamicSection):
            for t in sec.iter_tags():
                if t.entry.d_tag == "DT_NEEDED":
                    info["needed"].append(t.needed)
                elif t.entry.d_tag in ("DT_SONAME", "DT_RPATH", "DT_RUNPATH"):
                    info["dynamic"][t.entry.d_tag] = getattr(t, t.entry.d_tag[3:].lower())
        if isinstance(sec, RelocationSection):
            for r in sec.iter_relocations():
                info["relocations"].append(
                    dict(
                        section=sec.name,
                        offset=r["r_offset"],
                        type=r["r_info_type"],
                        symbol_index=r["r_info_sym"],
                    )
                )
        if sec.name.startswith(".gnu.version"):
            info["version_sections"].append(sec.name)
        if sec.name.startswith((".debug_", ".zdebug_")):
            info["debug_sections"].append(sec.name)
    result = subprocess.run(
        ["readelf", "-A", "-n", str(path)],
        capture_output=True,
        timeout=20,
        check=True,
        env={"LC_ALL": "C"},
    )
    for line in result.stdout.decode(errors="replace").splitlines():
        if line.strip().startswith("Tag_"):
            k, v = line.strip().split(":", 1)
            info["arm_attributes"][k] = v.strip().strip('"')
        if "Build ID:" in line:
            info["build_id"] = line.split("Build ID:")[-1].strip()
    info["linkage"] = (
        "dynamic" if any(s["type"] == "SHT_DYNAMIC" for s in info["sections"]) else "no SHT_DYNAMIC"
    )
    info["plt_got"] = [s for s in info["sections"] if s["name"].startswith((".plt", ".got"))]


def parse_raw(info, d):
    # The initial Thumb LDR literal and BX pair gives a local mapping hypothesis.
    info.update(eabi_version=None, float_abi=None, linkage=None)
    if len(d) < 128:
        return
    first, second = struct.unpack_from("<HH", d, 16)
    if first & 0xFF00 == 0x4800 and second == 0x4700:
        slot = 20 + 4 * (first & 255)
        target = u32(d, slot)
        if target & 0xFFFF == 0x15 or (target & 0xFFF) == 0x15:
            base = target - 0x15
            info.update(
                architecture="ARM",
                byte_order="little",
                bits=32,
                mode="Thumb",
                confidence="inferred",
                entry_point=target,
                entry_literal_offset=slot,
                exec_base_hypothesis=base,
            )
            info["evidence"] = [
                f"Thumb LDR r0,[pc,imm] and BX r0 at +16, literal +{slot}, odd target aligned to +20"
            ]
            if base >> 24 == 0x0C and "FLASH_BASE" in info["build"]:
                flash = int(info["build"]["FLASH_BASE"]["value"], 0)
                alias = flash + (base & 0xFFFFFF)
                info["data_maps"].append(
                    dict(name="flash alias hypothesis", va=alias, file_offset=0, size=len(d))
                )
                # Some APs contain a startup copy table with source, destination,
                # source end and destination end. Require both spans to agree.
                for pos in range(0, min(8192, len(d) - 16), 4):
                    src, dst, end, dst_end = struct.unpack_from("<4I", d, pos)
                    if (
                        dst == 0x3C000000
                        and alias <= src < end <= alias + len(d)
                        and end - src == dst_end - dst
                        and end - src > 65536
                    ):
                        info["data_maps"].insert(
                            0,
                            dict(
                                name="copy range hypothesis",
                                va=dst,
                                file_offset=src - alias,
                                size=end - src,
                                descriptor_offset=pos,
                            ),
                        )
                        break
            if d[-8:-4] == b"\x1d\x34\x57\xbe":
                info["trailer_word"] = u32(d, len(d) - 4)
            info["code_maps"].append(
                dict(name="linear hypothesis", file_offset=0, va=base, size=len(d))
            )
    elif first == 0x4B00 and second == 0x4718 and u32(d, 20) & 1:
        info.update(
            architecture="ARM",
            byte_order="little",
            bits=32,
            mode="Thumb",
            confidence="inferred",
            entry_point=u32(d, 20),
            entry_literal_offset=20,
            evidence=["Thumb LDR r3 literal and BX r3 at +16, target at +20"],
        )
    # No guessed VA for other raw code. Unwind and BL evidence can stand on offsets alone.


def resolve(regions, va):
    for r in regions:
        if r["va"] <= va < r["va"] + r["size"]:
            return r["file_offset"] + va - r["va"]


def address(info, off):
    for r in info["code_maps"]:
        delta = off - r["file_offset"]
        if 0 <= delta < r["size"]:
            if info["format"] == "elf":
                return r["va"] + delta, delta, r["name"], "ELF_SHF_EXECINSTR"
            # Restrict the raw alias to independently supported AP text intervals.
            if (
                info.get("ap_text_start", 10**12) <= off < info.get("ap_text_end", 0)
                and info.get("binding_count", 0) >= 10
            ):
                return r["va"] + delta, None, None, "inferred_AP_Thumb_alias"
    return None, None, None, "binary_file_offset"
