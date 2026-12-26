"""Summarize only data actually present. The validator recomputes counts separately."""

import importlib.metadata
import platform
import subprocess
from collections import Counter, defaultdict

from common import ROOT, directory, read, records, write

DB = ROOT / "database"
REPORT = ROOT / "reports"


def versions():
    meta = dict(
        python=platform.python_version(),
        system=platform.system(),
        machine=platform.machine(),
        packages={p: importlib.metadata.version(p) for p in ("numpy", "capstone", "pyelftools")},
    )
    for name in ("readelf", "c++filt", "git", "curl", "gh", "file"):
        try:
            meta[name] = subprocess.check_output(
                [name, "--version"], text=True, timeout=10
            ).splitlines()[0]
        except (OSError, subprocess.SubprocessError):
            meta[name] = None
    return meta


def process(rows, errors=()):
    summaries = read(DB / "comparisons.json")
    cross = read(ROOT / "comparisons/cross_device/matrix.json")
    groups = defaultdict(list)
    failures = list(errors)
    failed = {e["firmware"] for e in errors}
    statuses = []
    all_abi = []
    coverage = []
    all_hashes = set()
    for row in rows:
        p = directory(row)
        groups[(row["device"], row["codename"])].append(row["version"])
        rec = dict(row, analyzed=False)
        if not row["verified"] or row["sha256"] in failed:
            if not row["verified"]:
                failures.append(
                    dict(firmware=row["filename"], stage="download", error=row.get("error"))
                )
            statuses.append(rec)
            continue
        ex = read(p / "extraction.json")
        codes = read(p / "code.json")
        abi = read(p / "abi.json")
        all_abi.append(abi)
        symbols = list(records(p / "symbols"))
        hooks = read(p / "hook_candidates.json")
        paths = read(p / "analysis_errors.json")
        app = next((q for q in codes if q["binary"] == abi["main_binary"]), None)
        failures.extend(dict(firmware=row["sha256"], stage="extraction", **e) for e in ex["errors"])
        failures.extend(dict(firmware=row["sha256"], stage="binary", **e) for e in paths)
        all_hashes.update(c["binary_sha256"] for c in codes)
        pair_count = sum(row["sha256"] in (s["from_sha256"], s["to_sha256"]) for s in summaries)
        cross_count = sum(row["sha256"] in (s["from_sha256"], s["to_sha256"]) for s in cross)
        counts = dict(
            objects=ex["extracted_objects"],
            watchface=ex["formats"].get("watchface", 0),
            egmi=ex["formats"].get("egmi", 0),
            lvgl=ex["formats"].get("lvgl-image", 0),
            lvgl_decoded=ex["formats"].get("image-data", 0),
            code_modules=len(codes),
            elf=sum(c["format"] == "elf" for c in codes),
            duplicates=sum(len(c["aliases"]) for c in codes),
            romfs=ex["formats"].get("romfs", 0),
            original_elf_symbols=sum(len(c.get("symbols", [])) for c in codes),
            registration_names=sum(s["symbol_type"] == "registration_name" for s in symbols),
            corroborated_names=sum(s["confidence"] == "cross_validated" for s in symbols),
            identifier_strings=sum(c["identifier_strings"] for c in codes),
            functions=sum(c["function_candidates"] for c in codes),
            hook_candidates=len(hooks),
            verified_hooks=sum(h["runtime_verified"] for h in hooks),
            startup_commands=len(read(p / "services.json")),
            app_manifests=len(read(p / "apps.json")),
        )
        rec.update(
            analyzed=bool(codes),
            container_format=ex["container_format"],
            architecture=app["architecture"] if app else None,
            platform_chip=abi["main_chip"],
            kernel=abi["main_kernel"],
            main_binary=abi["main_binary"],
            extraction_status="partial"
            if ex["errors"]
            else "indexed"
            if counts["objects"]
            else "unresolved",
            counts=counts,
            errors=ex["errors"] + paths,
            same_device_pairs=pair_count,
            cross_device_pairs=cross_count,
            directory=str(p.relative_to(ROOT)),
        )
        statuses.append(rec)
        write(p / "metadata.json", rec)
        cov = dict(
            device=row["device"],
            version=row["version"],
            sha256=row["sha256"],
            downloaded=True,
            verified=row["sha256"] == row["release_sha256"]
            and row["size_bytes"] == row["release_size"],
            identified=ex["container_format"] in ("zip", "MiWear-outer"),
            unpacked=counts["objects"] > 0 and not ex["errors"],
            code=bool(codes),
            original_symbols=counts["original_elf_symbols"] > 0,
            registrations=bool(symbols),
            function_analysis=counts["functions"] > 0,
            abi_evidence=any(m["architecture"] for m in abi["modules"]),
            hook_candidates_found=bool(hooks),
            real_device_required=True,
            same_device_pairs=pair_count,
            cross_device_pairs=cross_count,
            counts=counts,
        )
        coverage.append(cov)
        lines = [
            f"# {row['device']} {row['version']}",
            "",
            f"[原始文件]({row['source_url']}) · SHA-256 `{row['sha256']}`",
            "",
            f"解析 {counts['objects']:,} 个文件或容器，包括 {counts['romfs']} 个 ROMFS。固件内按内容去重后有 {len(codes)} 个代码镜像。",
            "",
            "| 镜像 | 类型 | 芯片 | 架构证据 | 入口候选 | 注册名 | Hook 候选 |",
            "|---|---|---|---|---:|---:|---:|",
        ]
        for c in codes:
            lines.append(
                f"| `{c['binary']}` | {c['format']} | {c['build'].get('CHIP', {}).get('value', '未知')} | {c['mode']} · {c['confidence']} | {c['function_candidates']:,} | {c['registration_names']} | {c['hooks']} |"
            )
        lines += [
            "",
            f"原生 ELF 符号 {counts['original_elf_symbols']} 条。注册名有 {counts['corroborated_names']} 条获得多项静态证据。候选均未做真机测试。",
            "",
            "## 适配依据",
            "",
            "见 [ABI](abi.json)、[地址映射与展开表](code.json)、[配置](build_properties.json)、[启动项](services.json)、[快应用声明](apps.json) 和 [候选证据](hook_candidates.json)。",
            "",
            "主镜像的调用约定与对象布局未确认。应用声明只反映包所请求的能力，启动命令可能有条件。",
            "",
        ]
        for s in summaries:
            if row["sha256"] in (s["from_sha256"], s["to_sha256"]):
                lines.append(
                    f"- [{s['from']} → {s['to']}](../../../comparisons/{row['device']}/{s['from']}--{s['to']}/summary.json) 有 {s['matched']:,} 对入口匹配。"
                )
        if not pair_count:
            lines.append(
                "此设备只有一个样本，参见[跨设备矩阵](../../../comparisons/cross_device/matrix.json)。"
            )
        (p / "analysis_report.md").write_text("\n".join(lines) + "\n")
    devices = [
        dict(
            device=dev,
            codename=code,
            versions=sorted(vs, key=lambda v: tuple(map(int, v.split(".")))),
        )
        for (dev, code), vs in groups.items()
    ]
    write(DB / "devices.json", devices)
    write(DB / "firmwares.json", statuses)
    write(DB / "abi.json", all_abi)
    write(ROOT / "manifests/processing_status.json", statuses)
    totals = Counter()
    for r in coverage:
        totals.update(r["counts"])
    stats = dict(
        devices=len(groups),
        firmwares=len(rows),
        analyzed=sum(s["analyzed"] for s in statuses),
        bytes_downloaded=sum(r.get("size_bytes", 0) for r in rows),
        **totals,
        unique_code_sha256=len(all_hashes),
        same_device_pairs=len(summaries),
        cross_device_pairs=len(cross),
        matched_pairs=sum(c["matched"] for c in summaries),
        stable_prefixes=sum(c["stable_prefixes"] for c in summaries),
        changed_prefixes=sum(c["changed_prefixes"] for c in summaries),
        moved_interfaces=sum(c["moved_interfaces"] for c in summaries),
        abi_field_differences=sum(len(c["abi_differences"]) for c in summaries),
        errors=len(failures),
    )
    write(REPORT / "coverage.json", dict(totals=stats, by_firmware=coverage))
    write(REPORT / "tool-versions.json", versions())
    write(REPORT / "failures.json", failures)
    lines = [
        "# MiWear 固件静态分析报告",
        "",
        f"本次覆盖 {stats['devices']} 个设备系列，取得 {stats['bytes_downloaded']:,} 字节，完成 {stats['analyzed']} / {stats['firmwares']} 个版本的代码分析。记录 {len(failures)} 项处理错误。",
        "",
        f"共索引 {totals['objects']:,} 个对象，含 {totals['romfs']} 个 ROMFS。每版按内容去重后共 {totals['code_modules']} 个代码镜像，其中 ELF 有 {totals['elf']} 个。跨全部样本有 {len(all_hashes)} 种代码镜像 SHA-256。",
        "",
        f"原始 ELF 符号 {totals['original_elf_symbols']} 条，名称与指针配对 {totals['registration_names']:,} 条，其中 {totals['corroborated_names']:,} 条有多项静态证据。另有 {totals['identifier_strings']:,} 条标识符字符串。入口候选 {totals['functions']:,} 个，适配 Hook 候选 {totals['hook_candidates']:,} 个。真机验证 {totals['verified_hooks']} 个。",
        "",
        "| 设备 | 版本 | AP 芯片 | 对象 | 代码镜像 | ELF | 注册名 | 入口候选 | Hook 候选 |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for s in statuses:
        if not s["analyzed"]:
            continue
        c = s["counts"]
        lines.append(
            f"| {s['device']} | [{s['version']}](../{s['directory']}/analysis_report.md) | {s['platform_chip']} | {c['objects']:,} | {c['code_modules']} | {c['elf']} | {c['registration_names']} | {c['functions']:,} | {c['hook_candidates']} |"
        )
    lines += [
        "",
        "## 跨版本比较",
        "",
        f"共 {stats['same_device_pairs']} 组同机型比较，{stats['matched_pairs']:,} 对候选入口匹配。按注册表和名称唯一配对后，{stats['stable_prefixes']:,} 对归一化前缀一致，{stats['changed_prefixes']} 对变化，{stats['moved_interfaces']:,} 对文件位置发生变化。ABI 比较发现 {stats['abi_field_differences']} 条属性差异记录。不同版本对可能重复覆盖同一函数。",
        "",
        "| 设备 | 版本对 | 入口匹配 | 前缀一致 | 前缀变化 | 位置变化 | ABI 属性差异 |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for s in summaries:
        lines.append(
            f"| {s['device']} | [{s['from']} → {s['to']}](../comparisons/{s['device']}/{s['from']}--{s['to']}/summary.json) | {s['matched']:,} | {s['stable_prefixes']} | {s['changed_prefixes']} | {s['moved_interfaces']} | {len(s['abi_differences'])} |"
        )
    lines += [
        "",
        f"另有 {len(cross)} 组[跨设备比较](../comparisons/cross_device/matrix.json)。指令前缀只覆盖有限窗口，无法证明函数语义、参数或完整 ABI 一致。未配对的入口也可能受编译选项和识别率影响。",
        "",
        "参见[关键发现与适配建议](../docs/findings.md)、[方法和阈值](../docs/methodology.md)、[未解决问题](../docs/limitations.md)、[固件校验清单](../manifests/firmware_checksums.json)和[处理异常](failures.json)。",
    ]
    (REPORT / "analysis-summary.md").write_text("\n".join(lines) + "\n")
    print(stats, flush=True)


if __name__ == "__main__":
    process(read(ROOT / "manifests/firmware_checksums.json"))
