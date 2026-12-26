"""Per-binary ABI evidence, without propagating auxiliary ELF flags to the main AP."""

from common import directory, read, write


def profile(c):
    out = {
        k: c[k]
        for k in (
            "binary",
            "binary_sha256",
            "format",
            "architecture",
            "mode",
            "bits",
            "byte_order",
            "confidence",
            "eabi_version",
            "float_abi",
            "linkage",
            "evidence",
        )
    }
    out.update(
        chip=c["build"].get("CHIP", {}).get("value"),
        kernel=c["build"].get("KERNEL", {}).get("value"),
        compiler_abi=None,
        parameters=None,
        result=None,
        pointer_alignment=None,
        stack_alignment=None,
        struct_layouts=None,
        prototypes=None,
        arm_attributes=c.get("arm_attributes"),
        needed=c.get("needed"),
        dynamic=c.get("dynamic"),
        plt_got=c.get("plt_got"),
        version_sections=c.get("version_sections"),
        symbol_tables=c.get("symbol_tables"),
        debug_sections=c.get("debug_sections"),
        relocations=len(c["relocations"]) if "relocations" in c else None,
    )
    if c["format"] == "elf" and c["eabi_version"] == 5:
        out.update(
            compiler_abi="AAPCS32 (inferred from EABI5)",
            parameters="r0-r3 then stack for base PCS. VFP variant for eligible FP arguments when Tag_ABI_VFP_args indicates VFP registers.",
            result="r0 for word-sized scalars, r0/r1 for 64-bit integers. VFP variant for eligible FP results.",
            pointer_alignment=4,
            stack_alignment=8,
            rule_basis="AAPCS32 public interface rules, not measured per function",
        )
    return out


def process(row):
    root = directory(row)
    codes = read(root / "code.json")
    modules = [profile(c) for c in codes]
    ap = next((m for m in modules if m["binary"].endswith("vela_ap.bin")), None)
    result = dict(
        device=row["device"],
        version=row["version"],
        firmware_sha256=row["sha256"],
        main_binary=ap["binary"] if ap else None,
        main_chip=ap["chip"] if ap else None,
        main_kernel=ap["kernel"] if ap else None,
        modules=modules,
        compatibility="unknown",
        scope="Only ELF flags and section attributes are confirmed ABI evidence. No general AP calling convention or structure layout established.",
    )
    write(root / "abi.json", result)
    return result


def diff(a, b):
    x = {m["binary"]: m for m in a["modules"]}
    y = {m["binary"]: m for m in b["modules"]}
    fields = (
        "architecture",
        "bits",
        "mode",
        "byte_order",
        "eabi_version",
        "float_abi",
        "linkage",
        "arm_attributes",
        "needed",
        "dynamic",
        "version_sections",
        "symbol_tables",
        "relocations",
        "chip",
        "kernel",
    )
    return [
        dict(binary=n, field=k, before=x[n][k], after=y[n][k])
        for n in sorted(x.keys() & y.keys())
        for k in fields
        if x[n][k] != y[n][k]
    ]
