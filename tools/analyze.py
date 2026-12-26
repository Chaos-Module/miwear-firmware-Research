from binary import layout
from common import blob, directory, pack, read, records, sha, write
from functions import analyze_functions
from symbols import demangle, hooks, strings, symbol_rows


def process(row):
    root = directory(row)
    seen = {}
    profiles = []
    symbols = []
    functions = []
    candidates = []
    literals = []
    errors = []
    props = []
    for o in records(root / "modules"):
        if o["binary"].endswith("build.prop") and o["size_bytes"] < 65536:
            for i, line in enumerate(blob(o["sha256"]).read_bytes().splitlines(), 1):
                if (
                    line.startswith(
                        (
                            b"ro.product.device.",
                            b"ro.build.version=",
                            b"ro.build.id=",
                            b"ro.build.channel=",
                            b"ro.build.customer_version=",
                        )
                    )
                    and b"=" in line
                ):
                    key, value = line.decode(errors="replace").split("=", 1)
                    if value:
                        props.append(
                            dict(
                                binary=o["binary"],
                                binary_sha256=o["sha256"],
                                firmware_sha256=row["sha256"],
                                line=i,
                                key=key,
                                value=value,
                            )
                        )
        if o["format"] not in ("elf", "bes-image"):
            continue
        if o["sha256"] in seen:
            seen[o["sha256"]]["aliases"].append(o["binary"])
            continue
        try:
            data = blob(o["sha256"]).read_bytes()
            if sha(data) != o["sha256"]:
                raise ValueError("object digest")
            info = layout(o, data)
            info["aliases"] = []
            fs, bindings = analyze_functions(info, data)
            by_offset = {f["file_offset"]: f for f in fs}
            syms = list(symbol_rows(row, info, bindings, by_offset))
            hs = list(hooks(row, syms, by_offset))
            names = list(strings(data))
            demangled = demangle([s for _, s in names])
            for off, s in names:
                literals.append(
                    dict(
                        binary=o["binary"],
                        binary_sha256=o["sha256"],
                        firmware_sha256=row["sha256"],
                        file_offset=off,
                        address_basis="binary_file_offset",
                        name=s,
                        demangled_name=demangled.get(s),
                        source="NUL-delimited identifier",
                        confidence="string_only",
                    )
                )
            info.update(
                function_candidates=len(fs),
                registration_names=len(syms) - len(info.get("symbols", [])),
                hooks=len(hs),
                identifier_strings=len(names),
            )
            seen[o["sha256"]] = info
            profiles.append(info)
            functions.extend(fs)
            symbols.extend(syms)
            candidates.extend(hs)
            print(row["version"], o["binary"], len(fs), len(syms), len(hs), len(names), flush=True)
        except Exception as exc:
            import traceback

            traceback.print_exc()
            errors.append(dict(binary=o["binary"], error=str(exc)[:300]))
    write(root / "code.json", profiles)
    write(root / "build_properties.json", props)
    write(root / "analysis_errors.json", errors)
    pack(root / "symbols", symbols, csv_copy=True)
    pack(root / "functions", functions)
    pack(root / "strings_index", literals)
    write(root / "hook_candidates.json", candidates)
    pack(root / "hook_candidates", candidates, csv_copy=True)


if __name__ == "__main__":
    import sys
    from concurrent.futures import ProcessPoolExecutor

    from common import ROOT

    with ProcessPoolExecutor(3) as pool:
        list(
            pool.map(
                process,
                [
                    r
                    for r in read(ROOT / "manifests/firmware_checksums.json")
                    if r["verified"] and (len(sys.argv) == 1 or r["device"] in sys.argv[1:])
                ],
            )
        )
