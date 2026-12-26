# MiWear firmware compatibility research

[中文](README.md) · [Results](reports/analysis-summary.md) · [Source URLs and full hashes](manifests/firmware_checksums.json) · [Data dictionary](database/schema/README.md)

This repository contains static observations for nine full release assets from [MiWearFirmwareArchives](https://github.com/AstralSightStudios/MiWearFirmwareArchives). It distributes metadata and analysis tools only. The device label, internal codename, release filename, AP chip marker and hardware model are separate fields.

| Family | Codename | Versions | AP chip marker |
|---|---|---|---|
| N67 | n67cn | 3.1.190 | best1503 |
| O66 | o66tc | 3.1.28, 3.1.33 | best1503 |
| P65 | p65 | 3.100.031 | best1502p |
| P67 | p67tc | 3.101.043, 4.103.053, 4.103.060 | best1503 |
| Q66 | q66u | 4.100.179, 4.100.211 | best1503 |

## Evidence

All nine primary AP images carry NuttX markers. Among the 37 per-release code images after duplicate removal, 15 ELF executables expose ARM attributes. No original ELF symbol table entries were recovered. A separate index links 5,001 observed registration names to pointer slots. The 408,773 entry candidates are inferred from unwind metadata, aligned pointers, prologues and direct Thumb calls. All 1,828 instrumentation candidates remain unverified on hardware.

Offsets are relative to the extracted binary named in each row. Check `address_basis` before interpreting `static_va`. An inferred AP alias is a hypothesis. Runtime addresses, unknown sizes and prototypes are unavailable. The ELF flags of auxiliary components apply only to those files. Compare devices by full digest, module, table and label. A matching instruction prefix does not establish binary compatibility.

## Query and verify

The Python standard library can read the compressed shards without the original assets. Use `--format csv` and `--output` to export results.

```bash
python3 tools/query.py devices
python3 tools/query.py firmwares --codename q66u
python3 tools/query.py api --name get_point
python3 tools/query.py symbols --device Q66 --version 4.100.211 --limit 5
python3 tools/query.py abi --device P65 --confidence confirmed
python3 tools/query.py hooks --device P67 --version 4.103.060 --verified false --limit 5
python3 tools/query.py compare --device O66 --from 3.1.28 --to 3.1.33
python3 tools/query.py interfaces --device P67 --changed --limit 5
python3 tools/validate.py
python3 -m unittest discover -s tests -v
python3 tools/build_db.py
```

The optional SQLite database is generated locally. Data is grouped under `devices/<device>/<version>`. Version pairs and unmatched entries are under `comparisons/`. Read [coverage](reports/coverage.json), [failures](reports/failures.json) and [limitations](docs/limitations.md) before drawing conclusions.

## Rebuild

Use Linux, Python 3.12, GNU binutils, curl, Git and GitHub CLI. The pipeline verifies pinned SHA-256 and size, bounds nested extraction, inspects ELF and raw images, and rebuilds all comparisons. It never executes downloaded scripts. To add a firmware, append it to the full source list. New release metadata is retrieved with `gh api`. New formats may require parser changes.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python tools/analyze_all.py --manifest manifests/firmware_sources.json --sqlite
.venv/bin/python tools/analyze_all.py --offline
.venv/bin/python tools/validate.py --raw
```

Use `--force` to rebuild parsed data and `--jobs 1` to reduce memory usage. Cached binaries stay outside Git. [Apache-2.0](LICENSE) covers original project contributions. All rights in upstream firmware remain with the respective owners.
