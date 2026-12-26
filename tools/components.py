"""Collect only public-facing manifest declarations and startup labels, without executing scripts."""

import json
import re

from common import blob, directory, records, write


def process(row):
    p = directory(row)
    services = []
    apps = []
    for o in records(p / "modules"):
        path = o["binary"]
        if o["size_bytes"] > 1024**2:
            continue
        base = dict(
            firmware_sha256=row["sha256"],
            binary=path,
            binary_sha256=o["sha256"],
            confidence="confirmed",
        )
        if path.endswith(".rpk!manifest.json"):
            doc = json.loads(blob(o["sha256"]).read_bytes())
            fields = {
                k: doc.get(k)
                for k in (
                    "package",
                    "versionName",
                    "versionCode",
                    "minPlatformVersion",
                    "minAPILevel",
                    "deviceTypeList",
                )
            }
            features = [
                a["name"] for a in doc.get("features", []) if isinstance(a, dict) and "name" in a
            ]
            apps.append(dict(**base, **fields, source="RPK manifest", features=features))
        if "vela_ap.bin!romfs@" not in path or "fac_to_user.zip" in path:
            continue
        if path.endswith(("!init.d/rcS", "!init.d/rc.sysinit")):
            for n, line in enumerate(blob(o["sha256"]).read_bytes().splitlines(), 1):
                text = line.decode(errors="replace").strip()
                m = re.fullmatch(r"([\w.-]+)(?:\s+[^&#]*)?\s*&", text)
                if m:
                    services.append(
                        dict(
                            **base,
                            line=n,
                            command=m[1],
                            source="background command in AP init",
                            runtime_verified=False,
                        )
                    )
    write(p / "services.json", services)
    write(p / "apps.json", apps)
