import csv
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def call(*args):
    return subprocess.run(
        [sys.executable, str(ROOT / "tools/query.py"), *args],
        capture_output=True,
        text=True,
        timeout=40,
        check=True,
    ).stdout


def query(*args):
    return json.loads(call(*args))


class QueryTests(unittest.TestCase):
    def test_devices(self):
        self.assertTrue(
            {"N67", "P65", "Q66", "O66", "P67"} <= {r["device"] for r in query("devices")}
        )
        self.assertEqual(query("devices", "--codename", "n67cn")[0]["device"], "N67")

    def test_firmware(self):
        self.assertTrue(
            {"4.100.179", "4.100.211"}
            <= {f["version"] for f in query("firmwares", "--device", "Q66")}
        )
        self.assertTrue(
            all(r["codename"] == "p67tc" for r in query("firmwares", "--codename", "p67tc"))
        )

    def test_symbols(self):
        rows = query("symbols", "--device", "Q66", "--version", "4.100.211")
        self.assertGreater(len(rows), 100)
        for s in rows:
            self.assertEqual(s["version"], "4.100.211")

    def test_hook_evidence(self):
        rows = query("hooks", "--device", "P67", "--version", "4.103.060")
        self.assertTrue(rows)
        h = rows[0]
        self.assertEqual([h], query("hooks", "--id", h["hook_id"]))
        self.assertFalse(h["runtime_verified"])
        self.assertTrue(h["cross_version_match"])
        self.assertTrue(h["evidence"])
        self.assertEqual(query("hooks", "--verified", "true"), [])
        self.assertTrue(
            query("hooks", "--unknown", "signature", "--verified", "false", "--limit", "1")
        )

    def test_compare(self):
        x = query("compare", "--device", "O66", "--from", "3.1.28", "--to", "3.1.33")
        self.assertEqual(len(x), 1)
        self.assertGreater(x[0]["matched"], 0)
        self.assertTrue(query("interfaces", "--device", "O66", "--changed"))

    def test_abi(self):
        mods = query("abi", "--device", "P65")
        self.assertTrue(any(m["float_abi"] == "hard" for m in mods))
        self.assertTrue(any(m["float_abi"] is None for m in mods))
        self.assertTrue(query("abi", "--device", "P65", "--confidence", "confirmed"))

    def test_csv(self):
        rows = list(
            csv.DictReader(io.StringIO(call("api", "--name", "get_point", "--format", "csv")))
        )
        self.assertGreaterEqual(len(rows), 9)
        self.assertTrue(all(r["symbol_name"] == "get_point" for r in rows))

    def test_matches(self):
        m = query("matches", "--device", "Q66", "--limit", "1")[0]
        f = query(
            "functions",
            "--device",
            "Q66",
            "--version",
            m["from"],
            "--id",
            m["from_id"],
            "--limit",
            "1",
        )[0]
        self.assertEqual(f["file_offset"], m["from_offset"])
        self.assertEqual(
            m, query("matches", "--device", "Q66", "--id", f["function_id"], "--limit", "1")[0]
        )

    def test_components(self):
        for c in ("apps", "strings", "services", "matrix", "changes", "unmatched"):
            self.assertTrue(query(c, "--limit", "1"), c)
        self.assertTrue(
            query("modules", "--device", "P65", "--module", "vela_sensor.bin", "--limit", "1")
        )
