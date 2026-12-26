import sqlite3
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from common import ROOT, directory, read, records


class EvidenceTests(unittest.TestCase):
    def test_coverage(self):
        cov = read(ROOT / "reports/coverage.json")
        self.assertGreaterEqual(len(cov["by_firmware"]), 9)
        for row in cov["by_firmware"]:
            for key in (
                "downloaded",
                "identified",
                "verified",
                "unpacked",
                "function_analysis",
                "abi_evidence",
                "real_device_required",
            ):
                self.assertTrue(row[key], key)
            self.assertEqual(row["counts"]["verified_hooks"], 0)

    def test_abi_scope(self):
        for a in read(ROOT / "database/abi.json"):
            self.assertEqual(a["compatibility"], "unknown")
            for m in a["modules"]:
                if m["format"] != "elf":
                    self.assertIsNone(m["float_abi"])
                    self.assertIsNone(m["eabi_version"])

    def test_deduplication(self):
        for r in read(ROOT / "database/firmwares.json"):
            codes = read(directory(r) / "code.json")
            self.assertEqual(len(codes), len({m["binary_sha256"] for m in codes}))

    def test_version_links(self):
        for p in read(ROOT / "database/comparisons.json"):
            self.assertEqual(p["matched"] + p["unmatched_before"], p["functions_before"])
            self.assertEqual(p["matched"] + p["unmatched_after"], p["functions_after"])
            self.assertEqual(p["stable_prefixes"] + p["changed_prefixes"], p["interface_pairs"])

    def test_resource_records(self):
        samples = read(ROOT / "database/firmwares.json")
        n = next(r for r in samples if r["device"] == "N67" and r["version"] == "3.1.190")
        members = list(records(directory(n) / "modules"))
        self.assertEqual(sum(m["method"] == "MiWear-table" for m in members), 258)
        self.assertTrue(any(m["method"] == "egmi" for m in members))
        self.assertTrue(any(m["method"] == "watchface" for m in members))

    def test_sqlite_when_built(self):
        path = ROOT / "database/miwear.sqlite"
        if not path.exists():
            self.skipTest("optional SQLite materialization absent")
        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        try:
            totals = read(ROOT / "reports/coverage.json")["totals"]
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            for kind, field in (
                ("functions", "functions"),
                ("symbols", "registration_names"),
                ("hook_candidates", "hook_candidates"),
                ("function_matches", "matched_pairs"),
            ):
                self.assertEqual(
                    db.execute("select count(*) from evidence where kind=?", (kind,)).fetchone()[0],
                    totals[field],
                )
            self.assertEqual(
                db.execute("select count(*) from evidence where kind='modules'").fetchone()[0],
                totals["objects"] + totals["firmwares"],
            )
        finally:
            db.close()
