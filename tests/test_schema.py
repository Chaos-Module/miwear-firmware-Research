import struct
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from common import SOURCES, read
from download import check_sources
from resources import egmi, rle, watchface
from unpack import classify, crc, outer, romfs, safe, table
from validate import verify_site


class ParserTests(unittest.TestCase):
    def test_wrong_paths(self):
        for path in ("/data", "../file", "aa/../../cc", "a!b", "a\\b", "\x00"):
            with self.assertRaises(ValueError):
                safe(path)

    def test_manifest_validation(self):
        row = read(SOURCES)[0]
        with self.assertRaises(ValueError):
            check_sources([row, row])
        with self.assertRaises(ValueError):
            check_sources([{**row, "source_url": "file:///x"}])
        with self.assertRaises(ValueError):
            check_sources([{**row, "device": "../N67"}])

    def test_crc(self):
        d = b"abc" + struct.pack("<I", zlib.crc32(b"abc"))
        crc(d, 0, 3)
        with self.assertRaises(ValueError):
            crc(b"X" + d[1:], 0, 3)

    def test_truncation(self):
        for parser in (romfs, outer, egmi, table, watchface):
            with self.assertRaises((ValueError, struct.error, IndexError)):
                list(parser(b"\0" * 256))

    def test_elf_ident(self):
        self.assertNotEqual(classify(b"\x7fELF" + b"\0" * 160, "foo"), "elf")
        self.assertNotEqual(classify(b"random\x7fELF", "sample.elf"), "elf")

    def test_rle(self):
        self.assertEqual(rle(b"\x02a\x82bc", 1, 4), b"aabc")
        with self.assertRaises(ValueError):
            rle(b"\x7fx", 1, 2)
        with self.assertRaises(ValueError):
            rle(b"\x83x", 1, 5)

    def test_egmi_bounds(self):
        d = b"EGMI" + struct.pack("<6I", 0, 1, 0, 1, 28, 3) + b"abc"
        self.assertEqual(next(egmi(d))[1], b"abc")
        with self.assertRaises(ValueError):
            list(egmi(d[:-1]))

    def test_tamper(self):
        with self.assertRaises(ValueError):
            verify_site(
                dict(file_offset=0, prefix_bytes=2, prefix_hash="", function_id=""), {}, b"\0\0"
            )
