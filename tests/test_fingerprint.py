import contextlib
import csv
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest

from gba_tools.charmap import Charmap

from gba_fingerprint.artifact import Artifact
from gba_fingerprint.cli import main
from gba_fingerprint import expansion, toolchain

BASE = 0x08000000


def rom(body=b"", size=0xc0):
    data = bytearray(max(size, 0xc0 + len(body)))
    data[0xa0:0xac] = b"SYNTHETICROM"
    data[0xac:0xb2] = b"BPEEZZ"
    data[0xb2] = 0x96
    data[0xbd] = (-sum(data[0xa0:0xbd]) - 0x19) & 255
    data[0xc0:0xc0 + len(body)] = body
    return data


def elf(data, *extra, symbols=()):
    sections = [("", b"", 0, 0, 0, 0, 0), (".text", data, 1, 6, BASE, 0, 0)]
    sections.extend((key, value, kind, 0, 0, 0, 0) for key, value, kind in extra)
    if symbols:
        strings = bytearray(b"\0")
        table = bytearray(16)
        for name, offset, size, kind in symbols:
            table.extend(struct.pack("<IIIBBH", len(strings), BASE + offset, size, 0x10 | kind, 0, 1))
            strings.extend(name.encode() + b"\0")
        sections += [(".strtab", strings, 3, 0, 0, 0, 0), (".symtab", table, 2, 0, 0, len(sections), 16)]
    names = b"\0".join(section[0].encode() for section in sections) + b"\0.shstrtab\0"
    sections.append((".shstrtab", names, 3, 0, 0, 0, 0))
    result = bytearray(52)
    headers = bytearray()
    for name, data, kind, flags, address, link, entsize in sections:
        offset = len(result)
        result.extend(data)
        result.extend(b"\0" * (-len(result) % 4))
        headers.extend(struct.pack("<10I", names.index(name.encode() + b"\0"), kind, flags, address,
                                   offset if name else 0, len(data), link, 0, 4 if name else 0, entsize))
    result[:16] = b"\x7fELF\x01\x01\x01" + b"\0" * 9
    struct.pack_into("<HHIIIIIHHHHHH", result, 16, 2, 40, 1, BASE, 0, len(result), 0, 52, 0, 0,
                     40, len(sections), len(sections)-1)
    return result + headers


def thumb_call(source, destination):
    displacement = (destination - source - 4) & 0x7fffff
    return struct.pack("<HH", 0xf000 | (displacement >> 12), 0xf800 | ((displacement >> 1) & 0x7ff))


class FingerprintTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def file(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def command(self, *args, expected=0):
        output, error = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
            code = main(list(map(str, args)))
        self.assertEqual(code, expected, error.getvalue())
        return output.getvalue()

    def test_compiler_producers_and_notes(self):
        for comment, family, expected_version in (
            (b"GCC: (devkitARM release 67) 15.2.0\0", "devkitARM", "15.2.0"),
            (b"GCC: (Ubuntu 13.2.rel1-2) 13.2.1\0", "arm-none-eabi GCC (Ubuntu/Debian)", "13.2.1"),
            (b"GCC: (Wonderful toolchain) 16.2.0\0", "Wonderful Toolchain", "16.2.0"),
            (b"clang version 19.1.7\0", "clang", "19.1.7"),
            (b"GNU C 2.9-arm-000512\0", "AGBCC", "2.9-arm-000512"),
        ):
            with self.subTest(family=family):
                note = struct.pack("<III", 4, 4, 3) + b"GNU\0\x11\x22\x33\x44"
                path = self.file("compiler.elf", elf(rom(), (".comment", comment, 1), (".note.gnu.build-id", note, 7)))
                result = toolchain.fingerprint(Artifact(path))
                self.assertEqual(result["family"], family)
                self.assertEqual(result["version"], expected_version)
                self.assertIn("11223344", [e.get("build_id") for e in result["evidence"]])

    def test_runtime_producer_does_not_identify_frontend(self):
        value = b"GNU C23 16.1.0 -mthumb -fbuilding-libgcc\0/opt/devkitpro/devkitARM/lib/gcc/arm-none-eabi/16.1.0/\0"
        path = self.file("runtime.elf", elf(rom(), (".debug_str", value, 1)))
        result = toolchain.fingerprint(Artifact(path))
        self.assertEqual(result["family"], "devkitARM")
        self.assertEqual(result["confidence"], "medium")
        self.assertIsNone(result["version"])
        self.assertEqual(result["version_scope"], "linked runtime")

    def test_competing_producers_stay_ambiguous(self):
        value = b"GCC: (GNU) 15.1.0\0clang version 19.1.7\0"
        path = self.file("mixed.elf", elf(rom(), (".comment", value, 1)))
        result = toolchain.fingerprint(Artifact(path))
        self.assertIsNone(result["family"])
        self.assertEqual(result["confidence"], "ambiguous")
        self.assertEqual(len(result["alternatives"]), 2)

    def test_anchored_extra_db_and_version_code(self):
        db = self.file("marker.json", json.dumps({"schema_version": 1, "markers": [
            {"id": "fixture", "kind": "ascii", "value": "Fixture marker", "anchor": "https://example.org/commit/a"}
        ]}).encode())
        data = rom(b"\0Fixture marker\0", 1024)
        start, dest, suffix = 0x100, 0x200, 0x300
        code = bytearray.fromhex("ea23104810b5002203700121e73b0130 00000000 ad24030000221c70102103230130 00000000 "
                                 "030000221c70022103230130 00000000 0449 00000000 10bc01bc0047c046")
        for offset in (16, 34, 50, 56):
            code[offset:offset + 4] = thumb_call(start + offset, dest)
        data[start:start + len(code)] = code
        struct.pack_into("<II", data, start + 68, 0x02000000, BASE + suffix)
        marker_db = expansion.load_markers([db])
        path = self.file("version.gba", data)
        result = expansion.fingerprint(Artifact(path), marker_db)
        self.assertEqual(result["reported_version"], "1.16.2")
        self.assertEqual(result["matching_upstream_tag"]["name"], "expansion/1.16.2")
        self.assertTrue(any(item.get("id") == "fixture" for item in result["evidence"]))
        data[start + 51] = 0  # damaged BL opcode
        path.write_bytes(data)
        self.assertIsNone(expansion.fingerprint(Artifact(path), marker_db)["reported_version"])
        with self.assertRaises(ValueError):
            expansion.load_markers([db, db])

    def test_expansion_header_legacy_current_and_false_positive(self):
        data = rom(size=0x1000)
        old = b"RHHEXP" + bytes((1, 7, 4, 1))
        data[0x204:0x204 + len(old)] = old
        p = self.file("header.gba", data)
        db = expansion.load_markers([])
        result = expansion.fingerprint(Artifact(p), db)
        self.assertEqual(result["reported_version"], "1.7.4")
        self.assertEqual(result["build_status"], "released")
        self.assertIsNone(result["header_counts"])

        current = b"RHHEXP" + bytes((1, 17, 3, 0)) + struct.pack("<HHHIHBB", 800, 1100, 300, BASE + 0x500, 700, 20, 0)
        data[0x280:0x280 + len(current)] = current
        p.write_bytes(data)
        self.assertEqual(expansion.fingerprint(Artifact(p), db)["confidence"], "ambiguous")
        data[0x204:0x204 + len(old)] = b"\0" * len(old)
        data[0x244:0x244 + len(old)] = old  # bare magic at a noncanonical offset
        p.write_bytes(data)
        result = expansion.fingerprint(Artifact(p), db)
        self.assertEqual(result["reported_version"], "1.17.3")
        self.assertEqual(result["header_counts"]["species"], 1100)
        self.assertEqual(result["build_status"], "development")

    def test_scan_schema_csv_explain_index(self):
        path = self.file("one.gba", rom(b"\0Synthetic shared string\0"))
        self.file("not-rom.gba", b"not a ROM")
        record = json.loads(self.command("scan", path))
        self.assertEqual((record["schema_version"], record["container"]), (1, "gba-rom"))
        self.assertEqual(record["header"]["game_code"], "BPEE")
        self.assertTrue(record["header"]["header_complement_valid"])
        self.assertEqual(record["toolchain"]["confidence"], "unknown")
        self.assertIsNone(record["strings"]["pokemon_candidates"])
        self.assertIsNone(record["editor"]["tool_origin"])
        csv_line = next(csv.DictReader(io.StringIO(self.command("scan", "--format", "csv", path))))
        self.assertEqual(json.loads(csv_line["header"]), record["header"])
        self.assertIn("Historical editor", self.command("explain", path))
        manifest = self.command("index", "--metadata-only", self.root)
        self.assertEqual(json.loads(manifest)["path"], str(path.resolve()))

    def test_differential_shared_unique_and_corpus_manifest(self):
        window = b"\x18\x06" + bytes(range(0x90, 0xd0))
        common = b"\0Synthetic shared string\0"
        left = self.file("baseline.gba", rom(window + common + b"Baseline specific words\0"))
        right = self.file("hack.gba", rom(b"\x00" * 43 + window + common + b"Truly unique dialogue\0"))
        copy = self.file("second.gba", right.read_bytes())
        manifest = self.file("bench.jsonl", self.command("scan", "--metadata-only", left).encode())
        report = json.loads(self.command("compare", left, right, copy, "--baseline-manifest", manifest))
        self.assertEqual(len(report["baselines"]), 1)
        self.assertEqual(len(report["clusters"]), 1)
        self.assertEqual(report["universal"]["ascii_strings"]["count"], 1)
        self.assertIsNone(report["universal"]["pokemon_strings"])
        diff = report["records"][0]["differential"]
        self.assertEqual(diff["ascii_strings"]["shared_with_all_baselines"]["count"], 1)
        self.assertEqual(diff["ascii_strings"]["absent_from_baselines_and_peers"]["samples"][0]["text"], "Truly unique dialogue")
        self.assertGreater(diff["data_windows"]["shared_with_all_baselines"]["count"], 0)
        self.assertEqual(diff["pokemon_strings"]["status"], "unavailable")
        left.write_bytes(rom(common))
        self.command("compare", left, right, "--baseline-manifest", manifest, expected=1)

    def test_script_text_and_legacy_party_anomaly(self):
        charmap = "".join(f"'{char}' = {0xbb + n:02X}\n" for n, char in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ")) + "' ' = 00\n"
        codec_path = self.file("charmap.txt", charmap.encode())
        data = rom(size=0x500)
        text = Charmap.load(codec_path).encode("HELLO SCRIPT WORLD") + b"\xff"
        data[0x140:0x140 + len(text)] = text
        data[0x100:0x108] = b"\x0f\x00" + struct.pack("<I", BASE + 0x140) + b"\x09\x04"
        raw = self.file("script.gba", data)
        probes = json.loads(self.command("scan", raw))["structures"]
        self.assertEqual(probes["scripts"]["samples"][0]["text"], "HELLO SCRIPT WORLD")
        data[0x220] = 2
        struct.pack_into("<I", data, 0x224, BASE + 0x350)
        path = self.file("trainer.elf", elf(data, symbols=[("gTrainers", 0x200, 40, 1), ("gSpeciesInfo", 0x290, 56, 1),
                                                          ("gTrainerClassNames", 0x280, 8, 1), ("sParty_Fixture", 0x350, 8, 1)]))
        probe = json.loads(self.command("scan", "--metadata-only", path))["editor"]
        self.assertIsNone(probe["tool_origin"])
        self.assertEqual(probe["trainer_probe"]["anomaly_counts"], {"count_exceeds_named_party_extent": 1})

    def test_linked_map_and_audio_probes(self):
        data = rom(size=0x700)
        struct.pack_into("<4I2H8B", data, 0x200, BASE + 0x240, 0, 0, 0, 33, 1, *([0] * 8))
        struct.pack_into("<2i4I", data, 0x240, 2, 3, *(BASE + n for n in (0x400, 0x410, 0x420, 0x430)))
        struct.pack_into("<IHH", data, 0x500, BASE + 0x580, 1, 2)
        struct.pack_into("<4BII", data, 0x580, 1, 0, 5, 0, BASE + 0x640, BASE + 0x650)
        path = self.file("structures.elf", elf(data, symbols=[("gMapGroups", 0x120, 4, 1),
                                                             ("FixtureTown", 0x200, 28, 1),
                                                             ("FixtureTown_Layout", 0x240, 24, 1),
                                                             ("gSongTable", 0x500, 8, 1)]))
        probes = json.loads(self.command("scan", "--metadata-only", path))["structures"]
        self.assertEqual(probes["maps"]["headers"], 1)
        self.assertEqual(probes["maps"]["samples"][0]["width"], 2)
        self.assertEqual(probes["audio"]["samples"][0]["player_select"], [1, 2])


if __name__ == "__main__":
    unittest.main()
