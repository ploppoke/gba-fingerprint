"""Artifact identity and bounded access to ROM-backed bytes."""

from __future__ import annotations

from hashlib import sha256
from pathlib import Path
from struct import Struct

from gba_tools.charmap import Charmap
from gba_tools.image import Image, ROM_BASE, ROM_LIMIT, SHF_EXEC

_WORD = Struct("<I")
_CODES = {"AXV": "Ruby", "AXP": "Sapphire", "BPE": "Emerald", "BPR": "FireRed", "BPG": "LeafGreen"}
_LOGO_PREFIX = bytes.fromhex("24 ff ae 51 69 9a a2 21")


class Artifact:
    def __init__(self, path: Path):
        self.path = path.resolve()
        self.image = Image.read(self.path)
        self.data = self.image.data
        self.sha256 = sha256(self.data).hexdigest()
        self.symbols = {s.name: s for s in self.image.symbols() if s.name and 0 < s.section < 0xff00}
        self.header = self._header()
        if not self.header and not self.image.is_elf:
            raise ValueError("not a GBA cartridge image (missing header signature)")
        if self.image.is_elf and not self.image.rom_regions:
            raise ValueError("ARM ELF has no file-backed GBA ROM sections")

    def offset(self, address: int, size: int = 1) -> int | None:
        if not ROM_BASE <= address < ROM_LIMIT or address + size > ROM_LIMIT:
            return None
        region = self.image.region_at_address(address)
        if region is not None:
            offset = region.offset + address - region.address
            if offset + size <= region.end:
                return offset
        return None

    def where(self, offset: int) -> dict:
        region = self.image.region_at_offset(offset)
        return {"offset": offset, "address": region.at(offset) if region else None,
                "section": region.section.name if region and region.section else None}

    def find(self, needle: bytes, *, code: bool | None = None) -> int | None:
        for region in self.image.rom_regions:
            if region.section is not None and code is not None and bool(region.section.flags & SHF_EXEC) != code:
                continue
            offset = self.data.find(needle, region.offset, region.end)
            if offset >= 0:
                return offset
        return None

    def _header(self) -> dict | None:
        offset = self.offset(ROM_BASE, 0xc0)
        if offset is None:
            return None
        d = self.data[offset:offset + 0xc0]
        logo = d[4:12] == _LOGO_PREFIX
        valid = d[0xbd] == (-sum(d[0xa0:0xbd]) - 0x19) & 255
        if not logo and not (d[0xb2] == 0x96 and valid):
            return None
        text = lambda start, end: d[start:end].rstrip(b"\0 ").decode("ascii", errors="replace")
        return {"title": text(0xa0, 0xac), "game_code": text(0xac, 0xb0), "maker_code": text(0xb0, 0xb2),
                "fixed_value": d[0xb2], "unit_code": d[0xb3], "device_type": d[0xb4],
                "software_version": d[0xbc], "header_complement": d[0xbd],
                "header_complement_valid": valid, "nintendo_logo_prefix": logo,
                "entry_instruction": f"{_WORD.unpack_from(d)[0]:08x}"}

    def base(self) -> dict:
        code = self.header["game_code"] if self.header else ""
        game = _CODES.get(code[:3]) if len(code) == 4 else None
        evidence = []
        if game:
            evidence.append({"kind": "header_game_code", "value": code})
        if (sym := self.symbols.get("gGameVersion")) is not None and (off := self.offset(sym.start)) is not None:
            version = self.data[off]
            evidence.append({"kind": "gGameVersion", "value": version, **self.where(off)})
            if version == 3 and game is None:
                game = "Emerald"
        return {"game": game, "confidence": "medium" if game else "unknown", "evidence": evidence}

    def startup(self) -> dict | None:
        if not self.header:
            return None
        instruction = int(self.header["entry_instruction"], 16)
        if instruction >> 24 != 0xea:  # ARM unconditional B (not BL).
            return None
        relative = ((instruction & 0xffffff) ^ 0x800000) - 0x800000
        address = ROM_BASE + 8 + relative * 4
        offset = self.offset(address, 24)
        if offset is None:
            return None
        return {"address": address, "offset": offset, "prefix_sha256": sha256(self.data[offset:offset + 24]).hexdigest()}


def get_charmap(path: Path, explicit: Path | None, cache: dict[Path, tuple[Charmap, dict]]) -> tuple[Charmap | None, dict]:
    selected = explicit
    if selected is None:
        selected = next((folder / "charmap.txt" for folder in path.resolve().parents
                         if (folder / "charmap.txt").is_file()), None)
    if selected is None:
        return None, {"source": "unavailable", "path": None, "sha256": None}
    selected = selected.resolve()
    if selected not in cache:
        raw = selected.read_bytes()
        codec = Charmap.parse(raw.decode("utf-8"), source=str(selected))
        cache[selected] = codec, {"path": str(selected), "sha256": sha256(raw).hexdigest(),
                                  "alphabet_bytes": len(codec.alphabet_bytes())}
    codec, record = cache[selected]
    return codec, {**record, "source": "explicit" if explicit else "source_tree_adjacent"}
