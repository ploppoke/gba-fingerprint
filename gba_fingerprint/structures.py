"""Read-only probes for linked Gen III map, script and m4a artifacts."""

from __future__ import annotations

from hashlib import sha256
import re
from struct import Struct

from gba_tools.analysis import normalize
from gba_tools.strings import Scanner

from .artifact import Artifact

_WORD = Struct("<I")
_MAP = Struct("<4I2H8B")
_LAYOUT = Struct("<2i4I")
_SONG = Struct("<I2H")
_MSGBOX = re.compile(rb"\x0f\x00...[\x08\x09]\x09[\x02-\x06\x09\x0a]", re.DOTALL)
_WORDS = re.compile(r"[A-Za-z]{2,}(?:['’\-][A-Za-z]+)?")


def legible(text: str) -> bool:
    words = _WORDS.findall(text)
    return len(words) >= 2 and sum(map(len, words)) >= 7 and any(len(word) >= 4 for word in words)


def _maps(artifact: Artifact) -> dict:
    found = 0
    samples = []
    group_table = artifact.symbols.get("gMapGroups")
    if group_table is None:
        return {"method": None, "headers": None, "samples": []}
    data = artifact.data
    for label, sym in artifact.symbols.items():
        if not label.endswith("_Layout"):
            continue
        name = label.removesuffix("_Layout")
        header = artifact.symbols.get(name)
        if header is None:
            continue
        offset, layout = artifact.offset(header.start, _MAP.size), artifact.offset(sym.start, _LAYOUT.size)
        if offset is None or layout is None:
            continue
        layout_addr, events, scripts, connections, music, layout_id, *fields = _MAP.unpack_from(data, offset)
        if layout_addr != sym.start or not layout_id or any(pointer and artifact.offset(pointer) is None
                                                            for pointer in (events, scripts, connections)):
            continue
        width, height, border, blocks, primary, secondary = _LAYOUT.unpack_from(data, layout)
        if not (0 < width <= 1024 and 0 < height <= 1024 and all(p and artifact.offset(p) is not None
                                                                  for p in (border, primary, secondary))):
            continue
        size = width * height * 2
        block_offset = artifact.offset(blocks, size)
        if block_offset is None:
            continue
        found += 1
        if len(samples) < 5 or name in ("LittlerootTown", "InsideOfTruck", "AquaHideout_1F"):
            samples.append({"name": name, "address": header.start, "layout_address": layout_addr,
                            "layout_id": layout_id, "width": width, "height": height, "music_id": music,
                            "region_map_section": fields[0], "scripts_address": scripts or None,
                            "blocks_sha256": sha256(memoryview(data)[block_offset:block_offset + size]).hexdigest()})
    return {"method": "ELF map/layout symbol pairs", "headers": found, "map_groups_address": group_table.start,
            "samples": samples}


def _scripts(artifact: Artifact, scanner: Scanner | None) -> dict:
    if scanner is None or not scanner.pokemon:
        return {"method": None, "msgbox_candidates": None, "samples": []}
    regions = [r for r in artifact.image.rom_regions if r.section and r.section.name in ("script_data", ".script_data")]
    if not artifact.image.is_elf:
        regions = list(artifact.image.rom_regions)
    count = 0
    samples = []
    decoded = {}
    for region in regions:
        for match in _MSGBOX.finditer(artifact.data, region.offset, region.end):
            address = _WORD.unpack_from(artifact.data, match.start() + 2)[0]
            if address not in decoded:
                offset = artifact.offset(address)
                hit = scanner.at(offset) if offset is not None else None
                text = normalize(hit.text) if hit and hit.encoding == "pokemon" else ""
                decoded[address] = text if legible(text) else None
            if text := decoded[address]:
                count += 1
                if len(samples) < 6:
                    samples.append({"script_address": region.at(match.start()), "text_address": address,
                                    "standard_script_id": artifact.data[match.start() + 7], "text": text[:100]})
    return {"method": "loadword 0, pointer + callstd + charmap validation" if regions else None,
            "msgbox_candidates": count if regions else None, "samples": samples}


def _audio(artifact: Artifact) -> dict:
    table = artifact.symbols.get("gSongTable")
    if table is None:
        return {"method": None, "samples": []}
    samples = []
    for index in range(8):
        offset = artifact.offset(table.start + index * _SONG.size, _SONG.size)
        if offset is None:
            break
        address, ms, me = _SONG.unpack_from(artifact.data, offset)
        header = artifact.offset(address, 8)
        if header is None:
            continue
        tracks = artifact.data[header]
        if not 0 < tracks <= 16 or artifact.offset(address, 8 + tracks * 4) is None:
            continue
        tone = _WORD.unpack_from(artifact.data, header + 4)[0]
        if artifact.offset(tone) is None or any(artifact.offset(_WORD.unpack_from(artifact.data, header + 8 + 4*n)[0]) is None
                                                for n in range(tracks)):
            continue
        samples.append({"song_id": index, "address": address, "tracks": tracks, "priority": artifact.data[header + 2],
                        "voicegroup_address": tone, "player_select": [ms, me]})
    return {"method": "m4a ELF gSongTable and ROM-backed header/track pointers", "table_address": table.start,
            "samples": samples}


def inspect(artifact: Artifact, scanner: Scanner | None) -> dict:
    return {"maps": _maps(artifact), "scripts": _scripts(artifact, scanner), "audio": _audio(artifact)}
