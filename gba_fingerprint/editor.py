"""Historical editor mentions and legacy Gen III trainer table integrity."""

from __future__ import annotations

from collections import Counter
from struct import Struct

from .artifact import Artifact

_WORD = Struct("<I")
_HALF = Struct("<H")
_ROW = 0x28
_STOCK_SPECIES = 412
_STOCK_TABLES = {
    "BPEE": (0x08310030, 855, (b"\xff", bytes.fromhex("cdbbd1d3bfccff"), bytes.fromhex("c1cccfc8ceff"))),
    "BPRE": (0x0823eac8, 743, (b"\xff", b"\xff")),
}
# Exact artifact identity gates noncanonical offsets, not editor attribution.
# No species cap is assumed for these hacks.
_LOCAL_LAYOUTS = {
    "de4342342c74ae661195be3151a41598ebb9f40a438cdf5e2fb8b530b2bc40ea":
        (0x08af0040, 872, "relocated Touhoumon trainer table (includes sentinel)"),
    "afa779985986c4bd3b8414deaceaa2c570a87e2467b52d5c6210b1e9eeb4df48":
        (0x0868d268, 84, "Celia's legacy-shaped candidate run (not a confirmed table root)"),
    "a073763163db021b2b86860339e1dc71a99f5766d39038c3fb4abb626a88d9c4":
        (0x0823eac8, 743, "Aesthetic Red legacy trainer table; species cap unknown"),
}
_CREDITS = {
    "YAPE": b"Yet Another Pok\xc3\xa9mon Editor\0",
    "Advance Trainer": b"Advance Trainer\0",
    "G3T": b"G3T - Gen 3 Tools\0",
    "HexManiacAdvance": b"HexManiacAdvance\0",
    "Pokemon Game Editor": b"Pokemon Game Editor\0",
}


def _legacy_table(artifact: Artifact, base: dict, expansion: dict) -> tuple[int, int, int | None, str] | None:
    if base["game"] not in ("Emerald", "FireRed") or expansion["family"] is not None:
        return None
    trainers, species = artifact.symbols.get("gTrainers"), artifact.symbols.get("gSpeciesInfo")
    if (trainers and species and "gTrainerClassNames" in artifact.symbols and trainers.size >= _ROW
            and trainers.size % _ROW == 0 and species.size >= 28 and species.size % 28 == 0):
        return trainers.start, trainers.size // _ROW, species.size // 28, "legacy ELF trainer/species symbols"
    if artifact.image.is_elf or not artifact.header:
        return None
    if profile := _LOCAL_LAYOUTS.get(artifact.sha256):
        address, rows, explanation = profile
        return address, rows, None, explanation
    if (stock := _STOCK_TABLES.get(artifact.header["game_code"])) is None:
        return None
    address, rows, names = stock
    off = artifact.offset(address, _ROW * rows)
    if off is None or not all(artifact.data.startswith(needle, off + _ROW * index + 4)
                              for index, needle in enumerate(names)):
        return None
    ptr = _WORD.pack(address)
    first_ref = artifact.data.find(ptr, 0xc0, min(0x200000, off))
    if first_ref == -1 or artifact.data.find(ptr, first_ref + 4, min(0x200000, off)) == -1:
        return None
    return address, rows, _STOCK_SPECIES, "stock table prefix and references (not exhaustive)"


def inspect(artifact: Artifact, base: dict, expansion: dict) -> dict:
    mentions = [{"tool": name, "kind": "literal_mention", "confidence": "low", **artifact.where(off)}
                for name, needle in _CREDITS.items() if (off := artifact.find(needle)) is not None]
    result = {"tool_origin": None, "confidence": "unknown", "mentions": mentions, "trainer_probe": None}
    if (table := _legacy_table(artifact, base, expansion)) is None:
        return result
    address, rows, species_count, method = table
    offset = artifact.offset(address, rows * _ROW)
    if offset is None:
        return result
    data = artifact.data
    party_sizes = {sym.start: sym.size for sym in artifact.symbols.values() if sym.name.startswith("sParty_") and sym.size}
    counts: Counter[str] = Counter()
    examples: list[dict] = []
    ranges = []
    max_species = 0

    def record(kind: str, trainer: int, pointer: int, **details) -> None:
        counts[kind] += 1
        if sum(item["kind"] == kind for item in examples) < 3:
            examples.append({"kind": kind, "row_index": trainer, "party_address": pointer, **details})

    for trainer, start in enumerate(range(offset, offset + rows * _ROW, _ROW)):
        flag, count = data[start], data[start + 0x20]
        if count == 0:
            continue
        pointer = _WORD.unpack_from(data, start + 0x24)[0]
        if count > 6 or flag & ~3:
            record("invalid_count_or_format", trainer, pointer, party_count=count, flags=flag)
            continue
        stride = 16 if flag & 1 else 8
        size = stride * count
        party = artifact.offset(pointer, size)
        if party is None or pointer % 2:
            record("unbacked_or_odd_party_pointer", trainer, pointer, expected_bytes=size)
            continue
        if pointer in party_sizes and party_sizes[pointer] < size:
            record("count_exceeds_named_party_extent", trainer, pointer, expected_bytes=size, symbol_size=party_sizes[pointer])
            continue
        ranges.append((pointer, pointer + size, trainer))
        for slot in range(count):
            species = _HALF.unpack_from(data, party + stride * slot + 4)[0]
            max_species = max(max_species, species)
            if species in (0, 0xffff):
                record("zero_or_ffff_species", trainer, pointer, slot=slot, species=species)
            elif species_count is not None and species >= species_count:
                record("species_outside_legacy_table", trainer, pointer, slot=slot, species=species)
            elif 252 <= species <= 276 and species_count == _STOCK_SPECIES:
                record("legacy_reserved_unown_slot", trainer, pointer, slot=slot, species=species)
    high_end, high_start = 0, 0
    for start, end, trainer in sorted(ranges):
        if start < high_end and start != high_start:
            record("partially_overlapping_party_ranges", trainer, start, previous_party_address=high_start)
        if end > high_end:
            high_start, high_end = start, end
    result["trainer_probe"] = {"method": method, "table_address": address, "rows": rows,
                               "species_table_entries": species_count, "named_party_extents": len(party_sizes),
                               "max_observed_species_id": max_species or None,
                               "anomaly_counts": dict(sorted(counts.items())), "samples": examples}
    return result
