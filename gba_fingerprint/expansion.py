"""Anchored expansion markers and bounded Thumb version-buffer recognition."""

from __future__ import annotations

from importlib.resources import files
import json
from pathlib import Path
import re
from struct import Struct

from .artifact import Artifact

_BL = Struct("<HH")
_WORD = Struct("<I")
_SOURCE = "https://github.com/rh-hideout/pokeemerald-expansion/blob/79dd436920845ebc145577649de624f65298c209/src/debug.c#L2010"
_HEADER_SOURCE = "https://github.com/rh-hideout/pokeemerald-expansion/blob/79dd436920845ebc145577649de624f65298c209/src/rom_header_rhh.c"
_HEADER_INTRO = "https://github.com/rh-hideout/pokeemerald-expansion/commit/c409ae415271904ae74a69692b5751a87c1928fa"
_HEADER_COUNTS = Struct("<HHHIHBB")
_HEADER_MAGIC = b"RHHEXP"
_SUFFIXES = {
    bytes.fromhex("febed9ead9e0e3e4e1d9e2e800bce9dde0d8ff"): "development",
    bytes.fromhex("feccd9e0d9d5e7d900bce9dde0d8ff"): "released",
    bytes.fromhex("fe5ccfe2e6d9e0d9d5e7d9d85dff"): "development",
}

# Match complete instruction forms through the three decimal conversion calls.
# BL displacements are variable; caller encoding and equal callee must agree.
_CALL = rb".[\xf0-\xf7].[\xf8-\xff]"
_PATS = (
    ("gcc_copy", rb"\xea\x23\x10\x48\x10\xb5\x00\x22\x03\x70(.)\x21\xe7\x3b\x01\x30" + _CALL
        + rb"\xad\x24\x03\x00\x00\x22\x1c\x70(.)\x21\x03\x23\x01\x30" + _CALL
        + rb"\x03\x00\x00\x22\x1c\x70(.)\x21\x03\x23\x01\x30" + _CALL
        + rb"\x04\x49" + _CALL + rb"\x10\xbc\x01\xbc\x00\x47\xc0\x46", (16, 34, 50), 72),
    ("gcc_inline_copy", rb"\xea\x23\x13\x48\x10\xb5\x00\x22\x03\x70(.)\x21\xe7\x3b\x01\x30" + _CALL
        + rb"\xad\x24\x03\x00\x00\x22(.)\x21\x1c\x70\x01\x30\x03\x23" + _CALL
        + rb"\x03\x00\x00\x22\x1c\x70(.)\x21\x03\x23\x01\x30" + _CALL
        + rb"\xfe\x23\x06\x4a\x03\x70\x53\x78\x01\x32\x01\x30\xff\x2b\xf9\xd1\x03\x70\x10\xbc\x01\xbc\x00\x47\xc0\x46", (16, 34, 50), 84),
    ("clang_copy_patch_three", rb"\x70\xb5\x10\x48\xea\x21\x01\x70\x01\x30(.)\x21\x00\x24\x03\x25\x22\x00\x2b\x00" + _CALL
        + rb"\xad\x26\x06\x70\x01\x30(.)\x21\x22\x00\x2b\x00" + _CALL
        + rb"\x06\x70\x01\x30\x29\x00\x22\x00\x2b\x00" + _CALL
        + rb"\x04\x49" + _CALL + rb"\x70\xbc\x01\xbc\x00\x47\xc0\x46", (20, 36, 50), 72),
)
_PATS = tuple((name, re.compile(pattern, re.DOTALL), calls, suffix) for name, pattern, calls, suffix in _PATS)


def load_markers(paths: list[Path]) -> dict:
    data = json.loads(files(__package__).joinpath("markers.json").read_text(encoding="utf-8"))
    ids = {m["id"] for m in data["markers"]}
    for path in paths:
        extra = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(extra, dict) or extra.get("schema_version") != 1:
            raise ValueError(f"{path}: expected marker schema_version 1")
        tags, markers = extra.get("tags", {}), extra.get("markers", [])
        if not isinstance(tags, dict) or not isinstance(markers, list):
            raise ValueError(f"{path}: tags must be an object and markers must be an array")
        for tag, commit in tags.items():
            if (not re.fullmatch(r"\d+\.\d+\.\d+", tag) or not isinstance(commit, str)
                    or not re.fullmatch(r"[a-f0-9]{40}", commit) or tag in data["tags"]):
                raise ValueError(f"{path}: malformed or duplicate tag {tag!r}")
            data["tags"][tag] = commit
        for m in markers:
            if (not isinstance(m, dict) or not all(isinstance(m.get(k), str) and m[k] for k in ("id", "kind", "value", "anchor"))
                    or m["id"] in ids or m["kind"] not in ("symbol", "ascii", "hex")
                    or not m["anchor"].startswith("https://")):
                raise ValueError(f"{path}: invalid or duplicate marker {m!r}")
            if m["kind"] == "hex" and len(bytes.fromhex(m["value"])) < 4:
                raise ValueError(f"{path}: hex marker {m['id']} must be at least four bytes")
            if m["kind"] == "ascii" and (len(m["value"]) < 4 or not m["value"].isascii() or "\0" in m["value"]):
                raise ValueError(f"{path}: ASCII marker {m['id']} must be at least four non-NUL ASCII bytes")
            ids.add(m["id"])
            data["markers"].append(m)
    return data


def _callee(data: bytes, offset: int, address: int) -> int:
    high, low = _BL.unpack_from(data, offset)
    displacement = ((high & 0x7ff) << 12) | ((low & 0x7ff) << 1)
    return address + 4 + ((displacement ^ 0x400000) - 0x400000)


def _versions(artifact: Artifact) -> list[dict]:
    data = artifact.data
    named = artifact.symbols.get("BufferExpansionVersion")
    converter = artifact.symbols.get("ConvertIntToDecimalStringN")
    found = []
    for region in artifact.image.data_regions(code=True):
        if named and not (region.address <= named.start < region.address + region.end - region.offset):
            continue
        for form, pattern, calls, suffix_offset in _PATS:
            if named:
                match = pattern.match(data, region.offset + named.start - region.address, region.end)
                matches = (match,) if match else ()
            else:
                matches = pattern.finditer(data, region.offset, region.end)
            for m in matches:
                start = m.start()
                address = region.at(start)
                if address % 2 or start + suffix_offset + 4 > region.end:
                    continue
                components = [x[0] for x in m.groups()]
                if form.startswith("clang"):
                    components.append(3)  # third call moves fixed r5 = 3 into r1
                elif components[0] != 1:  # the matched subtraction requires CHAR_v - 3 width
                    continue
                if components[0] == 0 or components[0] > 9:
                    continue
                destinations = {_callee(data, start + n, address + n) for n in calls}
                if len(destinations) != 1:
                    continue
                target = destinations.pop()
                if artifact.offset(target, 2) is None or (converter is not None and target != converter.start):
                    continue
                suffix_addr = _WORD.unpack_from(data, start + suffix_offset)[0]
                suffix_off = artifact.offset(suffix_addr)
                build_status = None
                if suffix_off is not None:
                    for suffix, label in _SUFFIXES.items():
                        if artifact.offset(suffix_addr, len(suffix)) is not None and data.startswith(suffix, suffix_off):
                            build_status = label
                            break
                found.append({"kind": "thumb_version_buffer", "form": form, "value": ".".join(map(str, components)),
                              "build_status": build_status, "decimal_formatter_address": target,
                              "anchor": _SOURCE, **artifact.where(start)})
    return found


def _rhh_headers(artifact: Artifact) -> list[dict]:
    data = artifact.data
    locations = set()
    symbol = artifact.symbols.get("sRHHRomHeader")
    if symbol:
        locations.add(symbol.start)
    # The startup linker script packs the GF and RHH headers near the entry.
    # Bounded scanning handles shifted headers without treating any arbitrary
    # RHHEXP string in game data as an embedded version.
    if artifact.header:
        for region in artifact.image.rom_regions:
            lo = region.offset + max(0, 0x080000c0 - region.address)
            hi = min(region.end, region.offset + 0x08001000 - region.address)
            if hi - lo < len(_HEADER_MAGIC):
                continue
            offset = data.find(_HEADER_MAGIC, lo, hi)
            while offset != -1:
                locations.add(region.at(offset))
                offset = data.find(_HEADER_MAGIC, offset + len(_HEADER_MAGIC), hi)
    evidence = []
    for address in sorted(locations):
        at_symbol = bool(symbol and address == symbol.start)
        offset = artifact.offset(address, 10)
        if offset is None or address % 4 or not data.startswith(_HEADER_MAGIC, offset):
            continue
        major, minor, patch, flags = data[offset + 6:offset + 10]
        version = (major, minor, patch)
        if not 1 <= major <= 9 or (version < (1, 7, 0)) or (flags & ~1 and not at_symbol):
            continue
        counts = None
        if version >= (1, 8, 0) and (not at_symbol or not symbol.size or symbol.size >= 24):
            if artifact.offset(address, 24) is not None:
                moves, species, abilities, ability_ptr, items, item_name_len, pad = _HEADER_COUNTS.unpack_from(data, offset + 10)
                if (0 < moves < 8192 and 0 < species < 8192 and 0 < abilities < 8192 and 0 < items < 8192
                        and artifact.offset(ability_ptr) is not None and 0 < item_name_len < 128 and pad == 0):
                    counts = {"moves": moves, "species": species, "abilities": abilities, "items": items,
                              "abilities_address": ability_ptr, "item_name_length": item_name_len}
        if not at_symbol and address not in (0x080001fc, 0x08000204) and counts is None:
            continue
        evidence.append({"kind": "rhh_cartridge_header", "value": ".".join(map(str, version)), "flags": flags,
                         "build_status": "released" if flags & 1 else "development", "counts": counts,
                         "anchor": _HEADER_SOURCE if counts else _HEADER_INTRO, **artifact.where(offset)})
    return evidence


def fingerprint(artifact: Artifact, db: dict) -> dict:
    evidence = []
    for marker in db["markers"]:
        kind, value = marker["kind"], marker["value"]
        if kind == "symbol":
            symbol = artifact.symbols.get(value)
            offset = artifact.offset(symbol.start) if symbol else None
        else:
            needle = value.encode("ascii") + b"\0" if kind == "ascii" else bytes.fromhex(value)
            offset = artifact.find(needle)
        if offset is not None:
            evidence.append({**marker, **artifact.where(offset)})
    headers = _rhh_headers(artifact)
    versions = headers + _versions(artifact)
    candidates = sorted({v["value"] for v in versions})
    status = {v["build_status"] for v in versions if v["build_status"]}
    version = candidates[0] if len(candidates) == 1 else None
    evidence.extend(versions)
    return {"family": "pokeemerald-expansion" if evidence else None, "reported_version": version,
            "confidence": "ambiguous" if len(candidates) > 1 else "high" if version else "medium" if evidence else "unknown",
            "build_status": next(iter(status)) if len(status) == 1 else None,
            "header_counts": next((h["counts"] for h in headers if h["value"] == version and h["counts"]), None),
            "matching_upstream_tag": {"name": f"expansion/{version}", "commit": db["tags"][version]}
            if version in db["tags"] else None,
            "version_candidates": candidates, "evidence": evidence}
