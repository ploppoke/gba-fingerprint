"""Compiler producers, linked runtime fingerprints and exact artifact references."""

from __future__ import annotations

from collections import defaultdict
from hashlib import sha256
from importlib.resources import files
import json
import re
from struct import Struct

from .artifact import Artifact

_DB = json.loads(files(__package__).joinpath("signatures.json").read_text(encoding="utf-8"))
_PRODUCER = re.compile(rb"(?:GNU C(?:\+\+)?[0-9]* |(?:Apple )?clang version |GCC: )[ -~]{3,250}", re.I)
_PATH = re.compile(rb"(?:/opt/devkitpro/devkitARM/|/devkitpro/[^\0\n]{0,100}/devkitarm/|/opt/wonderful/)[ -~]{0,155}", re.I)
_INLINE_AGBCC = b"GNU C 2.9-arm-000512\0"
_VERSION = re.compile(r"\b(\d+\.\d+(?:\.\d+)?(?:git|-arm-\d+)?)\b")
_NOTE = Struct("<III")
_RUNTIME = ("__divsi3", "__modsi3", "__udivsi3", "__umodsi3", "__aeabi_idiv", "__aeabi_uidiv",
            "__aeabi_idivmod", "__aeabi_uidivmod", "__gnu_thumb1_case_uqi", "__gnu_Unwind_Backtrace",
            "__udivmodsi4", "__divmodsi4", "__llvm_profile_runtime")


def _identify(value: str) -> str | None:
    s = value.lower()
    if "agbcc" in s or "2.9-arm-000512" in s:
        return "AGBCC"
    if "clang version" in s:
        return "clang"
    if "wonderful" in s:
        return "Wonderful Toolchain"
    if "devkitarm" in s:
        return "devkitARM"
    if "ubuntu" in s or "debian" in s:
        return "arm-none-eabi GCC (Ubuntu/Debian)"
    if s.startswith(("gcc:", "gnu c")):
        return "ARM GCC (distribution unknown)"
    return None


def _notes(artifact: Artifact, start: int, end: int):
    d = artifact.data
    while start + _NOTE.size <= end:
        namesize, descsize, kind = _NOTE.unpack_from(d, start)
        owner_start = start + _NOTE.size
        desc_start = owner_start + ((namesize + 3) & ~3)
        next_note = desc_start + ((descsize + 3) & ~3)
        if next_note > end:
            return
        owner = d[owner_start:owner_start + min(namesize, 32)].rstrip(b"\0").decode("ascii", errors="replace")
        detail = {"kind": "elf_note", "owner": owner, "type": kind, "size": descsize,
                  "offset": start, "role": "metadata"}
        if owner == "GNU" and kind == 3 and 0 < descsize <= 64:
            detail["build_id"] = d[desc_start:desc_start + descsize].hex()
        yield detail
        start = next_note


def fingerprint(artifact: Artifact) -> dict:
    evidence: list[dict] = []
    votes: dict[str, list[tuple[int, str | None]]] = defaultdict(list)

    def add(family: str, strength: int, version: str | None) -> None:
        votes[family].append((strength, version))

    known = _DB["artifacts"].get(artifact.sha256)
    if known:
        add(known["family"], 4, known.get("version"))
        evidence.append({"kind": "exact_artifact_sha256", "role": "build", **known})

    seen = set()
    for section in artifact.image.sections:
        if not section.backed:
            continue
        start, end = section.offset, section.offset + section.size
        if section.type == 7:
            evidence.extend(_notes(artifact, start, end))
        values = []
        if section.name == ".comment":
            cursor = start
            for raw in artifact.data[start:end].split(b"\0"):
                if raw:
                    values.append((cursor, raw[:250], "compiler_comment"))
                cursor += len(raw) + 1
        elif section.name in (".debug_str", ".debug_line_str", ".debug_line"):
            if section.name == ".debug_str":
                values.extend((m.start(), m.group(), "dwarf_producer_string")
                              for m in _PRODUCER.finditer(artifact.data, start, end))
            values.extend((m.start(), m.group(), "dwarf_toolchain_path")
                          for m in _PATH.finditer(artifact.data, start, end))
        elif section.name == ".debug_info":
            offset = artifact.data.find(_INLINE_AGBCC, start, end)
            if offset != -1:
                values.append((offset, _INLINE_AGBCC[:-1], "dwarf_producer_string"))
        for offset, raw, kind in values:
            if (kind, raw) in seen:
                continue
            seen.add((kind, raw))
            value = raw.decode("utf-8", errors="replace")
            family = _identify(value)
            role = "runtime" if kind == "dwarf_toolchain_path" or "-fbuilding-libgcc" in value else "producer"
            version_text = value.rpartition(")")[2] if value.startswith("GCC: (") and ")" in value else value
            match = _VERSION.search(version_text)
            version = match[1] if match else None
            if family:
                add(family, (1 if family.startswith("ARM GCC") else 2) if role == "runtime" else 3, version)
            evidence.append({"kind": kind, "role": role, "family": family, "value": value,
                             "offset": offset, "section": section.name})

    runtime_names = sorted(artifact.symbols.keys() & set(_RUNTIME))
    if runtime_names:
        evidence.append({"kind": "runtime_symbols", "role": "runtime", "values": runtime_names})
    runtime_matches = defaultdict(set)
    for signature in _DB["routines"]:
        symbol = artifact.symbols.get(signature["symbol"])
        needle = bytes.fromhex(signature["hex"])
        if symbol:
            offset = artifact.offset(symbol.start, len(needle))
            if offset is None or not artifact.data.startswith(needle, offset):
                continue
        else:
            offset = artifact.find(needle, code=True)
            if offset is None:
                continue
        runtime = signature["runtime"]
        runtime_matches[runtime].add(signature["symbol"])
        evidence.append({"kind": "runtime_prefix", "role": "runtime", "value": runtime,
                         "symbol": signature["symbol"], "reference": signature["reference"],
                         "prefix_sha256": sha256(needle).hexdigest(), **artifact.where(offset)})
    if len(runtime_matches["AGBCC libgcc"]) >= 2:
        add("AGBCC", 2, None)
    if len(runtime_matches["GCC libgcc, observed in devkitARM 16.1.0"]) >= 2:
        add("ARM GCC (distribution unknown)", 2, None)

    if startup := artifact.startup():
        offset = startup["offset"]
        label = next((s["value"] for s in _DB["startup"] if artifact.data.startswith(bytes.fromhex(s["prefix"]), offset)), None)
        evidence.append({"kind": "startup_prologue", "role": "layout", "value": label, **startup})
    sections = [{"name": s.name, "alignment": s.alignment, "flags": s.flags}
                for s in artifact.image.sections if s.name in (".text", "lib_text", "script_data", "song_data")
                or s.name.startswith((".rodata", ".ARM."))]
    if sections:
        evidence.append({"kind": "section_layout", "role": "layout", "values": sections})

    ranked = sorted(((max(s for s, _ in entries), name) for name, entries in votes.items()), key=lambda pair: (-pair[0], pair[1]))
    candidates = []
    for strength, name in ranked:
        versions = sorted({v for s, v in votes[name] if v and s == strength})
        candidates.append({"family": name, "confidence": {1: "low", 2: "medium", 3: "high", 4: "high"}[strength],
                           "version": versions[0] if len(versions) == 1 and strength >= 3 else None,
                           "version_candidates": versions,
                           "version_scope": "build/producer" if strength >= 3 and versions else "linked runtime" if versions else None})
    selected = candidates[0] if candidates and (len(ranked) == 1 or ranked[0][0] > ranked[1][0]) else None
    if selected and selected["version"]:
        evidence.extend({"kind": "public_release_catalog_match", "role": "reference", **release}
                        for release in _DB["releases"] if release["family"] == selected["family"]
                        and release["gcc_version"] == selected["version"])
    return {"family": selected["family"] if selected else None,
            "confidence": selected["confidence"] if selected else "ambiguous" if candidates else "unknown",
            "version": selected["version"] if selected else None,
            "version_candidates": selected["version_candidates"] if selected else [],
            "version_scope": selected["version_scope"] if selected else None,
            "alternatives": [c for c in candidates if c is not selected], "evidence": evidence}
