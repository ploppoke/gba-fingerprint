"""Comparable content domains and deterministic, bounded differential summaries."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from heapq import nsmallest
import re

from gba_tools.analysis import normalize
from gba_tools.strings import Scanner

from .artifact import Artifact
from .structures import legible

_WINDOW = 64
# The two disjoint classes sample at arbitrary byte offsets. Disjointness makes
# every selected start independent of whether the previous byte was selected.
_ANCHOR = re.compile(rb"[\x18\x2b\x3d\x4c\x59\x67\x74\x83\x94\xa6\xb7\xc1\xd3\xe7\xf6\x0e](?=[\x06\x1d\x26\x38\x4a\x51\x68\x7b\x8e\x9f\xaf\xb2\xc6\xd5\xea\xf2])")
_PATH = re.compile(r"\b(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]{3,}\b")
_TEXT = re.compile(r"[\w .,!?;:'’\"()\-/]+", re.UNICODE)
_CONTROL = re.compile(r"\{[^{}]*\}")
DOMAINS = ("ascii_strings", "pokemon_strings", "data_windows")
Key = bytes | str


@dataclass(slots=True)
class Content:
    domains: dict[str, set[Key] | None]
    strings: dict


def _windows(artifact: Artifact) -> set[Key]:
    view = memoryview(artifact.data)
    output: set[Key] = set()
    for region in artifact.image.rom_regions:
        start = region.offset
        if region.address < 0x080000c0:
            start += 0x080000c0 - region.address
        for match in _ANCHOR.finditer(artifact.data, start, region.end - _WINDOW + 2):
            pos = match.start()
            window = view[pos:pos + _WINDOW]
            if (window[0:8] == window[8:16] == window[16:24]) or (
                    window[24:32] == window[32:40] == window[40:48] == window[48:56]):
                continue
            output.add(sha256(window).digest())
    return output


def _accepted(text: str, encoding: str) -> bool:
    if encoding == "ascii":
        return (text.isprintable() and bool(_PATH.search(text))) or (bool(_TEXT.fullmatch(text)) and legible(text))
    visible = _CONTROL.sub("", text)
    if not _TEXT.fullmatch(visible) or not legible(visible):
        return False
    # False glyph spans in code score unusually low on basic Latin. This is a
    # comparison filter, not a restriction on the scanner's candidate counts.
    letters = [char for char in visible if char.isalpha()]
    return sum(char.isascii() for char in letters) * 4 >= len(letters) * 3


def extract(artifact: Artifact, scanner: Scanner) -> Content:
    ascii_values: set[Key] = set()
    pokemon_values: set[Key] | None = set() if scanner.pokemon else None
    raw: Counter[str] = Counter()
    for hit in scanner.extract():
        raw[hit.encoding] += 1
        text = normalize(hit.text)
        if _accepted(text, hit.encoding):
            values = pokemon_values if hit.encoding == "pokemon" else ascii_values
            values.add(text)
    return Content({"ascii_strings": ascii_values, "pokemon_strings": pokemon_values, "data_windows": _windows(artifact)},
                   {"scanner_profile": scanner.profile, "minimum_bytes": scanner.options.min_length,
                    "maximum_bytes": scanner.options.max_length, "ascii_candidates": raw["ascii"],
                    "pokemon_candidates": raw["pokemon"] if pokemon_values is not None else None,
                    "ascii_distinct_filtered": len(ascii_values),
                    "pokemon_distinct_filtered": len(pokemon_values) if pokemon_values is not None else None})


def _digest(key: Key) -> bytes:
    return key if isinstance(key, bytes) else sha256(key.encode("utf-8")).digest()


def summary(values: set[Key], sample_count: int = 0) -> dict:
    # Fixed-width member digests produce an unambiguous, ordered set digest.
    digest = sha256()
    for key in sorted(values):
        digest.update(_digest(key))
    output = {"count": len(values), "sha256": digest.hexdigest()}
    if sample_count:
        if values and isinstance(next(iter(values)), str):
            keys = nsmallest(sample_count, values,
                             key=lambda text: (-min(4, text.count(" ")), abs(52 - len(text)), text))
        else:
            keys = nsmallest(sample_count, values)
        output["samples"] = [{"sha256": _digest(key).hex(), **({"text": key[:100]} if isinstance(key, str) else {})}
                             for key in keys]
    return output


def compare(baselines: list[Content], target: Content, peers: list[Content], sample_count: int) -> dict:
    result = {}
    for name in DOMAINS:
        current = target.domains[name]
        base = [b.domains[name] for b in baselines]
        other = [p.domains[name] for p in peers]
        if current is None or any(s is None for s in base):
            result[name] = {"status": "unavailable"}
            continue
        common = current.intersection(*base)
        absent = current.difference(*base)
        result[name] = {"status": "ok", "target": summary(current),
                        "shared_with_all_baselines": summary(common, sample_count),
                        "shared_with_any_baseline": summary(current - absent, sample_count),
                        "absent_from_all_baselines": summary(absent, sample_count),
                        "absent_from_baselines_and_peers": summary(absent.difference(*other), sample_count)
                        if all(s is not None for s in other) else None}
    return result


def universal(inputs: list[Content], sample_count: int) -> dict:
    result = {}
    for name in DOMAINS:
        domain = [item.domains[name] for item in inputs]
        result[name] = summary(set.intersection(*domain), sample_count) if all(s is not None for s in domain) else None
    return result
