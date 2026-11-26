"""Public commands for inspecting and comparing artifact provenance."""

from __future__ import annotations

import argparse
from collections import defaultdict
import csv
import json
import os
from pathlib import Path
import sys

from gba_tools.strings import ScanOptions, Scanner

from . import content, editor, expansion, structures, toolchain
from .artifact import Artifact, get_charmap

_FIELDS = ("schema_version", "path", "container", "size", "sha256", "header", "charmap", "strings", "toolchain",
           "base", "expansion", "editor", "structures", "content", "differential")
_EXTENSIONS = {".gba", ".agb", ".elf"}


def _json(value) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _parse() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gba-fingerprint", description="Read-only GBA ROM/ELF provenance and comparison")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--charmap", type=Path, help="override source-tree charmap discovery for all inputs")
    common.add_argument("--markers", type=Path, action="append", default=[], help="add an anchored marker DB JSON file")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", parents=[common], help="emit one JSONL/CSV record per artifact")
    scan.add_argument("paths", nargs="+", type=Path)
    scan.add_argument("--baseline", type=Path, action="append", default=[], help="include baseline differential; repeatable")
    scan.add_argument("--format", choices=("jsonl", "csv"), default="jsonl")
    scan.add_argument("--metadata-only", action="store_true", help="skip strings and byte-window sampling")
    explain = sub.add_parser("explain", parents=[common], help="show located evidence and interpretation in plain text")
    explain.add_argument("artifact", type=Path)
    compare = sub.add_parser("compare", parents=[common], help="compare artifacts against one or more baseline images")
    compare.add_argument("baseline", type=Path)
    compare.add_argument("artifacts", nargs="+", type=Path)
    compare.add_argument("--baseline-manifest", type=Path, help="add baseline artifacts from index JSONL; verify each SHA-256")
    compare.add_argument("--samples", type=int, default=3, help="bounded samples per set (default 3)")
    index = sub.add_parser("index", parents=[common], help="recursively inventory .gba, .agb and .elf files as JSONL")
    index.add_argument("dirs", nargs="+", type=Path)
    index.add_argument("--metadata-only", action="store_true", help="skip strings and byte-window sampling")
    index.add_argument("--max-depth", type=int, help="directory depth relative to each root; 0 means root only")
    return parser


class Session:
    def __init__(self, args):
        self.charmap = args.charmap
        self.markers = expansion.load_markers(args.markers)
        self.charmaps = {}

    def inspect(self, path: Path, metadata_only: bool = False) -> tuple[dict, content.Content | None]:
        artifact = Artifact(path)
        codec, charmap = get_charmap(artifact.path, self.charmap, self.charmaps)
        scanner = None if metadata_only else Scanner(artifact.image, codec, ScanOptions(min_length=7, max_length=256, suffixes=False))
        data = content.extract(artifact, scanner) if scanner else None
        base = artifact.base()
        version = expansion.fingerprint(artifact, self.markers)
        record = {"schema_version": 1, "path": str(artifact.path),
                  "container": "elf32-arm" if artifact.image.is_elf else "gba-rom", "size": len(artifact.data),
                  "sha256": artifact.sha256, "header": artifact.header, "charmap": charmap,
                  "strings": data.strings if data else None, "toolchain": toolchain.fingerprint(artifact), "base": base,
                  "expansion": version, "editor": editor.inspect(artifact, base, version),
                  "structures": structures.inspect(artifact, scanner),
                  "content": {name: content.summary(values) if values is not None else None
                              for name, values in data.domains.items()} if data else None, "differential": None}
        return record, data


def _inventory(roots: list[Path], depth: int | None):
    visited = set()
    for root in roots:
        if not root.is_dir():
            raise ValueError(f"not a directory: {root}")
        root = root.resolve()
        for folder, children, names in os.walk(root):
            path = Path(folder)
            children[:] = sorted(n for n in children if not n.startswith(".")) if (
                depth is None or len(path.relative_to(root).parts) < depth) else []
            for name in sorted(names):
                candidate = path / name
                if candidate.suffix.lower() not in _EXTENSIONS or not candidate.is_file():
                    continue
                candidate = candidate.resolve()
                if candidate not in visited:
                    visited.add(candidate)
                    yield candidate


def _manifest(path: Path):
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            if (not isinstance(row, dict) or row.get("schema_version") != 1 or not isinstance(row.get("path"), str)
                    or not isinstance(row.get("sha256"), str) or len(row["sha256"]) != 64):
                raise ValueError(f"{path}:{number}: expected a v1 artifact manifest record")
            yield path.parent / row["path"], row["sha256"]


def _baseline(session: Session, paths: list[tuple[Path, str | None]]) -> dict:
    items = {}
    visited = {}
    for path, expected in paths:
        path = path.resolve()
        if path not in visited:
            record, data = session.inspect(path)
            visited[path] = record["sha256"]
            items.setdefault(record["sha256"], (record, data))
        if expected is not None and visited[path] != expected:
            raise ValueError(f"baseline manifest SHA-256 no longer matches {path}")
    return items


def _compare(args, session: Session) -> None:
    paths = [(args.baseline, None)]
    if args.baseline_manifest:
        paths.extend(_manifest(args.baseline_manifest))
    baselines = _baseline(session, paths)
    targets = [session.inspect(path) for path in args.artifacts]
    unique = {record["sha256"]: data for record, data in targets if record["sha256"] not in baselines}
    clusters = defaultdict(list)
    baseline_content = [data for _, data in baselines.values()]
    records = []
    for record, data in targets:
        digests = [record["content"][domain] for domain in content.DOMAINS]
        key = tuple(d["sha256"] if d else None for d in digests)
        clusters[key].append({"path": record["path"], "sha256": record["sha256"]})
        record["differential"] = content.compare(baseline_content, data,
                                                 [value for key, value in unique.items() if key != record["sha256"]], args.samples)
        records.append(record)
    print(_json({"schema_version": 1, "baselines": [rec for rec, _ in baselines.values()], "records": records,
                 "universal": content.universal(baseline_content + list(unique.values()), args.samples),
                 "clusters": [{"content_sha256": dict(zip(content.DOMAINS, key)), "members": paths}
                              for key, paths in clusters.items()]}))


def _explain(record: dict) -> None:
    print(f"{record['path']}  [{record['container']}, {record['size']} bytes]\nSHA-256: {record['sha256']}")
    for title, key in (("Header", "header"), ("Base game", "base"), ("Toolchain", "toolchain"), ("Expansion", "expansion"),
                       ("Historical editor", "editor"), ("Charmap", "charmap"), ("Strings", "strings"), ("Structures", "structures")):
        print(f"\n{title}")
        value = record[key]
        if value is None:
            print("  no evidence available")
            continue
        for field, detail in value.items():
            if field == "evidence":
                for item in detail:
                    where = f" @ 0x{item['address']:08X}" if item.get("address") is not None else ""
                    print(f"  {item.get('id', item['kind'])}{where}: {_json(item)}")
            else:
                print(f"  {field}: {_json(detail)}")


def main(argv: list[str] | None = None) -> int:
    parser = _parse()
    args = parser.parse_args(argv)
    if getattr(args, "max_depth", 0) is not None and getattr(args, "max_depth", 0) < 0:
        parser.error("--max-depth must be nonnegative")
    if not 0 <= getattr(args, "samples", 0) <= 20:
        parser.error("--samples must be between 0 and 20")
    if getattr(args, "metadata_only", False) and getattr(args, "baseline", None):
        parser.error("--baseline requires content scanning")
    try:
        session = Session(args)
        if args.command == "explain":
            _explain(session.inspect(args.artifact)[0])
        elif args.command == "compare":
            _compare(args, session)
        else:
            found = failures = 0
            baseline = list(_baseline(session, [(path, None) for path in args.baseline]).values()) if args.command == "scan" else []
            paths = args.paths if args.command == "scan" else _inventory(args.dirs, args.max_depth)
            writer = csv.DictWriter(sys.stdout, fieldnames=_FIELDS) if getattr(args, "format", "jsonl") == "csv" else None
            if writer:
                writer.writeheader()
            for path in paths:
                try:
                    record, data = session.inspect(path, args.metadata_only)
                except (ValueError, OSError) as exc:
                    failures += 1
                    print(f"{path}: {exc}", file=sys.stderr)
                    continue
                if baseline:
                    record["differential"] = content.compare([s for _, s in baseline], data, [], 0)
                if writer:
                    writer.writerow({k: _json(v) if v is None or isinstance(v, (list, dict)) else v for k, v in record.items()})
                else:
                    print(_json(record))
                found += 1
            if args.command == "index":
                print(f"Indexed {found} artifact(s); skipped {failures} invalid or unreadable candidate(s).", file=sys.stderr)
            return int(not found or (failures and args.command == "scan"))
    except (ValueError, OSError) as exc:
        print(f"gba-fingerprint: {exc}", file=sys.stderr)
        return 1
    return 0
