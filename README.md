# gba-fingerprint

Read-only provenance and comparison for compiled GBA ROMs and ROM-linked ELF32 ARM files. The toolkit does not edit, copy, or distribute ROMs. Requires Python 3.10+ and [gba-tools](https://github.com/ploppoke/gba-tools), installed from the GitHub commit pinned in `pyproject.toml`.

```sh
python -m pip install -e .
gba-fingerprint scan vanilla.gba hack.elf --format jsonl
gba-fingerprint scan hack.gba --baseline vanilla.gba --format csv
gba-fingerprint explain hack.elf
gba-fingerprint index --metadata-only ./hacks > corpus.jsonl
gba-fingerprint compare vanilla.gba hack.gba another.elf --charmap ./charmap.txt
```

`scan` and `index` emit versioned records with path, SHA-256, size, container, header fields, evidence, string stats, structure probes, and content digests. CSV encodes nested fields as JSON. `index` walks `.gba`, `.agb`, and `.elf`; `--max-depth 0` limits it to the given directories. It reports skipped candidates on stderr. Keep manifests local if paths or evidence are sensitive.

## Reading a comparison

- `compare BASELINE ARTIFACTS...` emits one JSON report. An optional `--baseline-manifest` adds baseline paths from `index`; each recorded SHA-256 must still match. `scan --baseline` can be repeated.
- `universal` is the intersection across the selected baselines and targets, not across all known hacks. Per-artifact results distinguish shared with every baseline, shared with any baseline, absent from all baselines, and absent from both baselines and other compared targets. Byte-identical copies are not independent peers. Clusters group identical candidate-set digests, not inferred code lineage.
- String candidates come from gba-tools. `--charmap` overrides discovery next to the artifact or in its source-tree ancestors. The record identifies the selected mapping and its SHA-256, not a proof of game's encoding. Without a map, Pokémon text is **unavailable**, not empty. Comparison uses normalized, conservative English/Latin-like candidates; counts are not a dialogue census.
- Data fingerprints are SHA-256 of 64-byte windows sampled at byte-pattern anchors after the cartridge header, skipping repetitive spans. They tolerate shifted offsets when bytes are unchanged. They do not normalize pointers, decompress assets, or separate code from data in a raw ROM. ELF section boundaries and scan profiles can change measured coverage. Each set includes its count and digest; text samples are bounded and data samples show hashes only.

## Evidence and confidence

**Toolchain.** Exact reference artifacts and explicit compiler producers carry the most weight. `explain` shows ELF `.comment`, strings in DWARF sections, notes/build IDs, start-up bytes, section layout, and runtime symbols/prefixes. A libgcc or compiler-rt routine identifies linked code, not necessarily the frontend. Multiple plausible producers are retained as alternatives. Generic ARM GCC does not imply devkitARM, Ubuntu, or a WSL host. The release table records [devkitARM r66](https://github.com/devkitPro/buildscripts/releases/tag/devkitARM_r66) / [r67](https://github.com/devkitPro/buildscripts/releases/tag/devkitARM_r67) as reference mappings; matching a GCC version does not prove the package release. [Ubuntu](https://launchpad.net/ubuntu/+source/gcc-arm-none-eabi) and [Wonderful](https://github.com/WonderfulToolchain/wonderful-packages/blob/0318d1c8d65d1f26771baa059b3b5b67645c1919/packages/toolchain-gcc-arm-none-eabi-gcc/PKGBUILD) publish package identities; stripped builds without packager evidence stay unknown. No Docker images or external compiler binaries are required.

**Base/expansion.** Game codes and `gGameVersion` are hints; hacks can retain stock headers. Expansion reads the anchored [`RHHEXP` record](https://github.com/rh-hideout/pokeemerald-expansion/commit/c409ae415271904ae74a69692b5751a87c1928fa) in ELF or near the cartridge entry, including backed counts from 1.8.0 onward. Recognized Thumb forms of `BufferExpansionVersion` provide independent evidence. Disagreement stays ambiguous. A matching upstream tag denotes the reported version, not stock bytes, a precise fork point, or ancestry proof.

Add bisection markers using `--markers FILE`. JSON v1 accepts `tags` (a map from `X.Y.Z` to full commit SHA) and `markers` (objects with `id`, `kind`, `value`, and HTTPS `anchor`; `since`, `pr`, and `description` are optional). Kinds: exact ELF `symbol`, NUL-terminated `ascii`, and literal `hex`. See [`markers.json`](gba_fingerprint/markers.json). Verify a new feature against both sides of its source commit before treating it as a version bound; marker absence alone is not a bound.

## Structure probes

| Source model | What is recovered | Limit |
|---|---|---|
| [Porymap](https://github.com/huderlem/porymap/blob/26b919d7ff4b54152de010abd5bf344af2ebe116/src/project.cpp): maps, group/layout JSON, events and block data | Linked ELF header/layout symbol pairs, dimensions, pointers, region/music IDs, block SHA-256 | Generic header prefix only; no raw map graph or event reconstruction |
| [Poryscript](https://github.com/huderlem/poryscript/tree/c32481161c767b25a3425fa9f1f8729927ff3d55): command AST, text/movement labels, assembly emitter | Gen III `loadword 0, pointer` + `callstd` with gba-tools validated text | Byte pattern can occur in ordinary data; no CFG or source recovery |
| [Porydaw](https://github.com/huderlem/porydaw/blob/827f5932143c94ae8fbed2194c28deda1cbcade5/src/project/decompproject.cpp): song IDs, MIDI/config and voicegroups | ELF `gSongTable` entries corroborated by m4a header, voicegroup and track pointers | Samples only; no audio rendering or attribution to Porydaw |

These are linked format observations. They cannot identify which source editor produced them. The upstream tools are not vendored.

**Historical ROM editors.** [YAPE](https://www.romhacking.net/utilities/750/) is Silver314's *Yet Another Pokémon Editor*: fixed game-table offsets for species stats/evolution and related data; repointed tables need a different editor/configuration. [Advance Trainer / A-Trainer](https://www.pokemontrash.com/rom-pokemon/ajouter-dresseurs-rom-gba) documents free-space repointing when growing trainer tables and parties. A stale pointer, incorrect party count/stride, or range overrun can make unrelated bytes decode as Pokémon IDs. Glitch Pokémon/“decamarks” are not editor signatures. **G3PE/g3pe is unverified**; [G3T](https://www.pokecommunity.com/threads/g3t-for-android.416045), [G3HS](https://www.pokecommunity.com/threads/pok%C3%A9mon-gen-iii-rom-hacking-suite.320113), [PGE](https://github.com/Gamer2020/PokemonGameEditor) and [HexManiacAdvance](https://github.com/haven1433/HexManiacAdvance) are documented distinct tools.

The `editor` record separates literal mentions from the legacy trainer-table probe: count/flags, backed party ranges, overlap, named party extents, and species IDs under a known layout. Intentional expansion and shared arrays are not evidence of corruption. The probe omits unverified layouts rather than parsing modern expansion with an old ABI. `tool_origin` stays unknown without independent evidence.

See [local validation and corpus findings](CORPUS.md). Run `python -m unittest discover -s tests -v` for synthetic fixtures; CI uses no ROMs.
