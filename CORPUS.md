# Local validation

A read-only reconnaissance supplied 82 candidates. This toolkit accepted 69 paths (54 distinct artifact hashes, 39 distinct ROM hashes); ten were non-cartridge or non-ROM-linked inputs and three generated paths no longer existed. The accepted paths included 33 Emerald, five FireRed, and 31 with no supported Pokémon base code. These are counts for one local inventory, not a dataset distributed with the project.

| Artifact or family | Toolchain evidence | Reported expansion |
|---|---|---|
| Retail-matching Emerald ROM and local ELF | AGBCC `2.9-arm-000512`: exact hash, old DWARF producer in ELF, linker map and matching runtime | None found |
| Moemon build ROM and ELF | devkitARM GCC `16.1.0`: local build reference, runtime bytes and linker map | `1.15.3` |
| Moemon release ELF | devkitARM-linked; `16.1.0` in runtime DWARF/paths, frontend version not assigned from runtime alone | `1.14.0` |
| fufufu plain and O-MVLL ROM/ELF | clang: matched hashes and build commands; local executable reports `24.0.0git`, not independently pinned in the images | `1.17.3` development |
| fufufu GCC reference ELF; Apotris ELFs | Wonderful Toolchain; Apotris `.comment` supplies `16.2.0` | `1.17.3` in the fufufu reference |
| Emerald Rogue / Lazarus / The Pit / Hearth ROMs | ARM GCC evidence; distribution and version unproven | `1.7.4` / `1.9.4` / `1.9.4` / `1.14.0` |

Toolchain path counts: 14 AGBCC, 9 generic ARM GCC, 3 devkitARM, 7 clang, 4 Wonderful, 32 unknown. Families supported only by library signatures are hypotheses about the linked runtime. The `RHHEXP` header reported 850 moves/1,550 species for Lazarus, 848/1,525 for The Pit, and 854/1,538 for Hearth. The 1.7.4 layout has no count fields; reading following startup instructions as counts gives bogus results. The Moemon checkout was being upgraded and its source constants did not match the two binaries. The fufufu version is newer than the sampled upstream 1.17.2 tag; the exact fork/PR cannot be established from its version bytes.

## Compared against Emerald

Full content comparison used the local Emerald AGBCC ROM, Moemon's 1.15.3 ROM, and fufufu plain and O-MVLL ROMs with auto-discovered charmaps. There were three distinct target clusters. Across all four images, **39 ASCII strings, 5,289 Pokémon string candidates, and 9,638 byte windows** were shared.

Each cell is *shared with Emerald / absent from Emerald / absent from Emerald and all compared peers*.

| Target | ASCII | Pokémon text | Byte windows |
|---|---:|---:|---:|
| Moemon | 39 / 717 / 466 | 5,549 / 9,104 / 4,137 | 9,639 / 30,720 / 21,582 |
| fufufu plain | 61 / 590 / 1 | 7,401 / 6,609 / 76 | 11,082 / 44,722 / 4,005 |
| fufufu O-MVLL | 61 / 588 / 0 | 7,404 / 6,649 / 92 | 11,080 / 44,776 / 4,059 |

Examples absent from Emerald: “A big nugget made of gold, sellable at a high price.” (Moemon) and “A Ball that works better at night or in dark places.” (both fufufu builds). These are differences from the selected baseline, not proofs of original authorship. Comparing O-MVLL directly to plain retained 13,926 text candidates and 51,797 windows, with 127 text candidates and 4,059 windows absent from plain. Pointer/layout changes and false text detections are included in those differences.

## Editor and structure checks

- Emerald ELF: 384 validated map/header pairs, 855 legacy trainer rows and 854 named party extents; no trainer anomaly. Moemon ELF: 398 validated map/header pairs. Both yielded backed m4a song-header samples. The raw Pokémon ROMs yielded 4,169 (Emerald), 4,302 (Moemon) and 4,228 (fufufu plain) `msgbox` text candidates; those counts include possible false hits.
- Nine legacy trainer probes ran across the inventory; no literal editor credits were found. Touhoumon's trainer table starts at `0x08AF0040`, including its sentinel; the first of 871 non-sentinel rows is `0x08AF0068`. Celia's 84-row candidate run includes species IDs through 1,025, with no confirmed full table root. Aesthetic Red retains the FireRed trainer table root, but shows party IDs up to 1,157; a stock-location species table candidate does not establish YAPE compatibility for the expanded game. None of these three probes found 0/`0xFFFF` party species or overlapping party ranges. None identifies an editor.
- Searches of local hack source/docs found no `Team Aqua Hangout`, `Aqua Hangout`, or standalone `TAH` feature. `AquaHideout_1F` is an ordinary map symbol. The public [Team Aqua's Hideout asset repository](https://github.com/TeamAquasHideout/Team-Aquas-Asset-Repo) is not evidence a particular ROM incorporated an asset.

Local validation: synthetic unit tests, editable GitHub dependency install, `gba-fingerprint --help`, JSON validation, metadata scan and the full comparisons above. ROMs, ELFs, and generated manifests are not part of the repository.
