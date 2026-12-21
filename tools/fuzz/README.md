# `nim-cow` Coverage-Guided Parser Fuzzers (`tools/fuzz`)

Five LLVM `libFuzzer` + AddressSanitizer + LeakSanitizer + UndefinedBehaviorSanitizer (`-d:useMalloc`) targets covering every on-disk and wire parser in `nim-cow`.

## Targets

| Target | Surface covered | CRC32C punch-through |
| --- | --- | --- |
| `fuzz_wal_snap_repl.nim` | `applySnapshot`, `applyFrames`, on-disk `openVolume` under `maxBytes`/`maxKeys` | Raw bytes + valid `CSNP` snapshots + valid `CWAL` frame streams |
| `fuzz_segments.nim` | `openSegmentStore`, `iterRecords`, `read`, `readIndex`, `preadIndexBody`, `readMeta`, `.drop` | Raw bytes + valid `CSEG`/`CREC`/`CIDX`/`CMET` envelopes + mutated headers + `CREC` records with non-zero `flags` (a writable open must not cut them) |
| `fuzz_codec.nim` | RFC 8949 CBOR `cowDecode[T]` (also `case` objects), `cowInspectObject`, `cowCborToJson`, `cowCborToDiag`, schema evolution, nested `Opt`, ranges, holey enums, nested tables | Encode/decode round trip and JSON/diagnostic conversion of every accepted input |
| `fuzz_zonemap.nim` | RFC 8949 CBOR `decodeZoneMaps`, canonical `encodeZoneMaps` round trip, `matches`, and the Parquet split-block `BloomFilter` against a word-level reference with `merge` | Three modes (byte 0 mod 3): a whole manifest, the `maps` item after a valid version 1 head, and Bloom filter values |
| `fuzz_keyenc_btree.nim` | `KeyDecoder` error-position restoration, canonical `inspectTuple` round trip, FoundationDB tuple order oracle (`tests/tuple_oracle.nim`), and differential CoW `BTree` & bidirectional `BTreeCursor` oracle | Three modes (byte 0 mod 3) |

`gen_seeds.nim` synthesizes genuine valid images from `nim-cow` itself before fuzzing starts so `libFuzzer` explores deep decoder branches immediately.

## Usage

Requires `clang` (LLVM with `libFuzzer` runtime) and `nim >= 2.2.0`. Runs in `/dev/shm/nimcow_fuzz` on Linux for zero SSD wear.

```bash
# Fast CI-grade smoke (~12s per target across all 5 targets in parallel)
./tools/fuzz/run_fuzz.sh --seconds 12

# Deep multi-core campaign (keep grown corpus in /dev/shm/nimcow_fuzz)
./tools/fuzz/run_fuzz.sh --seconds 300 --keep

# Single target
./tools/fuzz/run_fuzz.sh --targets fuzz_codec --seconds 120
```

Any crash, ASan/LSan error, UBSan trap, OOM, or unhandled Nim `Defect`/`CatchableError` aborts immediately and preserves the minimal reproducer in `<workdir>/crashes/`.
