# nim-cow

> **NOTE: This is EXPERIMENTAL software.**

```
       ^__^
       (oo)\_______
       (__)\       )\/\
           ||----w |
           ||     ||
```

**Embedded storage for Nim: live working state in RAM, durable writes on disk, and an append-only cold archive for history.**

`nim-cow` is a pure-Nim embedded storage library with no C library to compile, no server, no async runtime, and one small dependency (`results`). Live state stays in off-GC RAM inside a Copy-on-Write B-tree — as a binary key-value `Volume` or as typed `Collection[T]` records in RFC 8949 CBOR — with every write persisted to a write-ahead log before returning and snapshots keeping restarts fast. History that outgrows RAM lives in an append-only `SegmentStore` on disk, where per-segment zone maps (min/max ranges and Apache Parquet split-block Bloom filters) let queries skip segments that cannot match.

```
farm/                           Volume directory
├── .lock                       exclusive writer lock (records pid=<n> for operators)
├── snapshot.cow                latest compacted image of all live keys
└── wal.cow                     CRC32C-framed write-ahead log since that snapshot

archive/                        SegmentStore directory
├── .lock
├── seg_0000000000000001.dat    append-only records, each framed with CRC32C
├── seg_0000000000000001.idx    seal for a completed segment, with optional index bytes
├── seg_0000000000000002.dat    active segment
└── meta_zonemaps.meta          small atomic metadata files (here CBOR zone maps)
```

On POSIX, all files are created with mode `0o600`. [`docs/FORMAT.md`](docs/FORMAT.md) documents every byte on disk.

## Quickstart

```nim
import cow/sugar

withVolume(vol, "farm"):                        # opens ./farm, creating it if missing
  vol["eggs"] = "6"                             # durable on disk before returning
  vol.withSnapshot(snap):                       # O(1) frozen snapshot of all keys
    vol["eggs"] = "9"
    echo vol[snap, "eggs"], " -> ", vol["eggs"] # 6 -> 9
  echo "runs: ", vol.inc("runs").get()          # 1, then 2 on the next run
  discard vol.compact().get()                   # folds wal.cow into snapshot.cow
```

Save this as `hello_cow.nim` and run `nim c -r hello_cow.nim`. It prints `6 -> 9` and `runs: 1`. Run it again and `runs` becomes `2` as the counter reloads from disk. Under the default `durSync` mode, each write is appended to `wal.cow` and synced before returning, and `compact()` folds the log into `snapshot.cow`. The bundled `cowctl` tool (`nimble cowctl`) inspects and scrubs directories from the shell:

```
$ cowctl verify farm
volume            …/farm
snapshot.cow      verified
wal.cow           0 intact frames, 0 B
issues            none
```

## Typed records

```nim
import cow/sugar

type
  Species = enum cattle, hen
  Animal = object
    name, earTag: string
    case species: Species
    of cattle: litersPerDay: float64
    of hen: eggsPerWeek: int

withMemoryVolume(vol):
  let herd = openCollection[Animal](vol, "herd", indexes = [
    indexDef[Animal]("by_tag", func(a: Animal): seq[string] = @[a.earTag], unique = true)]).get()
  herd[herd.nextSequence().get()] = Animal(name: "Mimosa", earTag: "BR-01", species: cattle, litersPerDay: 21.5)
  echo herd.queryExact("by_tag", "BR-01").get()[0].val.name      # Mimosa
  echo herd.put(2'u64, Animal(name: "Copy", earTag: "BR-01")).error.kind # cowAlreadyExists
  echo cowCborToDiag(cowEncode(herd[1'u64])).get()               # the stored CBOR map
```

The last line prints `{"name": "Mimosa", "earTag": "BR-01", "species": "cattle", "litersPerDay": 21.5}`. Each `Collection[T]` record encodes as a standard RFC 8949 CBOR map readable by Python `cbor2`, Go `fxamacker/cbor`, or Rust `ciborium`, and `case` objects serialize only their active branch fields. Added fields with defaults, removed fields, and reordered fields decode without a migration. Secondary indexes update atomically with the record: `unique = true` rejects duplicates with `cowAlreadyExists`, `nextSequence()` issues durable monotonic IDs, and `intersect` merges multiple indexes via ZigZag seeks. Keys use the FoundationDB Tuple Layer encoding, so `cowctl dump` renders both keys and values without Nim type definitions.

## Where to go next

- **[The guide](https://fcecin.github.io/nim-cow/)** ([`docs/index.html`](docs/index.html)): ten illustrated chapters covering `vol["eggs"] = "6"`, durability policies, threads, typed indexes, cold archives, crash rehearsals, and replication. CI compiles and runs every embedded program and verifies its printed output.
- **[`examples/`](examples/)**: five progressive examples — [`ex01_basic_kv.nim`](examples/ex01_basic_kv.nim) (durable key-value store), [`ex02_collections_cbor.nim`](examples/ex02_collections_cbor.nim) (typed CBOR records, unique index, ZigZag intersection), [`ex03_transactions_threads.nim`](examples/ex03_transactions_threads.nim) (optimistic transactions across four threads), [`ex04_cold_archive.nim`](examples/ex04_cold_archive.nim) (segment rotation, zone maps, hot backup), and [`peer_and_archive_query.nim`](examples/peer_and_archive_query.nim) (full P2P peer directory + archive). Run all five with `nimble examples`.
- **[`docs/POLICIES.md`](docs/POLICIES.md)**: durability profiles, locking boundaries, hook patterns, failure-mode matrix, and operational runbook.
- **[`docs/FORMAT.md`](docs/FORMAT.md)**: byte-level specification for `wal.cow`, `snapshot.cow`, and segment store files, with annotated hex dumps.
- **[`ARCHITECTURE.md`](ARCHITECTURE.md)**: module DAG, internal chapter ownership, lock hierarchy, and contributor map.
- **[`tools/cowctl.nim`](tools/cowctl.nim)**: `info`, `verify`, `keys`, `dump` (JSONL, JSON, or CBOR diagnostic notation), `wal`, `backup`, `compact`, `seg-info`, and `seg-verify` for stopped directories or `backupTo` snapshot images.

## How `nim-cow` is verified

| Check | What it does | Where |
| --- | --- | --- |
| Crash-reordering model | Compile-time syscall hooks (`-d:cowFaultHooks`) trace every file and directory op, synthesize POSIX-legal crash states (dropped, torn, and reordered unsynced writes in the style of ALICE), and verify recovery on every image. | [`tests/test_cow_crash_model.nim`](tests/test_cow_crash_model.nim) |
| Power-loss oracle | A seeded state machine (VOPR-style) drives random operations through an inode-accurate virtual disk with torn writes, `fsync` eviction, and chained power cuts, comparing every recovery byte-for-byte against an oracle. | [`tests/test_cow_vopr.nim`](tests/test_cow_vopr.nim) |
| Real process kills | Terminates a live writer via `SIGKILL` (`TerminateProcess` on Windows), reopens its directory, and verifies that no acknowledged write is lost and all invariants and secondary indexes hold. | [`tests/test_cow_sigkill.nim`](tests/test_cow_sigkill.nim) |
| Concurrency chaos | Runs concurrent readers, writers, transactions, and compactions with injected disk delays under a deadlock watchdog. | [`tests/test_cow_fuzz_mt.nim`](tests/test_cow_fuzz_mt.nim) |
| Parser fuzzing | Five coverage-guided LLVM `libFuzzer` targets (WAL/snapshot/replication streams, segments, CBOR codec, zone maps, and tuple keys + B-tree) under ASan, LSan, and UBSan. | [`tools/fuzz/`](tools/fuzz/) |
| Sanitizers | ASan + LSan on every test suite and example (default allocator and `-d:useMalloc`), plus TSan on all nine multi-threaded suites. | [CI](.github/workflows/ci.yml) |
| CI matrix | 19 jobs across Linux, macOS, and Windows: Nim 2.2.0, 2.2.6, and 2.4.2; `orc`, `arc`, and `atomicArc`; debug, release, danger, and `--threads:off`. Runs all 20 test suites, all examples, README snippets, and every guide program. | [CI](.github/workflows/ci.yml) |
| Outside CI | Kernel block-layer fault injection (`dm-flakey`, CrashMonkey) and physical power-loss benches. | |

## Performance

Measured with `nimble bench` (`build/bench_cow --markdown`) on an Intel Core Ultra 7 155H (22 logical CPUs), Linux 7.0, Nim 2.2.6, `--mm:orc -d:release --threads:on`. Disk rows ran on tmpfs (`/dev/shm`), where `fsync` performs no storage I/O — so they reflect CPU overhead rather than device latency. Point `COW_BENCH_DIR` at a real filesystem to measure your storage device. Each latency sample includes one clock read (20 ns on this machine).

| Operation | ops/s | p50 | p99 | Note |
| --- | ---: | ---: | ---: | --- |
| Volume.put (64 B) | 2,818,752 | 340 ns | 664 ns | 172 MiB/s |
| Volume.put (4 KiB) | 1,345,887 | 696 ns | 1.7 µs | 5257 MiB/s |
| Volume.get (64 B, CRC32C check) | 4,994,370 | 190 ns | 364 ns | 305 MiB/s |
| Volume.readView (4 KiB, zero-copy) | 2,476,387 | 396 ns | 476 ns | 9673 MiB/s |
| Volume.patch in place (4 KiB block) | 1,041,279 | 936 ns | 1.4 µs |  |
| Volume.patch copy-on-write (4 KiB block) | 446,947 | 2.0 µs | 4.7 µs |  |
| Volume.snapshot + lookupAt + release | 4,051,370 | 238 ns | 552 ns |  |
| Volume.inc (int64 counter) | 4,498,830 | 226 ns | 428 ns |  |
| Volume.putVal + readVal (24 B POD) | 2,530,227 | 396 ns | 536 ns |  |
| cowEncode + cowDecode (4-field CBOR map) | 1,999,855 | 492 ns | 616 ns |  |
| Volume.transact (2-key transfer) | 176,417 | 5.6 µs | 8.0 µs |  |
| Volume.scanRange (1,000 keys) | 22,816 | 44.5 µs | 63.0 µs |  |
| Volume.put durSync (1 thread) | 649,361 | 1.5 µs | 2.3 µs | fsync calls: 1000 |
| Volume.put durBuffered (1 thread) | 675,565 | 1.4 µs | 2.5 µs |  |
| Volume.put durSync (8 threads, group commit) | 36,405 | 210.9 µs | 307.2 µs | fsync calls: 255 |
| Volume.compact() (10,000 x 1 KiB) | - | - | - | one call: 7.73 ms, 1263 MiB/s |
| Writer put + sync() with 4 readers | 93,650 | 9.9 µs | 23.8 µs |  |
| 4 readers get() during writer syncs | 1,466,627 | 1.9 µs | 10.6 µs |  |
| Collection.put (2 secondary indexes) | 357,670 | 2.7 µs | 3.9 µs |  |
| Collection.putBatch (100 records, 2 indexes) | 4,252 | 231.4 µs | 290.8 µs | 425,167 records/s |
| Collection.get (primary key) | 1,322,406 | 712 ns | 1.4 µs |  |
| Collection.queryExact (limit = 20) | 44,782 | 22.3 µs | 31.5 µs |  |
| Collection.intersect (2 terms, limit = 20) | 16,685 | 59.9 µs | 74.8 µs |  |
| SegmentStore.appendAuto (256 B) | 1,733,698 | 500 ns | 1.4 µs | 15 segments, 423 MiB/s |
| SegmentStore.read (256 B, 1 thread) | 1,825,776 | 500 ns | 856 ns | 446 MiB/s |
| SegmentStore.read (256 B, 4 threads) | 1,586,283 | 1.6 µs | 11.9 µs | 387 MiB/s |
| Writer appendAuto(sync = true), 4 readers | 240,976 | 3.2 µs | 14.2 µs |  |
| 4 readers read() during writer syncs | 1,211,185 | 2.4 µs | 12.4 µs |  |

- With 8 writer threads, a new group-commit leader waits `coalesceYieldUs` (150 µs by default) so woken peers can join its batch. On tmpfs, where `fsync` is near-instant, that dwell time dominates p50; on real storage, it lets 2,000 durable writes share 255 `fsync` calls.
- On tiny 256-byte cached segment reads, four threads contend briefly on the read-FD LRU pin/unpin lock, yielding slightly lower aggregate throughput than one thread (while scaling cleanly on larger or disk-bound reads).

Per-key RAM footprint from `CowStats.estimatedRamBytes` and process RSS growth (each dataset populates a fresh volume in an isolated child process):

| Data set | Keys or records | RAM / key (estimate) | Key + value bytes / key | RSS growth / key |
| --- | ---: | ---: | ---: | ---: |
| Volume: uint64 key (8 B), 32 B value | 1,000,000 | 239 B | 40 B | 239 B |
| Volume: string key (24 B), 128 B value | 1,000,000 | 351 B | 152 B | 335 B |
| Collection: 4-field record, 2 indexes | 200,000 | 798 B | 151 B | 801 B |

Beyond raw key and value bytes, each live key carries ~200 B of structural overhead (B-tree node share, value block header and allocator metadata, and arena slot). A `Collection` record with two secondary indexes stores three keys (one primary record plus two index entries).

```bash
nimble bench                                   # text tables
COW_BENCH_DIR=/path/on/your/disk nimble bench  # measure disk rows on real storage
build/bench_cow --markdown                     # Markdown tables (after nimble bench)
```

## Fit and boundaries

| Need | Fit | Notes |
| --- | --- | --- |
| Mutable working state that fits in RAM | Yes | `Volume` and `Collection[T]`. `maxBytes` and `maxKeys` enforce hard quotas. |
| History larger than RAM, written once and read later | Yes | `SegmentStore`. Old segments reclaim via O(1) `dropSegment`, with no compaction rewrite. |
| Mutable working set larger than RAM | No | Use a disk-resident B+tree or LSM engine (LMDB, RocksDB). |
| Multiple writer processes sharing one directory | No | `.lock` allows one writer process; read-only handles can share a stopped directory. |
| External processes reading a live store | Via snapshot | Call `backupTo` in the writer process and inspect the snapshot with `openVolumeReadOnly` or `cowctl`. |
| Encryption at rest | External | Use OS full-disk encryption (LUKS, FileVault, BitLocker) or encrypt payloads in `openCollection`'s `encode`/`decode` procs. |
| Change stream | Via hooks | Mount an `onFlush` hook with `exportFrames` and `decodeFrames` to stream committed operations in order. |
| Network filesystems | No | `flock` locking and ordered `fsync` barriers require a local filesystem (NFS and SMB are unsupported). |
| SQL, joins, ad-hoc queries | No | Queries run against declared indexes: exact, prefix, range, and ZigZag `intersect`. |
| Replication | Single leader | `exportFrames`/`applyFrames` and snapshot shipping to standby followers (no consensus or automatic failover). |
| Large values | Up to 4 GiB each | Blocks, WAL frames, and segment files use 32-bit lengths; `appendAuto` rotates segments automatically. |

## Installation

Requires **Nim `>= 2.2.0`** (`--mm:orc`, `--mm:arc`, or `--mm:atomicArc`, with `--threads:on` or `--threads:off`; `--mm:refc` is unsupported) and [`results >= 0.5.0 & < 0.6.0`](https://github.com/arnetheduck/nim-results):

```bash
nimble install https://github.com/fcecin/nim-cow
```

Or add to your `.nimble` file:

```nimble
requires "nim >= 2.2.0"
requires "results >= 0.5.0 & < 0.6.0"
requires "https://github.com/fcecin/nim-cow"
```

## Modules

`import cow` exports the `{.raises: [].}` `Result` core. Applications and scripts typically use a single import, `import cow/sugar`, which re-exports `cow` and adds `CowException` ergonomics. Specialized layers live in separate modules, and internals live under `cow/private/`.

| Import | Purpose | Main symbols |
| --- | --- | --- |
| `cow` | Non-raising `Result` core (`cow/types`, `cow/volume`, `cow/index`, `cow/segments`, and primary `cow/codec` entry points) | `Volume`, `VolumeConfig`, `Durability`, `openVolume`, `openMemoryVolume`, `put`, `get`, `inc`, `snapshot`, `beginTx`, `compact`, `backupTo`, `verify`, `scrubVolumeDir`, `decodeFrames`, `Collection`, `openCollection`, `indexDef`, `nextSequence`, `intersect`, `SegmentStore`, `openSegmentStore`, `appendAuto`, `cowEncode`, `cowDecode`, `cowCborToJson`, `CowError`, `CowStats` |
| `cow/sugar` | Re-exports `cow` plus scoped RAII macros, map operators, and iterators raising `CowException` | `withVolume`, `withMemoryVolume`, `withSegmentStore`, `withSnapshot`, `withCursor`, `withBatch`, `withTx`, `[]`, `[]=`, `delete`, `pairs`, `prefix`, `records`, `unwrapOrRaise` |
| `cow/hooks` | Off-GC hook multiplexers and built-in zero-thread policies | `VolumeMux`, `SegmentMux`, `manualFlush`, `coalescedFlush`, `syncOnRotate`, `retentionBudget`, `chainVolumeHooks`, `chainSegmentHooks` |
| `cow/keyenc` | FoundationDB Tuple Layer keys and schema-free key inspection | `encodeTuple`, `desc`, `tupleRange`, `formatTuple`, `inspectTuple`, `KeyEncoder`, `KeyDecoder` |
| `cow/zonemap` | Per-segment min/max zone maps and Parquet split-block Bloom filters (CBOR manifests) | `SegmentZoneMap`, `ZoneQuery`, `initZoneMap`, `observeLoc`, `saveZoneMaps`, `loadZoneMaps`, `pruneSegments`, `xxHash64` |
| `cow/codec` | Full RFC 8949 CBOR codec | `encodeInto`, `decodeFrom`, `cborTagTime`, `cborTagDuration`, `cborTagSome`, `MaxCodecDepth` |
| `cow/btree` | Standalone off-GC persistent Copy-on-Write B-tree | `BTree`, `BTreeCursor`, `initBTree`, `cloneShallow`, `scanRange` |
| `cow/crc32` | Hardware-accelerated CRC32C (Castagnoli, RFC 3720) with pure-Nim fallback | `crc32`, `crc32Update`, `crc32cHasHardware` |
| `cow/testing` | Deterministic fault injection for tests and simulations | `crash`, `injectBitRot`, `crashesSimulated` |

## Durability profiles

Configure durability and compaction once at open time; the default `durSync` requires no config.

| Profile | Config | Crash loss window | Best fit |
| --- | --- | --- | --- |
| Durable per write *(default)* | `openVolume(dir)` (`durSync`) | None for acknowledged writes; concurrent writers coalesce via group commit. | Control state, keys, accounts |
| Buffered | `VolumeConfig(durability: durBuffered)` | None on process crash; writes since last `sync()` on power loss. | Higher write rates |
| Manual batches | `VolumeConfig(durability: durManual)`, optionally with `hooks: coalescedFlush(...)` | Writes since last `flush()`, `sync()`, or `commit(flushNow = true)`; clean `close()` flushes. | Bulk loads, explicit batches |
| RAM only | `openMemoryVolume()` | All data on exit (no disk I/O). | Cross-thread off-GC shared memory, caches |

The WAL auto-compacts into `snapshot.cow` at 16 MiB (`autoCompactWalBytes`). Use `closeChecked()` to inspect flush or close errors at shutdown, and `closeDiscard()` to drop buffered writes on abort paths. See [`docs/POLICIES.md`](docs/POLICIES.md) for the full comparison, cold-archive policies (`syncOnRotate`, `retentionBudget`), and failure-mode matrix.

## Complexity and threads

| Operation | Cost | Notes |
| --- | --- | --- |
| `snapshot()`, `openCursor()`, `beginTx()`, `clone()` | O(1) | Retains the persistent B-tree root or shares a physical block. |
| `get`, `put`, `del`, `patch`, `inc` | O(log N) | Writes path-copy only the root-to-leaf B-tree spine. |
| `releaseSnapshot()`, `cursor.close()` | O(1) to O(M log N) | Reclaims nodes pinned exclusively by that snapshot (`M` = keys mutated while open). |
| Readers (`get`, `readView`, cursors, scans) | Brief lock, then unlocked | Never block on writer `fsync`, WAL appends, or compaction (except under tight `maxBytes` headroom). |
| Concurrent `durSync` writes | One `fsync` per batch | Group commit writes one combined CRC32C frame and publishes RAM only after `fsync` succeeds. |
| `compact()` | O(N), streaming | Streams through a 64 KiB buffer without blocking readers or writers. |
| `SegmentStore.read(loc)` | Brief lock, then O(len) unlocked | Concurrent `pread` over a refcounted read-FD LRU, backed by the OS page cache. |
| `Collection.intersect(terms)` | O(min · log max) | ZigZag leapfrog seeks across snapshot cursors. |

`Volume` and `SegmentStore` are atomic-refcounted handles to libc memory — pass copies directly across OS threads. `Collection[T]`, `VolumeCursor`, and `VolumeTx` are thread-local: open them on the thread that uses them.

## Errors

Every fallible core call returns `Result[T, CowError]`, and `cow/sugar` raises `CowException` wrapping the same `err: CowError`. `CowError.osCode` records the failing system call's OS error code (`errno` on POSIX, `GetLastError()` on Windows), or `0` otherwise.

| `CowErrorKind` | Meaning |
| --- | --- |
| `cowInvalidArg` | Nil handle, negative offset/limit, invalid slice, or unsafe metadata name |
| `cowClosed` | Volume, transaction, or segment store is closed |
| `cowNotFound` | Key, segment, index, metadata, or volume does not exist |
| `cowStaleHandle` | `BlockRef`, `SnapId`, or `SegmentLoc` no longer points to its original bytes |
| `cowVersionMismatch` | Optimistic CAS (`putIfVersion`, `putIfEntry`) or `VolumeTx` conflict |
| `cowAlreadyLocked` | Another handle or process holds `<dir>/.lock` |
| `cowFull` | `maxBytes`/`maxKeys` quota, full disk (`ENOSPC`), or 4 GiB size limit exceeded |
| `cowBitRot` | Block or record CRC32C mismatch |
| `cowCorrupt` | Damaged WAL, snapshot, segment, sidecar index, or zone map |
| `cowSeqGap` | Replication sequence gap or follower requiring snapshot catch-up |
| `cowCodec` | Key or CBOR payload cannot decode into the target type |
| `cowIo` | Underlying OS I/O error |
| `cowSchemaMismatch` | Declared `Collection` indexes differ from stored catalog (reopen with `autoSyncIndexes = true` to migrate) |
| `cowUnsupportedFormat` | File written by a newer format version or unknown flags (disk left untouched) |
| `cowReadOnly` | Store or filesystem is read-only |
| `cowAlreadyExists` | Unique secondary index already maps that value to another primary key |

## Tests, fuzzers, and tools

```bash
nimble test        # all 20 test suites (crash model, VOPR oracle, SIGKILL, MT fuzzer, ...) and examples
nimble examples    # run the five example programs
nimble bench       # run the benchmark suite
nimble cowctl      # build build/cowctl (e.g., ./build/cowctl verify path/to/dir)

# Coverage-guided libFuzzer + ASan + LSan + UBSan on the 5 parsers (runs in /dev/shm)
./tools/fuzz/run_fuzz.sh --seconds 30

# Long multi-core soak in RAM (VOPR seeds, MT chaos, libFuzzer)
./tools/soak.sh --vopr-seeds 200 --vopr-ops 1500 --mt-ms 3000 --fuzz-seconds 60

# AddressSanitizer + LeakSanitizer
nim c -r --mm:orc -d:useMalloc --passC:-fsanitize=address --passL:-fsanitize=address --outdir:build tests/test_cow_query.nim

# ThreadSanitizer (Linux)
nim c --threads:on --mm:orc --passC:-fsanitize=thread --passL:-fsanitize=thread --outdir:build tests/test_cow_mt.nim
setarch x86_64 -R ./build/test_cow_mt
```

## License

Released into the public domain under the [Unlicense](LICENSE).
