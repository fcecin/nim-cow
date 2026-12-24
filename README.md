# nim-cow

> **NOTE: This is EXPERIMENTAL software.**

```
       ^__^
       (oo)\_______
       (__)\       )\/\
           ||----w |
           ||     ||
```

**Durable off-GC shared memory for Nim threads — with CRC32C WAL persistence, typed CBOR collections, and an append-only cold archive for history.**

`nim-cow` is a pure-Nim embedded library with no C library to compile, no server, no async runtime, and one small dependency (`results`). Live state lives in off-GC libc memory behind a Copy-on-Write B-tree so OS threads share one live store directly with O(1) snapshots and zero GC-heap races — either as a binary key-value `Volume` or as typed `Collection[T]` records in RFC 8949 CBOR with secondary indexes and multi-collection `VolumeTx` transactions. Disk volumes persist every write to a write-ahead log before returning and stream deduplicated snapshots to keep restarts fast. When historical payloads outgrow RAM, the companion `SegmentStore` writes append-only CRC32C-framed segments on disk with per-segment zone maps (min/max ranges and Apache Parquet split-block Bloom filters) so queries skip segments that cannot match.

```
farm/                           Volume directory
├── .lock                       exclusive writer lock (pid=<n>; clean-close WAL marker on line 2)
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

Save this as `hello_cow.nim` and run `nim c -r hello_cow.nim`. It prints `6 -> 9` and `runs: 1`. Run it again and `runs` becomes `2` as the counter reloads from disk. Under the default `durSync` mode, each write is appended to `wal.cow` and synced before returning, and `compact()` folds the log into `snapshot.cow`. The bundled `cowctl` tool (`nimble cowctl`) inspects, scrubs, and recovers directories from the shell:

```
$ cowctl verify farm
volume            …/farm
snapshot.cow      verified
wal.cow           0 intact frames, 0 B
issues            none
```

## Typed records & multi-collection transactions

```nim
import cow/sugar

type
  Species = enum cattle, hen
  Animal = object
    name, earTag: string
    case species: Species
    of cattle: litersPerDay: float64
    of hen: eggsPerWeek: int
  Event = object
    kind, earTag: string

withMemoryVolume(vol):
  let herd = openCollection[Animal](vol, "herd", indexes = [
    indexDef[Animal]("by_tag", func(a: Animal): seq[string] = @[a.earTag], unique = true)]).get()
  let outbox = openCollection[Event](vol, "outbox").get()
  vol.withTx(tx):                                               # atomic across both collections
    discard herd.insert(tx, Animal(name: "Mimosa", earTag: "BR-01", species: cattle, litersPerDay: 21.5)).get()
    discard outbox.insert(tx, Event(kind: "registered", earTag: "BR-01")).get()
  echo herd.queryExact("by_tag", "BR-01").get()[0].val.name      # Mimosa
  echo outbox[1'u64].kind                                        # registered
  echo herd.put(2'u64, Animal(name: "Copy", earTag: "BR-01")).error.kind # cowAlreadyExists
  echo cowCborToDiag(cowEncode(herd[1'u64])).get()               # the stored CBOR map
```

The lines above print `Mimosa`, `registered`, `cowAlreadyExists`, and `{"name": "Mimosa", "earTag": "BR-01", "species": "cattle", "litersPerDay": 21.5}`. Each `Collection[T]` record encodes as a standard RFC 8949 CBOR map readable by Python `cbor2`, Go `fxamacker/cbor`, or Rust `ciborium`, and `case` objects serialize only their active branch fields. Added fields with defaults, removed fields, and reordered fields decode without a migration. Secondary indexes update atomically with the record: `unique = true` rejects duplicates with `cowAlreadyExists`, `insert()` assigns a durable monotonic `uint64` ID and writes the record and indexes in one commit (use `nextSequence()` to reserve an ID separately), `withTx` composes across multiple collections and raw `Volume` keys in one WAL frame and `fsync`, and `intersect` merges multiple indexes via ZigZag seeks. Keys use the FoundationDB Tuple Layer encoding, so `cowctl dump` renders both keys and values without Nim type definitions.

## Where to go next

- **[The guide](https://fcecin.github.io/nim-cow/)** ([`docs/index.html`](docs/index.html)): ten illustrated chapters covering `vol["eggs"] = "6"`, durability policies, threads, typed indexes, cold archives, crash rehearsals, and replication. CI compiles and runs every embedded program and verifies its printed output.
- **[`examples/`](examples/)**: five progressive examples — [`ex01_basic_kv.nim`](examples/ex01_basic_kv.nim) (durable key-value store), [`ex02_collections_cbor.nim`](examples/ex02_collections_cbor.nim) (typed CBOR records, unique index, ZigZag intersection), [`ex03_transactions_threads.nim`](examples/ex03_transactions_threads.nim) (optimistic transactions across four threads), [`ex04_cold_archive.nim`](examples/ex04_cold_archive.nim) (segment rotation, zone maps, hot backup), and [`peer_and_archive_query.nim`](examples/peer_and_archive_query.nim) (full P2P peer directory + archive). Run all five with `nimble examples`.
- **[`docs/POLICIES.md`](docs/POLICIES.md)**: durability profiles, locking boundaries, hook patterns, failure-mode matrix, and operational runbook.
- **[`docs/FORMAT.md`](docs/FORMAT.md)**: byte-level specification for `wal.cow`, `snapshot.cow`, and segment store files, with annotated hex dumps.
- **[`ARCHITECTURE.md`](ARCHITECTURE.md)**: module DAG, internal chapter ownership, lock hierarchy, and contributor map.
- **[`tools/cowctl.nim`](tools/cowctl.nim)**: `info`, `verify`, `keys`, `dump` (JSONL, JSON, or CBOR diagnostic notation), `wal`, `backup`, `compact`, `recover-wal`, `restore`, `seg-info`, `seg-verify`, and `seg-drop` for stopped directories or `backupTo` snapshot images.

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

Measured with `nimble bench` (`build/bench_cow --markdown`) on an Intel Core Ultra 7 155H (22 logical CPUs), Linux 7.0, Nim 2.2.6, `--mm:orc -d:release --threads:on`. All 64 rows of `bench_cow` are reported below (verified in CI against `bench_cow --list`), including cold >L3 working sets, multi-thread contention, cold `POSIX_FADV_DONTNEED` reads, 1M-frame clean-close vs. post-crash WAL replay, and worst-case adversarial shapes. Each latency sample includes one clock read (~28 ns on this machine). Rows with fewer than 100 samples report `max (N=...)` instead of `p99`.

### RAM (`Volume` & `Collection[T]`)

| Operation | Working set | ops/s | p50 | p99 / max | Note |
| --- | --- | ---: | ---: | ---: | --- |
| Volume.put (64 B) | 4k keys (~1 MiB, L2) | 2,124,059 | 468 ns | 664 ns | 130 MiB/s |
| Volume.put (4 KiB) | 1k keys (4 MiB, L3) | 1,134,475 | 856 ns | 1.8 µs | 4432 MiB/s |
| Volume.get (64 B, CRC32C check) | 4k keys (~1 MiB, L2) | 4,339,583 | 226 ns | 364 ns | 265 MiB/s |
| Volume.readView (4 KiB, zero-copy) | 1 block (4 KiB, L1) | 2,430,624 | 404 ns | 476 ns | 9495 MiB/s |
| Volume.patch in place (4 KiB block) | 1 block (4 KiB, L1) | 686,359 | 1.5 µs | 1.9 µs |  |
| Volume.patch copy-on-write (4 KiB block) | 5k blocks (20 MiB) | 348,852 | 2.7 µs | 5.1 µs |  |
| Volume.snapshot + lookupAt + release | 1 key, M=0 (L1) | 2,844,273 | 348 ns | 552 ns |  |
| Volume.inc (int64 counter) | 1 key (L1) | 2,193,586 | 444 ns | 632 ns |  |
| Volume.putVal + readVal (24 B POD) | 1 key (L1) | 1,370,003 | 728 ns | 952 ns |  |
| cowEncode + cowDecode (4-field CBOR map) | 1 record (L1) | 1,753,860 | 568 ns | 936 ns |  |
| Volume.transact (2-key transfer) | 2 keys, 1T (L1) | 310,920 | 3.2 µs | 4.4 µs |  |
| Volume.scanRange (1,000 keys) | 1k keys (L2) | 15,803 | 65.0 µs | 74.8 µs |  |
| Volume.readView (4 KiB, 50k random blocks) | 50k blocks (200 MiB, >L3) | 1,043,826 | 936 ns | 1.5 µs | 4077 MiB/s |
| Volume.patch in place (4 KiB, 50k random) | 50k blocks (200 MiB, >L3) | 408,726 | 2.4 µs | 3.4 µs |  |
| Volume.put (64 B, 500k random keys) | 500k keys (~140 MiB, >L3) | 732,042 | 1.3 µs | 2.0 µs | 45 MiB/s |
| Volume.put (64 B, 500k random, snap open) | 500k keys, CoW path copies | 516,277 | 1.6 µs | 4.8 µs | 32 MiB/s |
| Volume.commit (255 random puts, 500k keys) | 500k keys (~140 MiB, >L3) | 2,851 | 348.2 µs | max 464.3 µs (N=40) | 727,096 puts/s, in-place under st.lock (<256 ops), 44 MiB/s |
| Volume.commit (1,000 random puts, 500k keys) | 500k keys (~140 MiB, >L3) | 261 | 3.38 ms | max 15.56 ms (N=40) | 261,107 puts/s, unlocked CoW tree (>=256 ops), 16 MiB/s |
| Volume.get (64 B, 500k random, 1 thread) | 500k keys (~140 MiB, >L3) | 886,138 | 1.1 µs | 1.6 µs | baseline (1.00x), 54 MiB/s |
| Volume.get (64 B, 500k random, 2 threads) | 500k keys (~140 MiB, >L3) | 500,232 | 2.0 µs | 34.3 µs | 0.56x vs 1T, 31 MiB/s |
| Volume.get (64 B, 500k random, 4 threads) | 500k keys (~140 MiB, >L3) | 604,705 | 2.6 µs | 44.5 µs | 0.68x vs 1T, 37 MiB/s |
| Volume.get (64 B, 500k random, 8 threads) | 500k keys (~140 MiB, >L3) | 538,176 | 2.5 µs | 121.9 µs | 0.61x vs 1T, 33 MiB/s |
| Volume.releaseSnapshot (M = 10k, +1 reader) | 500k keys, M=10k | 47 | 21.76 ms | max 21.83 ms (N=5) | reader p99.9 161.8 µs, max 1.46 ms |
| Volume.delRange (50k of 500k keys) | 500k keys (~140 MiB) | - | - | - | one call: 48.67 ms, 50,000 keys removed |
| Collection.put (2 secondary indexes) | 20k recs (~16 MiB) | 199,397 | 4.9 µs | 7.5 µs | unified `VolumeTx` path |
| Collection.putBatch (100 ascending records, 2 indexes) | 20k recs (~16 MiB) | 2,625 | 380.9 µs | 438.3 µs | 262,500 records/s |
| Collection.get (primary key) | 20k recs (~16 MiB) | 1,144,801 | 824 ns | 1.6 µs |  |
| Collection.count() (20k records) | 20k recs (~16 MiB) | 2,167,657 | 452 ns | 508 ns | O(log N) subtree count, zero decodes |
| Collection.queryExact (limit = 20) | 20k recs (~16 MiB) | 41,197 | 23.8 µs | 30.0 µs |  |
| Collection.intersect (2 terms, limit = 20) | 20k recs (~16 MiB) | 15,485 | 64.0 µs | 76.8 µs |  |
| Collection.put overwrite (2 indexes) | 20k recs (~16 MiB) | 120,150 | 8.3 µs | 11.6 µs |  |
| Collection.intersect (1-entry term, 0 matches) | 20k recs (~16 MiB) | 456,572 | 2.1 µs | 2.5 µs | 1 seek (min term = 1) |
| Collection.intersect (interleaved 0-match, 20k) | 20k recs (10k vs 10k) | 148 | 6.75 ms | 7.14 ms | 19,999 ZigZag seeks/query |
| Collection.verifyCollection (20k, O(1) RAM) | 20k recs (~16 MiB) | - | - | - | one call: 50.37 ms |

### Disk (`Volume` & `SegmentStore`): NVMe ext4 vs. tmpfs

Rows that call `fsync` or drop cache (`POSIX_FADV_DONTNEED`, marked `cold`) measure the NVMe `ext4` device (`~5.18 ms` per `fsync`); warm read rows are served from the Linux page cache; `tmpfs` (`/dev/shm`) performs no storage I/O and reflects CPU/syscall overhead only.

| Operation | Working set | NVMe ext4 (ops/s · p50 · p99/max) | tmpfs, no storage I/O (ops/s · p50 · p99/max) | Note |
| --- | --- | --- | --- | --- |
| Volume.put durSync (1 thread) | 256 keys (64 B) | 191 · 5.18 ms · 7.54 ms | 544,716 · 1.7 µs · 2.8 µs | fsync calls: 1,000 |
| Volume.put durBuffered (1 thread) | 256 keys (64 B) | 704,864 · 1.3 µs · 2.9 µs | 547,884 · 1.7 µs · 3.0 µs | page-cache WAL append |
| Volume.put durSync (8 threads, group commit) | 2k keys, 8T | 1,482 · 5.31 ms · 6.09 ms | 35,863 · 219.1 µs · 290.8 µs | fsync calls: 253 (max 15.46 ms) / 251 (max 407.5 µs) |
| Volume.commit durSync (255 puts, 8 threads) | 160 x 255 adjacent puts, 8T, empty vol | 1,061 · 6.23 ms · 16.38 ms | 6,732 · 1.10 ms · 1.75 ms | 270,508 puts/s, 24 fsyncs (max 16.39 ms) / 1,716,731 puts/s, 23 fsyncs |
| Volume.commit durSync (256 puts, 8 threads) | 160 x 256 adjacent puts, 8T, empty vol | 1,187 · 6.23 ms · 16.38 ms | 7,056 · 1.06 ms · 1.46 ms | 303,784 puts/s, 21 fsyncs (max 16.36 ms) / 1,806,283 puts/s, 21 fsyncs |
| Volume.commit durSync (255 random puts, 8T, 500k keys) | 160 x 255 random puts, 8T, 500k keys | 628 · 11.93 ms · 18.61 ms | 1,057 · 6.75 ms · 14.29 ms | 160,104 puts/s, 21 fsyncs (max 18.49 ms) / 269,515 puts/s, 23 fsyncs |
| Volume.commit durSync (256 random puts, 8T, 500k keys) | 160 x 256 random puts, 8T, 500k keys | 473 · 14.29 ms · 24.90 ms | 1,086 · 7.14 ms · 11.93 ms | 121,045 puts/s, 21 fsyncs (max 24.83 ms) / 277,959 puts/s, 21 fsyncs |
| Collection.put durSync (unique idx, 8T) | 800 recs, 8T | 1,398 · 5.44 ms · 10.62 ms | 29,249 · 239.6 µs · 745.5 µs | fsync calls: 106 (max 10.89 ms) / 104 (max 2.95 ms), shared-nsLock group commit |
| Volume.compact() (10k x 1 KiB, +rw threads) | 10k x 1 KiB (10 MiB) | 16 · 57.15 ms · max 86.60 ms (N=5) | 61 · 17.04 ms · max 22.64 ms (N=5) | reader p99.9 14.7 µs, max 260.0 µs (ext4) |
| openVolume (100k keys, snapshot, warm) | 100k keys (~9 MiB, page cache) | one call: 47.23 ms (186 MiB/s) | one call: 38.49 ms (228 MiB/s) | streaming single-descent load |
| openVolume (100k keys, snapshot, cold) | 100k keys (~9 MiB, cold) | one call: 48.49 ms (181 MiB/s) | one call: 40.72 ms (215 MiB/s) | `POSIX_FADV_DONTNEED` before open |
| openVolume (WAL replay, 1M frames) | 1M frames (~127 MiB, page cache) | one call: 741.42 ms (171 MiB/s) | one call: 745.46 ms (170 MiB/s) | clean-close `.lock` marker (`osSync` only, zero WAL rewrite) |
| openVolume (WAL replay, 1M frames, post-crash) | 1M frames (~127 MiB, page cache) | one call: 719.54 ms (176 MiB/s) | one call: 748.67 ms (169 MiB/s) | no clean-close marker (full WAL rewrite + `fsync` for `fsyncgate` defense) |
| Writer put + sync() with 4 readers | 1k keys (L2) | 194 · 5.05 ms · 5.96 ms | 54,774 · 17.2 µs · 43.5 µs |  |
| 4 readers get() during writer syncs | 1k keys (L2) | 1,417,283 · 1.3 µs · 18.7 µs | 1,654,965 · 1.5 µs · 11.6 µs | readers never block on `fsync` |
| 4 readers get() during 4 MiB durBuffered commits | 1k keys + 4 MiB vals | 1,158,293 · 1.3 µs · 28.4 µs | 1,583,694 · 1.3 µs · 13.7 µs | 20 x 4 MiB commits, max 474.7 µs (ext4) / 195.6 µs (tmpfs) |
| SegmentStore.appendAuto (256 B) | 20k x 256 B (5 MiB) | 58,307 · 1.2 µs · 5.3 µs | 1,559,646 · 552 ns · 1.5 µs | 15 segments, auto-sealed on rotation |
| SegmentStore.read (256 B, 1 thread) | 15 segs (5 MiB, page cache) | 962,660 · 920 ns · 2.1 µs | 1,647,466 · 600 ns · 952 ns | 235 MiB/s (ext4, page cache) |
| SegmentStore.read (256 B, 4 threads) | 15 segs (5 MiB, page cache) | 1,080,692 · 2.4 µs · 15.2 µs | 1,422,925 · 1.9 µs · 11.1 µs | 264 MiB/s (FD LRU pin contention) |
| SegmentStore.read (64 KiB, 1 thread) | 512 x 64 KiB (32 MiB, page cache) | 80,438 · 12.4 µs · 16.0 µs | 68,989 · 14.5 µs · 17.7 µs | baseline (1.00x), 5,027 MiB/s (page cache) |
| SegmentStore.read (64 KiB, 4 threads) | 512 x 64 KiB (32 MiB, page cache) | 240,806 · 14.2 µs · 23.8 µs | 218,505 · 17.7 µs · 24.3 µs | 2.99x vs 1T, 15,050 MiB/s (page cache) |
| SegmentStore.read (64 KiB, cold disk) | 512 x 64 KiB (128 MiB file, cold) | 8,204 · 119.8 µs · 149.5 µs | 64,179 · 15.5 µs · 20.2 µs | `POSIX_FADV_DONTNEED`, 192 KiB stride (9.6x warm p50), 513 MiB/s (NVMe) |
| Writer appendAuto (durSync), 4 readers | 15 segs (5 MiB) | 191 · 5.05 ms · 9.83 ms | 221,623 · 3.5 µs · 15.5 µs |  |
| 4 readers read() during writer syncs | 15 segs (5 MiB, page cache) | 1,341,040 · 2.1 µs · 11.4 µs | 1,185,690 · 2.5 µs · 12.7 µs |  |
| SegmentCursor full scan (64 KiB read-ahead) | 20k+ x 256 B (page cache) | 6,815,961 · - · - | 10,242,247 · - · - | 1,664 MiB/s (ext4, page cache) |
| SegmentStore.read (hot seg, 64-slot cache) | 1 hot seg / 64 cached (page cache) | 2,276,110 · 428 ns · 468 ns | 2,366,297 · 420 ns · 492 ns | newest-first LRU O(1) hit |
| SegmentStore.read (64 segs, 100% FD hit) | 64 segs (64 KiB, page cache) | 1,916,435 · 520 ns · 664 ns | 1,912,238 · 520 ns · 712 ns | random across 64-slot LRU |
| SegmentStore.read (128 segs, 100% FD miss) | 128 segs (128 KiB, page cache) | 517,752 · 1.8 µs · 4.5 µs | 568,411 · 1.7 µs · 2.9 µs | cyclic >64 LRU, unlocked evict |
| SegmentStore.preadIndexBody (128 segs) | 128 .idx files (page cache) | 532,724 · 1.8 µs · 3.0 µs | 552,426 · 1.8 µs · 2.7 µs | open+pread+close per call |
| SegmentStore.dropSegments (16 segs, batch) | 16 segs | one call: 16.14 ms | one call: 296.9 µs | batched `.drop` barriers |

- **Group commit across raw keys & unique-indexed collections:** With 8 writer threads on NVMe `ext4`, `Volume.put` coalesces 2,000 durable writes into 253 `fsync` calls (`1,482 ops/s`, `7.8x` faster than 1 thread, `max 15.46 ms`; on `tmpfs`, 251 `fsync` calls where the `150 µs` `coalesceYieldUs` dwell dominates p50). Concurrent 8-thread `durSync` batches share one `fsync` and build one unlocked CoW work tree (after brief O(B) limit validation under `st.lock`) whenever combined compatible ops reach `>= 256`: adjacent keys into an empty volume run at `271k` (`255`) / `304k` (`256`) puts/s (`24` / `21` `fsync`s), while random keys on a 500k-key volume pay for per-leaf CoW copies and run at `160k` (`255`) / `121k` (`256`) puts/s (`21` `fsync`s). Because `Collection[T]` stores unique index entries as point keys and runs standalone mutations through optimistic `VolumeTx` attempts under a shared namespace lock (falling back to exclusive only after 4 conflicts), 8 concurrent `durSync` writers with a `unique` index coalesce 800 writes into `106` `fsync` calls (`1,398 ops/s`, `p50 5.44 ms`, `max 10.89 ms` on NVMe). B-tree nodes maintain subtree counts, keeping `Collection.count()` on 20k records at `2.17M ops/s` (`452 ns` p50, O(log N)) at ~0–2 B/key overhead.
- **Reader concurrency, clean-close WAL reopen & cold disk:** Point `Volume.get` calls serialize on `st.lock` during the B-tree lookup, so adding reader threads does not multiply small-value RAM throughput (`0.56x`–`0.68x` across 2–8 threads on 500k random keys); readers remain unblocked across writer `fsync` (`1.42M` reads/s), 4 MiB `durBuffered` commits (`1.16M` reads/s, `p50 1.3 µs`, `p99 28.4 µs`, `max 474.7 µs` on ext4), and `compact()` (`p99.9 14.7 µs`, `max 260.0 µs`). Clean `Volume` closes stamp `clean=<walSize>,<lastFrameSeq>` on line 2 of `.lock` so the next reopen replays `wal.cow` and calls `osSync` without rewriting the log on disk (`741.42 ms` vs. `719.54 ms` post-crash rewrite on NVMe page cache, avoiding gigabyte-scale rewrite amplification on real cold-flash restarts). Without `maxBytes`, `{Put, Del, DelRange}` batches of `>= 256` ops build their CoW tree outside `st.lock` after brief O(B) limit validation (batches with `patch` or `clone` apply under `st.lock`), trading single-thread random RAM write rate (`261k puts/s` at 1,000 random puts vs. `727k puts/s` in-place at 255 random puts; ascending `Collection.putBatch` holds `263k records/s`). `SegmentStore.read` scales `2.99x` (`15,050 MiB/s` = `14.7 GiB/s` from page cache) at 64 KiB across 4 threads via single-syscall `preadv(2)`, and runs at `513 MiB/s` (`p50 119.8 µs`, `p99 149.5 µs`, `9.6x` warm p50) on true cold NVMe reads spaced by a 192 KiB stride (> Linux's 128 KiB `read_ahead_kb`) after `POSIX_FADV_DONTNEED`.

Per-key RAM footprint from `CowStats.estimatedRamBytes` and process RSS growth (each dataset populates a fresh volume in an isolated child process):

| Data set | Keys or records | RAM / key (estimate) | Key + value bytes / key | RSS growth / key |
| --- | ---: | ---: | ---: | ---: |
| Volume: uint64 (8 B), 32 B val (ascending) | 1,000,000 | 141 B | 40 B | 133 B |
| Volume: uint64 (8 B), 32 B val (random) | 1,000,000 | 156 B | 40 B | 147 B |
| Volume: uint64 (8 B), 32 B val (descending) | 1,000,000 | 183 B | 40 B | 174 B |
| Volume: string key (24 B), 128 B value | 1,000,000 | 277 B | 152 B | 261 B |
| Collection: 4-field record, 2 indexes | 200,000 | 476 B | 151 B | 495 B |
| Volume: 1M -> 90% random del + compact | 100,012 | 451 B | 40 B | 1,411 B |

Beyond raw key and value bytes, each live key carries ~101–143 B of structural overhead depending on insert order (~101 B ascending with right-biased 97%-full leaves, ~116 B random, ~143 B descending with half-full leaves, plus value block header, allocator metadata, and arena slot). After 90% scattered random deletes (measured on a `durBuffered` disk volume with `compact()`), `arena.slots` only shrinks trailing free runs (and libc malloc retains fragmented freed pages), so per-surviving-key estimate (`451 B`) and RSS (`1,411 B`) stay elevated until reopen. A `Collection` record with two secondary indexes stores three keys (one primary record plus two zero-byte index entries that share one deduplicated empty block).

```bash
nimble bench                                   # text tables
COW_BENCH_DIR=/path/on/your/disk nimble bench  # measure disk rows on real storage
build/bench_cow --markdown                     # Markdown tables (after nimble bench)
```

## Fit and boundaries

| Need | Fit | Notes |
| --- | --- | --- |
| Durable off-GC shared working state across Nim threads | Yes | `Volume` and `Collection[T]` share libc memory across OS threads with O(1) snapshots and multi-collection `VolumeTx`. `maxBytes` (full `estimatedRamBytes`) and `maxKeys` enforce hard quotas. |
| History larger than RAM, written once and read later | Yes | Companion `SegmentStore` + `cow/zonemap`. Old segments reclaim via O(1) `dropSegment`, with no compaction rewrite. |
| Mutable working set larger than RAM | No | Use a disk-resident B+tree or LSM engine (LMDB, RocksDB). |
| Multiple writer processes sharing one directory | No | `.lock` allows one writer process; read-only handles can share a stopped directory. |
| External processes reading a live store | Via snapshot | Call `backupTo` in the writer process and inspect the snapshot with `openVolumeReadOnly` or `cowctl`. |
| Encryption at rest | External | Use OS full-disk encryption (LUKS, FileVault, BitLocker) or encrypt payloads in `openCollection`'s `encode`/`decode` procs. |
| Change stream | Via hooks | Attach an `onFlush` hook with `exportFrames` and `decodeFrames` to stream committed operations in order. |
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

`import cow` exports the `{.raises: [].}` `Result` core. Applications and scripts typically use a single import, `import cow/sugar`, which re-exports `cow` and adds `CowException` ergonomics. Specialized layers live in separate modules, and internals (including the persistent B-tree) live under `cow/private/`.

| Import | Purpose | Main symbols |
| --- | --- | --- |
| `cow` | Non-raising `Result` core (`cow/types`, `cow/volume`, `cow/index`, `cow/segments`, and primary `cow/codec` entry points) | `Volume`, `VolumeConfig`, `Durability`, `openVolume`, `openMemoryVolume`, `put`, `get`, `inc`, `snapshot`, `openSnapshots`, `beginTx`, `compact`, `backupTo`, `verify`, `scrubVolumeDir`, `decodeFrames`, `Collection`, `openCollection`, `indexDef`, `insert`, `nextSequence`, `intersect`, `SegmentStore`, `openSegmentStore`, `recoverSegment`, `recoverSegmentStore`, `appendAuto`, `dropSegments`, `cowEncode`, `cowDecode`, `cowCborToJson`, `CowError`, `CowStats` |
| `cow/sugar` | Re-exports `cow` plus scoped RAII macros, map operators, and iterators raising `CowException` | `withVolume`, `withMemoryVolume`, `withSegmentStore`, `withSnapshot`, `withCursor`, `withBatch`, `withTx`, `[]`, `[]=`, `delete`, `pairs`, `prefix`, `records`, `unwrapOrRaise` |
| `cow/hooks` | Static off-GC hook chains (FIFO dispatch, LIFO teardown) and built-in zero-thread policies | `chainVolumeHooks`, `chainSegmentHooks`, `manualFlush`, `coalescedFlush`, `retentionBudget` |
| `cow/keyenc` | FoundationDB Tuple Layer keys and schema-free key inspection | `encodeTuple`, `desc`, `tupleRange`, `formatTuple`, `inspectTuple`, `KeyEncoder`, `KeyDecoder` |
| `cow/zonemap` | Per-segment min/max zone maps and Parquet split-block Bloom filters (per-segment `.idx` or CBOR manifests) | `SegmentZoneMap`, `ZoneQuery`, `initZoneMap`, `observeLoc`, `sealZoneMapIndex`, `loadZoneMapIndexes`, `rebuildZoneMap`, `saveZoneMaps`, `loadZoneMaps`, `pruneSegments`, `xxHash64` |
| `cow/codec` | Full RFC 8949 CBOR codec | `encodeInto`, `decodeFrom`, `cborTagTime`, `cborTagDuration`, `cborTagSome`, `MaxCodecDepth` |
| `cow/crc32` | Hardware-accelerated CRC32C (Castagnoli, RFC 3720) with pure-Nim fallback | `crc32c`, `crc32cUpdate`, `crc32cHasHardware` |
| `cow/testing` | Deterministic fault injection for tests and simulations | `crash`, `injectBitRot`, `crashesSimulated` |

## Durability profiles

Configure durability and compaction once at open time; the default `durSync` requires no config (passing `sync = false` on a `durSync` volume returns `cowInvalidArg`).

| Profile | Config | Crash loss window | Best fit |
| --- | --- | --- | --- |
| Durable per write *(default)* | `openVolume(dir)` (`durSync`) | None for acknowledged writes; concurrent writers coalesce via group commit. | Control state, keys, accounts |
| Buffered | `VolumeConfig(durability: durBuffered)` | None on process crash; writes since last `sync()` on power loss. | Higher write rates |
| Manual batches | `VolumeConfig(durability: durManual)`, optionally with `hooks: coalescedFlush(...)` | Writes since last `flush()`, `sync()`, or `commit(flushNow = true)`; clean `close()` flushes. | Bulk loads, explicit batches |
| RAM only | `openMemoryVolume()` | All data on exit (no disk I/O). | Cross-thread off-GC shared memory, caches |

`SegmentStore` shares the same durability enum (`durBuffered` by default with auto-sealing `appendAuto` and auto-syncing clean `close()`/`closeChecked()`, or `durSync` for per-append `fsync`). For `Volume`, the WAL auto-compacts into `snapshot.cow` at `max(16 MiB, 2 × estimated snapshot size)` (`autoCompactWalBytes` / `autoCompactRatio`; set `autoCompactRatio = 0` for a strict limit). Compaction runs on the thread whose write crossed the limit (other threads continue unblocked); on a single-threaded event loop, set `autoCompactWalBytes = 0`, poll `needsCompact()`, and run `compact()` on a worker thread. Use `closeChecked()` to inspect flush or close errors at shutdown, and `closeDiscard()` to drop buffered writes on abort paths. See [`docs/POLICIES.md`](docs/POLICIES.md) for the full comparison, `retentionBudget`, and failure-mode matrix.

## Complexity and threads

| Operation | Cost | Notes |
| --- | --- | --- |
| `snapshot()`, `openCursor()`, `beginTx()`, `clone()` | O(1) | Retains the persistent B-tree root or shares a physical block. |
| `get`, `put`, `putIf*`, `del`, `patch`, `inc` | Amortized O(log N + V) | `V` = value bytes (`del`/`inc` are O(log N)); `put` and `putIf*` pre-copy and CRC-hash values + WAL frames outside `st.lock` when quota allows; `patch` copies/hashes `V` bytes under `st.lock`. |
| `commit(batch)` | O(B log N + V) | Pre-copies and hashes values + WAL frames outside `st.lock` when quota allows; without `maxBytes`, `{Put, Del, DelRange}` batches of `>= 256` ops (or with `DelRange`) also build their CoW tree unlocked after brief O(B) limit validation under `st.lock`, copying each touched leaf (a batch with `patch` or `clone` is validated and applied under `st.lock`). |
| `VolumeTx.commit()` | O((R + W) log N + V) | Works across raw keys and multiple `Collection[T]` handles; acquires touched collection namespace locks shared in canonical pointer order (deadlock-free), validates all `R` read-set entries unlocked (via O(1) pinned root if read-only, or under `writeLock` if writing), and pre-copies/hashes `W` writes outside `st.lock`. |
| `openVolume(dir)` | O(snapshot + WAL) | Streams `snapshot.cow` and `wal.cow` through a 64 KiB buffer; clean-close `.lock` marker skips WAL rewrite (`osSync` only), while post-crash open rewrites valid WAL prefix for `fsyncgate` defense. |
| `count`, `countExact`, `countRange`, `countPrefix` | O(log N) | Uses B-tree subtree counts (`rank(stop) - rank(start)`) with zero record reads or decodes (`Volume.countRange` unbounded is O(1)). |
| `releaseSnapshot()`, `cursor.close()` | O(1) to O(M log N) | Reclaims nodes and dead blocks outside `st.lock` in 64-slot batches (`M` = keys mutated while open). |
| Readers (`get`, `readView`, cursors, scans) | Brief lock, then unlocked | Point `get` serializes on `st.lock` for lookup (does not multiply small-value RAM throughput across threads), while never blocking on writer `fsync`, WAL appends, large-value pre-copies, `>= 64 KiB` block frees, or compaction. |
| Concurrent `durSync` writes | One `fsync` per batch | Group commit writes one combined CRC32C frame and publishes RAM only after `fsync` succeeds; concurrent `put`, `{Put, Del}` batches, and non-conflicting `Collection` mutations (including `unique = true` indexes via shared-`nsLock` optimistic `VolumeTx`) coalesce into one `fsync` (building one unlocked CoW tree whenever combined ops reach `>= 256`). |
| `compact()` | O(N), streaming | Streams through a 64 KiB buffer and pre-copies large WAL tails unlocked without blocking readers (p99.9 14.7 µs, max 260.0 µs during concurrent NVMe compaction). |
| `SegmentStore.read(loc)` | Brief lock, then O(len) unlocked | Concurrent single-syscall `pread` / vectored `preadv` over a refcounted read-FD LRU, backed by the OS page cache. |
| `Collection.intersect(terms)` | O(min · log max) | ZigZag leapfrog seeks across snapshot cursors. |

`Volume` and `SegmentStore` are atomic-refcounted handles to libc memory — pass copies directly across OS threads. `Collection[T]`, `VolumeCursor`, and `VolumeTx` are thread-local: open them on the thread that uses them.

## Errors

Every fallible core call returns `Result[T, CowError]`, and `cow/sugar` raises `CowException` wrapping the same `err: CowError`. `CowError.osCode` records the failing system call's OS error code (`errno` on POSIX, `GetLastError()` on Windows), or `0` otherwise.

| `CowErrorKind` | Meaning |
| --- | --- |
| `cowInvalidArg` | Nil handle, negative offset/limit, invalid slice, `sync = false` on `durSync`, or unsafe metadata name |
| `cowClosed` | Volume, transaction, or segment store is closed |
| `cowNotFound` | Key, segment, index, metadata, or volume does not exist |
| `cowStaleHandle` | `BlockRef`, `SnapId`, or `SegmentLoc` no longer points to its original bytes |
| `cowVersionMismatch` | Optimistic CAS (`putIfVersion`, persisted monotonic revision) or `VolumeTx` conflict |
| `cowAlreadyLocked` | Another handle or process holds `<dir>/.lock` |
| `cowFull` | `maxBytes` (`estimatedRamBytes`)/`maxKeys` quota, full disk (`ENOSPC`), or 4 GiB size limit exceeded |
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
