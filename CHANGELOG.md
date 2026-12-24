# Changelog

All notable changes to `nim-cow` are documented in this file.

## 0.2.0 — 2026-12-24

Architectural hardening, multi-collection transactions, O(log N) range/collection counts, unified durability/key/quota contracts, and explicit v2 format bumps for snapshots and collection catalogs.

### Breaking API changes from `0.1.0`

- **Removed staged block primitives:** dropped `alloc`, `link`, and `release` from `Volume` (use `put`, `putRef`, `WriteBatch`, `VolumeTx`, or `clone`).
- **Removed `putIfEntry` and `EntryMeta.bindSeq`:** `putIfVersion` now uses persisted volume-wide monotonic revisions (`modRev`) that are ABA-free across delete-and-recreate, compaction, and reopen without a separate `bindSeq`.
- **Replaced dynamic hook multiplexers with static chains:** replaced `VolumeMux`, `SegmentMux`, and `syncOnRotate` in `cow/hooks` with `chainVolumeHooks` and `chainSegmentHooks` (FIFO events, LIFO teardown).
- **Unified `SegmentStore` durability:** `SegmentStoreConfig.durability` (`durBuffered` / `durSync`) replaces `syncOnRotate`; clean `close()` flushes and syncs dirty segments.
- **Made `iterRecords` strictly read-only:** `SegmentStore.iterRecords` no longer mutates or truncates torn tails on disk; explicit `recoverSegment` and `recoverSegmentStore` perform tail repair.
- **Unified `CowKey` (`string | uint64`):** replaced separate `int`/`int64` key overloads across `Volume`, `WriteBatch`, `VolumeTx`, `Collection[T]`, and `cow/sugar` with `CowKey = string | uint64` (signed `int64` keys use explicit `cowKey(i)`).
- **Moved `cow/btree` private:** relocated internal B-tree implementation to `cow/private/btree` (public ordered operations go through `Volume` and `Collection[T]`).
- **Removed `Volume.len` and changed `exists` return type:** use `v.stats().liveKeys` for live key count; `exists`/`existsAt` now return `Result[bool, CowError]` so closed/invalid handles never masquerade as `false`.

### Breaking on-disk format changes (`docs/FORMAT.md`)

- **`CSNP` snapshot format v1 -> v2 (`SnapFormatVersion = 2`):** snapshot headers grew from 32 bytes to 40 bytes to persist volume-wide `modRev` at bytes `28..35`. `0.2.0` readers detect valid `0.1.0` 32-byte `CSNP` v1 header CRCs and return `cowUnsupportedFormat` cleanly (never `cowBitRot` or silent truncation).
- **`Collection[T]` index catalog format v1 -> v2 (`CatalogFormatVersion = 2`):** unique secondary indexes now store point keys `(ns, "i", index, gen, value) -> pk` instead of `(ns, "i", index, gen, value, pk)`. `0.2.0` rejects `0.1.0` `formatVer = 1` catalogs with `cowUnsupportedFormat`.
- **Unchanged formats:** `CWAL` v1, `CSEG`/`CREC`/`CIDX`/`CMET` v1, and zone map manifest v1 remain wire-compatible with `0.1.0`.

### New features and engine improvements

- **Multi-collection `VolumeTx` composition (`cow/index`):** every `Collection[T]` write routes through `VolumeTx`, and callers can compose `get(tx, pk)`, `exists(tx, pk)`, `put(tx, pk, val)`, `del(tx, pk)`, `nextSequence(tx)`, and `insert(tx, val)` across multiple collections and raw `Volume` keys in one atomic WAL frame and one `fsync`.
- **Point-key unique indexes & group commit:** `unique = true` secondary indexes verify uniqueness via a single point lookup in `VolumeTx`, coalesce across concurrent writers in `durSync` group commit, and remain swap-safe in `putBatch`.
- **O(log N) range and collection counts:** B-tree nodes maintain exact subtree counts (`subtreeCount`), making `Volume.countRange`, `Volume.countPrefix`, `Collection.count()`, `countExact`, `countPrefix`, `countRange`, and `delRange` counting run in O(log N) instead of O(K) (~500×+ faster on 20k+ records).
- **Full `estimatedRamBytes` `maxBytes` quota:** `maxBytes` now caps total `estimatedRamBytes` (live blocks + B-tree nodes + heap keys + WAL frame index + `durManual` buffered frames) across writes, batches, transactions, snapshot installs, and reopens, with accurate batch B-tree split accounting.
- **Clean-close `.lock` marker:** clean writable `Volume` closes record `clean=<walSize>,<lastFrameSeq>` on line 2 of `.lock` so the next exclusive open skips rewriting `wal.cow` when unchanged.
- **Operator recovery verbs & `cowctl` updates:** added `recoverSegment`/`recoverSegmentStore` and `cowctl recover-wal`, `cowctl restore`, and `cowctl seg-drop` (with accurate dry-run cut offsets and 16-digit hex segment IDs).
- **Performance and lock-contention overhaul:** right-biased ~97%-fill B-tree splits, unlocked group-commit B-tree assembly, vectored `preadv`, O(1)-RAM streaming `backupTo`/`verifyCollection`/`cowctl`, 64 KiB read-ahead, single-pass multi-index rebuild, zero-alloc B-tree lookups and cursors, and O(min(R, M)) transaction read-set checks.
- **Hardening:** resolved 170+ edge-case defects across crash-model reordering, Windows NTFS resealing, tight quotas, concurrent teardown/pinning, replication scrubbing, and cross-handle sequence hints.

## 0.1.0 — 2026-12-20

First public release of `nim-cow`: a pure-Nim embedded storage library with one small dependency (`results`). Combines an off-GC Copy-on-Write in-memory `Volume` (backed by a CRC32C write-ahead log and streaming snapshots), typed RFC 8949 CBOR `Collection[T]` secondary indexes, and an append-only `SegmentStore` cold archive with Parquet split-block Bloom zone maps.

### Copy-on-Write `Volume` in off-GC memory (`cow/volume`, `cow/btree`)

- **Persistent CoW B-tree & handles:** path-copying B-tree with O(1) `snapshot()`, O(1) `clone()`, in-place-or-CoW `patch()`, and lock-free `VolumeCursor` / `BTreeCursor` traversal (`next`, `prev`, `seek`).
- **Off-GC libc storage:** `BlockArena`, B-tree nodes and keys, WAL buffers, snapshot tables, `SegmentStoreState`, hook multiplexers, and locks all reside in libc memory so short-lived OS threads can share stores safely without `-d:useMalloc`.
- **Cross-thread handles:** `Volume` and `SegmentStore` are atomic-refcounted handles safe to copy across OS threads; `volumeById` and `segmentStoreById` provide weak references for hook contexts.
- **Core read/write verbs:** `put` returns `Result[void, CowError]`, `get`/`getAt` return `string`, and `putRef`/`putValRef`/`putEncodedRef` return the `BlockRef`. Typed reads support method-call `typedesc` syntax (`vol.readVal(k, T)`, `vol.readEncoded(k, T)`, plus `*At` and `VolumeTx` forms).
- **Atomic `inc` counters:** `vol.inc(k, delta = 1)` atomically reads, adds, and writes an 8-byte little-endian `int64` under `writeLock` (joining group commit on `durSync` volumes), starting missing keys at `0` and rejecting non-8-byte values or overflows with `cowInvalidArg`.
- **Order-preserving numeric keys:** paired `uint64` and `int64` overloads across `WriteBatch`, `Volume`, `VolumeTx`, and `cow/sugar`, plus `cowKey`, `cowKeyToU64`, `cowKeyToI64`, and numeric `delRange`.
- **POD & CBOR helpers:** `putVal`/`readVal` store raw host-native POD bytes guarded by recursive compile-time `validatePodType[T]()` (rejecting heap types, pointers, procs, locks, atomics, and inheritable objects at any depth); `putEncoded`/`readEncoded` store portable RFC 8949 CBOR.
- **Optimistic MVCC transactions:** `VolumeTx` (`beginTx`, `commit`, `abort`, `transact`, `withTx`) runs over O(1) snapshots with read-your-own-writes overlay and ABA-free `(existed, version, slot, gen, bindSeq)` validation. `transact`/`withTx` retry only pre-commit conflicts; `VolumeTx.committed` distinguishes post-commit hook errors.
- **CAS, snapshots, staging, quotas:** `putIfVersion` and ABA-safe `putIfEntry` (using `EntryMeta.bindSeq`); snapshot reads (`existsAt`, `statAt`, `readStringAt`, `readBytesAt`, `readValAt`, `readKeyViewAt`); zero-copy `alloc`/`link`/`release` and `readView`; optional `maxBytes` and `maxKeys` quotas enforced across writes, batches, snapshot installs, and reopens.

### Durability, recovery, and replication (`cow/volume`, `cow/private/wal`, `cow/private/fsops`)

- **Durability modes (`Durability`):** `durSync` (default for `openVolume`: WAL-before-RAM + `fsync` + multi-writer group commit), `durBuffered` (WAL-before-RAM to OS page cache), `durManual` (RAM-buffered until `flush()`, `sync()`, `commit(flushNow = true)`, or clean `close()`), and `durMemory` (default for `openMemoryVolume`: zero-WAL shared RAM).
- **Auto-compaction & close semantics:** `VolumeConfig.autoCompactWalBytes` (16 MiB default) triggers non-blocking streaming `compact()` at `max(autoCompactWalBytes, liveBytes * autoCompactRatio)` (`autoCompactRatio = 2`). `close()` and `closeChecked()` flush and sync before `onClose`; `closeDiscard()`/`closeDiscardChecked()` skip flushing on abort paths.
- **Multi-writer group commit & two-tier locking:** concurrent synced writers (`put`, `del`, `inc`, `commit`, `VolumeTx.commit`, `flush`) coalesce into one CRC32C WAL frame and one `fsync` (`coalesceYieldUs = 150` µs default), isolating per-request conflicts/quotas and pre-allocating blocks before WAL write. A `writeLock -> stateLock` split keeps pure readers unblocked during `fsync`, WAL appends, and streaming compaction.
- **Streaming compaction & recovery:** `compact()` streams `snapshot.cow.tmp` through a 64 KiB rolling-CRC buffer with 64-block reader pins while readers, writers, and `flush()` proceed, trimming `wal.cow` atomically. `openVolume()` and disk `crash()` recover in a single stream without whole-file RAM copies.
- **Checked raw-FD I/O & `fsyncgate` safety:** direct OS descriptors (`O_CLOEXEC`, `EINTR` loops, `_FILE_OFFSET_BITS=64` on 32-bit Linux, `F_FULLFSYNC` on macOS, Win32 `CreateFileW`/`FlushFileBuffers`/`MoveFileExW`), `ftruncate` rollback on write error, writer poisoning on failed `osSync` (healed via `compact()` or reopen), propagated `fsyncDir` errors, and exclusive `<dir>/.lock` ownership.
- **Torn-tail vs. mid-WAL discrimination:** per-frame `headerCrc` cleanly separates EOF torn tails (truncated on writable open) from mid-WAL corruption (refused with `cowCorrupt`; explicit opt-in `recoverCorruptWal(dir)` cuts once).
- **Durable vs. written sequence tracking:** `CowStats.writtenFrameSeq` and `CowStats.durableFrameSeq` track flushed vs. `fsync`ed progress separately, including pending `fsyncDir` retries.
- **Single-leader replication & crash-atomic snapshot installs:** `exportFrames` (durable-only by default, O(newBytes) via offset index, `maxBytes` batching), `applyFrames` (full-stream validation, `stopAtSeq` PITR, follower auto-compaction), `exportSnapshot` (returns `snapshot.cow` or streams an O(1) live image even before first `compact()`), and crash-atomic `applySnapshot`/`applySnapshotFromFile` (two-phase `rollback.cow` protocol for rollbacks or cross-lineage installs).
- **Hot backups, read-only opens, and safe wipes:** streaming `Volume.backupTo(path)` (`O_EXCL`/`CREATE_NEW` random temp file, alias rejection), `openVolumeReadOnly`/`openSegmentStoreReadOnly` (shared `.lock`, zero disk mutation, works on read-only mounts), and crash-ordered `wipeVolumeDir`/`wipeSegmentStoreDir`.
- **Checksums & tamper checks:** hardware-accelerated Castagnoli CRC32C (`cow/crc32`, SSE4.2 / ARMv8 + pure-Nim slicing-by-8 fallback) and opt-in `verifyExternalChanges` live file-identity checks.

### On-disk format v1 (`CowVersion = "0.1.0"`, `docs/FORMAT.md`)

- **Byte-level specification:** `docs/FORMAT.md` specifies every v1 header, record, checksum, and encoding with annotated hex dumps.
- **Versioned framing & lineage:** 48-byte `CWAL` headers (with `flags`, random non-zero `lineageId`, and UTC `timestampNs`) and 32-byte `CSNP` headers. Outer CRCs exclude header CRCs so swapping valid headers always fails verification. Readers check magic and header CRC before `version`/`flags`, returning `cowUnsupportedFormat` without touching disk on newer formats.
- **Dual-slot `CSEG` headers & stale-locator protection:** 56-byte `CSEG` headers use two alternating 28-byte slots so torn tail-repair header writes always leave one valid slot. 24-byte `CREC` headers record `truncGen`, 32-byte `CIDX` headers bind `(incarnation, datSize, tailTruncCount)`, and 32-byte `SegmentLoc` handles detect dropped, recreated, or tail-repaired records (`cowStaleHandle`) even when payloads share a CRC.
- **POSIX file permissions:** all store files (`.cow`, `.dat`, `.idx`, `.meta`, `.drop`, `.lock`, backups, and temps) are created with mode `0o600`.

### Typed records, tuple keys, and secondary indexes (`cow/codec`, `cow/keyenc`, `cow/index`)

- **Deterministic RFC 8949 CBOR codec (`cow/codec`):** encodes Nim values, objects, `case` variants (active branch only), nested optionals (tag 27999), and nanosecond-exact `Time`/`Duration` (tags 27997/27998). Supports forward/backward field evolution (added defaultable fields, removed/reordered fields, Nim identifier equivalence, integer widening), strict range/depth/memory budgets, and schema-free `cowInspectObject`, `cowCborToJson`, and `cowCborToDiag`.
- **FoundationDB Tuple Layer keys (`cow/keyenc`):** canonical order-preserving tuples (`encodeTuple`, `desc` via typecode `0xFE`, `tupleRange`, `KeyEncoder`/`KeyDecoder`, one-shot decoders, `inspectTuple`, `formatTuple`) keeping byte-exact ordering for all Nim strings.
- **Atomic secondary-indexed `Collection[T]` (`cow/index`):** tuple-keyed namespaces (`(ns, "d", pk)`, `(ns, "i", idx, gen, val, pk)`, `(ns, "m")`, `(ns, "q")`) with atomic `put`, `putBatch`/`delBatch`, `update`, `putIfAbsent`, `putIfVersion`, `clear`, `dropCollection`, `forceDelete`, and `dropIndex`. Supports versioned index catalogs, crash-atomic shadow-generation `rebuildIndex`/`rebuildAllIndexes`/`autoSyncIndexes`, `verifyCollection`, and O(min · log max) ZigZag `intersect`.
- **Unique indexes, sequences, numeric PKs, and cursors:** `unique = true` indexes (`cowAlreadyExists`, swap-safe in `putBatch`), durable 1-based `nextSequence()`, `uint64`/`int64` primary key overloads, `CollectionCursor`/`CollectionIndexCursor`, zero-decode `countExact`/`countPrefix`/`countRange`, snapshot-pinned `*At` queries, keyset pagination (`afterPk`/`hasAfterPk`), non-mutating `openCollection` for followers, and re-entrancy / replace-epoch guards.

### Cold archive & zone maps (`cow/segments`, `cow/zonemap`)

- **Segmented archive (`cow/segments`):** append-only CRC32C-framed `.dat` files, sealed `.idx` sidecars, `.drop` crash markers, atomic `meta_*.meta` blobs, symmetric two-tier `writeLock -> stateLock`, unlocked concurrent `pread()` over a bounded read-FD LRU (`maxOpenReadFds = 64`), zero-copy `readView`, Windows NTFS tombstone drops, `appendAuto` with `targetSegmentBytes` (64 MiB default) and `sealOnRotate`, hot directory `backupTo`, `SegmentCursor`, `syncAll`, and `onBeforeAppend` rotation hooks.
- **Zone maps & Parquet SBBF (`cow/zonemap`):** per-segment min/max ranges and Apache Parquet split-block Bloom filters hashed with `xxHash64` (seed 0), persisted as RFC 8949 CBOR manifests (`{"format": "cow-zonemap", "version": 1, "maps": [...]}`) with staleness fingerprints and store-aware `pruneSegments`.

### Operations, CLI, and API layers (`tools/cowctl.nim`, `cow`, `cow/sugar`, `cow/hooks`, `cow/testing`)

- **Online & offline scrubbing:** non-mutating `vol.verify()` (unlocked disk scrub with compaction-restart handling and key-named RAM bit-rot errors), `segs.verify()`, and offline `scrubVolumeDir`/`verifyVolumeDir`/`scrubSegmentStoreDir`/`verifySegmentStoreDir` reporting all defects plus recoverable `tornTailBytes`.
- **Telemetry & WAL inspection:** `CowStats` (`estimatedRamBytes`, `diskBytes`, `flushCount`, `fsyncCount`, `compactCount`, `txCommits`, `txConflicts`, `groupCommitBatches`), `pid=<n>` operator hints in `.lock`, and `decodeFrames`.
- **CLI tool (`tools/cowctl.nim`):** zero-extra-dep operator utility (`nimble cowctl`) with `info`, `verify`, `keys`, `dump` (`jsonl`/`json`/`diag`), `wal`, `backup`, `compact`, `seg-info`, and `seg-verify` supporting directories and `backupTo` images.
- **Layered imports & handles:** `import cow` exports the `{.raises: [].}` core; `cow/sugar` adds `CowException` RAII macros, operators, and iterators; `cow/testing` isolates `crash`/`injectBitRot`; `cow/hooks` provides off-GC `VolumeMux`/`SegmentMux` and built-in zero-thread policies (`manualFlush`, `coalescedFlush`, `syncOnRotate`, `retentionBudget`). Handles expose read-only getters over private fields, and `CowError.osCode` preserves failing OS error codes.

### Verification, benchmarks, examples, and documentation

- **20 test suites (`nimble test`):** mini-ALICE POSIX crash-reordering model (`tests/test_cow_crash_model.nim`), seeded VOPR power-loss oracle (`tests/test_cow_vopr.nim`), real `SIGKILL`/`TerminateProcess` tests (`tests/test_cow_sigkill.nim`), multi-threaded concurrency/deadlock fuzzer (`tests/test_cow_fuzz_mt.nim`), dedicated RFC 8949 CBOR codec suite (`tests/test_cow_codec.nim`), example behavioral regressions (`tests/test_cow_examples.nim`), and end-to-end `cowctl` tests.
- **Fuzzing & CI:** 5 LLVM `libFuzzer` parser targets (`tools/fuzz/`), multi-core RAM soak script (`tools/soak.sh`), and a 19-job CI matrix across Linux, macOS, and Windows (Nim 2.2.0/2.2.6/2.4.2; ORC/ARC/atomicArc; ASan+LSan+TSan; docs, examples, README, and Book verification).
- **Docs, examples, and benchmarks:** `benchmarks/bench_cow.nim` (`nimble bench`), 5 example programs (`nimble examples`), illustrated 10-chapter guide (`docs/index.html`), operational guide (`docs/POLICIES.md`), format specification (`docs/FORMAT.md`), and contributor architecture map (`ARCHITECTURE.md`).
