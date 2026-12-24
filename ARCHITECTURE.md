# `nim-cow` Architecture

A concise contributor map of module boundaries, lock ordering, off-GC memory ownership, and crash-recovery protocols. For wire formats see [`docs/FORMAT.md`](docs/FORMAT.md); for hook and operational policies see [`docs/POLICIES.md`](docs/POLICIES.md).

## 1. Module DAG & Include-Spine Layout

`cow.nim` is a thin umbrella re-exporting `results`, `cow/types` (except internal helpers), `cow/volume` (except internal helpers), `cow/index`, `cow/segments` (except internal helpers/format constants), and primary `cow/codec` entry points (`cowEncode*`, `cowDecode`, `cowInspectObject`, `cowCborTo*`, `CowCborKind`, `CowFieldRaw`, `DefaultMaxCodecBytes`). Optional modules (`sugar`, `hooks`, `keyenc`, `zonemap`, full `codec`, `crc32`, `testing`) are imported directly as needed.

Four large engines (`volume`, `segments`, `index`, `codec`) use ordered `include ./private/...` chapters so every chapter shares module-private visibility with zero extra public exports.

```
cow.nim (umbrella: re-exports types, volume, index, segments, core codec, results)
├── cow/types.nim        CowError, CowKey, BlockRef, SnapId, WriteBatch, POD guards, cowKey
├── cow/codec.nim        CBOR RFC 8949 + RTTI codec (zero deps; imports private/utf8)
│   └── includes private/codec_{rtti,wire,typed,inspect}.nim
├── cow/volume.nim       Durable CoW KV/block volume + MVCC snapshots & transactions
│   ├── imports cow/{codec,crc32,types}, private/{arena,btree,cmem,errors,fsops,ids,layout,prefix,wal}
│   └── includes private/vol_{state,locked_ops,snapshot_io,compact,lifecycle,
│                             group_commit,write,read,repl,fault,verify,tx}.nim
│                and private/owned_snap.nim
├── cow/segments.nim     Append-only 4 GiB-per-segment archive store (.dat/.idx/.meta)
│   ├── imports cow/{crc32,types}, private/{cmem,endian,errors,fsops,ids,layout}
│   └── includes private/seg_{wire,state,meta,open,append,read,drop,cursor,ops}.nim
└── cow/index.nim        Typed Collection[T] with atomic secondary & unique indexes + VolumeTx composition
    ├── imports cow/{codec,keyenc,types,volume}, private/{cmem,endian,errors,layout,prefix}
    └── includes private/idx_{catalog,crud,query}.nim and private/owned_snap.nim

Standalone / optional modules (imported separately):
├── cow/crc32.nim        CRC32C (Castagnoli: SSE4.2 / ARMv8 CRC32 / slice-by-8; imports private/endian)
├── cow/keyenc.nim       Order-preserving tuple encoding (imports private/{layout,utf8})
├── cow/zonemap.nim      Per-segment xxHash64 Bloom filters + min/max range pruning (imports private/endian)
├── cow/hooks.nim        Static chainVolumeHooks / chainSegmentHooks combinators + built-in policies
├── cow/sugar.nim        Imports/re-exports cow; CowException + withVolume/withMemoryVolume/
│                        withSegmentStore/withMemorySegmentStore/withSnapshot/withCursor/
│                        withBatch/withTx macros
├── cow/testing.nim      Crash & bit-rot testing hooks (imports volume/segments {.all.})
└── tools/cowctl.nim     Standalone operator CLI (info, verify, keys, dump, wal, backup, compact,
                         recover-wal, restore, seg-info, seg-verify, seg-drop)
```

### Private Chapter Ownership
- **Volume (`cow/volume.nim` defines `VolumeState`; `cow/private/vol_*.nim`):**
  - `vol_state`: handle registry, snapshot & reader-batch pinning (`takeSnapshotLocked`, `pinSnapshotLocked`, `unpinSnapshot`, `pinReaderBatchLocked`), `PendingOps` wrappers, `checkWalFileIo` / `appendWalFrameDiskUnderWriteLock` / `truncateWalZero*`, WAL durability markers, volume-local error constructors, state teardown, refcounts, and handle getters.
  - `vol_locked_ops`: locked and offline B-tree/arena mutations (`putLiveEntry`, `delLiveEntry`, `applyPatchToArena`, `applyOpTo`), offline state build/swap (`buildStateFromDecoded`, `swapInStateLocked`), RAM-volume recovery (`recoverFromBuffersLocked`), and counter codec.
  - `vol_snapshot_io`: 64 KiB streaming `CSNP` reader/writer, `rollback.cow` completion, streaming disk recovery (`recoverFromDiskLocked`), `probeWalFrame*AtDisk`, `scanCorruptMiddleWalFrameDisk`.
  - `vol_compact`: non-blocking CoW `compactNonBlocking`, WAL tail-rewrite (`compactWalTailUnderWriteLock`; zero-truncation helpers live in `vol_state`), `preFlushPendingDiskLocked` / `flushUnderWriteLock`.
  - `vol_lifecycle`: `VolumeConfig`, `openVolumeImpl`, `closeChecked`, `wipeVolumeDir`, `stats`.
  - `vol_group_commit`: unified `BatchSimState` / `validateOpsBatchLocked`, `stageValidatedBatchLocked` / `applyStagedBatchOpsLocked`, `PendingWalFrame` / `PostWriteHookPlan`, threaded leader-follower group commit.
  - `vol_write`: public `put*`, `putIf*`, `inc`, `patch`, `clone`, `del*`, `commit*`, `flush`/`sync`/`compact`.
  - `vol_read`: live/snapshot reads (`readView`, `readBytes`, `readString`, `readVal`), `lookup`, `stat`, `keys`, `scanRange`, `VolumeCursor`.
  - `vol_repl`: `backupTo`, `exportFrames`, `exportSnapshot`, `applySnapshot*`, `applyFrames`, `decodeFrames`.
  - `vol_fault`: `crashImpl`, `injectBitRotImpl`, `crashesSimulatedImpl`, `diskScrubMustStop` (`{.all.}` test hooks).
  - `vol_verify`: live `verify` (batched RAM CRC32C + unlocked disk scrub), offline `scrubVolumeDir`.
  - `vol_tx`: optimistic serializable MVCC `VolumeTx` + `transact` + typed codec wrappers + canonical-order shared `nsLock` acquisition for `Collection[T]` composition.
- **SegmentStore (`cow/segments.nim` defines `SegmentStoreState`; `cow/private/seg_*.nim`):**
  - `seg_wire`: dual-slot `CSEG` header codec/I/O (`parseDataHeaderSlots`, `writeSegHeaderIo`) and unified `CREC` record probing (`probeRecordAtBuf`, `probeRecord*AtDisk`).
  - `seg_state`: registry, `datSizes`/`idxSizes`/`datEpoch`, directory refresh & disk verification, `ReadFdBox` teardown/invalidation helpers, `poisonedSegs`/`pendingDrops`, handle getters (`isNil`, `id`, `isClosed`, `dir`, `isReadOnly`), segment error constructors.
  - `seg_meta`: CRC32C-framed `.idx` and `.meta` atomic writers, `.idx` binding verifiers (`verifyIdxDiskBinding`/`verifyIdxBufBinding`), and unlocked readers (`readIndex*`, `preadIndexBody`, `readMeta*`, `listMeta`).
  - `seg_open`: startup recovery (`finishInterruptedDropsOnOpen`, `.idx` binding check, unsealed `.dat` scan), `scanCorruptMiddleRecordDisk`, `openSegmentStoreImpl`, `recoverSegmentStore`, `closeChecked` (auto-syncing dirty segments on clean close), `wipeSegmentStoreDir`.
  - `seg_append`: `append`, `appendAuto`, `syncSegment`, `sealIndex*`, `sealSegment`.
  - `seg_read`: `ReadFdBox` LRU acquire/detach/release (`tryPinDatReadFdLocked`, `installDatReadFdLocked`, `detachReaderRefLocked`, `releaseReadFdLocked`), unlocked concurrent `pread` (`read`, `readString`, `readView`), strictly read-only `iterRecords`, and explicit `recoverSegment` tail repair (`finishSegRecoveryUnderWriteLock`).
  - `seg_drop`: crash-atomic `.drop` marker + `fsyncDir` barrier + platform-split POSIX/Windows NTFS tombstone `dropSegment` / `dropSegments` / internal offline `dropSegmentOffline` (for `cowctl seg-drop`).
  - `seg_cursor`: size/presence queries (`listSegments`, `segmentBytes`, `segmentDataBytes`, `hasSegment`, `stats`) and `SegmentCursor`.
  - `seg_ops`: unlocked hot `backupTo`, live `verify`, offline `scrubSegmentStoreDir`, `crashImpl` (`{.all.}` test hook).
- **Collection (`cow/index.nim` defines `Collection[T]`; `cow/private/idx_*.nim`):**
  - `idx_catalog`: CBOR index catalog (`(ns, "m")`), key-prefix codecs, shadow index build & migration (`rebuildCatalogIndexesLocked`), `openCollectionImpl`, `dropCollection`.
  - `idx_crud`: `VolumeTx`-composed primitives (`exists`/`get`/`put`/`del`/`nextSequence`/`insert` on `tx`), unified `runColTx` standalone mutators (`put`, `putBatch`, `update`, `putIfAbsent`, `putIfVersion`, `del`, `delBatch`, `nextSequence`, `insert`), `forceDelete`, `CollectionCursor`, `rebuildIndex`, `rebuildAllIndexes`.
  - `idx_query`: range/exact/prefix queries, leapfrog multi-index `intersect`, `CollectionIndexCursor`, `verifyCollection`.
- **CBOR Codec (`cow/codec.nim` defines wire constants & budgets; `cow/private/codec_*.nim`):**
  - `codec_rtti`: compile-time unsafe-type/inheritance RTTI guards and `case` object discriminators.
  - `codec_wire`: decode memory budgets (`chargeBudget`/`hashTableBudgetBytes`/`seqBudgetCharge`), CBOR wire head/skip primitives (`putHead`/`readHead`/`skipCborValue`), and Nim identifier equivalence.
  - `codec_typed`: `encodeIntoResultImpl` and `decodeFromImpl` generic RFC 8949 encoders/decoders.
  - `codec_inspect`: schema-free `cowInspectObject`, `cowCborToJson`, `cowCborToDiag`.
- **Shared Foundations (`cow/private/*.nim`):**
  - `btree`: off-GC persistent path-copying Copy-on-Write B-tree (`BTree`, `BTreeCursor`, O(1) snapshots).
  - `cmem`: off-GC `cMalloc`/`cCalloc`/`cFree`, `CBytes`, `CBuf`, `CVec[T]` (with set/index helpers `findIdx`/`contains`/`inclUniq`/`exclSwap`/`delSwapAt`/`delAt`/`insertAt`), `CError`, streaming/scan constants, `TailScan`/`CloseState`, `HandleRegistry[State]`, handle/hook lifecycle templates (`retainHandleRef`/`dropHandleRef`/`reserveHookLocked`/`isClosedForCallerLocked`/`drainOtherHooksLocked`/`withReservedHook`), hook/iter TLS stacks, and zero-copy `decodeFromView`.
  - `errors`: `wrapErr`, `ScrubDefectKinds`, and cross-module error constructors (`volNilErr`, `volFullErr`, `volBlockTooLargeErr`, `walDisabledErr`, `patchBlockTooLargeErr`, `negativePatchOffsetErr`, `patchOffsetLimitErr`, `negativeScanLimitErr`, `snapBodyTruncatedErr`, `snapTooShortErr`, `scrubReadIoErr`, `dirNotFoundErr`).
  - `layout`: zero-dep Collection key-layout tags (`"d"`, `"i"`, `"m"`, `"q"`), FoundationDB tuple string/bytes typecodes, and Volume/SegmentStore on-disk filename grammar shared by `keyenc`, `fsops`, `volume`, `segments`, `index`, and `cowctl`.
  - `fsops`: POSIX (`pread`/`pwrite`/`posix.fsync` or macOS `fcntl(F_FULLFSYNC)`/`ftruncate`/`flock`) and Win32 (`CreateFileW` with share-mode `.lock` exclusion, `ReadFile`/`WriteFile`, `FlushFileBuffers`, `SetEndOfFile`, NTFS tombstones), `osExcErr`, `openOsFileIfExists`, and `walkDiskMagicChunks`.
  - `arena`: off-GC slot-indexed `BlockArena` (serialized by `VolumeState.lock`) with `logicalRefs` + `readerRefs` and `ReservedBlock` pre-allocation.
  - `wal`: `CWAL` and `CSNP` binary framing, single-source `WalOp` encoders/accessors, CRC32C seeds, and linear torn-tail/corrupt-middle scanners.
  - `owned_snap`: shared private RAII `OwnedSnapshot` include chapter used by both `cow/volume.nim` (`VolumeTx`) and `cow/index.nim` (`CollectionIndexCursor`) without exporting new public symbols.
  - `endian`, `ids`, `prefix`, `utf8`: little-endian wire integers (`loadU32LE`/`storeU32LE`/`loadU64LE`/`storeU64LE`), magic helpers, `Crc32Init`, `withPodBytes`, CSPRNG 64-bit random lineage/incarnation IDs & sibling staging paths (`newRandomId64`, `randomStagingPath`, `MaxStagingCreateRetries`), prefix-to-`Opt` range bounds (`prefixOptBounds`), and strict RFC 3629 UTF-8 validation (`validUtf8`).

## 2. Lock Hierarchy & Concurrency Discipline

1. **Two-tier `writeLock -> st.lock` (strictly ordered; never inverted):**
   - `writeLock` (outer): serializes mutations, WAL writes, `fsync`, WAL tail trims, `Volume.applySnapshot*`, `Volume.applyFrames`, `Volume.backupTo`'s and `Volume.exportSnapshot`'s brief seal/pin phase, `dropSegment`, `syncSegment`, and `sealIndex`/`sealSegment`. (`Volume.exportFrames` runs unlocked via `scrubCond` and falls back to `writeLock` only after 4 interrupted tries; `SegmentStore.backupTo` never acquires `writeLock`.)
   - `st.lock` (inner state lock): guards in-memory metadata swaps; hot write/read/backup/drop paths release `st.lock` across blocking disk I/O, `fsync`, and user callbacks. Specific serialized recovery/fallback paths hold `st.lock` across disk I/O: `recoverFromDiskLocked` (under `st.lock` alone during pre-publish `openVolumeImpl`, and under `writeLock -> st.lock` in `Volume.crashImpl`), segment open (`openSegmentStoreImpl` in `seg_open.nim`), `preFlushPendingDiskLocked`, `compactLocked`, `Volume.crashImpl`, `SegmentStore.crashImpl`, and quota-constrained `appendWalFrameDiskLocked` (under `writeLock -> st.lock`).
   - Pure readers (`readView`, `readBytes`, `snapshot`, `openCursor`, `SegmentStore.read`, `readMeta`, `SegmentStore.verify`) acquire only `st.lock` briefly to pin a block/snapshot/FD and run `pread`, CRC32C, and visitors unlocked. `Volume.verify` runs unlocked up to 4 retries on concurrent file replacement before falling back to `writeLock`.
2. **Disjoint leaf & namespace locks:**
   - `groupLock` (`Volume`, `--threads:on`): guards only the group-commit queue (`groupHead`/`groupTail`/`groupLeaderActive`/`groupCond`). **Never nested with `writeLock` or `st.lock` in either direction.**
   - `NsLockBox` (`Collection`, per-`(Volume, namespace)`): custom RW lock (`acquireNsShared` / `acquireNsExclusive`) guarding schema/DDL transitions against concurrent `Collection` transactions. Standalone `Collection` writes attempt optimistic `VolumeTx` commits under `acquireNsShared` (allowing multi-thread group commit even with unique indexes) and fall back to `acquireNsExclusive` after 4 conflicts; multi-collection `VolumeTx.commit()` acquires every touched `NsLockBox` shared in canonical pointer order (deadlock-free for `(A,B)` vs `(B,A)` transactions and concurrent `rebuildIndex`/`dropCollection`/`clear`), and releases all `NsLockBox`es before running deferred auto-compaction. **Never acquired while holding `writeLock` or `st.lock`.**
3. **Condvar & teardown discipline:**
   - `compactCond` (`Volume`): waited on under `st.lock` strictly without holding `writeLock` (`acquireWriteLockWaitCompact`, `closeChecked`), preventing AB-BA deadlocks with Phase 3 compaction.
   - `closeCond`: `Volume.closeChecked`, `SegmentStore.closeChecked`, and `SegmentStore.crashImpl` wait on `closeCond` without holding `writeLock` to drain in-flight hooks, reads, and iterators. On Windows, `beginWinReadDrainUnderWriteLock` (used by `dropSegment`, tail repair, `sealIndexDiskUnderWriteLock`, `writeMeta`, and `deleteMeta`) waits on `closeCond` for `activeReads == 0` while holding `writeLock` (safe because `activeReads` tracks only `read*`, `readIndex*`, `preadIndexBody`, `hasMeta`, `readMeta*`, `backupTo` tagged-file reads, and `SegmentStore.verify`, none of which acquire `writeLock`).
   - `scrubCond` (`Volume`): tracks `diskScrubs`/`diskReplacers`; unlocked `Volume.verify`, `Volume.exportFrames`, and `Volume.exportSnapshot` wait without `writeLock`, while `beginDiskReplaceLocked`, `Volume.crashImpl`, and `destroyVolumeResourcesLocked` wait for `diskScrubs == 0` while holding `writeLock` (safe because unlocked scrubs/exports never acquire `writeLock` while `diskScrubs > 0`).
4. **Thread-local re-entrancy guards:** `tlsInHookRaw`/`tlsCountHookRaw` and `tlsCountIterRaw` (`cow/private/cmem.nim`) let hooks and `iterRecords` callbacks re-enter the owning handle cleanly without deadlocking `closeChecked`.
5. **Internal lock-suffix convention:**
   - `*Locked`: caller holds `st.lock` in `Volume`/`SegmentStore` (mutation and disk-barrier helpers such as `putBlockLocked`, `readCounterLocked`, `stageValidatedBatchLocked`, `beginDiskReplaceLocked`, `pinLiveImageLocked`, `preFlushPendingDiskLocked`, `destroyVolumeResourcesLocked`, and `injectCrashTailLocked` also require `st.writeLock`, as documented on each proc), or `col.nsLock[]` in `Collection` (`cow/private/idx_*.nim`).
   - `*UnderWriteLock`: caller holds `st.writeLock` and does not hold `st.lock` (exceptions: `truncateWalZeroUnderWriteLock` acquires/releases `st.lock` around metadata updates; `closeWriteUnderWriteLock` is safe with or without `st.lock`; `beginWinReadDrainUnderWriteLock` acquires and returns holding `st.lock`).
   - `*Io`: pure disk I/O without acquiring `st.lock` internally (run unlocked on hot paths, and under lock only on serialized recovery/fallback paths).

## 3. Off-GC Memory & Lifetime Ownership

All shared mutable store state lives in C-heap (`cCalloc`) outside Nim ARC/ORC so handles can be copied freely across OS threads without GC races:
- **`Volume` / `SegmentStore`:** lightweight value handles carrying `raw: ptr *State` with atomic `handleRefs` (`=copy`/`=dup`/`=destroy` retain/drop). On final drop, `Volume` and `SegmentStore` run `close*FromDestroy` + `destroy*State`.
- **`BlockArena`:** each block header stores `logicalRefs` (live B-tree + snapshots + scratch pins) and `readerRefs` (unlocked `readView` / streaming pins). A block frees only when both drop to `0`; `retireAndDetach` lets in-flight readers finish safely across `crash()` or `applySnapshot()`.
- **`SnapData`:** off-GC refcounted (`memRefs` for cursors/streams; `activeCursors` + `releasedByUser` for arena reclaim).
- **`ReadFdBox` LRU (`SegmentStore`):** each cached open `.dat` FD carries `refs` (1 for cache + 1 per concurrent unlocked `pread`); eviction or invalidation decrements the cache ref while in-flight readers safely close the FD on release.

## 4. Crash-Recovery State Machines

- **`Volume` (`rollback.cow` / `snapshot.cow` / `wal.cow`):**
  - *WAL-before-RAM (`durSync` / `durBuffered`):* blocks are pre-reserved (`ReservedBlock`), WAL frame is written (and synced for `durSync`, updating `durableFrameSeq`) before B-tree/RAM mutates. Failed `fsync` sets `walPoisoned = true` and closes the WAL fd (Linux `fsyncgate` immunity) until `compact()` or reopen writes a fresh file.
  - *Forward snapshot / `compact()`:* writes `snapshot.cow.tmp` -> `fsync` -> atomic rename to `snapshot.cow` -> `fsyncDir` -> truncate or tail-trim `wal.cow`.
  - *Rollback / lineage change (`applySnapshot*`):* crash-atomic 2-phase commit: `rollback.cow.tmp` -> `fsync` -> rename to `rollback.cow` -> `fsyncDir` (**commit point**) -> truncate `wal.cow` -> rename `rollback.cow` to `snapshot.cow` -> `fsyncDir`. Reopen finishes any committed `rollback.cow` before reading `snapshot.cow` + `wal.cow`.
  - *Recovery (`recoverFromDiskLocked`):* builds replacement `(nextArena, nextEntries)` offline before `swapInStateLocked`. Truncates genuine torn WAL tails; refuses mid-WAL corruption (`cowCorrupt`) unless `recoverCorruptWal` is called. On clean writable close, `finalizeVolumeClose` records `clean=<walSize>,<lastFrameSeq>` on line 2 of `.lock` after final `osSync`; the next exclusive `openVolume` skips rewriting `wal.cow` (calling `osSync` only) when `(validWalLen, builtSeq)` matches, while any unclean shutdown still rewrites the recovered WAL prefix to defend against Linux `fsyncgate`. `readOnly = true` issues zero mutating syscalls.
- **`SegmentStore` (`.dat` / `.idx` / `.meta` / `.drop`):**
  - *Dual-slot 56-byte `CSEG` header (`2 * 28` bytes):* stores `(incarnation, tailTruncCount)` across two alternating CRC32C-verified slots; tail repair increments `tailTruncCount` (stamped into subsequent `CREC` record headers as `truncGen`) and bumps in-memory `datEpoch` so surviving `SegmentLoc` bookmarks stay valid while cut offsets fail with `cowStaleHandle`.
  - *Startup:* writable open finishes any `.drop` markers first (`finishInterruptedDropsOnOpen`) and repairs any single torn `.dat` header slot (`repairTornHeaderSlotIo`). Startup then linearly streams and CRC32C-verifies every `.idx` file and its `.dat` binding (`verifyIdxDiskBinding`), skipping linear `.dat` record scans for `.idx`-sealed segments and linearly verifying/truncating torn tails only on unsealed `.dat` files. Explicit `recoverSegmentStore` drops damaged `.dat`/`.idx`/unsealed segments via `.drop` markers while never dropping `cowUnsupportedFormat` files.
  - *`dropSegment`:* writes `.drop` marker -> `fsyncDir` (**commit point**) -> unlinks `.idx`/`.dat` (via NTFS tombstone renames on Windows) -> mandatory `fsyncDir` barrier -> unlinks `.drop` -> optional trailing `fsyncDir` (`syncDir = true`).

## 5. Where to Look When...

| Task / Symptom | Start Here |
| --- | --- |
| Write durability, group commit, or `ENOSPC` quota math | `cow/private/vol_group_commit.nim`, `cow/private/vol_write.nim` |
| Crash recovery, `rollback.cow`, or `walPoisoned` | `cow/private/vol_snapshot_io.nim`, `cow/private/vol_locked_ops.nim`, `cow/private/vol_compact.nim` |
| Concurrent reader / snapshot / cursor lifetime | `cow/private/vol_state.nim`, `cow/private/vol_read.nim`, `cow/private/arena.nim`, `cow/private/btree.nim` |
| Replication frames or hot backup | `cow/private/vol_repl.nim`, `cow/private/seg_ops.nim` |
| Segment append, torn tail repair, or `SegmentLoc` staleness | `cow/private/seg_wire.nim`, `cow/private/seg_append.nim`, `cow/private/seg_read.nim`, `cow/private/seg_open.nim`, `cow/private/seg_state.nim` |
| Online `verify` or offline `scrub*Dir` integrity checks | `cow/private/vol_verify.nim`, `cow/private/seg_ops.nim` |
| Fault injection (`crash`, `injectBitRot`) | `cow/testing.nim`, `cow/private/vol_fault.nim`, `cow/private/seg_ops.nim` |
| Secondary / unique index migration or leapfrog `intersect` | `cow/private/idx_catalog.nim`, `cow/private/idx_crud.nim`, `cow/private/idx_query.nim` |
| Hook chaining or built-in policies | `cow/hooks.nim` |
| POSIX vs Win32 file locking, `fsync`, or NTFS tombstones | `cow/private/fsops.nim` |
| CBOR / RTTI serialization or POD validation | `cow/codec.nim`, `cow/private/codec_*.nim`, `cow/types.nim` |
| Offline directory inspection, dump, or `CowOpKind` CLI formatting | `tools/cowctl.nim` |
