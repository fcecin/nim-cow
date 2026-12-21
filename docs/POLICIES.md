# Durability Policies, Middleware & Operational Guide

`nim-cow` separates storage mechanism from operational policy across three layers:

1. **Deterministic storage core (`Volume`, `SegmentStore`):** no hidden background threads, no async runtime dependencies, checked raw-FD sequential I/O.
2. **Off-GC hook bus (`VolumeHooks`, `SegmentHooks`) + multiplexers (`VolumeMux`, `SegmentMux`):** priority-ordered dispatch, step-by-step LIFO shutdown drain, `critical` fault isolation, live hot-plug/detach, zero Nim GC heap ownership.
3. **Built-in zero-thread startup profiles:** configure durability, compaction, and cold retention once at open, while keeping exact locking boundaries and failure modes explicit.

---

## 1. Choosing a Durability Contract

> **Default behavior:** `openVolume(path)` defaults to **`durSync`**. Every write appends its WAL frame and calls `fsync` before mutating RAM, and `wal.cow` auto-compacts into `snapshot.cow` at 16 MiB (`autoCompactWalBytes`). A clean `close()` flushes and syncs buffered writes, while `closeDiscard()` drops them on abort paths. An empty directory path returns `cowInvalidArg`; use `openMemoryVolume()` for an in-RAM volume.

| Profile | Startup config | Crash loss window (`SIGKILL` / power cut) | RAM/disk consistency on `ENOSPC`/`EIO` | Best fit |
| --- | --- | --- | --- | --- |
| **1. Durable per write** *(default)* | `openVolume(path)` (`durSync`) | **Zero** once any write (`put`, `putIfVersion`, `patch`, `clone`, `del`, `delRange`, `link`, `commit`, `tx.commit()`) returns `ok()`. | **WAL-before-RAM + group commit:** concurrent synced writers (`put`, `del`, `inc`, `commit`, `VolumeTx.commit`, `flush`) coalesce into one combined CRC32C WAL frame and one `fsync` under `writeLock` *before* mutating live RAM (keeping pure readers unblocked during `fsync` whenever `maxBytes == 0` or headroom covers worst-case allocation) — zero ghost writes on `ENOSPC`/`EIO` and zero un-fsynced multi-thread reads. `coalesceYieldUs` (default `150`) sets the dwell window for a new group-commit leader. | Control tables, auth/key state, multi-threaded durable writes |
| **2. Buffered** | `openVolume(path, VolumeConfig(durability: durBuffered))` | **Zero** on `SIGKILL` once a write returns `ok()`. On power loss, writes since the last `flush(sync = true)`, `commit(flushNow = true)`, or clean `close()`. | **WAL-before-RAM:** each write appends its frame to the OS page cache before mutating RAM, preventing ghost RAM writes on I/O errors. | Higher write throughput accepting a power-cut window |
| **3. Explicit batches** | `openVolume(path, VolumeConfig(durability: durManual))` | **Zero** per `commit(batch, flushNow = true)`, `tx.commit(flushNow = true)`, `col.put(..., flushNow = true)`, and on clean `close()`; otherwise writes since the last `flush()`/`sync()`/`compact()`. | **WAL-before-RAM** on `flushNow = true` paths; other writes stay buffered in RAM + `pendingOps` until flushed. | Bulk loaders, explicit batch boundaries, deterministic `crash()` simulation (`cow/testing`) |
| **4. Count/Byte Coalesced** | `VolumeConfig(durability: durManual, hooks: coalescedFlush(maxOps = 64, maxBytes = 64 * 1024))` | **Count/byte-bounded only (no wall-clock timer):** up to `maxOps - 1` ops and `< maxBytes` on abrupt crash; **zero** on clean `close()`. | **Post-RAM hook:** ops `1..N-1` already returned `ok()`; op `N` surfaces `ENOSPC`/`EIO` while remaining in RAM + `pendingOps`. | Continuous-traffic stores, batch pipelines, flash wear reduction (pair with a periodic timer in §4 if idle writes need a time bound) |
| **5. RAM only** | `openMemoryVolume()` (`durMemory`) | All data at `close()` or process exit (no disk). | No WAL; `flush()` returns `cowInvalidArg`, and writes incur zero WAL memory overhead. | Off-GC cross-thread shared memory, caches (pass `durability: durManual` for an in-RAM WAL in `crash()` and replication tests) |

Profile 4 and the cold-archive policies below live in `cow/hooks` (`import cow/hooks`). Use `durSync` whenever writes must be durable before returning, or call `sync()` to establish a durable boundary on `durBuffered`/`durManual` volumes.

For **cold append-only archives (`SegmentStore`)**, combine the two built-in segment policies:

```nim
let segMux = newSegmentMux(onError = mySegErrHandler)
discard segMux.add(syncOnRotate(syncOnClose = true), name = "sync-on-rotate", priority = 0).get()
discard segMux.add(
  retentionBudget(maxBytes = 10'u64 * 1024'u64 * 1024'u64 * 1024'u64),
  name = "retention-10gib",
  priority = 10,
).get()

let archive = openSegmentStore("data/archive", SegmentStoreConfig(hooks: segMux.toHooks())).get()
# appendAuto rotates at targetSegmentBytes (64 MiB) and seals the full segment, so a
# restart reads only the active segment and the .idx sidecars.
let loc = archive.appendAuto(payload).get()
# With your own segment IDs, seal each full segment: archive.sealIndex(prevSegId, indexBytes).get()
archive.closeChecked().get() # Returns the error of a last syncSegment
```

| Cold Archive Policy | Crash loss window (`SIGKILL` / power cut) | Disk budget & startup semantics |
| --- | --- | --- |
| **`syncOnRotate(syncOnClose = true)`** | Rotated segments are `fsync`ed; **up to the current unsynced active segment** if power fails before rotation or `closeChecked()` (no wall-clock timer — call `s.syncSegment(activeSegId)` periodically for a time bound). | Failed `syncSegment` stays in `dirtySegs` for retry on future rotations or `closeChecked()`. Calling `sealIndex(..., sync = true)` also clears `segId` from `dirtySegs`. |
| **`retentionBudget(maxBytes, syncDir = false)`** | Process-crash (`SIGKILL`) atomic via `.drop` markers; pass **`syncDir = true`** for strict power-cut directory ordering on sealed drops. | **Soft post-append budget:** drops only segments with `id < ev.segId`, so transient disk usage can reach `maxBytes + activeSegmentSize`. `totalBytes()` tracks `.dat` + `.idx` (excluding `.meta` and `.lock`). |

> **Operational checklist:**
> - **Seal rotated cold segments (`sealSegment` / `sealIndex`) for fast restarts:** `openSegmentStore()` linearly CRC-verifies every unsealed `.dat` file to repair torn tails, and verifies `.idx` sidecar CRCs plus `.dat` incarnation/size bindings on open. Sealing rotated segments (even with empty index bytes via `sealSegment`) keeps startup `O(active segment + total .idx bytes)` instead of rescanning cold `.dat` history. `segs.appendAuto(data)` does this for you. It starts the next segment at `SegmentStoreConfig.targetSegmentBytes` (64 MiB by default) and, with `sealOnRotate = true` (the default), seals the full segment first.
> - **WAL compaction is on by default:** after a flush, `VolumeConfig.autoCompactWalBytes` (16 MiB) runs a non-blocking `compact()` when `walBytes` reaches `max(autoCompactWalBytes, liveBytes * autoCompactRatio)` (`autoCompactRatio = 2`, and `0` makes the byte limit strict). To compact on your own schedule instead, set `autoCompactWalBytes = 0` and call `vol.compact()` from a timer thread or an admin command.
> - **Use `closeChecked().get()` on graceful shutdown:** `close()` and `closeChecked()` both flush and sync the buffered writes first. `close()` ignores the result, so `defer: vol.close()` is safe, but `closeChecked()` shows a flush, sync or `onClose` error. On an abort path, `closeDiscard()` / `closeDiscardChecked()` close without the flush.

---

## 2. Architecture, Locking & Failure-Mode Semantics

### Hot Working Set vs. Cold Archive

1. **Hot working state (`Volume` + `Collection[T]`):**
   - Live keys, secondary indexes, and physical block arenas reside in off-GC libc RAM behind a persistent path-copying CoW B-tree.
   - Disk persistence is sequential (`wal.cow`) plus streaming deduplicated snapshots (`snapshot.cow.tmp -> fsync -> rename -> fsyncDir -> truncate or trim wal.cow`).
2. **Cold immutable history (`SegmentStore` + `SegmentZoneMap`):**
   - Multi-gigabyte payloads stay on disk in write-once `.dat` files + sealed `.idx` sidecars.
   - Reads use unlocked concurrent `pread()` riding the OS kernel page cache (avoiding `mmap` `SIGBUS` and unmap hazards). Retention is O(1) `dropSegment()`, not in-place compaction.

### Scope Boundaries

- **Single-process exclusive ownership:** `<dir>/.lock` permits one active writable handle per directory. Read-only handles (`openVolumeReadOnly`, `openSegmentStoreReadOnly`, or `readOnly: true` in the config) take a shared lock on an existing `.lock` (they never create it), so several readers can share a directory, but never with a writer (`cowAlreadyLocked`).
- **Owner-only files:** on POSIX, `nim-cow` creates every store file (data, temp, backup, `.drop`, and `.lock`) with mode `0o600`. Because `compact()`, WAL trimming, and other atomic rewrites replace files with fresh `0o600` files, manual `chmod` group/world permissions do not persist. Run every process accessing a store as the directory owner.
- **Read-only opens without `.lock`:** if `<dir>/.lock` is absent (for example, a standalone copied `snapshot.cow` or freshly copied segment files), read-only opens acquire no lock, so a later writer would not be blocked. Never start a writer in such a directory while a read-only handle is active.
- **In-RAM hot dataset:** `Volume` holds live keys and blocks in memory. `compact()` and `openVolume()` stream through a 64 KiB buffer (avoiding whole-file RAM spikes), while the live dataset itself still fits in RAM. Keep `Volume` sized to working state and place large historical payloads in `SegmentStore`.
- **Memory & key quotas (`maxBytes`, `maxKeys`) & OS OOM:** `maxBytes` strictly caps `BlockArena` payload bytes (`CowStats.liveBytes`); `maxKeys` strictly caps total live keys (`CowStats.liveKeys`, including 0-byte values and `Collection[T]` secondary-index entries, enforced across writes, batches, `applySnapshot`, and reopen). Neither caps buffered `pendingOps` before flush. Arena value-block allocations return `cowFull` cleanly on libc OOM (batch commits pre-allocate blocks before WAL write or RAM mutation so a failed batch leaves zero partial changes); internal B-tree/state libc allocations raise `OutOfMemDefect` on OS/cgroup OOM.
- **Single-leader replication:** `exportFrames` / `applyFrames` / `exportSnapshot` / `applySnapshot` provide single-leader log shipping to standby followers, not distributed consensus or automatic failover.
- **Local filesystems only:** `flock` locking and ordered `fsync` barriers require a local filesystem. Network filesystems (NFS, SMB) do not provide equivalent guarantees and are unsupported.
- **No built-in encryption at rest:** `nim-cow` stores value bytes as given. Use OS full-disk encryption (LUKS, FileVault, BitLocker) or encrypt payloads inside `openCollection`'s custom `encode`/`decode` procs.
- **`preadIndexBody` and `injectBitRot`:** `preadIndexBody` reads a slice of a sealed `.idx` body without verifying the whole-file CRC32C (use `readIndex` when full verification is required). `injectBitRot` (`cow/testing`) mutates a stored block in place for tests and must not run concurrently with readers on that block.
- **Transaction scope:** `VolumeTx` / `transact` / `withTx` validate point reads (`exists`, `readBytes`, `readString`, `readVal`) on raw `Volume` keys using `(existed, version, slot, gen, bindSeq)`. Because `bindSeq` advances on every write, even deleting and re-cloning the exact same block triggers a conflict. Range-scan predicate serializability and multi-record `Collection[T]` transactions are not provided.
- **Single-key CAS:** `putIfVersion` checks a key's version (which resets to `1` after deletion); `putIfEntry` checks `(version, bindSeq, slot, gen)` from `stat`, rejecting any intervening write including delete-and-reclone ABA.
- **Nested `Collection[T]` writes:** invoking a `Collection` write (on any namespace) inside `col.update`'s `modifier` or inside a volume hook fired by a `Collection` write immediately returns `cowInvalidArg` rather than risking AB-BA deadlock. Every `Collection` commit also checks `replaceEpoch`, failing with `cowVersionMismatch` if `crash()` or a snapshot install replaced volume state while the namespace lock was held.

### Locking & Concurrency Behavior

1. **`Volume` reads, writes, `flush()`, and streaming `compact()`:**
   - **Two-tier `writeLock -> st.lock` concurrency:** `Volume` separates its outer `writeLock` (serializing mutations, `alloc()`, WAL appends, `fsync`, WAL tail compaction, `exportFrames()`, and `exportSnapshot()`) from its inner state lock (`st.lock`, guarding brief in-RAM B-tree/arena metadata transitions).
   - **Lock-free scans & cursors:** `VolumeCursor` traversal (`seek`, `next`, `prev`, `key`, `handle`) as well as `keys()`, `scanRange()`, and `countRange()` walk an O(1) pinned immutable CoW B-tree root **lock-free**.
   - **Pure readers (`readView`, `readBytes`, `readString`, `exists`, `stat`, `lookup`, `keys`, `scanRange`, `countRange`, `snapshot`, `openCursor`, `stats`)** acquire only `st.lock` briefly (and run CRC32C verification + `readView` visitors completely unlocked), so they **never block on writer `fsync()`, WAL append, WAL tail compaction, `exportFrames()`, or `exportSnapshot()`**.
   - **`flush(sync = true)` and `durSync` writes (multi-writer group commit):** On multi-threaded disk volumes (`--threads:on`), concurrent waiting synced callers (`put`/`putRef`/`putVal`, `del`, `commit(..., flushNow = true, sync = true)`, `VolumeTx.commit(..., flushNow = true, sync = true)`, and `flush(sync = true)`) queue on a disjoint leaf `groupLock` and elect a leader that validates every request in FIFO order (isolating individual `cowFull`/`cowVersionMismatch` errors without aborting valid peers), builds one combined CRC32C WAL frame, executes a single `write` + `osSync` under `writeLock`, and applies live RAM mutations only after `fsync` succeeds. `st.lock` stays released across disk writes and `fsync()` whenever `maxBytes == 0` OR current quota headroom covers the batch's worst-case allocation (only holding `st.lock` when `maxBytes > 0` AND a tight patch or multi-op batch depends on in-place updates or intermediate block frees to stay within quota).
   - **`compact()`** (on healthy directory volumes, including `autoCompactWalBytes`) pins an O(1) internal CoW snapshot under `st.lock`, then **streams `snapshot.cow.tmp` and `osSync` completely unlocked** using a 64 KiB rolling-CRC buffer and 64-block batched reader pins. Concurrent readers, writers, and `flush()` calls continue unblocked; Phase 3 takes `writeLock` to run the atomic `rename` + `fsyncDir` and WAL truncate/trim (`wal.cow.tmp -> fsync -> rename -> fsyncDir`) while keeping `st.lock` released during disk I/O so readers stay unblocked. Exclusive whole-volume operations (`compact`, `crash`, `applySnapshot`, `close`) serialize cleanly on `compactCond`.
   - **Opt-in live external tamper checks (`verifyExternalChanges`):** By default (`verifyExternalChanges = false`), `openVolume` and `openSegmentStore` rely on exclusive `<dir>/.lock`, per-record/per-frame CRC32C, and open/recovery/compact/export/seal verification so hot-path `flush`, `append`, and `read` stay single-syscall. Pass `verifyExternalChanges = true` in hostile directories where external processes may unlink or replace live files beneath `<dir>/.lock`.
2. **`SegmentStore` symmetric two-tier `writeLock -> st.lock` & unlocked reads:**
   - **Two-tier writer/reader separation:** Mirroring `Volume`, `SegmentStore` separates its outer `writeLock` (serializing `append`, `syncSegment`, `sealIndex`, `writeMeta`/`saveZoneMaps`, `dropSegment`, `iterRecords` setup/recovery, `crash`, and `closeChecked` teardown) from its inner state lock (`st.lock`, guarding brief in-memory size/incarnation maps, read-FD LRU pins, and lifecycle state). Disk writes, `osSync`, and `fsyncDir` run under `writeLock` with `st.lock` unlocked, so concurrent `SegmentStore.read()`, `readIndex()`, `preadIndexBody()`, `readMeta()`, `hasMeta()`, and metadata queries never stall on cold-archive `fsync()`.
   - **Unlocked concurrent reads:** `SegmentStore.read()` acquires `st.lock` briefly to validate bounds and pin a refcounted `ReadFdBox` from the configurable bounded read-FD LRU (`maxOpenReadFds`, default `64`), then executes `pread()` and CRC32C verification **completely unlocked** (adding `verifyDataFile` checks when `verifyExternalChanges = true`, with live in-flight append size awareness so concurrent unlocked appends are distinguished from external tampering). Sidecar reads (`readIndex`, `preadIndexBody`, `readMeta`, `hasMeta`) pin `activeReads` under `st.lock` and execute disk I/O + CRC32C unlocked as well. `closeChecked()`, `crash()`, and Windows `dropSegment()` release `writeLock` before waiting on `closeCond` so in-flight reads and re-entrant `iterRecords` callbacks drain cleanly without AB-BA deadlocks.
3. **Shutdown drain (`csClosing`):**
   - Once `closeChecked()` / `close()` begins, new mutating calls are immediately rejected with `cowClosed`. In-flight hooks and active `compact()` / `read()` operations drain before `onClose` finishes, descriptors close, and `<dir>/.lock` is released.
   - `flush(sync = true)` tracks `walSynced` and `walDirSynced`, so calling `flush(sync = true)` or `closeChecked()` after an unsynced flush or failed directory sync retries the pending `fsync` / `fsyncDir` even when `pendingOps == 0`.
4. **Thread-local wrappers:**
   - `Volume`, `SegmentStore`, `VolumeMux`, and `SegmentMux` are libc-backed off-GC handles safe to clone and share across OS threads even without `-d:useMalloc`.
   - `Collection[T]`, `VolumeCursor`, and `VolumeTx` are thread-local Nim `ref` objects: open one `Collection[T]` per worker thread on the shared `Volume`, and close/abort cursors and transactions on the thread that created them.
5. **Schema evolution in `cow/codec`:**
   - `object` values (including `case` objects) serialize as RFC 8949 CBOR maps keyed by field name. Adding fields with valid zero defaults, removing retired fields, reordering fields, Nim style-only renames (`user_id` ↔ `userId`), and integer widening decode cleanly without migrations. Missing fields without a valid zero default (`range[1..10]`, holey enums without `0`), incompatible wire types (`int64` ↔ `float64`/`enum`/`string`), out-of-range integers (`-1` → `uint64`), and fields from inactive `case` branches fail cleanly with `cowCodec`. Type changes or semantic renames require a custom versioned codec or namespace migration.

### Failure-Mode Matrix

Verified in CI under `-d:cowFaultHooks` syscall fault injection + mini-ALICE POSIX crash-reordering synthesis (`tests/test_cow_crash_model.nim`), real multi-process OS `SIGKILL` / `TerminateProcess` crash torture (`tests/test_cow_sigkill.nim`), deterministic `crash(corruptTail = true)`, ASan+LSan, and TSan *(note: kernel block-layer / hardware power-cut suites such as `dm-flakey` or CrashMonkey are outside in-repo CI)*:

| Failure event | On-disk & in-RAM behavior | Recovery |
| --- | --- | --- |
| **`SIGKILL` / power cut mid-`wal.cow` append** | Partial EOF frame fails independent `headerCrc` or payload CRC32C. | Streaming `openVolume` truncates only the torn tail via `ftruncate` + `fsync`; all earlier flushed frames survive. |
| **Mid-file disk bit-flip in `wal.cow`** | `headerCrc` distinguishes torn EOF from mid-file corruption. Obsolete corruption strictly `<= snapshot.cow`'s sequence number is ignored when `snapshot.cow` is intact. | Live mid-WAL corruption is refused loudly with `cowCorrupt` (copy directory offline before considering `recoverCorruptWal(dir)`). |
| **Power cut mid-`compact()` or mid-WAL-trim** | `snapshot.cow.tmp` / `wal.cow.tmp` is incomplete; prior `snapshot.cow` + `wal.cow` remain intact. | `openVolume` removes stale `*.tmp` files and replays cleanly. |
| **Power cut or error mid-`applySnapshot`** | Forward installs sync the directory after renaming `snapshot.cow.tmp` and before truncating `wal.cow` (even when `sync = false`). Two-phase installs keep `rollback.cow` until it replaces `snapshot.cow`, emptying `wal.cow` only after `fsyncDir` commits `rollback.cow`. If that sync fails and `rollback.cow` cannot be unlinked, the install remains pending (RAM shows the new image while WAL writes pause). | `compact()` or reopen syncs the directory first, then empties `wal.cow` and renames `rollback.cow`, guaranteeing recovery lands cleanly on either the old or new state. |
| **Torn `CSEG` header write (power cut during segment tail repair)** | Tail repairs write the incremented `tailTruncCount` into only one of the two alternating header slots, keeping the other slot intact. | Reopen selects the valid slot, writable open mirrors it over the damaged slot, and recovery re-runs cleanly; `segs.verify()` reports a single damaged slot (`cowCorrupt`) until repaired. |
| **Failed `osSync` (`EIO`, fsyncgate)** | On Linux, dirty pages may be evicted after failed `fsync` so a retry can falsely return `0`. Both `Volume` WAL and `SegmentStore` immediately **poison** the affected writer and close its fd on `osSync` error. | Blind `flush()` / `syncSegment()` retries are refused (`cowIo`). Heal `Volume` with `vol.compact()` (fresh `snapshot.cow` + WAL reset) or reopen; heal `SegmentStore` via reopen/`iterRecords` or `dropSegment()`. |
| **`fsyncDir` failure (`EROFS` / `EIO`)** | Never swallowed (`EINVAL`/`ENOTSUP` tolerated only on virtual filesystems). `walDirSynced` stays `false` and `durableFrameSeq` does not advance until `fsyncDir` succeeds. Failed `createDir` syncs clean up newly created empty directories; failed `deleteMeta(sync = true)` syncs remain flagged. | Propagated to caller; retried automatically on subsequent `flush(sync = true)` or `closeChecked()`. Reopening an empty store resyncs its parent; `deleteMeta(name, sync = true)` (even for an absent name) and `syncAll()` retry pending directory syncs. |
| **`deleteMeta` on Windows** | `fsyncDir` is a no-op on Windows, and NTFS commits `DeleteFileW` to its metadata journal asynchronously, so an immediate power cut can resurrect a deleted file. | For immediate delete durability on Windows, overwrite with `writeMeta(..., sync = true)` (`MoveFileExW` + `MOVEFILE_WRITE_THROUGH`), e.g. with an empty tombstone body. |
| **`ENOSPC` / `EIO` during write** | Checked raw-FD write rolls back (`ftruncate`), poisoning writer if rollback itself fails. Under `durSync`, `durBuffered`, or `flushNow = true`, live RAM is untouched. | Healthy and retryable after freeing disk space if rollback succeeded; `vol.compact()` or reopen heals poisoned state. |
| **`ENOSPC` / `EIO` during `autoCompactWalBytes` compaction** | The triggering flush succeeds; auto-compaction backs off until `wal.cow` grows by another `autoCompactWalBytes` (or an explicit `compact()` succeeds). An explicit `compact()` exposes the OS error via `CowError.osCode`. | Primary write/flush path stays healthy without retry storms. |
| **Silent RAM bit-flip (`verifyOnRead = true`)** | Block CRC32C verified unlocked during `readView` / `readBytes` and before `compact()` / `patch()` / `link()`. | Returns `cowBitRot` and increments `stats().bitRotDetected`; never certifies damaged bytes into a snapshot. |
| **Caller drops last handle without `close()`** | `=destroy` runs `onClose` automatically when `closeState == csOpen`, but no flush (like `closeDiscard()`), because it can run while an exception unwinds. Buffered `durManual` writes are lost, as in a crash. | Worker threads join and multiplexers close cleanly (call `closeChecked()` on graceful shutdown to inspect errors). |

---

## 3. Composing Production Stacks (`VolumeMux` & `SegmentMux`)

Mount independent policies in `VolumeMux` or `SegmentMux`:

```nim
import cow, cow/hooks

let mux = newVolumeMux(onError = myErrorReporter, errorCtx = errCtx)
let shipId  = mux.add(myWalShipper, name = "wal-shipper", priority = -10).get()
let flushId = mux.add(coalescedFlush(maxOps = 64), name = "flusher", priority = 0).get()
let metId   = mux.add(myMetricsHook, name = "metrics", priority = 100, critical = false).get()

# `coalescedFlush` needs buffered writes (`durManual`). The built-in
# compaction runs at 4 MiB, after the `onFlush` hooks of the same flush.
let vol = openVolume(
  "data/peers",
  VolumeConfig(durability: durManual, autoCompactWalBytes: 4 shl 20, hooks: mux.toHooks()),
).get()
let peers = openCollection[PeerInfo](vol, "peers", peerIndexes).get()

peers.put(peerId, peerInfo).get()
vol.closeChecked().get()
```

- **`critical = false`:** non-critical observers are fault-isolated across `Attach`, `Write`, `Append`, and `Close`; errors route to `onError` without aborting caller operations or `openVolume`.
- **Priority order & LIFO teardown:** slots run in ascending `(priority, insertionOrder)` on attach/events and pop one-by-one in strict reverse order during `onClose` so lower-priority shippers (`-10`) remain active to receive final frames flushed by higher-priority flushers (`0`).
- **Compaction vs. replication:** the built-in `autoCompactWalBytes` compaction runs after the `onFlush` hooks of the same flush, so a shipper exports each frame before the WAL is compacted. Under concurrent multi-thread flushes or explicit `vol.compact()`, shippers must still handle `cowSeqGap` from `exportFrames` via `exportSnapshot()` + `applySnapshot()`.
- **Runtime controls:** `mux.setEnabled(id, false/true)` pauses/resumes event callbacks (not `onClose` teardown); `mux.add` attaches live; `mux.detach(id)` drains active callbacks, runs `onClose`, and destroys the slot safely; `mux.list()` exposes per-slot `calls`, `errors`, `hasError`, and `lastErrorKind`.

---

## 4. Custom Policy Patterns

Because callbacks execute outside internal store locks, custom policies stay compact:

### Pattern A — Time-Bounded Background OS-Thread Flusher

1. In `onAttach(ctx, v)`: store `volId = v.id()` (a weak reference, so the hook does not keep the volume open) and start a worker thread waiting on a `Lock` + `Cond` (or sleep interval).
2. In `onWrite(ctx, v, ev)`: mark `dirty = true` under the flusher's lock.
3. In the worker loop: resolve `let vr = volumeById(volId); if vr.isOk: discard vr.value.sync()` and alert on errors. An application thread that owns the volume gets the `Volume` itself in its thread argument; `volumeById` is for this weak-reference hook pattern.
4. In `onClose(ctx, v)`: set `stopFlag = true`, signal `cond`, `joinThread(worker)` (the worker must exit by dropping its handle without calling `v.close()`), then call one final `v.flush(sync = true)`.

See `makeBgFlusher` in [tests/test_cow_hooks.nim](../tests/test_cow_hooks.nim) for a TSan-verified implementation.

### Pattern B — Single-Leader WAL Log Shipping

1. Mount at `priority = -10`, hooking both `onFlush` and `onCompact`, and serialize outbound shipping under a small lock.
2. On `onFlush(ctx, v, ev)`: skip if `not ev.synced` or `ev.seqNo <= lastShippedSeq`; call `v.exportFrames(sinceSeq = lastShippedSeq, maxBytes = ...)` (uses an in-memory per-frame WAL offset index for O(newBytes) `pread` and captures the `WalExport` `(bytes, lastSeq)` atomically under the volume write lock). By default it exports only frames that `fsync` made durable, so a standby never holds a frame that a leader power loss can erase. Advance `lastShippedSeq = exp.value.lastSeq` only after the standby applies `exp.value.bytes`.
3. On `onCompact(ctx, v, ev)` (when `ev.seqNo > lastShippedSeq`) or `cowSeqGap` (a compacted WAL, or a standby of another history): ship `let snap = v.exportSnapshot().get()` -> `follower.applySnapshot(snap.bytes)` -> advance `lastShippedSeq = snap.snapSeq`, then immediately call `exportFrames(sinceSeq = snap.snapSeq)` to ship any frames written concurrently during the export. `exportSnapshot` returns a durable image and its sequence atomically: `snapshot.cow` when it holds the last frame, and else an image of the live state, also before the first `compact()`.
4. Copy exported bytes onto an async queue inside the hook so network RTT never stalls local writers.

### Pattern C — Durability Waiters (`VolumeWriteEvent.writtenFrameSeq` / `durableFrameSeq`)

```nim
let targetSeq =
  if ev.pendingOps == 0: ev.writtenFrameSeq       # already in a frame (durSync / durBuffered / flushNow)
  else: ev.writtenFrameSeq + 1'u64                # buffered; next flush writes it
```

`ev.durableFrameSeq` is the last frame that `fsync` made durable, so the write is durable once `durableFrameSeq >= targetSeq`. Wake waiters with `targetSeq <= ev.seqNo` in `onFlush` when `ev.synced == true` (or when `v.stats().durableFrameSeq >= targetSeq`); fail remaining waiters on `onCrash` (`targetSeq > recoveredSeq`) or `onClose`.

### Hard Rules for Custom Hooks

1. **No Nim GC heap references in cross-thread `ctx`:** allocate shared hook `ctx` via C `malloc`/`calloc`/`free` (`{.importc, header: "<stdlib.h>".}`) and use `std/atomics` or `std/locks` for shared counters/flags.
2. **Signatures:** every callback is `{.nimcall, gcsafe, raises: [].}`.
3. **Teardown:** worker threads joined inside `onClose` must exit by dropping their handle copy, never calling `close()`.
4. **No unguarded recursion or same-namespace `Collection` re-entry (depth limit `64`):** mutating the same raw `Volume` inside `onWrite` (or `SegmentStore` inside `onAppend`) won't deadlock, but an unguarded loop will recurse; per-thread re-entrant hook tracking (`MaxTlsHookStack`) is bounded to 64 nested active hook scopes. However, `VolumeHooks` callbacks triggered by a `Collection[T]` mutation (`put`, `putBatch`, `del`, `delBatch`, `rebuildIndex`) still run while that collection's non-reentrant per-namespace write lock is held — never invoke mutating `Collection` operations or `openCollection` on the **same** `(Volume, namespace)` from a `VolumeHooks` callback (raw `v.flush()`, `v.exportFrames()`, and `v.stats()` remain safe).
5. **Cleanup on early abort:** if you construct a hook (`coalescedFlush()`, `mux.toHooks()`, `chain*Hooks()`) and abort before passing it to `open*` / `add`, call `destroy(h)`.

---

## 5. Operational Runbook

`nim-cow` is an embedded library (no daemon or server). For stopped directories, use `tools/cowctl.nim` (`nimble cowctl` builds `build/cowctl`). For live services, expose thin `admin verify` and `admin backup` endpoints calling the library directly:

- **`cowctl` CLI (zero extra dependencies):** `cowctl info <dir>` prints lineage, frame sequences, key count, RAM/disk usage, and discovered collections. `cowctl verify <dir>` scrubs a volume or segment store (`--volume`, `--segments`) and exits `1` on any defect. `cowctl keys` and `cowctl dump --format jsonl|json|diag` (`--prefix`, `--hex-prefix`, `--limit`) display tuple keys and CBOR values without Nim schemas (ready to pipe into `jq`). `cowctl wal <dir>` lists frames with UTC timestamps and operations; `backup`, `compact`, `seg-info`, and `seg-verify` cover maintenance. `info`, `keys`, and `dump` also inspect `backupTo` snapshot images taken from live writers.
- **Lock owner diagnostics (`cat <dir>/.lock`):** an active writer records `pid=<PID>\n` inside `.lock` on a best-effort basis for operators. Locking relies solely on the OS lock and the text remains after exit, so verify the PID is still running before acting on it.
- **Telemetry (`vol.stats()`):** exposes `estimatedRamBytes`, `diskBytes` (`snapshotBytes + walBytes`), and monotonic counters (`flushCount`, `fsyncCount`, `compactCount`, `txCommits`, `txConflicts`, `groupCommitBatches` — e.g., compare `fsyncCount` against writes to measure group-commit batching).
- **Schema-free payload inspection (`cowInspectObject`, `cowCborToJson`, `cowCborToDiag`):** inspect stored `Collection[T]` or `cowEncode` payloads without Nim type definitions by iterating `vol.openCursor()` and calling `cowInspectObject(bytes)` (field names, CBOR kinds, raw bytes), `cowCborToJson(bytes)` (`std/json`), or `cowCborToDiag(bytes)` (RFC 8949 diagnostic notation).
- **Schema-free key inspection (`formatTuple`, `inspectTuple`):** `Collection[T]` keys and pure `KeyEncoder` keys (without `addRaw`) are FoundationDB tuples; `formatTuple(key)` renders them (e.g., `("users", "i", "by_age", 1, 42, "alice")`) and `inspectTuple(key)` returns typed `TupleAtom`s.
- **Byte-level format (`docs/FORMAT.md`):** documents every v1 header, record, and checksum with hex dumps. Unrecognized newer versions or flags behind a valid checksum return `cowUnsupportedFormat` without modifying disk.
- **Zone map inspection (`cowCborToJson`):** zone map manifests are standard CBOR — `cowCborToJson(segs.readMeta("zonemaps").get())` displays `format`, `version`, segment fingerprints, `stale` flags, ranges, and Bloom bitsets.
- **Secondary index verification (`Collection.verifyCollection`):** verifies the catalog, decodes every primary record, and confirms an exact 1:1 match with every secondary index entry (catching missing or orphan rows). Repair drift atomically with `col.rebuildAllIndexes()`.
- **`openVolume` refuses to start with `cowCorrupt` (mid-WAL bit-flip):**
  1. Copy the entire directory (`snapshot.cow`, `wal.cow`) to a forensic backup first. Run `cowctl verify <dir>` (or `scrubVolumeDir(dir)`) to list all damaged files and frames.
  2. If a healthy standby replica exists, prefer reseeding from its `exportSnapshot()`.
  3. If this node is the sole copy and losing frames at/after the corruption offset is acceptable, open once with `recoverCorruptWal(dir)`, run `discard vol.compact().get()`, and verify invariants with `verifyCollection()`. The cut applies only to that open; subsequent `openVolume` calls reject future damage again.
- **Disk full (`cowFull`) or poisoned writer (`cowIo` after failed `osSync` or rollback):**
  1. Free disk space.
  2. For a poisoned `Volume` WAL: call `discard vol.compact().get()` (writes a fresh streaming `snapshot.cow` and resets `wal.cow`, clearing `walPoisoned` live) or reopen.
  3. For a poisoned `SegmentStore` segment: repair live with `s.iterRecords(segId, ...)` (if unsealed), reopen the store, or `dropSegment(segId)` if expendable.
- **`cowSchemaMismatch` on startup:** declared `Collection` indexes or `IndexDef.version` changed without `autoSyncIndexes = true`. Reopen with `autoSyncIndexes = true` for a crash-atomic shadow-generation index rebuild.
- **Hot `Volume` backup (`vol.backupTo(path)`):** streams a CRC32C-verified `CSNP` image through a 64 KiB buffer into a unique `O_EXCL`/`CREATE_NEW` temp file (`path & ".tmp." & <16 hex>`), syncs, renames, and syncs the parent directory without blocking readers or writers or truncating `wal.cow`. Rejects paths aliasing live volume files (via symlinks, hard links, or case-insensitive equivalents) and cleans up only its own temp file on error. Seals any unflushed writes into one WAL frame first and returns that frame sequence.
- **Hot `SegmentStore` backup (`segs.backupTo(dir)`):** streams each `.dat` up to its committed size via an independent descriptor (never blocking writers), verifies `.idx` and `.meta` CRCs, skips concurrently dropped segments, and retries segments altered by tail repairs. Stages into a unique sibling `.tmp.<16 hex>` directory and renames atomically into `dir` (which must not exist or must be empty, and must not alias or lie inside the store). For a consistent Volume + SegmentStore pair, back up the `Volume` holding `SegmentLoc`s first, then the `SegmentStore`, so every backed-up locator resolves in the segment backup (unless dropped in between).
- **Restore from backup (`applySnapshotFromFile`):** call `vol.applySnapshotFromFile(path)` on a volume with no unflushed writes (pass `allowRollback = true` when moving to an older sequence or different history). Verifies header and footer CRC32C, streams through a 64 KiB buffer, installs via the crash-atomic `applySnapshot` protocol (writing the verified CRC as footer and returning `cowCorrupt` if the source changed mid-copy), and returns the installed sequence for resuming `exportFrames(sinceSeq = ...)`. To seed a brand-new directory instead, copy the image directly to `<dir>/snapshot.cow`.
- **Live bit-rot scrubbing (`verify`):** `vol.verify()` checks every live RAM block CRC32C and streams `snapshot.cow` and `wal.cow` without holding `writeLock` (restarting on concurrent compaction and falling back to `writeLock` after 4 restarts); `segs.verify()` streams every `.dat`, `.idx`, and `.meta`. Neither mutates disk. Any `cowBitRot`/`cowCorrupt` error identifies the damaged file (or key + arena slot in RAM); verify backups before restoring.
- **Offline directory scrubbing (`scrubVolumeDir`, `scrubSegmentStoreDir`):** validates stopped directories without opening them or modifying disk — even directories that `openVolume`/`openSegmentStore` reject — returning all defects in `report.issues` and recoverable torn-tail bytes in `report.tornTailBytes`. `verifyVolumeDir`/`verifySegmentStoreDir` return the first defect as an error; active writers return `cowAlreadyLocked`.
- **Offline read-only inspection:** stop the writer and run `cowctl info <dir>`, or open with `openVolumeReadOnly(dir)` / `openSegmentStoreReadOnly(dir)`. Read-only opens change zero bytes on disk (never creating `.lock`, removing `*.tmp`, finalizing `.drop`/`rollback.cow`, or truncating torn tails — recovering in memory only), so they work on read-only mounts and `chmod a-w` copies. While a writer is live, use `backupTo` instead.
- **Standby followers and `Collection[T]`:** opening a `Collection` against a matching catalog never writes, keeping standby followers safe under `applyFrames`. Pass `readOnly = true` on follower handles to block accidental writes and catalog creation. Orphan index generations are pruned only via `autoSyncIndexes = true`, `rebuildAllIndexes`, or `col.cleanupOrphanGenerations()` on the leader.
