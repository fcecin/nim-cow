## `Volume` — Copy-on-Write persistent shared memory (`cow/volume.nim`).
##
## Provides an embedded, off-GC, single-process persistent key-value store:
## 1. **Shared libc memory across OS threads:** 24-byte generational POD
##    `BlockRef` handles and 16-byte `SnapId` handles. All shared storage state
##    (arena blocks, persistent CoW B-tree nodes & byte keys, WAL buffers, and
##    locks) lives in libc `malloc`/`calloc`/`free` memory — no thread-local
##    Nim GC heap ownership, even without `-d:useMalloc`.
## 2. **O(1) MVCC snapshots, clones, and OCC transactions:** `snapshot()` shares
##    immutable B-tree roots in O(1); `clone` shares physical blocks in O(1);
##    `patch` mutates in place when unshared (advancing `gen`) or copies on
##    write when shared; `beginTx`/`transact` provide serializable multi-key
##    optimistic transactions with ABA-free read-set checks.
## 3. **Crash-durable raw-FD persistence:** checked OS-descriptor CRC32C WAL
##    (WAL-before-RAM with `fsync` by default; see `Durability`, `flush`, and
##    `sync`), streaming non-blocking CoW snapshots (`compact`) with atomic WAL
##    tail compaction, streaming disk recovery (`openVolume`), rollback plus
##    fsync-error poisoning, and single-leader log shipping
##    (`exportFrames`/`exportSnapshot`/`applyFrames`/`applySnapshot`).
##    Deterministic fault injection (`crash`, `injectBitRot`) lives in
##    `cow/testing`.
## 4. **Operations:** `verify` scrubs a live volume, `scrubVolumeDir` and
##    `verifyVolumeDir` scrub a directory offline without opening it,
##    `decodeFrames` parses a `CWAL` byte stream, and `stats` returns
##    `CowStats` metrics.

{.push raises: [].}

import std/[atomics, importutils, locks, monotimes, os, sets, tables, typetraits]
from std/strutils import toHex, toLowerAscii
from std/times import getTime, nanosecond, toUnix
import ./[codec, crc32, types]
import ./private/btree
import ./private/[arena, cmem, errors, fsops, ids, layout, prefix, wal]

export types except cowErrResult, toRawKey

# `volume` makes and reads the private fields of the handles and batches.
privateAccess(BlockRef)
privateAccess(SnapId)
privateAccess(WriteBatch)

type
  LiveEntry = object
    slot: uint32
    size: uint32
    gen: uint64
    version: uint64 ## Persisted volume-wide monotonic modification revision (`nextModRev`).

  SnapDataObj = object
    root: BTreeNode[string, LiveEntry]
    count: int
    openedAtNs: int64
    frameSeq: uint64
    releasedByUser: bool
    activeCursors: int
    memRefs: Atomic[int]

  SnapData = ptr SnapDataObj

  SnapSlot = object
    id: uint64
    data: SnapData

  NsLockBox* = object
    lock: Lock
    cond: Cond
    sharedCount: int
    exclusive: bool
    exclusiveWaiters: int
    sharedWaiters: int
    sharedGrants: int ## Waiting shared callers granted a turn before the next exclusive waiter.
    nextTicket: uint64    ## FIFO ticket assigned to the next exclusive caller.
    servingTicket: uint64 ## Ticket of the exclusive caller allowed to enter next.

  NsLockSlot = object
    ns: CBytes
    box: ptr NsLockBox

  PendingOps = object
    ## Off-GC encoded op buffer paired with its op count so the two stay in sync.
    buf: CBuf
    count: int

  TxReadEntry = object
    existed: bool
    version: uint64

  GroupCommitKind = enum
    gckPut
    gckDel
    gckBatch
    gckTx
    gckFlush
    gckInc ## `inc`: the leader computes the value and writes it as a `Put` op.

  GroupCommitReq = object
    next: ptr GroupCommitReq
    kind: GroupCommitKind
    keyPtr: ptr UncheckedArray[char]
    keyLen: int
    dataPtr: ptr UncheckedArray[byte]
    dataLen: int
    opsPtr: ptr UncheckedArray[WalOp]
    opsLen: int
    txStartEpoch: uint64
    txReadSet: ptr Table[string, TxReadEntry]
    checkEpoch: bool    ## `gckBatch`: refuse the batch if `stateEpoch != expectEpoch`.
    expectEpoch: uint64
    deferAutoCompact: ptr bool ## Non-nil when caller runs auto-compaction after releasing outer locks.
    allowDuringClosing: bool
    accepted: bool
    noOp: bool
    dependedOnBatch: bool
    done: bool
    err: CError
    outHandle: BlockRef
    outExisted: bool
    outSeq: uint64
    incDelta: int64 ## `gckInc`: the value to add.
    incBytes: array[8, byte] ## `gckInc`: the new value (little-endian `int64`) that the leader computed.
    outInc: int64 ## `gckInc`: the new value.
    reservedWriteHook: bool
    stagedOff: int ## Index of this request's first reserved block in the leader's staging list.
    writeEv: VolumeWriteEvent

  VolumeWriteKind* {.pure.} = enum
    ## Kind of mutation that triggered `VolumeHooks.onWrite`.
    Put
    Patch
    Clone
    Del
    DelRange
    Commit

  VolumeWriteEvent* = object
    ## Stack-allocated snapshot of volume metrics captured atomically right
    ## after a mutation commits to RAM (and before `VolumeHooks.onWrite` runs
    ## outside the volume lock).
    kind*: VolumeWriteKind
    opCount*: int          ## Ops added by this call (e.g. `batch.ops.len` for `Commit`).
    pendingOps*: int       ## Total uncommitted ops buffered for the next `flush()`.
    pendingBytes*: int64   ## Total uncommitted encoded WAL bytes currently buffered.
    writtenFrameSeq*: uint64 ## Last WAL frame written (this write targets `>= writtenFrameSeq + 1`).
    durableFrameSeq*: uint64 ## Last WAL frame that `fsync` made durable (`<= writtenFrameSeq`).
    walBytes*: int64       ## Current `wal.cow` size in bytes.
    snapshotBytes*: int64  ## Current `snapshot.cow` size in bytes.
    liveBytes*: uint64     ## Current live RAM arena bytes.
    maxBytes*: uint64      ## Configured `maxBytes` quota (`0` = unlimited).
    liveSnapshots*: int    ## Currently pinned `SnapId` snapshots.

  VolumeFlushEvent* = object
    ## Snapshot of durability metrics emitted right after a WAL frame is sealed
    ## by `flush()`, `commit(flushNow = true)`, or `compact()`'s pre-flush.
    seqNo*: uint64         ## Durable WAL frame sequence number just sealed.
    opsFlushed*: int       ## Number of ops committed in this WAL frame.
    frameBytes*: int64     ## Encoded CRC32C WAL frame length in bytes.
    walBytes*: int64       ## `wal.cow` byte size immediately after appending this frame.
    snapshotBytes*: int64  ## Current `snapshot.cow` byte size.
    synced*: bool          ## `true` if `fsync` was requested and completed.

  VolumeCompactEvent* = object
    ## Snapshot of compaction metrics emitted right after `compact()` (or
    ## automatic WAL compaction during `flush()`) writes a new snapshot.
    seqNo*: uint64         ## Durable sequence number captured in `snapshot.cow`.
    snapshotBytes*: int64  ## New `snapshot.cow` size in bytes.
    liveKeys*: int         ## Live key count in the compacted snapshot.
    liveBlocks*: int       ## Live deduplicated block count in the snapshot.
    liveBytes*: uint64     ## Live RAM arena bytes at snapshot time.
    autoCompacted*: bool   ## `true` if triggered automatically by `autoCompactWalBytes`.

  Volume* = object
    ## Copyable, thread-safe handle to a shared persistent Copy-on-Write volume.
    ## Each copy holds an atomic reference, so pass a `Volume` directly to
    ## `createThread` in the thread argument.
    raw: ptr VolumeState

  VolumeHooks* = object
    ## Bare-metal Layer 0 POD callback table (`supportsCopyMem == true`, zero
    ## Nim GC references) attached once at `openVolume`.
    ##
    ## Every callback runs **outside** the volume's internal lock, so hooks may
    ## freely invoke `v.flush()`, `v.compact()`, `v.exportFrames()`, `v.stats()`,
    ## etc. without deadlocking. Compose multiple hooks with
    ## `chainVolumeHooks` (`cow/hooks.nim`). Note that hooks triggered during a
    ## `Collection[T]` mutation still execute inside that collection's
    ## per-namespace write lock and must not re-enter mutating `Collection`
    ## methods or `openCollection` on the same `(Volume, namespace)`.
    ##
    ## Threading contract: if `onClose` joins a background worker thread owned
    ## by the hook, that worker thread must exit by dropping its handle copy
    ## without calling `v.close()` (otherwise the worker would wait on the
    ## in-progress `close()` that is joining it).
    ctx*: pointer
    onAttach*: proc(ctx: pointer, v: Volume): Result[void, CowError] {.nimcall, gcsafe, raises: [].}
    onWrite*: proc(ctx: pointer, v: Volume, ev: VolumeWriteEvent): Result[void, CowError] {.nimcall, gcsafe, raises: [].}
    onFlush*: proc(ctx: pointer, v: Volume, ev: VolumeFlushEvent) {.nimcall, gcsafe, raises: [].}
    onCompact*: proc(ctx: pointer, v: Volume, ev: VolumeCompactEvent) {.nimcall, gcsafe, raises: [].}
    onCrash*: proc(ctx: pointer, v: Volume, recoveredSeq: uint64) {.nimcall, gcsafe, raises: [].}
    onClose*: proc(ctx: pointer, v: Volume): Result[void, CowError] {.nimcall, gcsafe, raises: [].}
    onDestroy*: proc(ctx: pointer) {.nimcall, gcsafe, raises: [].}

  VolumeCounters = object
    ## The counters of `CowStats` from `flushCount` to `groupCommitBatches`.
    ## Each change is an atomic add, so a thread needs no lock to count.
    flushes: Atomic[uint64]
    fsyncs: Atomic[uint64]
    compactions: Atomic[uint64]
    autoCompactFailures: Atomic[uint64]
    txCommits: Atomic[uint64]
    txConflicts: Atomic[uint64]
    groupCommitBatches: Atomic[uint64]

  SnapBase = object
    ## Identity of the snapshot file that the live state uses as its base.
    size: int64          ## Image size in bytes (`0` if no snapshot exists).
    crc: uint32          ## Stored footer CRC32C.
    lineageId: uint64    ## Lineage ID in the snapshot header (`0` if none).
    lastFrameSeq: uint64 ## `lastFrameSeq` in the snapshot header (`walBaseSeq`).

  VolumeState = object
    id: uint32
    dir: CBytes
    dirLock: DirLock
    writeLock: Lock ## Outer lock serializing writers, disk WAL/snapshot I/O, crash, and close teardown.
    lock: Lock      ## Inner state lock protecting in-memory B-tree, arena, snapshots, and stats.
    closeCond: Cond
    compactCond: Cond
    when compileOption("threads"):
      groupLock: Lock  ## Leaf lock protecting multi-writer group-commit queue (never nested with writeLock/lock).
      groupCond: Cond
      groupLeaderActive: bool
      groupPrevBatchSize: int
      groupYieldUs: int ## Leader hand-off wait of group commit (`VolumeConfig.coalesceYieldUs`).
      groupHead: ptr GroupCommitReq
      groupTail: ptr GroupCommitReq
    compactInProgress: bool
    stateEpoch: uint64
    closeState: CloseState ## Lifecycle phase (`csOpen` -> `csClosing` -> `csClosed`); writers reject once `!= csOpen`.
    closingOrClosed: Atomic[bool] ## Lock-free fast flag mirroring `closeState != csOpen` for group-commit followers.
    closingTid: int ## Thread ID executing `closeChecked` (lets closing thread and hooks finish pre-flush/`onClose`).
    activeHookCalls: int ## Count of in-flight hook callbacks drained on `closeCond` before teardown.
    hooksClosingDone: bool ## True once `onClose` finishes; blocks any further hook reservations during final teardown.
    closeFlushRequested: bool ## Records whether the first closer requested `flushFirst = true`.
    closeErr: CError ## First flush or `onClose` error cached for idempotent return to concurrent/repeat closers.
    handleRefs: Atomic[int] ## Atomic refcount of live `Volume` value handles; final drop triggers `closeVolumeRawFromDestroy`/`destroyVolumeState`.
    closed: bool ## True only in `csClosed` after `onClose` finishes; read paths test `closed` so `onClose` hooks can still read.
    verifyOnRead: bool
    verifyExternalChanges: bool
    trackWal: bool ## `false` only for `durMemory`.
    durability: Durability ## Set once at open. It never changes.
    walDirSynced: bool
    walSynced: bool ## `true` iff `durableFrameSeq == writtenFrameSeq` on disk.
    autoCompactWalBytes: int64
    autoCompactRatio: int
    autoCompactFailedAtWalBytes: int64
    maxKeys: uint64
    walPoisoned: bool
    rollbackPending: bool ## A two-phase snapshot install passed its commit point but did not finish.
    readOnly: bool ## Set once at open; never changes.
    snapFromRollback: bool ## Read-only open loaded a committed `rollback.cow` (in memory only).
    walFile: OsFile
    arena: BlockArena
    entries: BTree[string, LiveEntry]
    snapshots: CVec[SnapSlot]
    freeSnapSlots: CVec[uint32]
    liveSnapshotCount: int
    activeRootPins: int
    nextSnapId: uint64
    pendingOps: PendingOps
    writtenFrameSeq: uint64 ## Last WAL frame written to `wal.cow` (or the RAM WAL).
    durableFrameSeq: uint64  ## Last WAL frame that `fsync` made durable.
    lineageId: uint64       ## Non-zero ID of this database history.
    snapBase: SnapBase      ## Identity of the base snapshot (`size == 0` if none).
    walSize: int64
    ramSnap: CBuf
    ramWal: CBuf
    walFrameIndex: CVec[WalFrameIndexEntry]
    nsLocks: CVec[NsLockSlot]
    bitRotDetected: uint64
    crashesSimulated: uint64
    counters: VolumeCounters
    scrubCond: Cond ## Signals a change of `diskScrubs` or `diskReplacers`.
    diskScrubs: int
      ## `verify` disk scrubs that read `snapshot.cow`, `rollback.cow` or
      ## `wal.cow` without `writeLock`.
    diskReplacers: int
      ## `writeLock` holders that replace or cut these files. While it is not
      ## `0`, no scrub reads them.
    nextModRev: uint64 ## Persisted volume-wide monotonic revision assigned to `LiveEntry.version`. Only a `writeLock` holder changes it.
    hooks: VolumeHooks

static:
  doAssert supportsCopyMem(VolumeHooks)

func volClosedErr(): CowError {.inline.} =
  cowErr(cowClosed, "volume is closed")

func volReadOnlyErr(): CowError {.inline.} =
  cowErr(cowReadOnly, "volume is open read-only")

func volMaxKeysErr(): CowError {.inline.} =
  cowErr(cowFull, "volume maxKeys quota exceeded (ENOSPC)")

func volKeyTooLongErr(): CowError {.inline.} =
  cowErr(cowFull, "key exceeds 4 GiB limit")

func checkNewKeyQuota(maxKeys, curKeys: uint64, existed: bool): Result[void, CowError] {.inline.} =
  if not existed and maxKeys > 0'u64 and curKeys >= maxKeys:
    return err(volMaxKeysErr())
  ok()

func checkNewKeyQuotaLocked(st: ptr VolumeState, existed: bool): Result[void, CowError] {.inline.} =
  checkNewKeyQuota(st.maxKeys, uint64(st.entries.len), existed)

func walFirst(st: ptr VolumeState): bool {.inline.} =
  ## `true` if each write appends its WAL frame before it changes RAM.
  st.durability in {durSync, durBuffered}

func syncEachWrite(st: ptr VolumeState): bool {.inline.} =
  ## `true` if each write also syncs its WAL frame before it returns.
  st.durability == durSync

func checkSyncArg(v: Volume, sync: bool): Result[void, CowError] {.inline.} =
  ## Rejects an explicit `sync = false` on a `durSync` volume instead of
  ## silently ignoring the flag.
  if not sync and not v.raw.isNil and v.raw.durability == durSync:
    return err(
      cowErr(
        cowInvalidArg,
        "sync = false is invalid on a durSync volume (durSync always syncs each write)",
      )
    )
  ok()

proc validateSyncFlag*(v: Volume, sync: bool): Result[void, CowError] {.inline, gcsafe.} =
  ## Internal for `cow/index`: rejects `sync = false` on a `durSync` volume.
  checkSyncArg(v, sync)

func commitSyncs(st: ptr VolumeState, flushNow, sync: bool): bool {.inline.} =
  ## Returns `true` if a `commit` with these arguments syncs its WAL frame.
  ## `durSync` always syncs. `durBuffered` syncs only for `flushNow = true`.
  ## The other modes write a frame only for `flushNow = true`, and then
  ## follow `sync`.
  case st.durability
  of durSync: true
  of durBuffered: flushNow and sync
  of durManual, durMemory: sync

func isEmpty*(h: VolumeHooks): bool {.inline.} =
  ## Returns `true` if `h` has no callbacks and a nil `ctx`.
  h.ctx.isNil and h.onAttach.isNil and h.onWrite.isNil and h.onFlush.isNil and
    h.onCompact.isNil and h.onCrash.isNil and h.onClose.isNil and h.onDestroy.isNil

proc destroy*(h: var VolumeHooks) {.inline, gcsafe.} =
  ## Idempotently destroys an unconsumed `VolumeHooks` (e.g. a
  ## `chainVolumeHooks(...)` value aborted before calling `openVolume`).
  let d = h.onDestroy
  let c = h.ctx
  h = default(VolumeHooks)
  if not d.isNil:
    d(c)

proc bump(counter: var Atomic[uint64]) {.inline, gcsafe.} =
  ## Adds 1 to a counter of `VolumeCounters`.
  discard counter.fetchAdd(1'u64, moRelaxed)

proc takeModRev(counter: ptr uint64): uint64 {.inline, gcsafe.} =
  ## Advances and returns the next volume-wide monotonic modification revision.
  ## Caller holds `writeLock` (or owns private offline recovery state).
  inc counter[]
  counter[]

func readEntryStillLive(
    expected: TxReadEntry, liveExisted: bool, liveEnt: LiveEntry
): bool {.inline.} =
  ## Returns `true` if the key still has the exact entry that a transaction read.
  ## Because `version` comes from persisted volume-wide `nextModRev`, every
  ## write (including delete followed by re-insert or re-clone of the same
  ## block) assigns a strictly higher `version`.
  liveExisted == expected.existed and
    (not liveExisted or liveEnt.version == expected.version)

# --- Internal implementation chapters (ordered include spine) ----------------

include ./private/vol_state
include ./private/vol_locked_ops
include ./private/vol_snapshot_io
include ./private/vol_compact
include ./private/vol_lifecycle
include ./private/vol_group_commit
include ./private/vol_write
include ./private/vol_read
include ./private/vol_repl
include ./private/vol_fault
include ./private/vol_verify
include ./private/owned_snap
include ./private/vol_tx
