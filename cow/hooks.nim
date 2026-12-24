## Thin off-GC Hook Combinators & Built-in Zero-Thread Policies (`cow/hooks.nim`).
##
## `Volume` and `SegmentStore` expose bare-metal, zero-overhead Layer 0 POD
## callback tables (`VolumeHooks` / `SegmentHooks`) attached once at open time.
## `cow/hooks.nim` adds two lightweight static combinators (`chainVolumeHooks`
## and `chainSegmentHooks`) with FIFO event dispatch and LIFO teardown, plus
## three small zero-thread policy helpers (`manualFlush`, `coalescedFlush`, and
## `retentionBudget`).
##
## All state lives in libc memory (`cow/private/cmem`) with zero Nim GC heap
## ownership across OS threads.

{.push raises: [].}

import std/atomics
import results
import ./[types, volume, segments]
import ./private/cmem

export results

proc freeSimpleCtx(ctx: pointer) {.nimcall, gcsafe, raises: [].} =
  cFree(ctx)

# =============================================================================
# Static Hook Chains (FIFO forward dispatch, LIFO onClose / onDestroy teardown)
# =============================================================================

type
  VolChainCtx = object
    count: int
    items: ptr UncheckedArray[VolumeHooks]

proc volChainOnAttach(
    ctx: pointer, v: Volume
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr VolChainCtx](ctx)
  for i in 0 ..< c.count:
    let fn = c.items[i].onAttach
    if not fn.isNil:
      let r = fn(c.items[i].ctx, v)
      if r.isErr:
        # Unwind already-attached hooks in LIFO order.
        var j = i - 1
        while j >= 0:
          let closeFn = c.items[j].onClose
          if not closeFn.isNil:
            discard closeFn(c.items[j].ctx, v)
          dec j
        return r
  ok()

proc volChainOnWrite(
    ctx: pointer, v: Volume, ev: VolumeWriteEvent
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr VolChainCtx](ctx)
  for i in 0 ..< c.count:
    let fn = c.items[i].onWrite
    if not fn.isNil:
      ?fn(c.items[i].ctx, v, ev)
  ok()

proc volChainOnFlush(
    ctx: pointer, v: Volume, ev: VolumeFlushEvent
) {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr VolChainCtx](ctx)
  for i in 0 ..< c.count:
    let fn = c.items[i].onFlush
    if not fn.isNil:
      fn(c.items[i].ctx, v, ev)

proc volChainOnCompact(
    ctx: pointer, v: Volume, ev: VolumeCompactEvent
) {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr VolChainCtx](ctx)
  for i in 0 ..< c.count:
    let fn = c.items[i].onCompact
    if not fn.isNil:
      fn(c.items[i].ctx, v, ev)

proc volChainOnCrash(
    ctx: pointer, v: Volume, recoveredSeq: uint64
) {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr VolChainCtx](ctx)
  for i in 0 ..< c.count:
    let fn = c.items[i].onCrash
    if not fn.isNil:
      fn(c.items[i].ctx, v, recoveredSeq)

proc volChainOnClose(
    ctx: pointer, v: Volume
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr VolChainCtx](ctx)
  var firstErr = Opt.none(CowError)
  var i = c.count - 1
  while i >= 0:
    let fn = c.items[i].onClose
    if not fn.isNil:
      let r = fn(c.items[i].ctx, v)
      if r.isErr and firstErr.isNone:
        firstErr = Opt.some(r.error)
    dec i
  if firstErr.isSome:
    return err(firstErr.get())
  ok()

proc volChainOnDestroy(ctx: pointer) {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr VolChainCtx](ctx)
  if c.isNil:
    return
  var i = c.count - 1
  while i >= 0:
    destroy(c.items[i])
    dec i
  if not c.items.isNil:
    cFree(c.items)
  cFree(c)

proc chainVolumeHooks*(hooks: varargs[VolumeHooks]): VolumeHooks =
  ## Composes multiple `VolumeHooks` in order with FIFO event dispatch and
  ## strict LIFO `onClose` / `onDestroy` teardown. Ownership of every non-empty
  ## hook transfers to the returned table (call `destroy(h)` if aborted before
  ## passing to `openVolume`).
  var nonEmpty: seq[VolumeHooks]
  for h in hooks:
    if not h.isEmpty:
      nonEmpty.add(h)
  if nonEmpty.len == 0:
    return default(VolumeHooks)
  if nonEmpty.len == 1:
    return nonEmpty[0]
  let c = cast[ptr VolChainCtx](cCalloc(1, sizeof(VolChainCtx)))
  c.count = nonEmpty.len
  c.items = cast[ptr UncheckedArray[VolumeHooks]](cCalloc(nonEmpty.len, sizeof(VolumeHooks)))
  for i in 0 ..< nonEmpty.len:
    c.items[i] = nonEmpty[i]
  VolumeHooks(
    ctx: c,
    onAttach: volChainOnAttach,
    onWrite: volChainOnWrite,
    onFlush: volChainOnFlush,
    onCompact: volChainOnCompact,
    onCrash: volChainOnCrash,
    onClose: volChainOnClose,
    onDestroy: volChainOnDestroy,
  )

type
  SegChainCtx = object
    count: int
    items: ptr UncheckedArray[SegmentHooks]

proc segChainOnAttach(
    ctx: pointer, s: SegmentStore
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SegChainCtx](ctx)
  for i in 0 ..< c.count:
    let fn = c.items[i].onAttach
    if not fn.isNil:
      let r = fn(c.items[i].ctx, s)
      if r.isErr:
        var j = i - 1
        while j >= 0:
          let closeFn = c.items[j].onClose
          if not closeFn.isNil:
            discard closeFn(c.items[j].ctx, s)
          dec j
        return r
  ok()

proc segChainOnBeforeAppend(
    ctx: pointer, s: SegmentStore, segId: uint64
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SegChainCtx](ctx)
  for i in 0 ..< c.count:
    let fn = c.items[i].onBeforeAppend
    if not fn.isNil:
      ?fn(c.items[i].ctx, s, segId)
  ok()

proc segChainOnAppend(
    ctx: pointer, s: SegmentStore, ev: SegmentAppendEvent
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SegChainCtx](ctx)
  for i in 0 ..< c.count:
    let fn = c.items[i].onAppend
    if not fn.isNil:
      ?fn(c.items[i].ctx, s, ev)
  ok()

proc segChainOnSync(
    ctx: pointer, s: SegmentStore, segId: uint64
) {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SegChainCtx](ctx)
  for i in 0 ..< c.count:
    let fn = c.items[i].onSync
    if not fn.isNil:
      fn(c.items[i].ctx, s, segId)

proc segChainOnSealIndex(
    ctx: pointer, s: SegmentStore, segId: uint64, indexBytes: uint64
) {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SegChainCtx](ctx)
  for i in 0 ..< c.count:
    let fn = c.items[i].onSealIndex
    if not fn.isNil:
      fn(c.items[i].ctx, s, segId, indexBytes)

proc segChainOnDrop(
    ctx: pointer, s: SegmentStore, segId: uint64, totalBytes: uint64
) {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SegChainCtx](ctx)
  for i in 0 ..< c.count:
    let fn = c.items[i].onDrop
    if not fn.isNil:
      fn(c.items[i].ctx, s, segId, totalBytes)

proc segChainOnCrash(
    ctx: pointer, s: SegmentStore
) {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SegChainCtx](ctx)
  for i in 0 ..< c.count:
    let fn = c.items[i].onCrash
    if not fn.isNil:
      fn(c.items[i].ctx, s)

proc segChainOnClose(
    ctx: pointer, s: SegmentStore
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SegChainCtx](ctx)
  var firstErr = Opt.none(CowError)
  var i = c.count - 1
  while i >= 0:
    let fn = c.items[i].onClose
    if not fn.isNil:
      let r = fn(c.items[i].ctx, s)
      if r.isErr and firstErr.isNone:
        firstErr = Opt.some(r.error)
    dec i
  if firstErr.isSome:
    return err(firstErr.get())
  ok()

proc segChainOnDestroy(ctx: pointer) {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SegChainCtx](ctx)
  if c.isNil:
    return
  var i = c.count - 1
  while i >= 0:
    destroy(c.items[i])
    dec i
  if not c.items.isNil:
    cFree(c.items)
  cFree(c)

proc chainSegmentHooks*(hooks: varargs[SegmentHooks]): SegmentHooks =
  ## Composes multiple `SegmentHooks` in order with FIFO event dispatch and
  ## strict LIFO `onClose` / `onDestroy` teardown. Ownership of every non-empty
  ## hook transfers to the returned table (call `destroy(h)` if aborted before
  ## passing to `openSegmentStore`).
  var nonEmpty: seq[SegmentHooks]
  for h in hooks:
    if not h.isEmpty:
      nonEmpty.add(h)
  if nonEmpty.len == 0:
    return default(SegmentHooks)
  if nonEmpty.len == 1:
    return nonEmpty[0]
  let c = cast[ptr SegChainCtx](cCalloc(1, sizeof(SegChainCtx)))
  c.count = nonEmpty.len
  c.items = cast[ptr UncheckedArray[SegmentHooks]](cCalloc(nonEmpty.len, sizeof(SegmentHooks)))
  for i in 0 ..< nonEmpty.len:
    c.items[i] = nonEmpty[i]
  SegmentHooks(
    ctx: c,
    onAttach: segChainOnAttach,
    onBeforeAppend: segChainOnBeforeAppend,
    onAppend: segChainOnAppend,
    onSync: segChainOnSync,
    onSealIndex: segChainOnSealIndex,
    onDrop: segChainOnDrop,
    onCrash: segChainOnCrash,
    onClose: segChainOnClose,
    onDestroy: segChainOnDestroy,
  )

# =============================================================================
# Built-in Synchronous Policy Profiles (Zero Threads, Zero Extra Dependencies)
# =============================================================================

func manualFlush*(): VolumeHooks {.inline.} =
  ## The empty hook table (the default of `VolumeConfig.hooks`). With
  ## `durability = durManual`, the application controls the exact `flush()` /
  ## `sync()` / `compact()` / `commit(flushNow = true)` boundaries and can run
  ## bit-exact deterministic simulation (`cow/testing.crash`).
  default(VolumeHooks)

type
  CoalescedFlushCtx = object
    maxOps: int
    maxBytes: int64
    sync: bool
    flushOnClose: bool

proc coalescedOnWrite(
    ctx: pointer, v: Volume, ev: VolumeWriteEvent
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr CoalescedFlushCtx](ctx)
  if ev.pendingOps <= 0:
    return ok()
  let hitOps = c.maxOps > 0 and ev.pendingOps >= c.maxOps
  let hitBytes = c.maxBytes > 0'i64 and ev.pendingBytes >= c.maxBytes
  if hitOps or hitBytes:
    discard ?v.flush(sync = c.sync)
  ok()

proc coalescedOnClose(
    ctx: pointer, v: Volume
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr CoalescedFlushCtx](ctx)
  # A read-only volume has no writes to flush (its `flush` returns
  # `cowReadOnly`), and `closeDiscard` / destructor closes explicitly drop
  # buffered `durManual` writes instead of persisting half-done state.
  if c.flushOnClose and v.tracksWal() and not v.isReadOnly() and not v.isDiscardClosing():
    # A `durSync` volume rejects `sync = false` because it always syncs.
    discard ?v.flush(sync = c.sync or v.validateSyncFlag(false).isErr)
  ok()

proc coalescedFlush*(
    maxOps = 64,
    maxBytes: int64 = 64 * 1024,
    sync = true,
    flushOnClose = true,
): VolumeHooks =
  ## Count- and byte-bounded coalesced durability profile for a `durManual`
  ## volume (zero threads, **no wall-clock timer**). Under `durSync` and
  ## `durBuffered`, writes never stay buffered, so `onWrite` never flushes (on
  ## close, `onClose` still runs `flush(sync = sync)` when `flushOnClose = true`
  ## to sync any unsynced `durBuffered` frames).
  ##
  ## Buffers writes in RAM at memory speed, automatically sealing a CRC32C WAL
  ## frame whenever `pendingOps >= maxOps` (if `maxOps > 0`) OR
  ## `pendingBytes >= maxBytes` (if `maxBytes > 0`), and draining any trailing
  ## ops cleanly on `closeChecked()` / `close()` when `flushOnClose = true`.
  ##
  ## Important: because this policy spawns zero background threads, it has **no
  ## wall-clock time bound** — writes below the threshold remain in RAM until
  ## another write trips the threshold, `v.flush()` is called explicitly, or
  ## `closeChecked()` drains them. `VolumeConfig.autoCompactWalBytes` bounds
  ## WAL disk growth. Call `closeChecked()` on graceful shutdown so drain
  ## errors are never silently discarded.
  let c = cast[ptr CoalescedFlushCtx](cCalloc(1, sizeof(CoalescedFlushCtx)))
  c.maxOps = max(0, maxOps)
  c.maxBytes = max(0'i64, maxBytes)
  c.sync = sync
  c.flushOnClose = flushOnClose
  VolumeHooks(
    ctx: c,
    onWrite: coalescedOnWrite,
    onClose: coalescedOnClose,
    onDestroy: freeSimpleCtx,
  )

type
  RetentionBudgetCtx = object
    maxBytes: uint64
    syncDir: bool
    reaping: Atomic[bool]

const RetentionDropBatch = 32
  ## Maximum segments dropped in one `onBeforeAppend` call so a large backlog
  ## drains smoothly across appends with at most 2 `fsyncDir` calls per batch.

proc retentionOnBeforeAppend(
    ctx: pointer, s: SegmentStore, segId: uint64
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr RetentionBudgetCtx](ctx)
  var total = s.totalBytes()
  if c.maxBytes == 0'u64 or total <= c.maxBytes:
    return ok()
  # Serialize concurrent reapers so parallel appenders don't redundantly walk
  # the directory and race on dropping the same oldest segments.
  if c.reaping.exchange(true, moAcquireRelease):
    return ok()
  defer:
    c.reaping.store(false, moRelease)
  total = s.totalBytes()
  if total <= c.maxBytes:
    return ok()
  var victims: seq[uint64]
  for id in s.listSegments():
    if id >= segId or total <= c.maxBytes or victims.len >= RetentionDropBatch:
      break
    let sz = s.segmentBytes(id)
    victims.add(id)
    total = if total > sz: total - sz else: 0'u64
  if victims.len > 0:
    ?s.dropSegments(victims, syncDir = c.syncDir)
  ok()

proc retentionBudget*(maxBytes: uint64, syncDir = false): SegmentHooks =
  ## Soft pre-append disk-budget retention policy for `SegmentStore` (zero threads).
  ## Whenever `totalBytes() > maxBytes` before an append (where `totalBytes()`
  ## tracks `.dat` + `.idx` files, excluding `.meta` and `.lock`), batch-drops
  ## up to 32 oldest non-active segments in ascending `segId` order via
  ## `dropSegments` (amortizing directory syncs).
  ##
  ## Operational notes:
  ## * **Duplicate-free retries:** runs in `onBeforeAppend`, so an I/O error
  ##   dropping an old segment fails *before* writing the new record.
  ## * **Soft budget:** never drops `segId` (the active segment being appended
  ##   to) and caps each call to 32 segments, so transient disk usage can reach
  ##   `maxBytes + activeSegmentSize` (or drain a large backlog over several
  ##   appends). Rotate to new ascending `segId`s periodically and avoid
  ##   concurrent appends to multiple active `segId`s under `retentionBudget`.
  ## * Store-aware `pruneSegments(store, maps, q)` automatically skips dropped
  ##   segments; prune persisted `SegmentZoneMap`s periodically on `onDrop`.
  let c = cast[ptr RetentionBudgetCtx](cCalloc(1, sizeof(RetentionBudgetCtx)))
  c.maxBytes = maxBytes
  c.syncDir = syncDir
  SegmentHooks(
    ctx: c,
    onBeforeAppend: retentionOnBeforeAppend,
    onDestroy: freeSimpleCtx,
  )
