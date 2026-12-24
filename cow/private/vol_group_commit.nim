# ==============================================================================
# Volume Batch Simulator, WAL-Before-RAM Persistence & Multi-Writer Group Commit
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility).
#
# Invariants:
# - `BatchSimState` / `validateOpsBatchLocked` validate all-or-nothing atomicity,
#   quotas, and WAL limits before mutating live RAM or writing to disk.
# - Under `durSync` / `durBuffered`, WAL frames are written (and fsynced for
#   `durSync`) before RAM becomes visible; failed fsyncs poison the writer without
#   exposing uncommitted values to readers.
# - Under `--threads:on`, concurrent durable writers enqueue onto `groupHead` under
#   `groupLock`, elect one leader to validate all requests, write one combined CRC32C
#   WAL frame, perform one `fsync`, and publish accepted writes in FIFO order (building
#   one unlocked CoW tree for large compatible groups or yielding `st.lock` between
#   requests on non-tree groups so readers never stall).
# ==============================================================================

const
  GroupCommitMaxPayloadBytes = 16'u64 * 1024'u64 * 1024'u64
  GroupCommitMaxOps = 65536'u64

type
  WalStageOutcome = enum
    wsoApplyNow
    wsoDeferredDisk

  PendingWalFrame = object
    frame: seq[byte]
    opsFlushed: int
    nextSeq: uint64

  PostWriteHookPlan = object
    needAutoCompact: bool
    reservedHooks: bool
    wantWrite: bool
    writeEv: VolumeWriteEvent
    hookEvents: VolumeHookEvents

  BatchSimBlock = ref object
    size: uint64
    ramCost: uint64
      ## `estimatedRamBytes` contribution of this block (`0` for the shared
      ## 0-byte slot; `size + BlockMetaRamBytes` for any dedicated block).
    owners: int
    base: ptr BlockHeader
    freshHold: int
      ## `BatchSimState.hold` in which an earlier op gave the key a private
      ## block (`logicalRefs == 1, readerRefs == 0`); `0` if not fresh in this hold.

  KeyDelRange = object
    startKey: string
    hasStop: bool
    stopKey: string

  DelRangeStop = object
    hasStop: bool
    stopKey: string

  SimKeyUndo = object
    key: string
    hadPrev: bool
    prev: BatchSimBlock

  SimBlockUndo = object
    blk: BatchSimBlock
    prevOwners: int
    prevBase: ptr BlockHeader
    prevFreshHold: int

  BatchSimUndo = object
    used: uint64
    liveKeyCount: uint64
    walBytes64: uint64
    totalOpCount: uint64
    worstAlloc: uint64
    freeSlots: int
    slotLen: int
    slotCap: int
    hasEmptySlot: bool
    treeEmpty: bool
    nodeTouches: seq[uint]
    savedDelRanges: bool
    prevDelRanges: BTree[string, DelRangeStop]
    savedMutDelRanges: bool
    prevMutDelRanges: BTree[string, DelRangeStop]
    simChanges: seq[SimKeyUndo]
    origAdded: seq[uint32]
    mutAdded: seq[string]
    blockChanges: seq[SimBlockUndo]

  BatchSimState = object
    used: uint64
    liveKeyCount: uint64
    walBytes64: uint64
    totalOpCount: uint64
    worstAlloc: uint64
    freeSlots: int
    slotLen: int
    slotCap: int
    hasEmptySlot: bool
    treeEmpty: bool
    nodeTouches: Table[uint, int]
      ## Entries added by this batch to each live B-tree node (keyed by node
      ## address, or `0` for the first leaf of an empty tree).
    hold: int ## Number of the `st.lock` hold applying the next op, starting at `1`.
    simulated: BTree[string, BatchSimBlock]
    originals: Table[uint32, BatchSimBlock]
    deletedRanges: BTree[string, DelRangeStop]
    mutatedKeys: HashSet[string]
    mutatedDelRanges: BTree[string, DelRangeStop]
    undo: ptr BatchSimUndo

proc beginSimUndo(sim: var BatchSimState, u: var BatchSimUndo) {.inline, gcsafe.} =
  u.used = sim.used
  u.liveKeyCount = sim.liveKeyCount
  u.walBytes64 = sim.walBytes64
  u.totalOpCount = sim.totalOpCount
  u.worstAlloc = sim.worstAlloc
  u.freeSlots = sim.freeSlots
  u.slotLen = sim.slotLen
  u.slotCap = sim.slotCap
  u.hasEmptySlot = sim.hasEmptySlot
  u.treeEmpty = sim.treeEmpty
  u.nodeTouches.setLen(0)
  u.savedDelRanges = false
  u.savedMutDelRanges = false
  sim.undo = addr u

proc commitSimUndo(sim: var BatchSimState) {.inline, gcsafe.} =
  sim.undo = nil

proc rollbackSimUndo(sim: var BatchSimState, u: var BatchSimUndo) {.gcsafe.} =
  sim.undo = nil
  sim.used = u.used
  sim.liveKeyCount = u.liveKeyCount
  sim.walBytes64 = u.walBytes64
  sim.totalOpCount = u.totalOpCount
  sim.worstAlloc = u.worstAlloc
  sim.freeSlots = u.freeSlots
  sim.slotLen = u.slotLen
  sim.slotCap = u.slotCap
  sim.hasEmptySlot = u.hasEmptySlot
  sim.treeEmpty = u.treeEmpty
  for node in u.nodeTouches:
    sim.nodeTouches[node] = sim.nodeTouches.getOrDefault(node) - 1
  if u.savedDelRanges:
    sim.deletedRanges = move(u.prevDelRanges)
  if u.savedMutDelRanges:
    sim.mutatedDelRanges = move(u.prevMutDelRanges)
  for i in countdown(u.blockChanges.len - 1, 0):
    let bc = u.blockChanges[i]
    bc.blk.owners = bc.prevOwners
    bc.blk.base = bc.prevBase
    bc.blk.freshHold = bc.prevFreshHold
  for i in countdown(u.simChanges.len - 1, 0):
    let sc = u.simChanges[i]
    if sc.hadPrev:
      discard sim.simulated.put(sc.key, sc.prev)
    else:
      discard sim.simulated.del(sc.key)
  for slot in u.origAdded:
    sim.originals.del(slot)
  for mk in u.mutAdded:
    sim.mutatedKeys.excl(mk)

proc simSetKey(sim: var BatchSimState, k: string, val: BatchSimBlock) {.inline, gcsafe.} =
  if not sim.undo.isNil:
    var prev: BatchSimBlock
    let had = sim.simulated.tryGet(k, prev)
    sim.undo.simChanges.add(SimKeyUndo(key: k, hadPrev: had, prev: prev))
  discard sim.simulated.put(k, val)

proc simDelKey(sim: var BatchSimState, k: string) {.inline, gcsafe.} =
  var prev: BatchSimBlock
  if sim.simulated.del(k, prev) and not sim.undo.isNil:
    sim.undo.simChanges.add(SimKeyUndo(key: k, hadPrev: true, prev: prev))

proc simAddOriginal(sim: var BatchSimState, slot: uint32, blk: BatchSimBlock) {.inline, gcsafe.} =
  if not sim.undo.isNil:
    sim.undo.origAdded.add(slot)
  sim.originals[slot] = blk

proc simTouchBlock(sim: var BatchSimState, blk: BatchSimBlock) {.inline, gcsafe.} =
  if not sim.undo.isNil and not blk.isNil:
    sim.undo.blockChanges.add(SimBlockUndo(
      blk: blk, prevOwners: blk.owners, prevBase: blk.base, prevFreshHold: blk.freshHold
    ))

proc simAddMutated(sim: var BatchSimState, k: string) {.inline, gcsafe.} =
  if not sim.undo.isNil:
    if k notin sim.mutatedKeys:
      sim.mutatedKeys.incl(k)
      sim.undo.mutAdded.add(k)
  else:
    sim.mutatedKeys.incl(k)

func covers(dr: KeyDelRange, key: string): bool {.inline.} =
  key >= dr.startKey and (not dr.hasStop or key < dr.stopKey)

proc findCoveringRange(
    ranges: BTree[string, DelRangeStop], key: string, outStop: var DelRangeStop
): bool {.inline, gcsafe.} =
  ## Finds the merged non-overlapping range covering `key` in O(log D).
  if ranges.len == 0:
    return false
  var cur = initBorrowedCursor(ranges.rootNode)
  if cur.seek(key):
    if cur.cmpKey(key) == 0:
      outStop = cur.val()
      return true
    if not cur.prev():
      return false
  else:
    if not cur.seekLast():
      return false
  let v = cur.val()
  if not v.hasStop or key < v.stopKey:
    outStop = v
    return true
  false

proc coversKey(ranges: BTree[string, DelRangeStop], key: string): bool {.inline, gcsafe.} =
  var stop: DelRangeStop
  findCoveringRange(ranges, key, stop)

proc addDelRangeSorted(ranges: var BTree[string, DelRangeStop], dr: KeyDelRange) {.gcsafe.} =
  ## Inserts `dr` into `ranges`, keeping non-overlapping non-adjacent ranges in
  ## a B-tree so D disjoint inserts in any order take O(D log D) and lookups
  ## take O(log D).
  if dr.hasStop and dr.stopKey <= dr.startKey:
    return
  var mergedStart = dr.startKey
  var mergedStop = DelRangeStop(hasStop: dr.hasStop, stopKey: dr.stopKey)
  var toDelete: seq[string]
  if ranges.len > 0:
    var cur = initBorrowedCursor(ranges.rootNode)
    if cur.seek(dr.startKey):
      if cur.prev():
        let pStart = cur.key()
        let pVal = cur.val()
        if not pVal.hasStop or dr.startKey <= pVal.stopKey:
          mergedStart = pStart
          if not pVal.hasStop:
            mergedStop = DelRangeStop(hasStop: false, stopKey: "")
          elif mergedStop.hasStop and pVal.stopKey > mergedStop.stopKey:
            mergedStop.stopKey = pVal.stopKey
          toDelete.add(pStart)
        discard cur.next()
      else:
        discard cur.seek(dr.startKey)
    elif cur.seekLast():
      let pStart = cur.key()
      let pVal = cur.val()
      if not pVal.hasStop or dr.startKey <= pVal.stopKey:
        mergedStart = pStart
        if not pVal.hasStop:
          mergedStop = DelRangeStop(hasStop: false, stopKey: "")
        elif mergedStop.hasStop and pVal.stopKey > mergedStop.stopKey:
          mergedStop.stopKey = pVal.stopKey
        toDelete.add(pStart)
      cur.valid = false
    while cur.valid:
      let rStart = cur.key()
      let rVal = cur.val()
      if mergedStop.hasStop and rStart > mergedStop.stopKey:
        break
      if not rVal.hasStop:
        mergedStop = DelRangeStop(hasStop: false, stopKey: "")
      elif mergedStop.hasStop and rVal.stopKey > mergedStop.stopKey:
        mergedStop.stopKey = rVal.stopKey
      toDelete.add(rStart)
      discard cur.next()
  for k in toDelete:
    if k != mergedStart:
      discard ranges.del(k)
  discard ranges.put(mergedStart, mergedStop)

# --- Core WAL-before-RAM & post-mutation hook scaffolding --------------------

proc prepareWalFrameLocked(
    st: ptr VolumeState,
    opBuf: var CBuf,
    opCount: int,
    pendingWal: var PendingWalFrame,
): Result[void, CowError] {.gcsafe.} =
  ?checkWalFlushableLocked(st)
  if st.writtenFrameSeq >= high(uint64) - 1'u64:
    return err(walSeqExhaustedErr())
  let opsFlushed = st.pendingOps.count + opCount
  let nextSeq = st.writtenFrameSeq + 1'u64
  pendingWal.frame = ?buildWalFrameFromRawOps(
    nextSeq,
    st.lineageId,
    opsFlushed,
    st.pendingOps.buf.data,
    st.pendingOps.buf.len,
    opBuf.asOpenArray(),
    timestampNs = liveFrameTimestampNs(),
  )
  pendingWal.opsFlushed = opsFlushed
  pendingWal.nextSeq = nextSeq
  ok()

proc finishWalFrameMetaLocked(
    st: ptr VolumeState,
    pendingWal: PendingWalFrame,
    sync: bool,
    hookPlan: var PostWriteHookPlan,
    frameStart = -1'i64,
    outFreedPending: ptr CBuf = nil,
) {.gcsafe.} =
  let off = if frameStart >= 0'i64: frameStart else: st.walSize
  hookPlan.needAutoCompact = false
  finishFlushedFrameLocked(
    st,
    pendingWal.frame,
    FlushedFrameMeta(
      frameStart: off,
      opsFlushed: pendingWal.opsFlushed,
      nextSeq: pendingWal.nextSeq,
      markSynced: sync,
      eventSynced: sync,
      allowAutoCompact: true,
    ),
    outEvents = addr hookPlan.hookEvents,
    outNeedAutoCompact = addr hookPlan.needAutoCompact,
    outFreedPending = outFreedPending,
  )

proc persistWalBeforeRamLocked(
    st: ptr VolumeState,
    opBuf: var CBuf,
    opCount: int,
    sync: bool,
    hookPlan: var PostWriteHookPlan,
): Result[void, CowError] {.gcsafe.} =
  ## Persists `pendingOps.buf + opBuf` into one atomic CRC32C WAL frame before
  ## mutating live RAM (true WAL-before-RAM for `durSync`, `durBuffered` and
  ## `commit(flushNow = true)`). Caller holds `st.lock`.
  var pendingWal: PendingWalFrame
  ?prepareWalFrameLocked(st, opBuf, opCount, pendingWal)
  let frameStart =
    if st.dir.len > 0: st.walSize
    else: int64(st.ramWal.len)
  if st.dir.len > 0:
    ?appendWalFrameDiskLocked(st, pendingWal.frame, sync = sync)
  else:
    st.ramWal.addBytes(pendingWal.frame)
  finishWalFrameMetaLocked(st, pendingWal, sync, hookPlan, frameStart = frameStart)
  ok()

proc stageWalBeforeRamLocked(
    st: ptr VolumeState,
    opBuf: var CBuf,
    opCount: int,
    sync: bool,
    allowUnlock: bool,
    pendingWal: var PendingWalFrame,
    hookPlan: var PostWriteHookPlan,
): Result[WalStageOutcome, CowError] {.gcsafe.} =
  ## Prepares an unlocked disk WAL frame (`wsoDeferredDisk`) when `allowUnlock`
  ## holds, or persists the WAL frame directly under `st.lock` (`wsoApplyNow`)
  ## otherwise.
  if allowUnlock:
    ?prepareWalFrameLocked(st, opBuf, opCount, pendingWal)
    return ok(wsoDeferredDisk)
  ?persistWalBeforeRamLocked(st, opBuf, opCount, sync, hookPlan)
  ok(wsoApplyNow)

proc reservePostMutationHooksLocked(
    st: ptr VolumeState,
    hookPlan: var PostWriteHookPlan,
    allowDuringClosing = false,
) {.inline, gcsafe.} =
  let wantAny =
    hookPlan.wantWrite or
    (hookPlan.hookEvents.flush.isSome and not st.hooks.onFlush.isNil) or
    (hookPlan.needAutoCompact and (not st.hooks.onCompact.isNil or not st.hooks.onFlush.isNil))
  hookPlan.reservedHooks =
    if wantAny:
      reserveHookLocked(st, allowDuringClosing = allowDuringClosing)
    else:
      false

proc hookDispatchAllowed(st: ptr VolumeState): bool {.inline, gcsafe.} =
  withLock st.lock:
    result = not st.hooksClosingDone and not st.closed

var gDeferCompactSt {.threadvar.}: pointer
var gDeferCompactFlag {.threadvar.}: ptr bool
  ## Set while this thread dispatches hooks for a commit that defers automatic
  ## compaction (e.g. `Collection` under its namespace lock). A nested `flush`
  ## invoked by `onWrite` (such as `coalescedFlush`) inherits the same flag so
  ## snapshot streaming runs strictly after the namespace lock is released.

proc runPostMutationAutoCompactAndHooks(
    v: Volume, hookPlan: PostWriteHookPlan, deferAutoCompact: ptr bool = nil
): Result[void, CowError] {.gcsafe.} =
  var events = hookPlan.hookEvents
  var preFlushEv = Opt.none(VolumeFlushEvent)
  let st = v.raw
  let deferFlag =
    if deferAutoCompact.isNil and gDeferCompactSt == cast[pointer](st):
      gDeferCompactFlag
    else:
      deferAutoCompact
  let doInlineCompact = hookPlan.needAutoCompact and deferFlag.isNil
  if hookPlan.needAutoCompact and not deferFlag.isNil:
    deferFlag[] = true
  if hookPlan.reservedHooks:
    let prevSt = gDeferCompactSt
    let prevFlag = gDeferCompactFlag
    if not deferFlag.isNil:
      gDeferCompactSt = st
      gDeferCompactFlag = deferFlag
    defer:
      gDeferCompactSt = prevSt
      gDeferCompactFlag = prevFlag
    withReservedVolHook(st):
      var hr: Result[void, CowError] = ok()
      if hookPlan.wantWrite:
        hr = st.hooks.onWrite(st.hooks.ctx, v, hookPlan.writeEv)
      if events.flush.isSome and not st.hooks.onFlush.isNil and hookDispatchAllowed(st):
        st.hooks.onFlush(st.hooks.ctx, v, events.flush.get())
      if doInlineCompact and hookDispatchAllowed(st):
        var autoEvs: VolumeHookEvents
        let sr = compactNonBlocking(v, autoCompacted = true, outEvents = addr autoEvs)
        if sr.isErr:
          withLock st.lock:
            st.autoCompactFailedAtWalBytes = st.walSize
            bump(st.counters.autoCompactFailures)
        if autoEvs.flush.isSome:
          preFlushEv = autoEvs.flush
        if autoEvs.compact.isSome:
          events.compact = autoEvs.compact
      if preFlushEv.isSome and not st.hooks.onFlush.isNil and hookDispatchAllowed(st):
        st.hooks.onFlush(st.hooks.ctx, v, preFlushEv.get())
      if events.compact.isSome and not st.hooks.onCompact.isNil and hookDispatchAllowed(st):
        st.hooks.onCompact(st.hooks.ctx, v, events.compact.get())
      if hr.isErr:
        return err(hr.error)
  elif doInlineCompact and hookDispatchAllowed(st):
    let sr = compactNonBlocking(v, autoCompacted = true)
    if sr.isErr:
      withLock st.lock:
        st.autoCompactFailedAtWalBytes = st.walSize
        bump(st.counters.autoCompactFailures)
  ok()

proc runDeferredAutoCompact*(v: Volume) {.gcsafe.} =
  ## Internal for `Collection`: executes a deferred automatic compaction (and
  ## dispatches any `onFlush` / `onCompact` hooks it produces) strictly after
  ## outer collection locks are released.
  if v.raw.isNil:
    return
  let st = v.raw
  var reserved = false
  withLock st.lock:
    if st.hooksClosingDone or st.closed:
      return
    if not st.hooks.onFlush.isNil or not st.hooks.onCompact.isNil:
      reserved = reserveHookLocked(st, allowDuringClosing = false)
  if reserved:
    withReservedVolHook(st):
      if hookDispatchAllowed(st):
        var autoEvs: VolumeHookEvents
        let sr = compactNonBlocking(v, autoCompacted = true, outEvents = addr autoEvs)
        if sr.isErr:
          withLock st.lock:
            st.autoCompactFailedAtWalBytes = st.walSize
            bump(st.counters.autoCompactFailures)
        if autoEvs.flush.isSome and not st.hooks.onFlush.isNil and hookDispatchAllowed(st):
          st.hooks.onFlush(st.hooks.ctx, v, autoEvs.flush.get())
        if autoEvs.compact.isSome and not st.hooks.onCompact.isNil and hookDispatchAllowed(st):
          st.hooks.onCompact(st.hooks.ctx, v, autoEvs.compact.get())
  elif hookDispatchAllowed(st):
    let sr = compactNonBlocking(v, autoCompacted = true)
    if sr.isErr:
      withLock st.lock:
        st.autoCompactFailedAtWalBytes = st.walSize
        bump(st.counters.autoCompactFailures)

proc quotaCoversAllocLocked(st: ptr VolumeState, worstRamAlloc: uint64): bool {.inline, gcsafe.} =
  ## Returns `true` when `worstRamAlloc` new RAM bytes fit in `maxBytes` even if
  ## no old block is freed first (required before releasing `st.lock` or running
  ## `buildUnlockedBatchWorkTree`, which installs new blocks before releasing old ones).
  let quota = st.arena.maxBytes
  quota == 0'u64 or (
    worstRamAlloc <= quota and quotaUsedRamLocked(st) <= quota - worstRamAlloc
  )

proc canUnlockForQuotaLocked(st: ptr VolumeState, worstRamAlloc: uint64): bool {.inline, gcsafe.} =
  ## Returns `true` when `st.lock` can safely be released across disk `osSync`
  ## under `st.writeLock`: either `maxBytes == 0`, or even if concurrent
  ## snapshots/readers prevent every in-place patch and intermediate block free,
  ## `quotaUsedRamLocked(st) + worstRamAlloc <= maxBytes` guarantees Phase 3
  ## cannot `ENOSPC`.
  st.dir.len > 0 and quotaCoversAllocLocked(st, worstRamAlloc)

proc finishWriteHooksLocked(
    st: ptr VolumeState,
    kind: VolumeWriteKind,
    opCount: int,
    hookPlan: var PostWriteHookPlan,
) {.inline, gcsafe.} =
  hookPlan.wantWrite = not st.hooks.onWrite.isNil
  if hookPlan.wantWrite:
    hookPlan.writeEv = makeWriteEventLocked(st, kind, opCount)
  reservePostMutationHooksLocked(st, hookPlan)

# --- Unified CoW batch & quota simulator -------------------------------------

proc addSatU64(acc: var uint64, n: uint64) {.inline, gcsafe.} =
  if n >= high(uint64) - acc:
    acc = high(uint64)
  else:
    acc += n

proc quotaHasRoomLocked(st: ptr VolumeState, newKeys, newBytes: uint64): bool {.inline, gcsafe.} =
  ## Returns `true` when fast-path batch validation can skip `BatchSimState`.
  ## When `maxBytes > 0`, always routes through `BatchSimState` so `estimatedRamBytes`
  ## (block headers, slot growth, heap keys, B-tree splits, and reclaimed blocks)
  ## is accounted accurately.
  if st.arena.maxBytes > 0'u64:
    return false
  discard newBytes
  let curKeys = uint64(st.entries.len)
  st.maxKeys == 0'u64 or (curKeys <= st.maxKeys and newKeys <= st.maxKeys - curKeys)

proc addPutDemand(
    opsPtr: ptr UncheckedArray[WalOp], opsLen: int, newKeys, newBytes: var uint64
) {.gcsafe.} =
  for i in 0 ..< opsLen:
    if opsPtr[i].kind == CowOpKind.Put:
      inc newKeys
      addSatU64(newBytes, uint64(opsPtr[i].data.len))

func batchOpCountLimitErr(): CowError {.inline.} =
  cowErr(cowFull, "batch op count exceeds uint32 limit")

func txConflictErr(k: string): CowError {.inline.} =
  cowErr(cowVersionMismatch, "transaction conflict on key `" & k & "`")

proc checkWalOpBudget(
    totalOps, walBytes64, opSize: uint64,
    checkWalPayload: bool,
    allowSplit: bool,
): Result[bool, CowError] {.inline, gcsafe.} =
  ## Returns `ok(true)` if the op requires splitting a group-commit batch,
  ## `ok(false)` if it fits, or `err(cowFull)` on a hard 32-bit/4 GiB limit.
  if allowSplit and (
    totalOps + 1'u64 > GroupCommitMaxOps or
    opSize > GroupCommitMaxPayloadBytes or
    walBytes64 > GroupCommitMaxPayloadBytes - opSize
  ):
    return ok(true)
  if totalOps >= uint64(high(uint32)):
    if allowSplit:
      return ok(true)
    return err(batchOpCountLimitErr())
  if checkWalPayload and
      (opSize > WalMaxPayloadBytes or walBytes64 > WalMaxPayloadBytes - opSize):
    if allowSplit:
      return ok(true)
    return err(walPayloadLimitErr())
  ok(false)

proc initBatchSimLocked(st: ptr VolumeState, includePendingWal = true): BatchSimState {.gcsafe.} =
  BatchSimState(
    used: quotaUsedRamLocked(st),
    liveKeyCount: uint64(st.entries.len),
    walBytes64: if includePendingWal: WalOpCountPrefixBytes + uint64(st.pendingOps.buf.len) else: WalOpCountPrefixBytes,
    totalOpCount: if includePendingWal: uint64(st.pendingOps.count) else: 0'u64,
    worstAlloc: 0'u64,
    freeSlots: st.arena.freeSlots.len,
    slotLen: st.arena.slots.len,
    slotCap: st.arena.slots.cap,
    hasEmptySlot: st.arena.hasReusableEmptySlot(),
    treeEmpty: st.entries.len == 0,
    nodeTouches: initTable[uint, int](),
    hold: 1,
    simulated: initBTree[string, BatchSimBlock](),
    originals: initTable[uint32, BatchSimBlock](),
    deletedRanges: initBTree[string, DelRangeStop](),
    mutatedKeys: default(HashSet[string]),
    mutatedDelRanges: initBTree[string, DelRangeStop](),
  )

func simNextSlotCapGrowth(sim: BatchSimState): uint64 {.inline.} =
  if sim.freeSlots > 0 or sim.slotLen < sim.slotCap:
    return 0'u64
  let addSlots = if sim.slotCap == 0: 16 else: sim.slotCap
  uint64(addSlots) * uint64(sizeof(BlockSlot))

proc simConsumeSlot(sim: var BatchSimState) {.inline, gcsafe.} =
  if sim.freeSlots > 0:
    dec sim.freeSlots
  else:
    if sim.slotLen >= sim.slotCap:
      sim.slotCap = if sim.slotCap == 0: 16 else: sim.slotCap * 2
    inc sim.slotLen

proc simCurrentEntryLocked(
    sim: var BatchSimState, st: ptr VolumeState, k: string
): BatchSimBlock {.gcsafe.} =
  var simVal: BatchSimBlock
  if sim.simulated.tryGet(k, simVal):
    return simVal
  if sim.deletedRanges.coversKey(k):
    return nil
  var ent: LiveEntry
  var shared = false
  let quota = st.arena.maxBytes
  let found =
    # A recently released snapshot or scan root can still share B-tree nodes
    # during its unlocked teardown, so check node refcounts whenever `maxBytes`
    # is active instead of relying on snapshot count shortcuts.
    if quota > 0'u64:
      st.entries.tryGetCow(k, ent, shared)
    else:
      st.entries.tryGet(k, ent)
  if not found:
    return nil
  result = sim.originals.getOrDefault(ent.slot)
  if result.isNil:
    let hdr = st.arena.slots[int(ent.slot)].hdr
    let isSharedEmpty = int32(ent.slot) == st.arena.emptySlot
    let rc = if isSharedEmpty: 0'u64 else: addSatRam(uint64(ent.size), BlockMetaRamBytes)
    result = BatchSimBlock(size: uint64(ent.size), ramCost: rc, owners: int(hdr.logicalRefs), base: hdr)
    simAddOriginal(sim, ent.slot, result)
  # The arena only sees the snapshot's reference once the path is copied.
  if shared:
    simTouchBlock(sim, result)
    inc result.owners
  simSetKey(sim, k, result)

proc simDropOwner(sim: var BatchSimState, old: BatchSimBlock) {.inline, gcsafe.} =
  if not old.isNil:
    simTouchBlock(sim, old)
    dec old.owners
    if old.owners == 0 and (old.base.isNil or old.base.readerRefs == 0):
      sim.used = if sim.used >= old.ramCost: sim.used - old.ramCost else: 0'u64
      if old.ramCost > 0'u64:
        inc sim.freeSlots

proc simReplaceLocked(
    sim: var BatchSimState, st: ptr VolumeState, k: string, value: BatchSimBlock
): bool {.gcsafe.} =
  let quota = st.arena.maxBytes
  let keyQuota = st.maxKeys
  if quota > 0'u64 or keyQuota > 0'u64:
    let old = simCurrentEntryLocked(sim, st, k)
    if keyQuota > 0'u64:
      if old.isNil and not value.isNil:
        if sim.liveKeyCount >= keyQuota:
          return false
        inc sim.liveKeyCount
      elif not old.isNil and value.isNil:
        dec sim.liveKeyCount
    if quota > 0'u64:
      if not old.isNil and value.isNil:
        let kr = keyHeapRamBytes(k, AllocOverheadBytes)
        sim.used = if sim.used >= kr: sim.used - kr else: 0'u64
      simDropOwner(sim, old)
  simSetKey(sim, k, value)
  true

proc simTreeRamLocked(
    sim: var BatchSimState,
    st: ptr VolumeState,
    k: string,
    isNew: bool,
    outTouched: var array[BTreeMaxDepth, uint],
    outTouchedLen: var int,
): uint64 {.gcsafe.} =
  ## Upper bound of the B-tree node RAM allocated by one write of `k` after
  ## earlier ops in the batch. Tracks per-node entry additions without copying
  ## the tree: the first split occurs at 1 entry past capacity, a right-biased
  ## split leaves `2*t - 2` keys (second split can occur at `over == 3`), and
  ## each later split needs `t - 1` entries. Caller commits or rolls back
  ## `outTouched[0 ..< outTouchedLen]` depending on whether the op fits quota.
  const
    MaxKeys = 2 * BTreeOrder - 1
    Step = BTreeOrder - 1
  outTouchedLen = 0
  template recordTouch(node: uint) =
    if outTouchedLen < BTreeMaxDepth:
      outTouched[outTouchedLen] = node
      inc outTouchedLen
  if sim.treeEmpty:
    recordTouch(0'u)
    return btreeLeafRamBytes()
  var path: array[BTreeMaxDepth, BTreePathNode]
  var depth = st.entries.insertPath(k, path)
  if depth == 0:
    # Live tree is empty; all batch keys share the simulated leaf `0`.
    path[0] = (0'u, 0, true)
    depth = 1
  var added = isNew
  for d in countdown(depth - 1, 0):
    let node = path[d]
    let prior = sim.nodeTouches.getOrDefault(node.id)
    # Proactive descent splits a full node even on overwrites.
    let full =
      if node.leaf: node.nKeys + prior >= MaxKeys
      else: node.nKeys == MaxKeys and prior == 0
    if not added and not full:
      continue
    recordTouch(node.id)
    # The next descent splits a full internal node, so charge 1 entry earlier.
    let over = node.nKeys + prior + 1 - MaxKeys + (if node.leaf: 0 else: 1)
    let first = over == 1 or (prior == 0 and over > 1)
    added = first or over == 3 or (over > 3 and (over - 3) mod Step == 0)
    if added:
      result = addSatRam(
        result, if node.leaf: btreeLeafRamBytes() else: btreeInternalRamBytes()
      )
      if d == 0 and (first or (over > 3 and (over - 3) mod (Step * (Step - 1)) == 0)):
        result = addSatRam(result, btreeInternalRamBytes())

proc commitSimTreeTouches(
    sim: var BatchSimState,
    touched: array[BTreeMaxDepth, uint],
    nTouched: int,
) {.inline, gcsafe.} =
  for i in 0 ..< nTouched:
    let node = touched[i]
    sim.nodeTouches[node] = sim.nodeTouches.getOrDefault(node) + 1
    if not sim.undo.isNil:
      sim.undo.nodeTouches.add(node)

proc simAllocateLocked(
    sim: var BatchSimState, st: ptr VolumeState, k: string, size: uint64
): bool {.gcsafe.} =
  # Like the arena, allocate before dropping the old reference.
  let quota = st.arena.maxBytes
  let keyQuota = st.maxKeys
  let old =
    if quota > 0'u64 or keyQuota > 0'u64:
      simCurrentEntryLocked(sim, st, k)
    else:
      nil
  if keyQuota > 0'u64 and old.isNil and sim.liveKeyCount >= keyQuota:
    return false
  let needNewSlot = size > 0'u64 or not sim.hasEmptySlot
  let blkRam = if needNewSlot: addSatRam(size, BlockMetaRamBytes) else: 0'u64
  if quota > 0'u64:
    let slotGrow = if needNewSlot: simNextSlotCapGrowth(sim) else: 0'u64
    let keyRam = if old.isNil: keyHeapRamBytes(k, AllocOverheadBytes) else: 0'u64
    var touched: array[BTreeMaxDepth, uint]
    var nTouched = 0
    let treeRam = simTreeRamLocked(sim, st, k, isNew = old.isNil, touched, nTouched)
    let needRam = addSatRam(addSatRam(blkRam, slotGrow), addSatRam(keyRam, treeRam))
    if needRam > quota or sim.used > quota - needRam:
      return false
    sim.used += needRam
    addSatU64(sim.worstAlloc, needRam)
    commitSimTreeTouches(sim, touched, nTouched)
    if needNewSlot:
      simConsumeSlot(sim)
      if size == 0'u64:
        sim.hasEmptySlot = true
    if old.isNil:
      sim.treeEmpty = false
  discard simReplaceLocked(
    sim, st, k, BatchSimBlock(size: size, ramCost: blkRam, owners: 1, freshHold: sim.hold)
  )
  true

type SimOpts = object
  checkWalPayload: bool
  allowSplit: bool
  trackMutated: bool
  hardOpCountLimit: bool
  laterRequestsShareSim: bool

proc checkSimNewKeyQuotaLocked(
    st: ptr VolumeState, sim: var BatchSimState, key: string
): Result[void, CowError] {.inline, gcsafe.} =
  ## Short-circuits before calling `simCurrentEntryLocked` when `maxKeys == 0`.
  if st.maxKeys > 0'u64 and simCurrentEntryLocked(sim, st, key).isNil and
      sim.liveKeyCount >= st.maxKeys:
    return err(volMaxKeysErr())
  ok()

proc budgetOneOp(
    op: WalOp,
    checkWalPayload, allowSplit, hardOpCountLimit: bool,
    totalOpCount, walBytes64: var uint64,
    outNeedSplit: var bool,
): Result[void, CowError] {.inline, gcsafe.} =
  ## Enforces per-op count/wire-size budgets, updating `totalOpCount` and
  ## `walBytes64` or setting `outNeedSplit = true` when splitting is allowed.
  if hardOpCountLimit and totalOpCount >= uint64(high(uint32)):
    return err(batchOpCountLimitErr())
  let sz = ?opEncodedSize(op)
  if ?checkWalOpBudget(totalOpCount, walBytes64, sz, checkWalPayload, allowSplit):
    outNeedSplit = true
    return ok()
  inc totalOpCount
  if checkWalPayload:
    walBytes64 += sz
  ok()

proc simPutLocked(
    sim: var BatchSimState, st: ptr VolumeState, op: ptr WalOp, opIdx: int,
    outAllocSizes: ptr seq[int64],
): Result[void, CowError] {.inline, gcsafe.} =
  let need = uint64(op.data.len)
  if not blockSizeFits(need):
    return err(volBlockTooLargeErr())
  if st.arena.maxBytes == 0'u64:
    addSatU64(sim.worstAlloc, need)
  if not outAllocSizes.isNil:
    outAllocSizes[][opIdx] = int64(need)
  ?checkSimNewKeyQuotaLocked(st, sim, op.key)
  if not simAllocateLocked(sim, st, op.key, need):
    return err(volFullWithSnapsErr(st.liveSnapshotCount))
  ok()

proc simPatchLocked(
    sim: var BatchSimState, st: ptr VolumeState, op: ptr WalOp, opIdx: int,
    outAllocSizes: ptr seq[int64],
    outPatchVerifyHdrs: ptr seq[ptr BlockHeader] = nil,
): Result[void, CowError] {.inline, gcsafe.} =
  let cur = simCurrentEntryLocked(sim, st, op.key)
  let baseLen = if cur.isNil: 0'u64 else: cur.size
  let newLen = max(baseLen, uint64(op.offset) + uint64(op.data.len))
  if not blockSizeFits(newLen):
    return err(patchBlockTooLargeErr())
  if cur.isNil:
    ?checkSimNewKeyQuotaLocked(st, sim, op.key)
  let quota = st.arena.maxBytes
  let samePlace = not cur.isNil and newLen == cur.size and cur.owners == 1
  if quota > 0'u64 and samePlace and
      ((newLen > 0'u64 and cur.freshHold == sim.hold) or
       cur.base.isNil or cur.base.readerRefs == 0):
    # An in-place patch still descends `putCow` and can split a full leaf.
    var touched: array[BTreeMaxDepth, uint]
    var nTouched = 0
    let treeRam = simTreeRamLocked(sim, st, op.key, isNew = false, touched, nTouched)
    if treeRam > quota or sim.used > quota - treeRam:
      return err(volFullWithSnapsErr(st.liveSnapshotCount))
    sim.used += treeRam
    addSatU64(sim.worstAlloc, treeRam)
    commitSimTreeTouches(sim, touched, nTouched)
  if not cur.isNil and newLen > 0'u64 and newLen == cur.size and cur.owners == 1 and
      cur.freshHold == sim.hold:
    # An earlier op in the same `st.lock` hold already gave this key a private
    # non-empty block (`logicalRefs == 1, readerRefs == 0`). No reader or
    # snapshot can pin it before the hold ends, so this same-length patch is
    # guaranteed to mutate in place and needs no reserved block.
    return ok()
  if st.arena.maxBytes == 0'u64:
    addSatU64(sim.worstAlloc, newLen)
  if not outAllocSizes.isNil:
    outAllocSizes[][opIdx] = int64(newLen)
  let origBase = if cur.isNil: nil else: cur.base
  let origReaderRefs = if origBase.isNil: 0'i32 else: origBase.readerRefs
  if not origBase.isNil:
    if not outPatchVerifyHdrs.isNil:
      # Defer CRC32C verification until `st.lock` is released, pinning the
      # live block header under `st.lock` just like `pinReader`.
      inc origBase.readerRefs
      inc st.arena.activeReaderPins
      outPatchVerifyHdrs[].add(origBase)
    else:
      ?verifyBlockLocked(st, origBase)
  # Only unshared blocks with no pinned readers can be patched in place.
  if not cur.isNil and cur.owners == 1 and newLen == cur.size and origReaderRefs == 0:
    if st.arena.maxBytes > 0'u64:
      # An unlocked disk write can race with a new snapshot/reader that forces
      # CoW copy on apply, so charge worstAlloc for a possible CoW block.
      addSatU64(sim.worstAlloc, addSatRam(addSatRam(newLen, BlockMetaRamBytes), simNextSlotCapGrowth(sim)))
    simTouchBlock(sim, cur)
    cur.base = nil
    cur.freshHold = sim.hold
  elif not simAllocateLocked(sim, st, op.key, newLen):
    return err(volFullWithSnapsErr(st.liveSnapshotCount))
  ok()

proc simCloneLocked(
    sim: var BatchSimState, st: ptr VolumeState, op: ptr WalOp,
    trackMutated: bool, outDstKey: var string,
): Result[void, CowError] {.inline, gcsafe.} =
  let src = simCurrentEntryLocked(sim, st, op.key)
  if src.isNil:
    return err(volSrcKeyNotFoundErr())
  let dstK = cloneDstKey(op[])
  ?checkSimNewKeyQuotaLocked(st, sim, dstK)
  if st.arena.maxBytes > 0'u64:
    let oldDst = simCurrentEntryLocked(sim, st, dstK)
    let keyRam = if oldDst.isNil: keyHeapRamBytes(dstK, AllocOverheadBytes) else: 0'u64
    var touched: array[BTreeMaxDepth, uint]
    var nTouched = 0
    let treeRam = simTreeRamLocked(sim, st, dstK, isNew = oldDst.isNil, touched, nTouched)
    let needRam = addSatRam(keyRam, treeRam)
    if needRam > st.arena.maxBytes or sim.used > st.arena.maxBytes - needRam:
      return err(volFullWithSnapsErr(st.liveSnapshotCount))
    sim.used += needRam
    addSatU64(sim.worstAlloc, needRam)
    commitSimTreeTouches(sim, touched, nTouched)
    if oldDst.isNil:
      sim.treeEmpty = false
  simTouchBlock(sim, src)
  inc src.owners
  discard simReplaceLocked(sim, st, dstK, src)
  if trackMutated:
    outDstKey = dstK
  ok()

proc simDelRangeLocked(
    sim: var BatchSimState, st: ptr VolumeState, op: ptr WalOp,
    trackMutated: bool, needFreed = true,
) {.gcsafe.} =
  let hasStop = delRangeHasStop(op[])
  let stopKey = delRangeStopKey(op[])
  if hasStop and stopKey <= op.key:
    return
  let quota = st.arena.maxBytes
  let keyQuota = st.maxKeys
  let dr = KeyDelRange(startKey: op.key, hasStop: hasStop, stopKey: stopKey)

  # Stream `st.entries` without inserting all K deleted keys into GC tables:
  # unshared single-owner blocks account in O(1) RAM; only multi-owner slots
  # enter `originals`, and previously deleted sub-ranges are jumped via `seek`.
  # When no subsequent op in this group allocates or adds keys (`not needFreed`),
  # skip the O(K) quota walk completely (covers pure deletes & index swaps).
  if needFreed and (quota > 0'u64 or keyQuota > 0'u64):
    var cur = initBorrowedCursor(st.entries.rootNode)
    discard cur.seek(op.key)
    while cur.valid:
      if hasStop and cur.cmpKey(stopKey) >= 0:
        break
      let k = cur.key()
      var cov: DelRangeStop
      if sim.deletedRanges.findCoveringRange(k, cov):
        if not cov.hasStop:
          break
        discard cur.seek(cov.stopKey)
        continue
      if not sim.simulated.contains(k):
        if keyQuota > 0'u64 and sim.liveKeyCount > 0'u64:
          dec sim.liveKeyCount
        if quota > 0'u64:
          let kr = keyHeapRamBytes(k, AllocOverheadBytes)
          sim.used = if sim.used >= kr: sim.used - kr else: 0'u64
          if not cur.pathHasSharedNode():
            let ent = cur.val()
            var blk = sim.originals.getOrDefault(ent.slot)
            if blk.isNil:
              let hdr = st.arena.slots[int(ent.slot)].hdr
              let isSharedEmpty = int32(ent.slot) == st.arena.emptySlot
              let rc = if isSharedEmpty: 0'u64 else: addSatRam(uint64(ent.size), BlockMetaRamBytes)
              if hdr.logicalRefs <= 1:
                sim.used = if sim.used >= rc: sim.used - rc else: 0'u64
                if rc > 0'u64:
                  inc sim.freeSlots
              else:
                blk = BatchSimBlock(size: uint64(ent.size), ramCost: rc, owners: int(hdr.logicalRefs), base: hdr)
                simAddOriginal(sim, ent.slot, blk)
                simDropOwner(sim, blk)
            else:
              simDropOwner(sim, blk)
      discard cur.next()

  # Visit ONLY simulated keys inside `[op.key, stopKey)` via ordered BTree cursor
  # (O(log B + hits) instead of O(B) full scan).
  var toRemove: seq[string]
  var simCur = initBorrowedCursor(sim.simulated.rootNode)
  if simCur.seek(op.key):
    while simCur.valid:
      if hasStop and simCur.cmpKey(stopKey) >= 0:
        break
      let entry = simCur.val()
      let sk = simCur.key()
      if not entry.isNil:
        if keyQuota > 0'u64 and sim.liveKeyCount > 0'u64:
          dec sim.liveKeyCount
        if quota > 0'u64:
          let kr = keyHeapRamBytes(sk, AllocOverheadBytes)
          sim.used = if sim.used >= kr: sim.used - kr else: 0'u64
          simDropOwner(sim, entry)
      toRemove.add(sk)
      discard simCur.next()
  for k in toRemove:
    simDelKey(sim, k)

  if not sim.undo.isNil and not sim.undo.savedDelRanges:
    sim.undo.savedDelRanges = true
    sim.undo.prevDelRanges = sim.deletedRanges.cloneShallow()
  addDelRangeSorted(sim.deletedRanges, dr)
  if trackMutated:
    if not sim.undo.isNil and not sim.undo.savedMutDelRanges:
      sim.undo.savedMutDelRanges = true
      sim.undo.prevMutDelRanges = sim.mutatedDelRanges.cloneShallow()
    addDelRangeSorted(sim.mutatedDelRanges, dr)

proc simValidateAndApplyOpsLocked(
    sim: var BatchSimState,
    st: ptr VolumeState,
    opsPtr: ptr UncheckedArray[WalOp],
    opsLen: int,
    opts: SimOpts,
    outNeedSplit: var bool,
    outAllocSizes: ptr seq[int64] = nil,
    outPatchVerifyHdrs: ptr seq[ptr BlockHeader] = nil,
): Result[void, CowError] {.gcsafe.} =
  outNeedSplit = false
  if not outAllocSizes.isNil:
    outAllocSizes[].setLen(opsLen)
    for i in 0 ..< opsLen:
      outAllocSizes[][i] = -1'i64
  var lastAllocIdx = -1
  if not opts.laterRequestsShareSim:
    for i in countdown(opsLen - 1, 0):
      if opsPtr[i].kind in {CowOpKind.Put, CowOpKind.Patch, CowOpKind.Clone}:
        lastAllocIdx = i
        break
  for i in 0 ..< opsLen:
    let op = addr opsPtr[i]
    ?budgetOneOp(
      op[], opts.checkWalPayload, opts.allowSplit, opts.hardOpCountLimit,
      sim.totalOpCount, sim.walBytes64, outNeedSplit,
    )
    if outNeedSplit:
      return ok()
    case op.kind
    of CowOpKind.Put:
      ?simPutLocked(sim, st, op, i, outAllocSizes)
      if opts.trackMutated:
        simAddMutated(sim, op.key)
    of CowOpKind.Patch:
      ?simPatchLocked(sim, st, op, i, outAllocSizes, outPatchVerifyHdrs)
      if opts.trackMutated:
        simAddMutated(sim, op.key)
    of CowOpKind.Clone:
      var dstKey = ""
      ?simCloneLocked(sim, st, op, opts.trackMutated, dstKey)
      if opts.trackMutated:
        simAddMutated(sim, dstKey)
    of CowOpKind.Del:
      discard simReplaceLocked(sim, st, op.key, nil)
      if opts.trackMutated:
        simAddMutated(sim, op.key)
    of CowOpKind.DelRange:
      simDelRangeLocked(
        sim, st, op, opts.trackMutated,
        needFreed = opts.laterRequestsShareSim or i < lastAllocIdx,
      )
  ok()

proc budgetPutOnlyOps(
    opsPtr: ptr UncheckedArray[WalOp],
    opsLen: int,
    checkWalPayload, allowSplit: bool,
    totalOpCount, walBytes64, worstAlloc: var uint64,
    outNeedSplit: var bool,
    outAllocSizes: ptr seq[int64] = nil,
    hardOpCountLimit = false,
): Result[void, CowError] {.gcsafe.} =
  ## Budgets a Put/Del/DelRange-only op slice without full CoW simulation.
  outNeedSplit = false
  for i in 0 ..< opsLen:
    let op = addr opsPtr[i]
    ?budgetOneOp(
      op[], checkWalPayload, allowSplit, hardOpCountLimit,
      totalOpCount, walBytes64, outNeedSplit,
    )
    if outNeedSplit:
      return ok()
    if op.kind == CowOpKind.Put:
      let need = uint64(op.data.len)
      if not blockSizeFits(need):
        return err(volBlockTooLargeErr())
      addSatU64(worstAlloc, need)
      if not outAllocSizes.isNil:
        outAllocSizes[][i] = int64(need)
  ok()

proc validateOpsBatchLocked(
    st: ptr VolumeState,
    ops: openArray[WalOp],
    includePendingWal: bool,
    flushing = false,
    outWorstAlloc: ptr uint64 = nil,
    outAllocSizes: ptr seq[int64] = nil,
): Result[void, CowError] {.gcsafe.} =
  ## Checks that every op in `ops` can apply, in order, before anything changes.
  ## `outAllocSizes` receives, for each op, the size of the new value block that
  ## the op can allocate (`-1` for none). The first `Patch` of a key gets its
  ## full new size because a reader or snapshot can force a copy at apply time;
  ## later same-length `Patch` ops on that key in the same `st.lock` hold get
  ## none because the key already holds a private block.
  if not outAllocSizes.isNil:
    outAllocSizes[].setLen(ops.len)
    for i in 0 ..< ops.len:
      outAllocSizes[][i] = -1'i64
  if ops.len == 0:
    if not outWorstAlloc.isNil:
      outWorstAlloc[] = 0'u64
    return ok()
  var newKeys, newBytes = 0'u64
  addPutDemand(cast[ptr UncheckedArray[WalOp]](unsafeAddr ops[0]), ops.len, newKeys, newBytes)
  if quotaHasRoomLocked(st, newKeys, newBytes):
    var needsSim = false
    for op in ops:
      if op.kind in {CowOpKind.Patch, CowOpKind.Clone}:
        needsSim = true
        break
    if not needsSim:
      var walBytes64 =
        if includePendingWal: WalOpCountPrefixBytes + uint64(st.pendingOps.buf.len)
        else: WalOpCountPrefixBytes
      var totalOpCount =
        if includePendingWal: uint64(st.pendingOps.count)
        else: 0'u64
      var worstAlloc = 0'u64
      var unusedSplit = false
      ?budgetPutOnlyOps(
        cast[ptr UncheckedArray[WalOp]](unsafeAddr ops[0]), ops.len,
        checkWalPayload = includePendingWal, allowSplit = false,
        totalOpCount, walBytes64, worstAlloc, unusedSplit,
        outAllocSizes = outAllocSizes, hardOpCountLimit = true,
      )
      if not outWorstAlloc.isNil:
        outWorstAlloc[] = worstAlloc
      return ok()

  var sim = initBatchSimLocked(st, includePendingWal = includePendingWal)
  let initWalBytes = sim.walBytes64
  var unusedSplit = false
  ?simValidateAndApplyOpsLocked(
    sim, st, cast[ptr UncheckedArray[WalOp]](unsafeAddr ops[0]), ops.len,
    SimOpts(
      checkWalPayload: includePendingWal, allowSplit: false,
      trackMutated: false, hardOpCountLimit: true,
    ),
    outNeedSplit = unusedSplit, outAllocSizes = outAllocSizes,
  )
  if st.arena.maxBytes > 0'u64 and st.trackWal:
    let batchWireBytes =
      if sim.walBytes64 > initWalBytes: sim.walBytes64 - initWalBytes else: 0'u64
    let walRamGrowth = nextPendingOrRamWalGrowthLocked(st, walFirst = flushing, batchWireBytes)
    if walRamGrowth > st.arena.maxBytes or sim.used > st.arena.maxBytes - walRamGrowth:
      return err(volFullWithSnapsErr(st.liveSnapshotCount))
    addSatU64(sim.worstAlloc, walRamGrowth)
  if not outWorstAlloc.isNil:
    outWorstAlloc[] = sim.worstAlloc
  ok()

proc stageOpAllocsFilled(
    ops: openArray[WalOp], allocSizes: openArray[int64], staged: var seq[ReservedBlock]
): Result[void, CowError] {.gcsafe.} =
  ## Reserves all blocks for `ops`, pre-filling payload bytes and CRC32C for
  ## every non-empty `Put` strictly outside `st.lock`.
  staged.setLen(allocSizes.len)
  for i, sz in allocSizes:
    if sz >= 0'i64:
      if i < ops.len and ops[i].kind == CowOpKind.Put and ops[i].data.len > 0 and
          int64(ops[i].data.len) == sz:
        staged[i] = ?reserveBlockFilled(ops[i].data)
      else:
        staged[i] = ?reserveBlock(uint64(sz))
  ok()

proc applyStagedBatchOpsLocked(
    st: ptr VolumeState,
    ops: openArray[WalOp],
    staged: var seq[ReservedBlock],
    appendPending: bool,
): Result[void, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and `st.lock`. Applies every pre-validated op
  ## in `ops` to live RAM and optionally appends it to `st.pendingOps`.
  for i, op in ops:
    discard ?applyOpLocked(st, op, stagedAt(staged, i))
    if appendPending and st.trackWal:
      st.pendingOps.addEncoded(op)
  ok()

when defined(cowFaultHooks):
  var gTxReadSetLockedChecks: Atomic[uint64]

  proc resetTxReadSetLockedChecks*() {.gcsafe.} =
    gTxReadSetLockedChecks.store(0'u64, moRelease)

  proc lastTxReadSetLockedChecks*(): uint64 {.gcsafe.} =
    gTxReadSetLockedChecks.load(moAcquire)

proc checkTxReadSetAgainstRoot(
    root: BTreeNode[string, LiveEntry],
    liveEpoch, startEpoch: uint64,
    readSet: ptr Table[string, TxReadEntry],
): Result[void, CowError] {.gcsafe.} =
  ## Verifies `liveEpoch == startEpoch` and every key in `readSet` against an
  ## immutable B-tree root strictly OUTSIDE `st.lock` (under `writeLock` or an
  ## O(1) `pinLiveRoot`) so large transaction read-sets never stall readers.
  if liveEpoch != startEpoch:
    return err(cowErr(cowVersionMismatch, "transaction snapshot invalidated before commit"))
  for k, expected in readSet[].pairs:
    var liveEnt: LiveEntry
    let liveExisted = tryGetNode(root, k, liveEnt)
    if not readEntryStillLive(expected, liveExisted, liveEnt):
      return err(txConflictErr(k))
  ok()

proc checkTxReadSetSimOnlyLocked(
    sim: ptr BatchSimState,
    readSet: ptr Table[string, TxReadEntry],
): Result[void, CowError] {.gcsafe.} =
  ## Caller holds `st.lock`. Checks only whether earlier accepted requests in
  ## the same group-commit batch mutated any key in `readSet` in O(min(R, M))
  ## (live-tree validation already ran outside `st.lock`).
  if sim.isNil:
    return ok()
  when defined(cowFaultHooks):
    discard gTxReadSetLockedChecks.fetchAdd(
      uint64(min(sim[].mutatedKeys.len, readSet[].len)), moRelaxed
    )
  if sim[].mutatedKeys.len <= readSet[].len:
    for k in sim[].mutatedKeys:
      if k in readSet[]:
        return err(txConflictErr(k))
  else:
    for k in readSet[].keys:
      if k in sim[].mutatedKeys:
        return err(txConflictErr(k))
  if sim[].mutatedDelRanges.len > 0:
    for k, expected in readSet[].pairs:
      if expected.existed and sim[].mutatedDelRanges.coversKey(k):
        return err(txConflictErr(k))
  ok()

# --- Multi-writer leader-follower group commit -------------------------------

when compileOption("threads"):
  type
    GroupStageOutcome = enum
      gsoAccepted
      gsoRejected
      gsoSplit

    GroupCommitLeaderResult = object
      splitReq: ptr GroupCommitReq
      hookPlan: PostWriteHookPlan

    GroupStageAcc = object
      opBuf: CBuf
      allocSizes: seq[int64]
      acceptedOpCount: int
      acceptedMutating: int
      hasFlushReq: bool
      hasClosingHookFlush: bool
      totalWorstAlloc: uint64
      splitReq: ptr GroupCommitReq

  proc reqKeyStr(r: ptr GroupCommitReq): string {.inline, gcsafe.} =
    if r.keyLen == 0:
      return ""
    result = newString(r.keyLen)
    copyMem(addr result[0], r.keyPtr, r.keyLen)

  func walOpLimitErr(): CowError {.inline.} =
    cowErr(cowFull, "WAL op exceeds 4 GiB limit")

  proc putEncodedSize(keyLen, dataLen: int): Result[uint64, CowError] {.inline, gcsafe.} =
    if uint64(keyLen) > uint64(high(uint32)) or uint64(dataLen) > uint64(high(uint32)):
      return err(walOpLimitErr())
    let total = PutOpWireOverhead + uint64(keyLen) + uint64(dataLen)
    if total > WalMaxPayloadBytes:
      return err(walOpLimitErr())
    ok(total)

  proc delEncodedSize(keyLen: int): Result[uint64, CowError] {.inline, gcsafe.} =
    if uint64(keyLen) > uint64(high(uint32)):
      return err(walOpLimitErr())
    ok(DelOpWireOverhead + uint64(keyLen))

  proc forgetIncValues(
      incValues: var Table[string, int64], opsPtr: ptr UncheckedArray[WalOp], opsLen: int
  ) {.gcsafe.} =
    ## Removes the group counter of each key that these ops change, so that a
    ## later `inc` of such a key waits for the next group.
    if incValues.len == 0:
      return
    for i in 0 ..< opsLen:
      let op = addr opsPtr[i]
      case op.kind
      of CowOpKind.Put, CowOpKind.Del, CowOpKind.Patch:
        incValues.del(op.key)
      of CowOpKind.Clone:
        incValues.del(cloneDstKey(op[]))
      of CowOpKind.DelRange:
        let dr = KeyDelRange(
          startKey: op.key, hasStop: delRangeHasStop(op[]), stopKey: delRangeStopKey(op[])
        )
        var gone: seq[string]
        for k in incValues.keys:
          if dr.covers(k):
            gone.add(k)
        for k in gone:
          incValues.del(k)

  proc appendReqOpsToBuf(b: var CBuf, r: ptr GroupCommitReq) {.gcsafe.} =
    case r.kind
    of gckPut:
      let k = reqKeyStr(r)
      if r.dataLen > 0:
        appendRawPutOp(b, k, toOpenArray(r.dataPtr, 0, r.dataLen - 1))
      else:
        appendRawPutOp(b, k, [])
    of gckDel:
      appendRawDelOp(b, reqKeyStr(r))
    of gckBatch, gckTx:
      for i in 0 ..< r.opsLen:
        appendEncodedOp(b, r.opsPtr[i])
    of gckFlush:
      discard
    of gckInc:
      appendRawPutOp(b, reqKeyStr(r), r.incBytes)

  func isFlushOnly(r: ptr GroupCommitReq): bool {.inline.} =
    r.kind == gckFlush or (r.kind == gckBatch and r.opsLen == 0)

  func rejectedWhileClosing(r: ptr GroupCommitReq, closing: bool): bool {.inline.} =
    closing and not (r.kind == gckFlush and r.allowDuringClosing)

  proc rejectReq(
      cur: ptr GroupCommitReq, e: CowError, depended = false
  ): GroupStageOutcome {.inline, gcsafe.} =
    cur.err.setError(e)
    if depended:
      cur.dependedOnBatch = true
    gsoRejected

  template orReject(cur: ptr GroupCommitReq, expr: untyped): untyped =
    block:
      let res = expr
      if res.isErr:
        return rejectReq(cur, res.error)
      res.value

  iterator walkGroupReqs(
      head: ptr GroupCommitReq, stop: ptr GroupCommitReq = nil
  ): ptr GroupCommitReq {.inline.} =
    ## Safe forward walk over the intrusive `GroupCommitReq` singly-linked list.
    ## Captures `cur.next` before yielding so callers may clear `cur.next` or `continue`.
    var cur = head
    while cur != stop:
      let nxt = cur.next
      yield cur
      cur = nxt

  proc acceptStaged(
      acc: var GroupStageAcc, cur: ptr GroupCommitReq, opCount: int
  ): GroupStageOutcome {.inline, gcsafe.} =
    acc.acceptedOpCount += opCount
    inc acc.acceptedMutating
    cur.accepted = true
    gsoAccepted

  proc buildGroupOpBuf(
      head, splitReq: ptr GroupCommitReq, opBuf: var CBuf
  ) {.gcsafe.} =
    for cur in walkGroupReqs(head, splitReq):
      if cur.accepted:
        appendReqOpsToBuf(opBuf, cur)

  proc stageGroupBlocksUnlocked(
      head, splitReq: ptr GroupCommitReq,
      allocSizes: openArray[int64],
      staged: var seq[ReservedBlock],
  ): Result[void, CowError] {.gcsafe.} =
    ## Allocates all reserved blocks for accepted group-commit requests and
    ## pre-fills payload bytes + CRC32C for every non-empty `Put` / `Inc` outside
    ## `st.lock`, so Phase 3 installs blocks in O(1) under `st.lock`.
    staged.setLen(allocSizes.len)
    for cur in walkGroupReqs(head, splitReq):
      if not cur.accepted:
        continue
      case cur.kind
      of gckPut:
        let idx = cur.stagedOff
        if idx >= 0 and idx < allocSizes.len and allocSizes[idx] >= 0'i64:
          if cur.dataLen > 0 and int64(cur.dataLen) == allocSizes[idx]:
            staged[idx] = ?reserveBlockFilled(toOpenArray(cur.dataPtr, 0, cur.dataLen - 1))
          else:
            staged[idx] = ?reserveBlock(uint64(allocSizes[idx]))
      of gckInc:
        let idx = cur.stagedOff
        if idx >= 0 and idx < allocSizes.len and allocSizes[idx] == 8'i64:
          staged[idx] = ?reserveBlockFilled(cur.incBytes)
        elif idx >= 0 and idx < allocSizes.len and allocSizes[idx] >= 0'i64:
          staged[idx] = ?reserveBlock(uint64(allocSizes[idx]))
      of gckBatch, gckTx:
        for i in 0 ..< cur.opsLen:
          let idx = cur.stagedOff + i
          if idx >= 0 and idx < allocSizes.len and allocSizes[idx] >= 0'i64:
            if cur.opsPtr[i].kind == CowOpKind.Put and cur.opsPtr[i].data.len > 0 and
                int64(cur.opsPtr[i].data.len) == allocSizes[idx]:
              staged[idx] = ?reserveBlockFilled(cur.opsPtr[i].data)
            else:
              staged[idx] = ?reserveBlock(uint64(allocSizes[idx]))
      of gckDel, gckFlush:
        discard
    ok()

  proc applyGroupPutLocked(
      st: ptr VolumeState, cur: ptr GroupCommitReq, k: string, data: openArray[byte],
      staged: var seq[ReservedBlock],
  ) {.gcsafe.} =
    ## Applies the accepted `Put` of `cur` (a `gckPut` or a `gckInc`) to RAM.
    var curExisted = false
    let hRes = putBlockLocked(
      st, k, data, stagedAt(staged, cur.stagedOff), outExisted = addr curExisted
    )
    if hRes.isErr:
      cur.err.setError(hRes.error)
      return
    cur.outHandle = hRes.value
    cur.outExisted = curExisted

  when defined(cowFaultHooks):
    var gGroupApplyMaxHoldOps: Atomic[int]
    var gGroupSimMultiOps: Atomic[int]

    proc resetGroupApplyMaxHoldOps*() {.gcsafe.} =
      gGroupApplyMaxHoldOps.store(0, moRelease)

    proc lastGroupApplyMaxHoldOps*(): int {.gcsafe.} =
      gGroupApplyMaxHoldOps.load(moAcquire)

    proc resetGroupSimMultiOps*() {.gcsafe.} =
      gGroupSimMultiOps.store(0, moRelease)

    proc lastGroupSimMultiOps*(): int {.gcsafe.} =
      gGroupSimMultiOps.load(moAcquire)

  proc applyAcceptedGroupRamLocked(
      st: ptr VolumeState,
      head, splitReq: ptr GroupCommitReq,
      staged: var seq[ReservedBlock],
      syncNextSeq: uint64,
      hookPlan: var PostWriteHookPlan,
      maxOpsInHold = 0,
  ) {.gcsafe.} =
    ## Caller holds `st.writeLock` and `st.lock`. When `maxOpsInHold > 0`,
    ## releases `st.lock` between requests whenever adding the next request
    ## would exceed `maxOpsInHold` (also freeing any collected large dead blocks
    ## outside `st.lock`) so multi-request non-tree groups never stall readers.
    let hasOnWrite = not st.hooks.onWrite.isNil
    var opsInHold = 0
    for cur in walkGroupReqs(head, splitReq):
      if cur.accepted:
        let reqOps = if cur.kind in {gckBatch, gckTx}: max(1, cur.opsLen) else: 1
        if maxOpsInHold > 0 and opsInHold > 0 and opsInHold + reqOps > maxOpsInHold:
          let savedSink = st.arena.deadSink
          st.arena.deadSink = nil
          release(st.lock)
          if not savedSink.isNil and savedSink[].len > 0:
            for i in 0 ..< savedSink[].len:
              freeHeader(savedSink[][i])
            savedSink[].len = 0
          yieldBetweenReleaseBatches()
          acquire(st.lock)
          st.arena.deadSink = savedSink
          opsInHold = 0
        opsInHold += reqOps
        when defined(cowFaultHooks):
          if opsInHold > gGroupApplyMaxHoldOps.load(moRelaxed):
            gGroupApplyMaxHoldOps.store(opsInHold, moRelease)
        var wKind = VolumeWriteKind.Commit
        var wOps = 1
        case cur.kind
        of gckPut:
          wKind = VolumeWriteKind.Put
          if cur.dataLen > 0:
            applyGroupPutLocked(st, cur, reqKeyStr(cur), toOpenArray(cur.dataPtr, 0, cur.dataLen - 1), staged)
          else:
            applyGroupPutLocked(st, cur, reqKeyStr(cur), [], staged)
        of gckInc:
          wKind = VolumeWriteKind.Put
          applyGroupPutLocked(st, cur, reqKeyStr(cur), cur.incBytes, staged)
        of gckDel:
          wKind = VolumeWriteKind.Del
          cur.outExisted = delLiveEntry(st.arena, st.entries, reqKeyStr(cur))
        of gckBatch, gckTx:
          wKind = VolumeWriteKind.Commit
          wOps = cur.opsLen
          for i in 0 ..< cur.opsLen:
            let r = applyOpLocked(st, cur.opsPtr[i], stagedAt(staged, cur.stagedOff + i))
            if r.isErr:
              cur.err.setError(r.error)
              break
        of gckFlush:
          discard

        if not cur.err.active and hasOnWrite:
          let ev = makeWriteEventLocked(st, wKind, wOps)
          if cur == head:
            hookPlan.wantWrite = true
            hookPlan.writeEv = ev
          else:
            cur.writeEv = ev
            cur.reservedWriteHook = reserveHookLocked(st, allowDuringClosing = false)
      elif not cur.err.active and not cur.noOp and isFlushOnly(cur):
        cur.outSeq = syncNextSeq

    reservePostMutationHooksLocked(st, hookPlan, allowDuringClosing = false)

  proc failAllGroupReqs(head: ptr GroupCommitReq, e: CowError) {.gcsafe.} =
    for cur in walkGroupReqs(head):
      cur.err.setError(e)

  proc failPoisonedGroupReqsLocked(
      st: ptr VolumeState, head: ptr GroupCommitReq, closing: bool
  ) {.gcsafe.} =
    let pe = walRecoveryErr()
    let ce = volClosedErr()
    for cur in walkGroupReqs(head):
      if rejectedWhileClosing(cur, closing):
        cur.err.setError(ce)
      elif cur.kind == gckDel:
        let k = reqKeyStr(cur)
        if k notin st.entries:
          cur.noOp = true
          cur.outExisted = false
        else:
          cur.err.setError(pe)
      else:
        cur.err.setError(pe)

  proc failAcceptedGroupReqs(head, splitReq: ptr GroupCommitReq, e: CowError) {.gcsafe.} =
    ## Fails every accepted mutating request and every request whose result
    ## depended on them. Flush requests keep their state.
    for cur in walkGroupReqs(head, splitReq):
      if cur.accepted:
        cur.accepted = false
        cur.err.setError(e)
      elif cur.dependedOnBatch:
        cur.noOp = false
        cur.err.setError(e)

  proc failPendingGroupReqs(
      head, splitReq: ptr GroupCommitReq, e: CowError, includeMutating: bool
  ) {.gcsafe.} =
    for cur in walkGroupReqs(head, splitReq):
      if includeMutating and cur.dependedOnBatch:
        cur.err.setError(e)
      elif not cur.err.active and not cur.noOp:
        if cur.accepted and includeMutating:
          cur.err.setError(e)
        elif isFlushOnly(cur):
          cur.err.setError(e)

  proc headHasRoomLocked(st: ptr VolumeState, head: ptr GroupCommitReq): bool {.inline, gcsafe.} =
    if head.opsLen == 0:
      return true
    var newKeys, newBytes = 0'u64
    addPutDemand(head.opsPtr, head.opsLen, newKeys, newBytes)
    quotaHasRoomLocked(st, newKeys, newBytes)

  proc groupBatchNeedsSimLocked(
      st: ptr VolumeState, head: ptr GroupCommitReq, closing: bool
  ): bool {.gcsafe.} =
    if st.arena.maxBytes > 0'u64 or st.maxKeys > 0'u64:
      var newKeys, newBytes = 0'u64
      for scan in walkGroupReqs(head):
        if not closing or scan.kind == gckFlush:
          if scan.kind == gckPut:
            inc newKeys
            addSatU64(newBytes, uint64(scan.dataLen))
          elif scan.kind == gckBatch and scan.opsLen > 0:
            addPutDemand(scan.opsPtr, scan.opsLen, newKeys, newBytes)
      if not quotaHasRoomLocked(st, newKeys, newBytes):
        return true
    for scan in walkGroupReqs(head):
      if not closing or scan.kind == gckFlush:
        case scan.kind
        of gckDel, gckTx, gckInc:
          return true
        of gckBatch:
          for i in 0 ..< scan.opsLen:
            # Only the simulated path isolates `DelRange` batches into their own
            # group so RAM application runs outside `st.lock`.
            if scan.opsPtr[i].kind in {CowOpKind.Patch, CowOpKind.Clone, CowOpKind.DelRange}:
              return true
        of gckPut, gckFlush:
          discard
    false

  proc stageReqSimPutLocked(
      st: ptr VolumeState,
      sim: var BatchSimState,
      cur: ptr GroupCommitReq,
      k: string,
      dataLen: int,
      allowSplit: bool,
      acc: var GroupStageAcc,
  ): GroupStageOutcome {.gcsafe.} =
    ## Validates limits/quotas and stages a single-key Put (`gckPut` or `gckInc`)
    ## inside the group-commit simulation pass.
    let need = uint64(dataLen)
    if not blockSizeFits(need):
      return rejectReq(cur, volBlockTooLargeErr())
    let sz = cur.orReject(putEncodedSize(cur.keyLen, dataLen))
    if cur.orReject(checkWalOpBudget(
      sim.totalOpCount, sim.walBytes64, sz, checkWalPayload = true, allowSplit = allowSplit
    )):
      return gsoSplit
    let keyQ = checkSimNewKeyQuotaLocked(st, sim, k)
    if keyQ.isErr:
      return rejectReq(cur, keyQ.error, depended = acc.acceptedMutating > 0)
    if not simAllocateLocked(sim, st, k, need):
      return rejectReq(cur, volFullWithSnapsErr(st.liveSnapshotCount), depended = acc.acceptedMutating > 0)
    sim.mutatedKeys.incl(k)
    inc sim.totalOpCount
    sim.walBytes64 += sz
    if st.arena.maxBytes == 0'u64:
      addSatU64(sim.worstAlloc, need)
    cur.stagedOff = acc.allocSizes.len
    acc.allocSizes.add(int64(need))
    acceptStaged(acc, cur, 1)

  proc stageReqFastPutLocked(
      cur: ptr GroupCommitReq,
      allowSplit: bool,
      totalOpCount, walBytes64: var uint64,
      acc: var GroupStageAcc,
  ): GroupStageOutcome {.gcsafe.} =
    let need = uint64(cur.dataLen)
    if not blockSizeFits(need):
      return rejectReq(cur, volBlockTooLargeErr())
    let sz = cur.orReject(putEncodedSize(cur.keyLen, cur.dataLen))
    if cur.orReject(checkWalOpBudget(
      totalOpCount, walBytes64, sz, checkWalPayload = true, allowSplit = allowSplit
    )):
      return gsoSplit
    inc totalOpCount
    walBytes64 += sz
    addSatU64(acc.totalWorstAlloc, need)
    cur.stagedOff = acc.allocSizes.len
    acc.allocSizes.add(int64(need))
    acceptStaged(acc, cur, 1)

  proc stageReqFastBatchLocked(
      st: ptr VolumeState,
      cur: ptr GroupCommitReq,
      allowSplit: bool,
      totalOpCount, walBytes64: var uint64,
      acc: var GroupStageAcc,
  ): GroupStageOutcome {.gcsafe.} =
    if cur.opsLen == 0:
      acc.hasFlushReq = true
      return gsoRejected
    if cur.checkEpoch and st.stateEpoch != cur.expectEpoch:
      return rejectReq(cur, replacedStateErr())
    var trialOps = totalOpCount
    var trialWal = walBytes64
    var trialWorst = 0'u64
    var needSplit = false
    let br = budgetPutOnlyOps(
      cur.opsPtr, cur.opsLen, checkWalPayload = true, allowSplit = allowSplit,
      trialOps, trialWal, trialWorst, needSplit,
    )
    if br.isErr:
      return rejectReq(cur, br.error)
    if needSplit:
      return gsoSplit
    totalOpCount = trialOps
    walBytes64 = trialWal
    addSatU64(acc.totalWorstAlloc, trialWorst)
    cur.stagedOff = acc.allocSizes.len
    for i in 0 ..< cur.opsLen:
      acc.allocSizes.add(
        if cur.opsPtr[i].kind == CowOpKind.Put: int64(cur.opsPtr[i].data.len)
        else: -1'i64
      )
    acceptStaged(acc, cur, cur.opsLen)

  proc isUnlockedBatchReq(st: ptr VolumeState, r: ptr GroupCommitReq): bool {.inline, gcsafe.} =
    ## True for a request whose B-tree `executeGroupCommitBatch` can build
    ## outside `st.lock`. Such a request must be alone in its group.
    r.kind in {gckBatch, gckTx} and r.opsLen > 0 and
      opsCanUseUnlockedTree(toOpenArray(r.opsPtr, 0, r.opsLen - 1), st.arena.maxBytes)

  proc stageIsolatedUnlockedHeadLocked(
      st: ptr VolumeState, head: ptr GroupCommitReq, acc: var GroupStageAcc
  ) {.gcsafe.} =
    ## Fast-stages an isolated unlocked batch or `VolumeTx` at `head` when
    ## `maxBytes == 0` and `maxKeys == 0`, skipping the full simulator under `st.lock`.
    ## Live-tree read-set validation for `gckTx` already ran outside `st.lock`.
    acc.splitReq = head.next
    if head.err.active:
      return
    if head.checkEpoch and st.stateEpoch != head.expectEpoch:
      discard rejectReq(head, replacedStateErr())
      return
    var walBytes64 = WalOpCountPrefixBytes + uint64(st.pendingOps.buf.len)
    var totalOpCount = uint64(st.pendingOps.count)
    var worstAlloc = 0'u64
    var unusedSplit = false
    let br = budgetPutOnlyOps(
      head.opsPtr, head.opsLen, checkWalPayload = true, allowSplit = false,
      totalOpCount, walBytes64, worstAlloc, unusedSplit,
    )
    if br.isErr:
      discard rejectReq(head, br.error)
      return
    acc.totalWorstAlloc = worstAlloc
    head.stagedOff = acc.allocSizes.len
    acc.allocSizes.setLen(head.opsLen)
    for i in 0 ..< head.opsLen:
      acc.allocSizes[i] =
        if head.opsPtr[i].kind == CowOpKind.Put: int64(head.opsPtr[i].data.len)
        else: -1'i64
    discard acceptStaged(acc, head, head.opsLen)

  proc stageGroupFastPathLocked(
      st: ptr VolumeState, head: ptr GroupCommitReq, closing: bool, acc: var GroupStageAcc
  ) {.gcsafe.} =
    ## Zero-alloc fast path: `maxBytes == 0`, `maxKeys == 0`, no Del/Tx/Inc/Patch/Clone/DelRange.
    ## Coalesces both `gckPut` and `gckBatch` (including `>= 256`-op batches) into
    ## one WAL frame and one `fsync`; the post-fsync apply phase builds one
    ## combined unlocked CoW work tree when any large batch is present.
    var walBytes64 = WalOpCountPrefixBytes + uint64(st.pendingOps.buf.len)
    var totalOpCount = uint64(st.pendingOps.count)
    for cur in walkGroupReqs(head):
      if cur.err.active:
        continue
      if rejectedWhileClosing(cur, closing):
        cur.err.setError(volClosedErr())
        continue
      let allowSplit = acc.acceptedMutating > 0
      var outcome = gsoAccepted
      case cur.kind
      of gckFlush:
        acc.hasFlushReq = true
        if cur.allowDuringClosing:
          acc.hasClosingHookFlush = true
      of gckPut:
        outcome = stageReqFastPutLocked(cur, allowSplit, totalOpCount, walBytes64, acc)
      of gckBatch:
        outcome = stageReqFastBatchLocked(st, cur, allowSplit, totalOpCount, walBytes64, acc)
      of gckDel, gckTx, gckInc:
        discard # These kinds take the simulated path.
      if outcome == gsoSplit:
        acc.splitReq = cur
        break

  proc stageReqSimDelLocked(
      st: ptr VolumeState,
      sim: var BatchSimState,
      incValues: var Table[string, int64],
      cur: ptr GroupCommitReq,
      allowSplit: bool,
      acc: var GroupStageAcc,
  ): GroupStageOutcome {.gcsafe.} =
    let k = reqKeyStr(cur)
    if simCurrentEntryLocked(sim, st, k).isNil:
      cur.noOp = true
      cur.outExisted = false
      if k in st.entries:
        cur.dependedOnBatch = true
      return gsoRejected
    let sz = cur.orReject(delEncodedSize(cur.keyLen))
    if cur.orReject(checkWalOpBudget(
      sim.totalOpCount, sim.walBytes64, sz, checkWalPayload = true, allowSplit = allowSplit
    )):
      return gsoSplit
    discard simReplaceLocked(sim, st, k, nil)
    sim.mutatedKeys.incl(k)
    incValues.del(k)
    inc sim.totalOpCount
    sim.walBytes64 += sz
    acceptStaged(acc, cur, 1)

  proc stageReqSimIncLocked(
      st: ptr VolumeState,
      sim: var BatchSimState,
      incValues: var Table[string, int64],
      cur: ptr GroupCommitReq,
      allowSplit: bool,
      acc: var GroupStageAcc,
  ): GroupStageOutcome {.gcsafe.} =
    let k = reqKeyStr(cur)
    var base = 0'i64
    let fromGroup = k in incValues
    if fromGroup:
      base = incValues.getOrDefault(k)
    elif allowSplit and (k in sim.mutatedKeys or sim.mutatedDelRanges.coversKey(k)):
      # Another request of this group changes the key, and RAM does
      # not hold its value yet. Count in the next group.
      return gsoSplit
    else:
      discard cur.orReject(readCounterLocked(st, k, base))
    let sum = addCounterChecked(base, cur.incDelta)
    if sum.isErr:
      return rejectReq(cur, sum.error, depended = fromGroup)
    cur.outInc = sum.value
    cur.incBytes = encodeCounterLE(sum.value)
    result = stageReqSimPutLocked(st, sim, cur, k, CounterBytes, allowSplit, acc)
    if result == gsoAccepted:
      incValues[k] = sum.value

  proc stageReqSimMultiOpLocked(
      st: ptr VolumeState,
      sim: var BatchSimState,
      incValues: var Table[string, int64],
      cur: ptr GroupCommitReq,
      allowSplit: bool,
      acc: var GroupStageAcc,
  ): GroupStageOutcome {.gcsafe.} =
    if cur.kind == gckBatch and cur.opsLen == 0:
      acc.hasFlushReq = true
      return gsoRejected
    let isUnlockedReq = isUnlockedBatchReq(st, cur)
    if isUnlockedReq and allowSplit:
      # Isolate unlocked-tree batches (`DelRange` or >=256-op `{Put, Del}`
      # batches/txs) into their own group so RAM application runs outside `st.lock`.
      return gsoSplit
    if isUnlockedReq and headHasRoomLocked(st, cur):
      # No earlier request in this group was accepted (`allowSplit == false`)
      # and quota headroom covers `cur`, so budget it fast without simulating.
      let outcome = stageReqFastBatchLocked(
        st, cur, allowSplit, sim.totalOpCount, sim.walBytes64, acc
      )
      if outcome == gsoAccepted:
        sim.worstAlloc = acc.totalWorstAlloc
      return outcome
    if cur.kind == gckTx and acc.acceptedMutating > 0:
      # Live-tree read-set check already passed outside `st.lock`; check only
      # conflicts against earlier accepted requests in this batch.
      let txCheck = checkTxReadSetSimOnlyLocked(addr sim, cur.txReadSet)
      if txCheck.isErr:
        return rejectReq(cur, txCheck.error, depended = true)
    if cur.checkEpoch and st.stateEpoch != cur.expectEpoch:
      return rejectReq(cur, replacedStateErr())
    # `applyAcceptedGroupRamLocked` can release `st.lock` before this request
    # (including after a single `put` or `inc`), so any block created by an
    # earlier request is no longer guaranteed private in this hold.
    inc sim.hold
    # Record a lightweight per-request undo log instead of deep-cloning `sim`
    # (eliminates O(B^2 * k) cloning & GC churn inside `st.lock`).
    var undoLog: BatchSimUndo
    beginSimUndo(sim, undoLog)
    var needSplit = false
    var reqSizes: seq[int64]
    when defined(cowFaultHooks):
      discard gGroupSimMultiOps.fetchAdd(cur.opsLen, moRelaxed)
    let vr = simValidateAndApplyOpsLocked(
      sim, st, cur.opsPtr, cur.opsLen,
      SimOpts(
        checkWalPayload: true, allowSplit: allowSplit, trackMutated: true,
        hardOpCountLimit: false, laterRequestsShareSim: not isUnlockedReq,
      ),
      outNeedSplit = needSplit, outAllocSizes = addr reqSizes,
    )
    if needSplit:
      rollbackSimUndo(sim, undoLog)
      return gsoSplit
    if vr.isErr:
      rollbackSimUndo(sim, undoLog)
      return rejectReq(
        cur, vr.error,
        depended = acc.acceptedMutating > 0 and vr.error.kind in {cowFull, cowNotFound, cowVersionMismatch},
      )
    commitSimUndo(sim)
    forgetIncValues(incValues, cur.opsPtr, cur.opsLen)
    cur.stagedOff = acc.allocSizes.len
    acc.allocSizes.add(reqSizes)
    acceptStaged(acc, cur, cur.opsLen)

  proc stageGroupSimulatedLocked(
      st: ptr VolumeState, head: ptr GroupCommitReq, closing: bool, acc: var GroupStageAcc
  ) {.gcsafe.} =
    var sim = initBatchSimLocked(st, includePendingWal = true)
    if st.arena.maxBytes > 0'u64:
      # The group writes one WAL frame; charge its frame-index growth up front.
      let indexGrowth = nextWalFrameIndexGrowthLocked(st, walFirst = true)
      sim.used = addSatRam(sim.used, indexGrowth)
      addSatU64(sim.worstAlloc, indexGrowth)
    # The value that each `inc` of this group gave to its key.
    var incValues = initTable[string, int64]()
    var hasIsolatedDelRange = false
    for cur in walkGroupReqs(head):
      if cur.err.active:
        continue
      if rejectedWhileClosing(cur, closing):
        cur.err.setError(volClosedErr())
        continue
      if hasIsolatedDelRange:
        acc.splitReq = cur
        break
      let allowSplit = acc.acceptedMutating > 0
      var outcome = gsoAccepted
      case cur.kind
      of gckFlush:
        acc.hasFlushReq = true
        if cur.allowDuringClosing:
          acc.hasClosingHookFlush = true
      of gckPut:
        let k = reqKeyStr(cur)
        outcome = stageReqSimPutLocked(st, sim, cur, k, cur.dataLen, allowSplit, acc)
        if outcome == gsoAccepted:
          incValues.del(k)
      of gckDel:
        outcome = stageReqSimDelLocked(st, sim, incValues, cur, allowSplit, acc)
      of gckInc:
        outcome = stageReqSimIncLocked(st, sim, incValues, cur, allowSplit, acc)
      of gckBatch, gckTx:
        outcome = stageReqSimMultiOpLocked(st, sim, incValues, cur, allowSplit, acc)
        if outcome == gsoAccepted and isUnlockedBatchReq(st, cur):
          hasIsolatedDelRange = true
      if outcome == gsoSplit:
        acc.splitReq = cur
        break
    acc.totalWorstAlloc = sim.worstAlloc

  proc isUnlockedGroupCompatible(
      st: ptr VolumeState, cur: ptr GroupCommitReq
  ): bool {.inline, gcsafe.} =
    ## True when `cur` can be applied onto a shared unlocked CoW work tree
    ## (`gckPut` or a `{Put, Del, DelRange}` batch/tx without `Patch`/`Clone`).
    case cur.kind
    of gckPut:
      true
    of gckBatch, gckTx:
      if cur.opsLen <= 0:
        return false
      if st.arena.maxBytes > 0'u64:
        return opsCanUseUnlockedDelRange(toOpenArray(cur.opsPtr, 0, cur.opsLen - 1), st.arena.maxBytes)
      for i in 0 ..< cur.opsLen:
        if cur.opsPtr[i].kind in {CowOpKind.Patch, CowOpKind.Clone}:
          return false
      true
    else:
      false

  proc buildUnlockedGroupWorkTree(
      st: ptr VolumeState,
      head, splitReq: ptr GroupCommitReq,
      staged: var seq[ReservedBlock],
      prep: var PreparedUnlockedBatch,
  ): Result[void, CowError] {.gcsafe.} =
    ## Builds ONE combined post-group persistent CoW B-tree strictly OUTSIDE
    ## `st.lock` across all accepted `{gckPut, gckBatch, gckTx}` requests in
    ## FIFO order, setting `cur.outHandle` / `cur.outExisted` on every `gckPut`.
    var totalPutSlots = 0
    for cur in walkGroupReqs(head, splitReq):
      if cur.accepted:
        if cur.kind == gckPut:
          inc totalPutSlots
        elif cur.kind in {gckBatch, gckTx}:
          totalPutSlots += cur.opsLen
    var handles = newSeq[BlockRef](totalPutSlots)
    var slotMeta = newSeq[tuple[req: ptr GroupCommitReq, opIdx: int]](totalPutSlots)
    var nSlots = 0
    for cur in walkGroupReqs(head, splitReq):
      if cur.accepted:
        if cur.kind == gckPut:
          slotMeta[nSlots] = (cur, -1)
          inc nSlots
        elif cur.kind in {gckBatch, gckTx}:
          for i in 0 ..< cur.opsLen:
            slotMeta[nSlots] = (cur, i)
            inc nSlots

    # Phase A: install all Put block slots in bounded `ArenaReleaseBatch` lock holds.
    var allocErr = Opt.none(CowError)
    var idx = 0
    while idx < nSlots and allocErr.isNone:
      let stop = min(nSlots, idx + ArenaReleaseBatch)
      withLock st.lock:
        for j in idx ..< stop:
          let m = slotMeta[j]
          if m.opIdx < 0:
            let cur = m.req
            let resPtr = stagedAt(staged, cur.stagedOff)
            let hRes =
              if cur.dataLen > 0:
                st.arena.allocBlock(toOpenArray(cur.dataPtr, 0, cur.dataLen - 1), reserved = resPtr)
              else:
                st.arena.allocBlock([], reserved = resPtr)
            if hRes.isErr:
              allocErr = Opt.some(hRes.error)
              for k in 0 ..< j:
                let mk = slotMeta[k]
                if mk.opIdx < 0 or mk.req.opsPtr[mk.opIdx].kind == CowOpKind.Put:
                  st.arena.releaseSlot(handles[k].slot)
              break
            handles[j] = hRes.value
          elif m.req.opsPtr[m.opIdx].kind == CowOpKind.Put:
            let resPtr = stagedAt(staged, m.req.stagedOff + m.opIdx)
            let hRes = st.arena.allocBlock(m.req.opsPtr[m.opIdx].data, reserved = resPtr)
            if hRes.isErr:
              allocErr = Opt.some(hRes.error)
              for k in 0 ..< j:
                let mk = slotMeta[k]
                if mk.opIdx < 0 or mk.req.opsPtr[mk.opIdx].kind == CowOpKind.Put:
                  st.arena.releaseSlot(handles[k].slot)
              break
            handles[j] = hRes.value
      if allocErr.isNone and stop < nSlots:
        yieldBetweenReleaseBatches()
      idx = stop
    if allocErr.isSome:
      return err(allocErr.get())

    # Phase B: apply every accepted request onto one shallow-cloned B-tree outside `st.lock`.
    beginUnlockedWorkTree(st, prep)
    var pos = 0
    for cur in walkGroupReqs(head, splitReq):
      if cur.accepted:
        if cur.kind == gckPut:
          let h = handles[pos]
          cur.outHandle = h
          applySinglePutToUnlockedWorkTree(st, reqKeyStr(cur), h, prep, cur.outExisted)
          inc pos
        elif cur.kind in {gckBatch, gckTx}:
          applyOpsToUnlockedWorkTree(
            st,
            toOpenArray(cur.opsPtr, 0, cur.opsLen - 1),
            toOpenArray(handles, pos, pos + cur.opsLen - 1),
            prep,
          )
          pos += cur.opsLen
    finishUnlockedWorkTreeBuild(st, prep)
    ok()

  proc executeGroupCommitBatch(
      v: Volume, head: ptr GroupCommitReq, res: var GroupCommitLeaderResult
  ) {.gcsafe.} =
    let st = v.raw
    res = default(GroupCommitLeaderResult)
    withLock st.writeLock:
      var doEmptyFlush = false
      var emptyFlushFromClosingHook = false
      var pendingWal: PendingWalFrame
      var stageOutcome = wsoApplyNow
      # Leader-local block reservations for the accepted requests, in order.
      var staged: seq[ReservedBlock]
      defer: freeStaged(staged)
      # Oversized `durManual` pending buffer freed strictly outside `st.lock`.
      var freedPending: CBuf
      defer: freedPending.freeBuf()
      var unlockedStage = false
      var unlockedNextSeq = 0'u64
      var unlockedLineage = 0'u64
      var unlockedPendingCount = 0
      var unlockedPendingData: ptr UncheckedArray[byte] = nil
      var unlockedPendingLen = 0
      var unlockedAcceptedOps = 0
      var unlockedHasFlushReq = false
      var unlockedClosingHookFlush = false
      var unlockedAllocSizes: seq[int64]

      # Pre-validate any `gckTx` read-sets against the live B-tree strictly
      # OUTSIDE `st.lock` (`writeLock` keeps `entries` and `stateEpoch` constant).
      var hasTxReq = false
      for scan in walkGroupReqs(head):
        if scan.kind == gckTx:
          hasTxReq = true
          break
      if hasTxReq:
        var liveRoot: BTreeNode[string, LiveEntry] = nil
        var liveEpoch = 0'u64
        var preClosed = false
        var preClosing = false
        var preTrackWal = false
        var preVolatile = false
        var prePoisoned = false
        withLock st.lock:
          preClosed = st.closed
          preClosing = st.closeState != csOpen
          preTrackWal = st.trackWal
          preVolatile = hasVolatileFramesLocked(st)
          prePoisoned = st.walPoisoned
          liveRoot = st.entries.rootNode
          liveEpoch = st.stateEpoch
        if not preClosed and not preClosing and preTrackWal and not preVolatile and not prePoisoned:
          for scan in walkGroupReqs(head):
            if scan.kind == gckTx:
              let txCheck = checkTxReadSetAgainstRoot(
                liveRoot, liveEpoch, scan.txStartEpoch, scan.txReadSet
              )
              if txCheck.isErr:
                scan.err.setError(txCheck.error)

      withLock st.lock:
        if st.closed:
          failAllGroupReqs(head, volClosedErr())
          return
        if not st.trackWal:
          failAllGroupReqs(head, walDisabledErr())
          return
        if hasVolatileFramesLocked(st):
          failAllGroupReqs(head, volatileFrameGapErr())
          return

        let closing = st.closeState != csOpen
        if st.walPoisoned:
          failPoisonedGroupReqsLocked(st, head, closing)
          return

        var acc: GroupStageAcc
        defer: acc.opBuf.freeBuf()
        if not groupBatchNeedsSimLocked(st, head, closing):
          stageGroupFastPathLocked(st, head, closing, acc)
        elif not closing and isUnlockedBatchReq(st, head) and headHasRoomLocked(st, head):
          stageIsolatedUnlockedHeadLocked(st, head, acc)
        else:
          stageGroupSimulatedLocked(st, head, closing, acc)
        res.splitReq = acc.splitReq

        if acc.acceptedMutating == 0:
          if not acc.hasFlushReq:
            return
          doEmptyFlush = true
          emptyFlushFromClosingHook = acc.hasClosingHookFlush
        else:
          let allowUnlock = canUnlockForQuotaLocked(st, acc.totalWorstAlloc)
          if allowUnlock:
            # Quota headroom allows releasing `st.lock` before payload copies,
            # CRC32C block pre-filling, WAL frame encoding, and disk `fsync`.
            let flushOk = checkWalFlushableLocked(st)
            if flushOk.isErr:
              failPendingGroupReqs(head, res.splitReq, flushOk.error, includeMutating = true)
              return
            if st.writtenFrameSeq >= high(uint64) - 1'u64:
              failPendingGroupReqs(head, res.splitReq, walSeqExhaustedErr(), includeMutating = true)
              return
            unlockedStage = true
            unlockedNextSeq = st.writtenFrameSeq + 1'u64
            unlockedLineage = st.lineageId
            unlockedPendingCount = st.pendingOps.count
            unlockedPendingData = st.pendingOps.buf.data
            unlockedPendingLen = st.pendingOps.buf.len
            unlockedAcceptedOps = acc.acceptedOpCount
            unlockedHasFlushReq = acc.hasFlushReq
            unlockedClosingHookFlush = acc.hasClosingHookFlush
            unlockedAllocSizes = move(acc.allocSizes)
          else:
            # Tight-quota locked path: reserve, write WAL, and apply atomically.
            var stageFailed = false
            let sr = stageOpAllocs(acc.allocSizes, staged)
            if sr.isErr:
              failAcceptedGroupReqs(head, res.splitReq, sr.error)
              stageFailed = true
            if stageFailed:
              if not acc.hasFlushReq:
                return
              doEmptyFlush = true
              emptyFlushFromClosingHook = acc.hasClosingHookFlush
            else:
              buildGroupOpBuf(head, res.splitReq, acc.opBuf)
              let wr = stageWalBeforeRamLocked(
                st, acc.opBuf, acc.acceptedOpCount, sync = true, allowUnlock = false,
                pendingWal, res.hookPlan,
              )
              if wr.isErr:
                failPendingGroupReqs(head, res.splitReq, wr.error, includeMutating = true)
                return
              applyAcceptedGroupRamLocked(
                st, head, res.splitReq, staged, st.writtenFrameSeq, res.hookPlan
              )
              return

      if unlockedStage:
        # Runs strictly OUTSIDE `st.lock` under `writeLock`: pre-allocates &
        # pre-fills Put blocks + CRC32C, encodes ops, and builds the WAL frame.
        let sr = stageGroupBlocksUnlocked(head, res.splitReq, unlockedAllocSizes, staged)
        if sr.isErr:
          failAcceptedGroupReqs(head, res.splitReq, sr.error)
          if not unlockedHasFlushReq:
            return
          doEmptyFlush = true
          emptyFlushFromClosingHook = unlockedClosingHookFlush
        else:
          var opBuf: CBuf
          defer: opBuf.freeBuf()
          buildGroupOpBuf(head, res.splitReq, opBuf)
          let opsFlushed = unlockedPendingCount + unlockedAcceptedOps
          let fr = buildWalFrameFromRawOps(
            unlockedNextSeq,
            unlockedLineage,
            opsFlushed,
            unlockedPendingData,
            unlockedPendingLen,
            opBuf.asOpenArray(),
            timestampNs = liveFrameTimestampNs(),
          )
          if fr.isErr:
            failPendingGroupReqs(head, res.splitReq, fr.error, includeMutating = true)
            return
          pendingWal = PendingWalFrame(
            frame: fr.value,
            opsFlushed: opsFlushed,
            nextSeq: unlockedNextSeq,
          )
          stageOutcome = wsoDeferredDisk

      if doEmptyFlush:
        let fr = flushUnderWriteLock(
          st, sync = true, allowAutoCompact = true,
          outEvents = addr res.hookPlan.hookEvents,
          outNeedAutoCompact = addr res.hookPlan.needAutoCompact,
          allowClosingFromHook = emptyFlushFromClosingHook,
        )
        if fr.isErr:
          failPendingGroupReqs(head, res.splitReq, fr.error, includeMutating = false)
        else:
          for cur in walkGroupReqs(head, res.splitReq):
            if not cur.err.active and not cur.noOp and isFlushOnly(cur):
              cur.outSeq = fr.value
        withLock st.lock:
          reservePostMutationHooksLocked(
            st, res.hookPlan, allowDuringClosing = emptyFlushFromClosingHook
          )
      elif stageOutcome == wsoDeferredDisk:
        let a = appendWalFrameDiskUnderWriteLock(st, pendingWal.frame, sync = true)
        if a.isErr:
          failPendingGroupReqs(head, res.splitReq, a.error, includeMutating = true)
          return
        # When the group contains any unlocked-tree batch (large `>= 256`-op
        # batch/tx or `DelRange`) OR its combined compatible ops reach
        # `UnlockedTreeMinOps`, build ONE combined CoW B-tree strictly outside
        # `st.lock` so concurrent batches share one `fsync` AND never stall readers.
        var hasUnlockedBatch = false
        var allUnlockedCompat = true
        var acceptedMutCount = 0
        for cur in walkGroupReqs(head, res.splitReq):
          if cur.accepted:
            inc acceptedMutCount
            if isUnlockedBatchReq(st, cur):
              hasUnlockedBatch = true
            if not isUnlockedGroupCompatible(st, cur):
              allUnlockedCompat = false
        let largeGroup = st.arena.maxBytes == 0'u64 and unlockedAcceptedOps >= UnlockedTreeMinOps
        if acceptedMutCount > 0 and (hasUnlockedBatch or largeGroup) and allUnlockedCompat:
          var prep: PreparedUnlockedBatch
          let br = buildUnlockedGroupWorkTree(st, head, res.splitReq, staged, prep)
          if br.isErr:
            withLock st.lock:
              finishWalFrameMetaLocked(
                st, pendingWal, sync = true, res.hookPlan, outFreedPending = addr freedPending
              )
              for cur in walkGroupReqs(head, res.splitReq):
                if cur.accepted:
                  cur.err.setError(br.error)
              reservePostMutationHooksLocked(st, res.hookPlan, allowDuringClosing = false)
            return
          var oldRoot: BTreeNode[string, LiveEntry] = nil
          withLock st.lock:
            finishWalFrameMetaLocked(
              st, pendingWal, sync = true, res.hookPlan, outFreedPending = addr freedPending
            )
            oldRoot = st.entries.swapRootDetached(prep.workTree)
            let hasOnWrite = not st.hooks.onWrite.isNil
            for cur in walkGroupReqs(head, res.splitReq):
              if cur.accepted:
                if hasOnWrite:
                  let wKind = if cur.kind == gckPut: VolumeWriteKind.Put else: VolumeWriteKind.Commit
                  let wOps = if cur.kind == gckPut: 1 else: cur.opsLen
                  let ev = makeWriteEventLocked(st, wKind, wOps)
                  if cur == head:
                    res.hookPlan.wantWrite = true
                    res.hookPlan.writeEv = ev
                  else:
                    cur.writeEv = ev
                    cur.reservedWriteHook = reserveHookLocked(st, allowDuringClosing = false)
              elif not cur.err.active and not cur.noOp and isFlushOnly(cur):
                cur.outSeq = pendingWal.nextSeq
            reservePostMutationHooksLocked(st, res.hookPlan, allowDuringClosing = false)
          finishUnlockedBatchCleanup(st, prep, oldRoot)
          if res.hookPlan.wantWrite:
            refreshEventLiveBytes(st, res.hookPlan.writeEv)
          for cur in walkGroupReqs(head, res.splitReq):
            if cur != head and cur.reservedWriteHook:
              refreshEventLiveBytes(st, cur.writeEv)
        else:
          var deadBlocks: CVec[ptr BlockHeader]
          defer: freeDeadBlocks(deadBlocks)
          withLock st.lock:
            finishWalFrameMetaLocked(
              st, pendingWal, sync = true, res.hookPlan, outFreedPending = addr freedPending
            )
            collectDeadBlocks(st, deadBlocks):
              applyAcceptedGroupRamLocked(
                st, head, res.splitReq, staged, pendingWal.nextSeq, res.hookPlan,
                maxOpsInHold = UnlockedTreeMinOps - 1,
              )

  proc submitGroupCommit(v: Volume, req: var GroupCommitReq): Result[void, CowError] {.gcsafe.} =
    let st = v.raw
    retainVolumeRef(st)
    defer:
      dropVolumeRef(st)
    var isLeader = false
    var batchHead: ptr GroupCommitReq = nil
    withLock st.groupLock:
      req.next = nil
      if st.groupTail.isNil:
        st.groupHead = addr req
        st.groupTail = addr req
      else:
        st.groupTail.next = addr req
        st.groupTail = addr req
      while not req.done and (st.groupLeaderActive or st.groupHead != addr req):
        wait(st.groupCond, st.groupLock)
      if not req.done:
        st.groupLeaderActive = true
        isLeader = true
        let wantCoalesce =
          st.groupYieldUs > 0 and
          st.groupHead == st.groupTail and
          st.groupPrevBatchSize > 1 and
          not st.closingOrClosed.load(moAcquire)
        if not wantCoalesce:
          batchHead = st.groupHead
          st.groupHead = nil
          st.groupTail = nil

    if isLeader and batchHead.isNil:
      # The previous batch had more than one writer. Wait `coalesceYieldUs`
      # outside `groupLock`, so that woken writers can join this batch. This stops
      # a 1 / (N-1) alternation of batch sizes. A single writer and a batch
      # that already has peers do not wait.
      osSleepUs(st.groupYieldUs)
      withLock st.groupLock:
        batchHead = st.groupHead
        st.groupHead = nil
        st.groupTail = nil

    if isLeader:
      var leaderRes: GroupCommitLeaderResult
      bump(st.counters.groupCommitBatches)
      executeGroupCommitBatch(v, batchHead, leaderRes)
      withLock st.groupLock:
        if not leaderRes.splitReq.isNil:
          var splitTail = leaderRes.splitReq
          while not splitTail.next.isNil:
            splitTail = splitTail.next
          splitTail.next = st.groupHead
          st.groupHead = leaderRes.splitReq
          if st.groupTail.isNil:
            st.groupTail = splitTail
        var batchCount = 0
        for cur in walkGroupReqs(batchHead, leaderRes.splitReq):
          cur.next = nil
          cur.done = true
          inc batchCount
        st.groupPrevBatchSize = batchCount
        st.groupLeaderActive = false
        broadcast(st.groupCond)
      let hr = runPostMutationAutoCompactAndHooks(
        v, leaderRes.hookPlan, deferAutoCompact = req.deferAutoCompact
      )
      if req.err.active:
        return err(req.err.takeCowError())
      if hr.isErr:
        return err(hr.error)
      return ok()

    if req.reservedWriteHook:
      let hr = withReservedVolHook(v.raw):
        v.raw.hooks.onWrite(v.raw.hooks.ctx, v, req.writeEv)
      if req.err.active:
        return err(req.err.takeCowError())
      if hr.isErr:
        return err(hr.error)
    if req.err.active:
      return err(req.err.takeCowError())
    ok()

  when defined(cowFaultHooks):
    proc groupCommitQueueLen*(v: Volume): int {.gcsafe.} =
      ## Test-only (`-d:cowFaultHooks`) helper returning the exact number of
      ## callers currently queued in `groupHead` awaiting the next group commit.
      if v.raw.isNil:
        return 0
      withLock v.raw.groupLock:
        for _ in walkGroupReqs(v.raw.groupHead):
          inc result
