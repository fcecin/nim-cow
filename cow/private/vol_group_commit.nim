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
#   WAL frame, perform one `fsync`, and publish all accepted writes together.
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
    owners: int
    base: ptr BlockHeader

  KeyDelRange = object
    startKey: string
    hasStop: bool
    stopKey: string

  BatchSimState = object
    used: uint64
    liveKeyCount: uint64
    walBytes64: uint64
    totalOpCount: uint64
    worstAlloc: uint64
    simulated: Table[string, BatchSimBlock]
    originals: Table[uint32, BatchSimBlock]
    deletedRanges: seq[KeyDelRange]
    mutatedKeys: HashSet[string]
    mutatedDelRanges: seq[KeyDelRange]

func covers(dr: KeyDelRange, key: string): bool {.inline.} =
  key >= dr.startKey and (not dr.hasStop or key < dr.stopKey)

func coversKey(ranges: openArray[KeyDelRange], key: string): bool {.inline.} =
  for dr in ranges:
    if dr.covers(key):
      return true
  false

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

proc runPostMutationAutoCompactAndHooks(
    v: Volume, hookPlan: PostWriteHookPlan
): Result[void, CowError] {.gcsafe.} =
  var events = hookPlan.hookEvents
  var preFlushEv = Opt.none(VolumeFlushEvent)
  let st = v.raw
  if hookPlan.reservedHooks:
    withReservedVolHook(st):
      var hr: Result[void, CowError] = ok()
      if hookPlan.wantWrite:
        hr = st.hooks.onWrite(st.hooks.ctx, v, hookPlan.writeEv)
      if events.flush.isSome and not st.hooks.onFlush.isNil and hookDispatchAllowed(st):
        st.hooks.onFlush(st.hooks.ctx, v, events.flush.get())
      if hookPlan.needAutoCompact and hookDispatchAllowed(st):
        var autoEvs: VolumeHookEvents
        let sr = compactNonBlocking(v, autoCompacted = true, outEvents = addr autoEvs)
        if sr.isErr:
          withLock st.lock:
            st.autoCompactFailedAtWalBytes = st.walSize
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
  elif hookPlan.needAutoCompact and hookDispatchAllowed(st):
    let sr = compactNonBlocking(v, autoCompacted = true)
    if sr.isErr:
      withLock st.lock:
        st.autoCompactFailedAtWalBytes = st.walSize
  ok()

proc canUnlockForQuotaLocked(st: ptr VolumeState, worstAlloc: uint64): bool {.inline, gcsafe.} =
  ## Returns `true` when `st.lock` can safely be released across disk `osSync`
  ## under `st.writeLock`: either `maxBytes == 0`, or even if concurrent
  ## snapshots/readers prevent every in-place patch and intermediate block free,
  ## `activeBytes() + worstAlloc <= maxBytes` guarantees Phase 3 cannot `ENOSPC`.
  st.dir.len > 0 and (
    st.arena.maxBytes == 0'u64 or
    (worstAlloc <= st.arena.maxBytes and st.arena.activeBytes() <= st.arena.maxBytes - worstAlloc)
  )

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
    used: st.arena.activeBytes(),
    liveKeyCount: uint64(st.entries.len),
    walBytes64: if includePendingWal: WalOpCountPrefixBytes + uint64(st.pendingOps.buf.len) else: WalOpCountPrefixBytes,
    totalOpCount: if includePendingWal: uint64(st.pendingOps.count) else: 0'u64,
    worstAlloc: 0'u64,
    simulated: initTable[string, BatchSimBlock](),
    originals: initTable[uint32, BatchSimBlock](),
    deletedRanges: @[],
    mutatedKeys: default(HashSet[string]),
    mutatedDelRanges: @[],
  )

proc simCurrentEntryLocked(
    sim: var BatchSimState, st: ptr VolumeState, k: string
): BatchSimBlock {.gcsafe.} =
  if k in sim.simulated:
    return sim.simulated.getOrDefault(k)
  if sim.deletedRanges.coversKey(k):
    return nil
  var ent: LiveEntry
  var shared = false
  let quota = st.arena.maxBytes
  let found =
    if quota > 0'u64 and (st.liveSnapshotCount > 0 or st.activeRootPins > 0):
      st.entries.tryGetCow(k, ent, shared)
    else:
      st.entries.tryGet(k, ent)
  if not found:
    return nil
  result = sim.originals.getOrDefault(ent.slot)
  if result.isNil:
    let hdr = st.arena.slots[int(ent.slot)].hdr
    result = BatchSimBlock(size: uint64(ent.size), owners: int(hdr.logicalRefs), base: hdr)
    sim.originals[ent.slot] = result
  # The arena only sees the snapshot's reference once the path is copied.
  if shared:
    inc result.owners
  sim.simulated[k] = result

proc simDropOwner(sim: var BatchSimState, old: BatchSimBlock) {.inline, gcsafe.} =
  if not old.isNil:
    dec old.owners
    if old.owners == 0:
      sim.used -= old.size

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
      simDropOwner(sim, old)
  sim.simulated[k] = value
  true

proc simAllocateLocked(
    sim: var BatchSimState, st: ptr VolumeState, k: string, size: uint64
): bool {.gcsafe.} =
  # Like the arena, allocate before dropping the old reference.
  let quota = st.arena.maxBytes
  let keyQuota = st.maxKeys
  if keyQuota > 0'u64:
    if simCurrentEntryLocked(sim, st, k).isNil and sim.liveKeyCount >= keyQuota:
      return false
  if quota > 0'u64:
    if size > quota or sim.used > quota - size:
      return false
    sim.used += size
  discard simReplaceLocked(sim, st, k, BatchSimBlock(size: size, owners: 1))
  true

type SimOpts = object
  checkWalPayload: bool
  allowSplit: bool
  trackMutated: bool
  hardOpCountLimit: bool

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
  addSatU64(sim.worstAlloc, need)
  if not outAllocSizes.isNil:
    outAllocSizes[][opIdx] = int64(need)
  if not simAllocateLocked(sim, st, op.key, need):
    return err(volFullErr())
  ok()

proc simPatchLocked(
    sim: var BatchSimState, st: ptr VolumeState, op: ptr WalOp, opIdx: int,
    outAllocSizes: ptr seq[int64],
): Result[void, CowError] {.inline, gcsafe.} =
  let cur = simCurrentEntryLocked(sim, st, op.key)
  let baseLen = if cur.isNil: 0'u64 else: cur.size
  let newLen = max(baseLen, uint64(op.offset) + uint64(op.data.len))
  if not blockSizeFits(newLen):
    return err(patchBlockTooLargeErr())
  addSatU64(sim.worstAlloc, newLen)
  if not outAllocSizes.isNil:
    outAllocSizes[][opIdx] = int64(newLen)
  if not cur.isNil and not cur.base.isNil:
    ?verifyBlockLocked(st, cur.base)
  # Only unshared blocks with no pinned readers can be patched in place.
  if not cur.isNil and cur.owners == 1 and newLen == cur.size and
      (cur.base.isNil or cur.base.readerRefs == 0):
    cur.base = nil
  elif not simAllocateLocked(sim, st, op.key, newLen):
    return err(volFullErr())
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
  inc src.owners
  discard simReplaceLocked(sim, st, dstK, src)
  if trackMutated:
    outDstKey = dstK
  ok()

proc simDelRangeLocked(
    sim: var BatchSimState, st: ptr VolumeState, op: ptr WalOp, trackMutated: bool
) {.gcsafe.} =
  let hasStop = delRangeHasStop(op[])
  let stopKey = delRangeStopKey(op[])
  let quota = st.arena.maxBytes
  let keyQuota = st.maxKeys
  let dr = KeyDelRange(startKey: op.key, hasStop: hasStop, stopKey: stopKey)
  if quota > 0'u64 or keyQuota > 0'u64:
    # Include original keys that have not appeared in the batch yet.
    var cur = initBorrowedCursor(st.entries.rootNode)
    discard cur.seek(op.key)
    while cur.valid:
      let k = cur.key()
      if hasStop and k >= stopKey:
        break
      discard simCurrentEntryLocked(sim, st, k)
      discard cur.next()
  else:
    sim.deletedRanges.add(dr)
  for k, entry in sim.simulated.mpairs:
    if dr.covers(k):
      if not entry.isNil and keyQuota > 0'u64:
        dec sim.liveKeyCount
      if quota > 0'u64:
        simDropOwner(sim, entry)
      entry = nil
  if trackMutated:
    sim.mutatedDelRanges.add(dr)

proc simValidateAndApplyOpsLocked(
    sim: var BatchSimState,
    st: ptr VolumeState,
    opsPtr: ptr UncheckedArray[WalOp],
    opsLen: int,
    opts: SimOpts,
    outNeedSplit: var bool,
    outAllocSizes: ptr seq[int64] = nil,
): Result[void, CowError] {.gcsafe.} =
  outNeedSplit = false
  if not outAllocSizes.isNil:
    outAllocSizes[].setLen(opsLen)
    for i in 0 ..< opsLen:
      outAllocSizes[][i] = -1'i64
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
        sim.mutatedKeys.incl(op.key)
    of CowOpKind.Patch:
      ?simPatchLocked(sim, st, op, i, outAllocSizes)
      if opts.trackMutated:
        sim.mutatedKeys.incl(op.key)
    of CowOpKind.Clone:
      var dstKey = ""
      ?simCloneLocked(sim, st, op, opts.trackMutated, dstKey)
      if opts.trackMutated:
        sim.mutatedKeys.incl(dstKey)
    of CowOpKind.Del:
      discard simReplaceLocked(sim, st, op.key, nil)
      if opts.trackMutated:
        sim.mutatedKeys.incl(op.key)
    of CowOpKind.DelRange:
      simDelRangeLocked(sim, st, op, opts.trackMutated)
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
    outWorstAlloc: ptr uint64 = nil,
    outAllocSizes: ptr seq[int64] = nil,
): Result[void, CowError] {.gcsafe.} =
  ## Checks that every op in `ops` can apply, in order, before anything changes.
  ## `outAllocSizes` receives, for each op, the size of the new value block that
  ## the op can allocate (`-1` for none). A `Patch` always gets its full new
  ## size, because a reader or a snapshot can force a copy at apply time.
  if not outAllocSizes.isNil:
    outAllocSizes[].setLen(ops.len)
    for i in 0 ..< ops.len:
      outAllocSizes[][i] = -1'i64
  if ops.len == 0:
    if not outWorstAlloc.isNil:
      outWorstAlloc[] = 0'u64
    return ok()
  if st.arena.maxBytes == 0'u64 and st.maxKeys == 0'u64:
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
  var unusedSplit = false
  ?simValidateAndApplyOpsLocked(
    sim, st, cast[ptr UncheckedArray[WalOp]](unsafeAddr ops[0]), ops.len,
    SimOpts(
      checkWalPayload: includePendingWal, allowSplit: false,
      trackMutated: false, hardOpCountLimit: true,
    ),
    outNeedSplit = unusedSplit, outAllocSizes = outAllocSizes,
  )
  if not outWorstAlloc.isNil:
    outWorstAlloc[] = sim.worstAlloc
  ok()

proc stageValidatedBatchLocked(
    st: ptr VolumeState,
    ops: openArray[WalOp],
    effFlush, effSync: bool,
    staged: var seq[ReservedBlock],
    pendingWal: var PendingWalFrame,
    hookPlan: var PostWriteHookPlan,
): Result[WalStageOutcome, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and `st.lock`. Pre-validates `ops`, reserves
  ## arena blocks, and when `effFlush` is set, stages the WAL-before-RAM frame.
  var worstAlloc = 0'u64
  var allocSizes: seq[int64]
  ?validateOpsBatchLocked(
    st, ops, includePendingWal = st.trackWal,
    outWorstAlloc = addr worstAlloc, outAllocSizes = addr allocSizes,
  )
  # Reserve every new value block before the WAL write or any RAM change.
  ?stageOpAllocs(allocSizes, staged)
  if effFlush:
    var batchBuf: CBuf
    defer: batchBuf.freeBuf()
    for op in ops:
      appendEncodedOp(batchBuf, op)
    let allowUnlock = canUnlockForQuotaLocked(st, worstAlloc)
    return stageWalBeforeRamLocked(
      st, batchBuf, ops.len, sync = effSync, allowUnlock, pendingWal, hookPlan
    )
  ok(wsoApplyNow)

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

proc checkTxReadSetLocked(
    st: ptr VolumeState,
    txSnap: SnapId,
    readSet: ptr Table[string, TxReadEntry],
    sim: ptr BatchSimState = nil,
): Result[void, CowError] {.gcsafe.} =
  ## Caller holds `st.lock`. Verifies that `txSnap` is still live and every key
  ## in `readSet` still matches live state (and, when `sim` is non-nil, was not
  ## mutated by an earlier request in the same group-commit batch).
  let sd = findSnapLocked(st, txSnap.fSlot, txSnap.fSnap)
  if sd.isNil or sd.releasedByUser:
    return err(cowErr(cowVersionMismatch, "transaction snapshot invalidated before commit"))
  for k, expected in readSet[].pairs:
    if not sim.isNil and (
        k in sim[].mutatedKeys or (expected.existed and sim[].mutatedDelRanges.coversKey(k))):
      return err(txConflictErr(k))
    var liveEnt: LiveEntry
    let liveExisted = st.entries.tryGet(k, liveEnt)
    if not readEntryStillLive(expected, liveExisted, liveEnt):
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

  proc cloneBatchSim(src: BatchSimState): BatchSimState {.gcsafe.} =
    result.used = src.used
    result.liveKeyCount = src.liveKeyCount
    result.walBytes64 = src.walBytes64
    result.totalOpCount = src.totalOpCount
    result.worstAlloc = src.worstAlloc
    result.deletedRanges = src.deletedRanges
    result.mutatedKeys = src.mutatedKeys
    result.mutatedDelRanges = src.mutatedDelRanges
    result.simulated = initTable[string, BatchSimBlock](max(4, src.simulated.len))
    result.originals = initTable[uint32, BatchSimBlock](max(4, src.originals.len))
    var ptrMap = initTable[uint, BatchSimBlock]()
    proc copyBlock(b: BatchSimBlock, pm: var Table[uint, BatchSimBlock]): BatchSimBlock =
      if b.isNil:
        return nil
      let key = cast[uint](b)
      if key in pm:
        return pm.getOrDefault(key)
      result = BatchSimBlock(size: b.size, owners: b.owners, base: b.base)
      pm[key] = result
    for slot, blk in src.originals.pairs:
      result.originals[slot] = copyBlock(blk, ptrMap)
    for k, blk in src.simulated.pairs:
      result.simulated[k] = copyBlock(blk, ptrMap)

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

  proc acceptStaged(
      acc: var GroupStageAcc, cur: ptr GroupCommitReq, opCount: int
  ): GroupStageOutcome {.inline, gcsafe.} =
    appendReqOpsToBuf(acc.opBuf, cur)
    acc.acceptedOpCount += opCount
    inc acc.acceptedMutating
    cur.accepted = true
    gsoAccepted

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

  proc applyAcceptedGroupRamLocked(
      st: ptr VolumeState,
      head, splitReq: ptr GroupCommitReq,
      staged: var seq[ReservedBlock],
      syncNextSeq: uint64,
      hookPlan: var PostWriteHookPlan,
  ) {.gcsafe.} =
    let hasOnWrite = not st.hooks.onWrite.isNil
    for cur in walkGroupReqs(head, splitReq):
      if cur.accepted:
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
          if cur.kind == gckTx:
            releaseUserSnapshotLocked(st, cur.txSnap)
            cur.txSnapReclaimed = true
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

  proc groupBatchNeedsSimLocked(
      st: ptr VolumeState, head: ptr GroupCommitReq, closing: bool
  ): bool {.gcsafe.} =
    if st.arena.maxBytes > 0'u64 or st.maxKeys > 0'u64:
      return true
    for scan in walkGroupReqs(head):
      if not closing or scan.kind == gckFlush:
        case scan.kind
        of gckDel, gckTx, gckInc:
          return true
        of gckBatch:
          for i in 0 ..< scan.opsLen:
            if scan.opsPtr[i].kind in {CowOpKind.Patch, CowOpKind.Clone}:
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
    if st.arena.maxBytes > 0'u64 and (need > st.arena.maxBytes or sim.used > st.arena.maxBytes - need):
      return rejectReq(cur, volFullErr(), depended = acc.acceptedMutating > 0)
    discard simAllocateLocked(sim, st, k, need)
    sim.mutatedKeys.incl(k)
    inc sim.totalOpCount
    sim.walBytes64 += sz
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

  proc stageGroupFastPathLocked(
      st: ptr VolumeState, head: ptr GroupCommitReq, closing: bool, acc: var GroupStageAcc
  ) {.gcsafe.} =
    ## Zero-alloc fast path: `maxBytes == 0`, `maxKeys == 0`, no Del/Tx/Inc/Patch/Clone.
    var walBytes64 = WalOpCountPrefixBytes + uint64(st.pendingOps.buf.len)
    var totalOpCount = uint64(st.pendingOps.count)
    for cur in walkGroupReqs(head):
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
    if cur.kind == gckTx:
      let txCheck = checkTxReadSetLocked(st, cur.txSnap, cur.txReadSet, addr sim)
      if txCheck.isErr:
        return rejectReq(cur, txCheck.error, depended = acc.acceptedMutating > 0)
    if cur.checkEpoch and st.stateEpoch != cur.expectEpoch:
      return rejectReq(cur, replacedStateErr())
    var trial = cloneBatchSim(sim)
    var needSplit = false
    var reqSizes: seq[int64]
    let vr = simValidateAndApplyOpsLocked(
      trial, st, cur.opsPtr, cur.opsLen,
      SimOpts(checkWalPayload: true, allowSplit: allowSplit, trackMutated: true, hardOpCountLimit: false),
      outNeedSplit = needSplit, outAllocSizes = addr reqSizes,
    )
    if needSplit:
      return gsoSplit
    if vr.isErr:
      return rejectReq(
        cur, vr.error,
        depended = acc.acceptedMutating > 0 and vr.error.kind in {cowFull, cowNotFound, cowVersionMismatch},
      )
    sim = move(trial)
    forgetIncValues(incValues, cur.opsPtr, cur.opsLen)
    cur.stagedOff = acc.allocSizes.len
    acc.allocSizes.add(reqSizes)
    acceptStaged(acc, cur, cur.opsLen)

  proc stageGroupSimulatedLocked(
      st: ptr VolumeState, head: ptr GroupCommitReq, closing: bool, acc: var GroupStageAcc
  ) {.gcsafe.} =
    var sim = initBatchSimLocked(st, includePendingWal = true)
    # The value that each `inc` of this group gave to its key.
    var incValues = initTable[string, int64]()
    for cur in walkGroupReqs(head):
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
      if outcome == gsoSplit:
        acc.splitReq = cur
        break
    acc.totalWorstAlloc = sim.worstAlloc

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
        else:
          stageGroupSimulatedLocked(st, head, closing, acc)
        res.splitReq = acc.splitReq

        var stageFailed = false
        if acc.acceptedMutating > 0:
          # Reserve every new value block before the WAL write, so the RAM
          # apply after a durable frame cannot fail on block allocation.
          let sr = stageOpAllocs(acc.allocSizes, staged)
          if sr.isErr:
            failAcceptedGroupReqs(head, res.splitReq, sr.error)
            stageFailed = true
        if acc.acceptedMutating == 0 or stageFailed:
          if not acc.hasFlushReq:
            return
          doEmptyFlush = true
          emptyFlushFromClosingHook = acc.hasClosingHookFlush
        else:
          let allowUnlock = canUnlockForQuotaLocked(st, acc.totalWorstAlloc)
          let wr = stageWalBeforeRamLocked(
            st, acc.opBuf, acc.acceptedOpCount, sync = true, allowUnlock, pendingWal, res.hookPlan
          )
          if wr.isErr:
            failPendingGroupReqs(head, res.splitReq, wr.error, includeMutating = true)
            return
          stageOutcome = wr.value
          if stageOutcome == wsoApplyNow:
            applyAcceptedGroupRamLocked(
              st, head, res.splitReq, staged, st.writtenFrameSeq, res.hookPlan
            )
            return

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
        withLock st.lock:
          finishWalFrameMetaLocked(st, pendingWal, sync = true, res.hookPlan)
          applyAcceptedGroupRamLocked(
            st, head, res.splitReq, staged, pendingWal.nextSeq, res.hookPlan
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
      let hr = runPostMutationAutoCompactAndHooks(v, leaderRes.hookPlan)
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
