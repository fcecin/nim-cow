# ==============================================================================
# Volume Public Write API (`put*`, `putIf*`, `inc`, `patch`, `clone`, `del*`, `WriteBatch`, `alloc`/`link`)
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility).
#
# Invariants:
# - Single-key and batch mutations route through group commit on threaded durable
#   disk volumes or `writeLock -> st.lock` otherwise; `durManual` buffers in RAM.
# - Staged volatile blocks (`alloc` -> `link` / `release`) promote zero-copy into
#   the B-tree with full quota and WAL-before-RAM enforcement.
# ==============================================================================

# --- Write preconditions & WAL-before-RAM staging templates ------------------

func checkWritable(v: Volume): Result[void, CowError] {.inline.} =
  if v.raw.isNil:
    return err(volNilErr())
  if v.raw.readOnly:
    return err(volReadOnlyErr())
  ok()

func checkWritable(v: Volume, key: string): Result[void, CowError] {.inline.} =
  ?checkWritable(v)
  if uint64(key.len) > uint64(high(uint32)):
    return err(volKeyTooLongErr())
  ok()

type PendingAppendPrep = object
  active: bool
  replaced: bool
  newBuf: CBuf
  newLen: int
  opCount: int

proc prepareEncodedPendingAppendUnderWriteLock(
    st: ptr VolumeState, enc: CBuf, opCount: int, prep: var PendingAppendPrep
) {.gcsafe.} =
  ## Caller holds `st.writeLock` and NOT `st.lock`. Copies pre-encoded `enc`
  ## into `st.pendingOps.buf` (or a newly grown `CBuf`) outside `st.lock` so
  ## committing large `durManual` writes holds `st.lock` in O(1).
  if opCount <= 0 or not st.trackWal:
    return
  let oldLen = st.pendingOps.buf.len
  let oldCap = st.pendingOps.buf.cap
  let need = oldLen + enc.len
  if need <= oldCap and not st.pendingOps.buf.data.isNil:
    if enc.len > 0:
      copyMem(addr st.pendingOps.buf.data[oldLen], enc.data, enc.len)
    prep = PendingAppendPrep(active: true, replaced: false, newLen: need, opCount: opCount)
  else:
    var newCap = if oldCap == 0: 64 else: oldCap
    while newCap < need:
      newCap = if newCap > high(int) div 2: need else: newCap * 2
    var nb: CBuf
    nb.reserve(newCap)
    if oldLen > 0 and not st.pendingOps.buf.data.isNil:
      copyMem(nb.data, st.pendingOps.buf.data, oldLen)
    if enc.len > 0:
      copyMem(addr nb.data[oldLen], enc.data, enc.len)
    nb.len = need
    prep = PendingAppendPrep(active: true, replaced: true, newBuf: nb, newLen: need, opCount: opCount)

proc preparePendingAppendUnderWriteLock(
    st: ptr VolumeState, ops: openArray[WalOp], prep: var PendingAppendPrep
) {.gcsafe.} =
  if ops.len == 0 or not st.trackWal:
    return
  var enc: CBuf
  defer: enc.freeBuf()
  for op in ops:
    appendEncodedOp(enc, op)
  prepareEncodedPendingAppendUnderWriteLock(st, enc, ops.len, prep)

proc commitPendingAppendLocked(
    st: ptr VolumeState, prep: var PendingAppendPrep, oldBuf: var CBuf
) {.inline, gcsafe.} =
  ## Caller holds `st.writeLock` and `st.lock`. Publishes `prep` in O(1);
  ## caller frees `oldBuf` after releasing `st.lock`.
  if not prep.active:
    return
  if prep.replaced:
    oldBuf = st.pendingOps.buf
    st.pendingOps.buf = prep.newBuf
    prep.newBuf = default(CBuf)
  else:
    st.pendingOps.buf.len = prep.newLen
  st.pendingOps.count += prep.opCount
  prep.active = false

template stageOneOpWalLocked(
    st: ptr VolumeState,
    allowUnlockExpr: bool,
    pendingWal, hookPlan, outOutcome, opBufSym, appendBody: untyped,
) =
  block:
    var opBufSym: CBuf
    try:
      appendBody
      outOutcome = ?stageWalBeforeRamLocked(
        st, opBufSym, 1, sync = st.syncEachWrite, allowUnlock = allowUnlockExpr,
        pendingWal, hookPlan,
      )
    finally:
      opBufSym.freeBuf()

proc stageSinglePutWalBeforeRamLocked(
    st: ptr VolumeState,
    key: string,
    data: openArray[byte],
    existed: bool,
    reserved: var ReservedBlock,
    pendingWal: var PendingWalFrame,
    hookPlan: var PostWriteHookPlan,
): Result[WalStageOutcome, CowError] {.gcsafe.} =
  ## Checks size/quota limits, reserves block memory before writing the WAL,
  ## and stages or persists the single-Put WAL frame under `st.lock`.
  let need = uint64(data.len)
  if not blockSizeFits(need):
    return err(volBlockTooLargeErr())
  let ramNeed = singlePutRamDemandLocked(st, key, need, existed, walFirst = true)
  ?checkRamQuotaLocked(st, ramNeed)
  # Reserve the value block before the WAL write.
  reserved = ?reserveBlock(need)
  var outcome: WalStageOutcome
  stageOneOpWalLocked(
    st, canUnlockForQuotaLocked(st, ramNeed), pendingWal, hookPlan, outcome, opBuf
  ):
    appendRawPutOp(opBuf, key, data)
  ok(outcome)

template withWalFirstWriteDefer(
    v: Volume,
    syncExpr, appendPendingExpr: bool,
    deferCompactPtr: ptr bool,
    pendingWal, stageOutcome, hookPlan, applyRamLocked: untyped,
    onDiskErr: untyped,
    stageLockedBody: untyped,
) =
  ## Runs a single-op or batch mutation under `writeLock -> st.lock` with the
  ## two-phase WAL-before-RAM protocol (stage under `st.lock`, unlock `st.lock`
  ## across disk write/`fsync`, re-lock to finish metadata and apply RAM) and
  ## runs post-mutation auto-compact and hooks after releasing both locks.
  block:
    withLock v.raw.writeLock:
      var pendingWal: PendingWalFrame
      var stageOutcome = wsoApplyNow
      var freedPending: CBuf
      defer: freedPending.freeBuf()
      var deadBlocks: CVec[ptr BlockHeader]
      defer: freeDeadBlocks(deadBlocks)
      withLock v.raw.lock:
        if v.raw.closeState != csOpen:
          return err(volClosedErr())
        stageLockedBody
        if stageOutcome != wsoDeferredDisk:
          collectDeadBlocks(v.raw, deadBlocks):
            applyRamLocked(appendPending = appendPendingExpr)
      if stageOutcome == wsoDeferredDisk:
        let walAppendRes = appendWalFrameDiskUnderWriteLock(
          v.raw, pendingWal.frame, sync = syncExpr
        )
        if walAppendRes.isErr:
          onDiskErr
          return err(walAppendRes.error)
        withLock v.raw.lock:
          finishWalFrameMetaLocked(
            v.raw, pendingWal, sync = syncExpr, hookPlan, outFreedPending = addr freedPending
          )
          collectDeadBlocks(v.raw, deadBlocks):
            applyRamLocked(appendPending = false)
    ?runPostMutationAutoCompactAndHooks(v, hookPlan, deferAutoCompact = deferCompactPtr)

template withWalFirstWrite(
    v: Volume,
    syncExpr, appendPendingExpr: bool,
    pendingWal, stageOutcome, hookPlan, applyRamLocked: untyped,
    onDiskErr: untyped,
    stageLockedBody: untyped,
) =
  withWalFirstWriteDefer(
    v, syncExpr, appendPendingExpr, nil,
    pendingWal, stageOutcome, hookPlan, applyRamLocked, onDiskErr, stageLockedBody,
  )

template withWalFirstWrite(
    v: Volume,
    syncExpr, appendPendingExpr: bool,
    pendingWal, stageOutcome, hookPlan, applyRamLocked: untyped,
    stageLockedBody: untyped,
) =
  withWalFirstWrite(
    v, syncExpr, appendPendingExpr,
    pendingWal, stageOutcome, hookPlan, applyRamLocked, (discard), stageLockedBody,
  )

template withSingleWalFirstWrite(
    v: Volume,
    pendingWal, stageOutcome, hookPlan, applyRamLocked: untyped,
    stageLockedBody: untyped,
) =
  withWalFirstWrite(
    v, v.raw.syncEachWrite, not v.raw.walFirst,
    pendingWal, stageOutcome, hookPlan, applyRamLocked, stageLockedBody,
  )

# --- Single-key writes (`put*`, `putVal*`, `putIf*`, `inc`) ------------------

proc putRefImpl(v: Volume, key: string, data: openArray[byte]): Result[BlockRef, CowError] =
  ?checkWritable(v, key)
  when compileOption("threads"):
    if v.raw.dir.len > 0 and v.raw.syncEachWrite:
      var req = GroupCommitReq(
        kind: gckPut,
        keyPtr: if key.len > 0: cast[ptr UncheckedArray[char]](unsafeAddr key[0]) else: nil,
        keyLen: key.len,
        dataPtr: if data.len > 0: cast[ptr UncheckedArray[byte]](unsafeAddr data[0]) else: nil,
        dataLen: data.len,
      )
      ?submitGroupCommit(v, req)
      return ok(req.outHandle)
  var outHandle: BlockRef
  var hookPlan: PostWriteHookPlan
  var reserved: ReservedBlock
  defer: freeReserved(reserved)
  let need = uint64(data.len)
  if not blockSizeFits(need):
    return err(volBlockTooLargeErr())
  withLock v.raw.writeLock:
    var walFirst = false
    var syncEach = false
    var isDisk = false
    var nextSeq = 0'u64
    var lineageId = 0'u64
    var pendingCount = 0
    var pendingData: ptr UncheckedArray[byte] = nil
    var pendingLen = 0
    withLock v.raw.lock:
      if v.raw.closeState != csOpen:
        return err(volClosedErr())
      var oldEnt: LiveEntry
      let existed = v.raw.entries.tryGet(key, oldEnt)
      ?checkNewKeyQuotaLocked(v.raw, existed)
      walFirst = v.raw.walFirst
      syncEach = v.raw.syncEachWrite
      isDisk = v.raw.dir.len > 0
      if v.raw.arena.maxBytes > 0'u64:
        let ramNeed = singlePutRamDemandLocked(v.raw, key, need, existed, walFirst)
        ?checkRamQuotaLocked(v.raw, ramNeed)
      if walFirst:
        ?checkWalFlushableLocked(v.raw)
        if v.raw.writtenFrameSeq >= high(uint64) - 1'u64:
          return err(walSeqExhaustedErr())
        nextSeq = v.raw.writtenFrameSeq + 1'u64
        lineageId = v.raw.lineageId
        pendingCount = v.raw.pendingOps.count
        pendingData = v.raw.pendingOps.buf.data
        pendingLen = v.raw.pendingOps.buf.len
    # Allocate, copy, and CRC32C-seal the block + WAL frame (or `durManual`
    # pending-buffer append) strictly OUTSIDE `v.raw.lock` (under `writeLock`
    # only) so large values never stall readers. Always reserve even for empty
    # values so the first 0-byte put cannot fail allocation after WAL append.
    reserved = ?reserveBlockFilled(data)
    var pendingWal: PendingWalFrame
    var pendingPrep: PendingAppendPrep
    defer: pendingPrep.newBuf.freeBuf()
    var oldPendingBuf: CBuf
    defer: oldPendingBuf.freeBuf()
    var freedPending: CBuf
    defer: freedPending.freeBuf()
    var deadBlocks: CVec[ptr BlockHeader]
    defer: freeDeadBlocks(deadBlocks)
    if walFirst:
      var opBuf: CBuf
      defer: opBuf.freeBuf()
      appendRawPutOp(opBuf, key, data)
      let opsFlushed = pendingCount + 1
      pendingWal.frame = ?buildWalFrameFromRawOps(
        nextSeq, lineageId, opsFlushed, pendingData, pendingLen,
        opBuf.asOpenArray(), timestampNs = liveFrameTimestampNs(),
      )
      pendingWal.opsFlushed = opsFlushed
      pendingWal.nextSeq = nextSeq
      if isDisk:
        ?appendWalFrameDiskUnderWriteLock(v.raw, pendingWal.frame, sync = syncEach)
    elif v.raw.trackWal:
      var opBuf: CBuf
      defer: opBuf.freeBuf()
      appendRawPutOp(opBuf, key, data)
      prepareEncodedPendingAppendUnderWriteLock(v.raw, opBuf, 1, pendingPrep)
    withLock v.raw.lock:
      if walFirst:
        if isDisk:
          finishWalFrameMetaLocked(
            v.raw, pendingWal, sync = syncEach, hookPlan, outFreedPending = addr freedPending
          )
        else:
          let frameStart = int64(v.raw.ramWal.len)
          v.raw.ramWal.addBytes(pendingWal.frame)
          finishWalFrameMetaLocked(
            v.raw, pendingWal, sync = syncEach, hookPlan,
            frameStart = frameStart, outFreedPending = addr freedPending,
          )
      collectDeadBlocks(v.raw, deadBlocks):
        outHandle = ?putBlockLocked(v.raw, key, data, addr reserved)
      if not walFirst:
        commitPendingAppendLocked(v.raw, pendingPrep, oldPendingBuf)
      finishWriteHooksLocked(v.raw, VolumeWriteKind.Put, 1, hookPlan)
  ?runPostMutationAutoCompactAndHooks(v, hookPlan)
  ok(outHandle)

proc putRef*(v: Volume, key: CowKey, data: openArray[byte]): Result[BlockRef, CowError] =
  ## Stores `data` under `key` (`string` or big-endian `uint64`) like `put`,
  ## and returns the `BlockRef` of the new block for zero-copy reads
  ## (`readView`, `readString(h)`). Copy-on-write, so old snapshots do not
  ## change. The `Put` op is durable as `VolumeConfig.durability` says.
  putRefImpl(v, toRawKey(key), data)

proc putRef*(v: Volume, key: CowKey, text: string): Result[BlockRef, CowError] =
  ## `putRef` of the raw bytes of `text` under `key`.
  putRefImpl(v, toRawKey(key), text.toOpenArrayByte(0, text.len - 1))

proc put*(v: Volume, key: CowKey, data: openArray[byte]): Result[void, CowError] =
  ## Stores `data` under `key` (copy-on-write, so old snapshots do not
  ## change). The `Put` op is durable as `VolumeConfig.durability` says. Use
  ## `putRef` to get the `BlockRef` of the new block.
  discard ?putRefImpl(v, toRawKey(key), data)
  ok()

proc put*(v: Volume, key: CowKey, text: string): Result[void, CowError] =
  ## Stores raw bytes of `text` under `key`.
  discard ?putRefImpl(v, toRawKey(key), text.toOpenArrayByte(0, text.len - 1))
  ok()

proc putValRef*[T](v: Volume, key: CowKey, val: T): Result[BlockRef, CowError] =
  ## Stores a POD value directly as raw binary bytes, like `putVal`, and
  ## returns the `BlockRef` of the new block.
  requirePodType(T)
  withPodBytes(val, buf):
    putRefImpl(v, toRawKey(key), buf)

proc putVal*[T](v: Volume, key: CowKey, val: T): Result[void, CowError] =
  ## Stores a POD value directly as raw binary bytes. `T` must pass
  ## `validatePodType` (no pointers, `cstring`, procs, `ref`, `string`, `seq`,
  ## locks or atomics at any depth), or compilation fails.
  discard ?v.putValRef(key, val)
  ok()

proc putIfVersionImpl(
    v: Volume,
    key: string,
    expectedVersion: uint64,
    data: openArray[byte],
): Result[EntryMeta, CowError] =
  ## Conditional write core of `putIfVersion`. Checks condition/quota under
  ## `st.lock`, then pre-fills the value block and builds/appends the WAL frame
  ## strictly OUTSIDE `st.lock` (under `writeLock` so the key cannot change
  ## between checks and install).
  ?checkWritable(v, key)
  let need = uint64(data.len)
  if not blockSizeFits(need):
    return err(volBlockTooLargeErr())
  var outMeta: EntryMeta
  var hookPlan: PostWriteHookPlan
  var reserved: ReservedBlock
  defer: freeReserved(reserved)
  withLock v.raw.writeLock:
    var walFirst = false
    var syncEach = false
    var isDisk = false
    var nextSeq = 0'u64
    var lineageId = 0'u64
    var pendingCount = 0
    var pendingData: ptr UncheckedArray[byte] = nil
    var pendingLen = 0
    withLock v.raw.lock:
      if v.raw.closeState != csOpen:
        return err(volClosedErr())
      var oldEnt: LiveEntry
      let existed = v.raw.entries.tryGet(key, oldEnt)
      let curVer = if existed: oldEnt.version else: 0'u64
      if curVer != expectedVersion:
        return err(
          cowErr(
            cowVersionMismatch,
            "version conflict: expected " & $expectedVersion & ", actual " & $curVer,
          )
        )
      ?checkNewKeyQuotaLocked(v.raw, existed)
      walFirst = v.raw.walFirst
      syncEach = v.raw.syncEachWrite
      isDisk = v.raw.dir.len > 0
      if v.raw.arena.maxBytes > 0'u64:
        let ramNeed = singlePutRamDemandLocked(v.raw, key, need, existed, walFirst)
        ?checkRamQuotaLocked(v.raw, ramNeed)
      if walFirst:
        ?checkWalFlushableLocked(v.raw)
        if v.raw.writtenFrameSeq >= high(uint64) - 1'u64:
          return err(walSeqExhaustedErr())
        nextSeq = v.raw.writtenFrameSeq + 1'u64
        lineageId = v.raw.lineageId
        pendingCount = v.raw.pendingOps.count
        pendingData = v.raw.pendingOps.buf.data
        pendingLen = v.raw.pendingOps.buf.len
    reserved = ?reserveBlockFilled(data)
    var pendingWal: PendingWalFrame
    var pendingPrep: PendingAppendPrep
    defer: pendingPrep.newBuf.freeBuf()
    var oldPendingBuf: CBuf
    defer: oldPendingBuf.freeBuf()
    var freedPending: CBuf
    defer: freedPending.freeBuf()
    var deadBlocks: CVec[ptr BlockHeader]
    defer: freeDeadBlocks(deadBlocks)
    if walFirst:
      var opBuf: CBuf
      defer: opBuf.freeBuf()
      appendRawPutOp(opBuf, key, data)
      let opsFlushed = pendingCount + 1
      pendingWal.frame = ?buildWalFrameFromRawOps(
        nextSeq, lineageId, opsFlushed, pendingData, pendingLen,
        opBuf.asOpenArray(), timestampNs = liveFrameTimestampNs(),
      )
      pendingWal.opsFlushed = opsFlushed
      pendingWal.nextSeq = nextSeq
      if isDisk:
        ?appendWalFrameDiskUnderWriteLock(v.raw, pendingWal.frame, sync = syncEach)
    elif v.raw.trackWal:
      var opBuf: CBuf
      defer: opBuf.freeBuf()
      appendRawPutOp(opBuf, key, data)
      prepareEncodedPendingAppendUnderWriteLock(v.raw, opBuf, 1, pendingPrep)
    withLock v.raw.lock:
      if walFirst:
        if isDisk:
          finishWalFrameMetaLocked(
            v.raw, pendingWal, sync = syncEach, hookPlan, outFreedPending = addr freedPending
          )
        else:
          let frameStart = int64(v.raw.ramWal.len)
          v.raw.ramWal.addBytes(pendingWal.frame)
          finishWalFrameMetaLocked(
            v.raw, pendingWal, sync = syncEach, hookPlan,
            frameStart = frameStart, outFreedPending = addr freedPending,
          )
      var newVer = 0'u64
      var h: BlockRef
      collectDeadBlocks(v.raw, deadBlocks):
        h = ?putBlockLocked(v.raw, key, data, addr reserved, outVersion = addr newVer)
      if not walFirst:
        commitPendingAppendLocked(v.raw, pendingPrep, oldPendingBuf)
      let hdr = v.raw.arena.slots[int(h.slot)].hdr
      outMeta = EntryMeta(handle: h, version: newVer, size: hdr.len, crc: hdr.crc)
      finishWriteHooksLocked(v.raw, VolumeWriteKind.Put, 1, hookPlan)
  ?runPostMutationAutoCompactAndHooks(v, hookPlan)
  ok(outMeta)

proc putIfVersion*(
    v: Volume, key: CowKey, expectedVersion: uint64, data: openArray[byte]
): Result[EntryMeta, CowError] =
  ## Optimistic Compare-And-Swap write: succeeds only if `key`'s current
  ## persisted monotonic version equals `expectedVersion` (use `0` for
  ## create-if-absent). Versions never repeat after deletion or restart, so
  ## `putIfVersion` is ABA-free even across delete-and-reclone.
  putIfVersionImpl(v, toRawKey(key), expectedVersion, data)

proc putIfVersion*(
    v: Volume, key: CowKey, expectedVersion: uint64, val: string
): Result[EntryMeta, CowError] =
  ## String convenience overload for optimistic Compare-And-Swap `putIfVersion`.
  putIfVersionImpl(v, toRawKey(key), expectedVersion, val.toOpenArrayByte(0, val.len - 1))

proc incImpl(v: Volume, key: string, delta: int64): Result[int64, CowError] =
  ## Core of `inc`. It reads the counter, adds `delta` and writes the sum in
  ## the critical section of one `writeLock` hold, with the protocol of
  ## `putIfVersionImpl` (WAL before RAM for `durSync` and `durBuffered`).
  ?checkWritable(v, key)
  when compileOption("threads"):
    if v.raw.dir.len > 0 and v.raw.syncEachWrite:
      # The group-commit leader reads, adds and writes in its critical
      # section, so concurrent `inc` calls share one frame and one `fsync`.
      var req = GroupCommitReq(
        kind: gckInc,
        keyPtr: if key.len > 0: cast[ptr UncheckedArray[char]](unsafeAddr key[0]) else: nil,
        keyLen: key.len,
        incDelta: delta,
      )
      ?submitGroupCommit(v, req)
      return ok(req.outInc)
  var outVal = 0'i64
  var newBytes: array[CounterBytes, byte]
  var hookPlan: PostWriteHookPlan
  var reserved: ReservedBlock
  defer: freeReserved(reserved)
  template applyRamLocked(appendPending: bool) =
    discard ?putBlockLocked(v.raw, key, newBytes, addr reserved)
    if appendPending and v.raw.trackWal:
      v.raw.pendingOps.addPut(key, newBytes)
    finishWriteHooksLocked(v.raw, VolumeWriteKind.Put, 1, hookPlan)

  withSingleWalFirstWrite(v, pendingWal, stageOutcome, hookPlan, applyRamLocked):
    var cur = 0'i64
    let existed = ?readCounterLocked(v.raw, key, cur)
    outVal = ?addCounterChecked(cur, delta)
    newBytes = encodeCounterLE(outVal)
    ?checkNewKeyQuotaLocked(v.raw, existed)
    if v.raw.walFirst:
      stageOutcome = ?stageSinglePutWalBeforeRamLocked(
        v.raw, key, newBytes, existed, reserved, pendingWal, hookPlan
      )
    elif v.raw.arena.maxBytes > 0'u64:
      let ramNeed = singlePutRamDemandLocked(
        v.raw, key, uint64(CounterBytes), existed, walFirst = false
      )
      ?checkRamQuotaLocked(v.raw, ramNeed)
  ok(outVal)

proc inc*(v: Volume, key: CowKey, delta = 1'i64): Result[int64, CowError] =
  ## Adds `delta` to the `int64` value of `key` (an atomic counter), stores
  ## the sum and returns it. A missing key starts at `0`. The value is 8 bytes,
  ## little-endian (on x86-64 and ARM64 this is the `putVal` form of an
  ## `int64`, so `readVal[int64]` reads it). The read, the add and the write
  ## occur under one hold of the volume write lock, so concurrent `inc`
  ## calls never lose an increment. The write is durable as
  ## `VolumeConfig.durability` says. On a `durSync` disk volume, concurrent
  ## `inc` calls share one WAL frame and one `fsync` with the other writes
  ## (group commit).
  ##
  ## A value that does not have 8 bytes, and a sum outside `int64`, give
  ## `cowInvalidArg`. Then nothing changes.
  incImpl(v, toRawKey(key), delta)

# --- Partial updates, clones & deletes (`patch`, `clone`, `del`, `delRange`) -

proc patchImpl(
    v: Volume, key: string, offset: int, delta: openArray[byte]
): Result[BlockRef, CowError] =
  ?checkWritable(v, key)
  if offset < 0:
    return err(negativePatchOffsetErr())
  if int64(offset) > int64(high(uint32)):
    return err(patchOffsetLimitErr())
  var outHandle: BlockRef
  var hookPlan: PostWriteHookPlan
  var reserved: ReservedBlock
  defer: freeReserved(reserved)
  template applyRamLocked(appendPending: bool) =
    outHandle = ?applyPatchDirectLocked(v.raw, key, int64(offset), delta, addr reserved)
    if appendPending and v.raw.trackWal:
      v.raw.pendingOps.addPatch(key, uint32(offset), delta)
    finishWriteHooksLocked(v.raw, VolumeWriteKind.Patch, 1, hookPlan)

  withSingleWalFirstWrite(v, pendingWal, stageOutcome, hookPlan, applyRamLocked):
    var oldEnt: LiveEntry
    let existed = v.raw.entries.tryGet(key, oldEnt)
    ?checkNewKeyQuotaLocked(v.raw, existed)
    if v.raw.walFirst:
      let op = WalOp(kind: CowOpKind.Patch, key: key, offset: int64(offset), data: @delta)
      var worstAlloc = 0'u64
      var allocSizes: seq[int64]
      ?validateOpsBatchLocked(
        v.raw, [op], includePendingWal = true, flushing = true,
        outWorstAlloc = addr worstAlloc, outAllocSizes = addr allocSizes,
      )
      # Reserve the patched block before the WAL write.
      reserved = ?reserveBlock(uint64(max(0'i64, allocSizes[0])))
      stageOneOpWalLocked(
        v.raw, canUnlockForQuotaLocked(v.raw, worstAlloc), pendingWal, hookPlan,
        stageOutcome, opBuf,
      ):
        appendRawPatchOp(opBuf, key, uint32(offset), delta)
    else:
      if existed:
        ?verifyBlockLocked(v.raw, v.raw.arena.slots[int(oldEnt.slot)].hdr)
      if v.raw.arena.maxBytes > 0'u64:
        let op = WalOp(kind: CowOpKind.Patch, key: key, offset: int64(offset), data: @delta)
        ?validateOpsBatchLocked(v.raw, [op], includePendingWal = v.raw.trackWal)
  ok(outHandle)

proc patch*(
    v: Volume, key: CowKey, offset: int, delta: openArray[byte]
): Result[BlockRef, CowError] =
  ## Copy-on-Write partial update at `offset`:
  ## * Mutates in place with zero allocation when unshared, advancing `gen` so
  ##   pre-patch `BlockRef` handles stay strictly immutable (`cowStaleHandle`).
  ## * Clones a new block automatically when shared by a snapshot, clone, or
  ##   concurrent reader.
  patchImpl(v, toRawKey(key), offset, delta)

proc patch*(
    v: Volume, key: CowKey, offset: int, delta: string
): Result[BlockRef, CowError] =
  ## String convenience overload for Copy-on-Write partial `patch`.
  patchImpl(v, toRawKey(key), offset, delta.toOpenArrayByte(0, delta.len - 1))

proc cloneImpl(v: Volume, srcKey, dstKey: string): Result[BlockRef, CowError] =
  ?checkWritable(v)
  if uint64(srcKey.len) > uint64(high(uint32)) or uint64(dstKey.len) > uint64(high(uint32)):
    return err(volKeyTooLongErr())
  var outHandle: BlockRef
  var hookPlan: PostWriteHookPlan
  template applyRamLocked(appendPending: bool) =
    var curSrc: LiveEntry
    if not v.raw.entries.tryGet(srcKey, curSrc):
      return err(volSrcKeyNotFoundErr())
    v.raw.arena.retainSlot(curSrc.slot)
    let ver = takeModRev(addr v.raw.nextModRev)
    let h = entryHandle(v.raw.id, curSrc)
    putLiveEntry(v.raw.arena, v.raw.entries, dstKey, liveEntryFor(h, ver))
    if appendPending and v.raw.trackWal:
      v.raw.pendingOps.addClone(srcKey, dstKey)
    outHandle = h
    finishWriteHooksLocked(v.raw, VolumeWriteKind.Clone, 1, hookPlan)

  withSingleWalFirstWrite(v, pendingWal, stageOutcome, hookPlan, applyRamLocked):
    var srcEnt: LiveEntry
    if not v.raw.entries.tryGet(srcKey, srcEnt):
      return err(volSrcKeyNotFoundErr())
    var oldDst: LiveEntry
    let existed = v.raw.entries.tryGet(dstKey, oldDst)
    ?checkNewKeyQuotaLocked(v.raw, existed)
    let ramNeed =
      if v.raw.arena.maxBytes > 0'u64:
        singleCloneRamDemandLocked(v.raw, srcKey, dstKey, existed, v.raw.walFirst)
      else:
        0'u64
    ?checkRamQuotaLocked(v.raw, ramNeed)
    if v.raw.walFirst:
      stageOneOpWalLocked(
        v.raw, canUnlockForQuotaLocked(v.raw, ramNeed), pendingWal, hookPlan, stageOutcome, opBuf
      ):
        appendRawCloneOp(opBuf, srcKey, dstKey)
  ok(outHandle)

proc clone*(v: Volume, srcKey, dstKey: CowKey): Result[BlockRef, CowError] =
  ## O(1) Copy-on-Write `reflink` clone (`cp --reflink=always`): `dstKey` shares
  ## the exact same physical block as `srcKey` until either key is mutated, and
  ## logs a compact O(1) `Clone` op in the WAL (no payload byte duplication).
  cloneImpl(v, toRawKey(srcKey), toRawKey(dstKey))

proc delImpl(v: Volume, key: string): Result[bool, CowError] =
  ?checkWritable(v)
  when compileOption("threads"):
    if v.raw.dir.len > 0 and v.raw.syncEachWrite:
      var req = GroupCommitReq(
        kind: gckDel,
        keyPtr: if key.len > 0: cast[ptr UncheckedArray[char]](unsafeAddr key[0]) else: nil,
        keyLen: key.len,
      )
      ?submitGroupCommit(v, req)
      return ok(req.outExisted)
  var outExisted = false
  var hookPlan: PostWriteHookPlan
  template applyRamLocked(appendPending: bool) =
    let existed = delLiveEntry(v.raw.arena, v.raw.entries, key)
    if existed:
      if appendPending and v.raw.trackWal:
        v.raw.pendingOps.addDel(key)
      finishWriteHooksLocked(v.raw, VolumeWriteKind.Del, 1, hookPlan)
    outExisted = existed

  withSingleWalFirstWrite(v, pendingWal, stageOutcome, hookPlan, applyRamLocked):
    if v.raw.walFirst and key in v.raw.entries:
      stageOneOpWalLocked(
        v.raw, v.raw.dir.len > 0, pendingWal, hookPlan, stageOutcome, opBuf
      ):
        appendRawDelOp(opBuf, key)
  ok(outExisted)

proc del*(v: Volume, key: CowKey): Result[bool, CowError] =
  ## Deletes `key` from the live map. Any snapshot referencing its block keeps
  ## the block pinned until that snapshot is released.
  delImpl(v, toRawKey(key))

proc delRange*(
    v: Volume,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
): Result[int, CowError] =
  ## Deletes all keys in half-open byte range `[startKey, stopKey)` (omitted
  ## bounds are open-ended), returning the number of keys removed, as one
  ## atomic `DelRange` WAL op. Counts and deletes outside `st.lock` on a CoW
  ## clone under `writeLock`, publishing the new root in O(1) so concurrent
  ## readers never stall on large range deletes.
  ?checkWritable(v)
  let startKeyStr = startKey.get("")
  let hasStop = stopKey.isSome
  let stopKeyStr = if hasStop: stopKey.get() else: ""
  if uint64(startKeyStr.len) > uint64(high(uint32)) or uint64(stopKeyStr.len) > uint64(high(uint32)):
    return err(volKeyTooLongErr())
  var matchedCount = 0
  var hookPlan: PostWriteHookPlan
  withLock v.raw.writeLock:
    var countRoot: BTreeNode[string, LiveEntry] = nil
    withLock v.raw.lock:
      if v.raw.closeState != csOpen:
        return err(volClosedErr())
      countRoot = v.raw.entries.rootNode
    # Under `writeLock`, `entries` is constant; count outside `st.lock`.
    var cnt = 0
    var cur = initBorrowedCursor[string, LiveEntry](countRoot)
    if (if startKey.isSome: cur.seek(startKeyStr) else: cur.seekFirst()):
      while cur.valid:
        if hasStop and cur.cmpKey(stopKeyStr) >= 0:
          break
        inc cnt
        discard cur.next()
    matchedCount = cnt
    if matchedCount == 0:
      return ok(0)

    var pendingWal: PendingWalFrame
    var stageOutcome = wsoApplyNow
    if v.raw.walFirst:
      withLock v.raw.lock:
        if v.raw.closeState != csOpen:
          return err(volClosedErr())
        stageOneOpWalLocked(
          v.raw, v.raw.dir.len > 0, pendingWal, hookPlan, stageOutcome, opBuf
        ):
          appendRawDelRangeOp(opBuf, startKeyStr, hasStop, stopKeyStr)
      if stageOutcome == wsoDeferredDisk:
        ?appendWalFrameDiskUnderWriteLock(
          v.raw, pendingWal.frame, sync = v.raw.syncEachWrite
        )

    # Delete keys outside `st.lock` on a CoW clone, then swap root in O(1).
    var prep: PreparedUnlockedBatch
    var emptyStaged: seq[ReservedBlock]
    let op = initDelRangeOp(startKeyStr, hasStop, stopKeyStr)
    ?buildUnlockedBatchWorkTree(v.raw, [op], emptyStaged, prep)
    var oldRoot: BTreeNode[string, LiveEntry] = nil
    withLock v.raw.lock:
      if stageOutcome == wsoDeferredDisk:
        finishWalFrameMetaLocked(v.raw, pendingWal, sync = v.raw.syncEachWrite, hookPlan)
      oldRoot = v.raw.entries.swapRootDetached(prep.workTree)
      if not v.raw.walFirst and v.raw.trackWal:
        v.raw.pendingOps.addDelRange(startKeyStr, hasStop, stopKeyStr)
      finishWriteHooksLocked(v.raw, VolumeWriteKind.DelRange, 1, hookPlan)
    finishUnlockedBatchCleanup(v.raw, prep, oldRoot)
    if hookPlan.wantWrite:
      refreshEventLiveBytes(v.raw, hookPlan.writeEv)
  ?runPostMutationAutoCompactAndHooks(v, hookPlan)
  ok(matchedCount)

proc delRange*(v: Volume, startKey, stopKey: CowKey): Result[int, CowError] =
  ## Deletes all keys in bounded half-open range `[startKey, stopKey)` (`string`
  ## or big-endian `uint64` keys).
  v.delRange(Opt.some(toRawKey(startKey)), Opt.some(toRawKey(stopKey)))

proc delPrefix*(v: Volume, prefix: string): Result[int, CowError] =
  ## Deletes all keys starting with binary `prefix`, returning how many were removed.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  v.delRange(startKey = startKey, stopKey = stopKey)

# --- Atomic WriteBatch commits -----------------------------------------------

proc commitImpl(
    v: Volume,
    batch: WriteBatch,
    flushNow: bool,
    sync: bool,
    expectEpoch = Opt.none(uint64),
    deferAutoCompact: ptr bool = nil,
): Result[void, CowError] =
  ## Core of `commit` and `commitAtEpoch`. When `expectEpoch.isSome`, the batch
  ## fails with `cowVersionMismatch` if `stateEpoch != expectEpoch.get()`. The
  ## check runs in the same critical section as the validation of the batch.
  ?checkWritable(v)
  ?checkSyncArg(v, sync)
  let effFlush = flushNow or v.raw.walFirst
  let effSync = v.raw.commitSyncs(flushNow, sync)
  when compileOption("threads"):
    if v.raw.dir.len > 0 and (batch.ops.len > 0 or flushNow) and effFlush and effSync:
      var req = GroupCommitReq(
        kind: gckBatch,
        opsPtr: if batch.ops.len > 0: cast[ptr UncheckedArray[WalOp]](unsafeAddr batch.ops[0]) else: nil,
        opsLen: batch.ops.len,
        checkEpoch: expectEpoch.isSome and batch.ops.len > 0,
        expectEpoch: expectEpoch.get(0'u64),
        deferAutoCompact: deferAutoCompact,
      )
      return submitGroupCommit(v, req)
  var hookPlan: PostWriteHookPlan
  if batch.ops.len == 0:
    withLock v.raw.writeLock:
      withLock v.raw.lock:
        if v.raw.closeState != csOpen:
          return err(volClosedErr())
        if effFlush:
          ?checkWalFlushableLocked(v.raw)
        if not flushNow:
          return ok()
      discard ?flushUnderWriteLock(
        v.raw, sync = effSync, allowAutoCompact = true, outEvents = addr hookPlan.hookEvents,
        outNeedAutoCompact = addr hookPlan.needAutoCompact,
      )
      withLock v.raw.lock:
        reservePostMutationHooksLocked(v.raw, hookPlan)
    return runPostMutationAutoCompactAndHooks(v, hookPlan, deferAutoCompact = deferAutoCompact)

  var staged: seq[ReservedBlock]
  defer: freeStaged(staged)
  let useTree = opsCanUseUnlockedTree(batch.ops, v.raw.arena.maxBytes)
  withLock v.raw.writeLock:
    var pendingWal: PendingWalFrame
    var stageOutcome = wsoApplyNow
    var allocSizes: seq[int64]
    var worstAlloc = 0'u64
    var unlockedWal = false
    var isDisk = false
    var nextSeq = 0'u64
    var lineageId = 0'u64
    var pendingCount = 0
    var pendingData: ptr UncheckedArray[byte] = nil
    var pendingLen = 0
    var appliedLocked = false
    withLock v.raw.lock:
      if v.raw.closeState != csOpen:
        return err(volClosedErr())
      if expectEpoch.isSome and v.raw.stateEpoch != expectEpoch.get():
        return err(replacedStateErr())
      isDisk = v.raw.dir.len > 0
      if effFlush:
        ?checkWalFlushableLocked(v.raw)
      ?validateOpsBatchLocked(
        v.raw, batch.ops, includePendingWal = v.raw.trackWal,
        flushing = effFlush,
        outWorstAlloc = addr worstAlloc, outAllocSizes = addr allocSizes,
      )
      let hasRoom = quotaCoversAllocLocked(v.raw, worstAlloc)
      if effFlush and hasRoom:
        if v.raw.writtenFrameSeq >= high(uint64) - 1'u64:
          return err(walSeqExhaustedErr())
        unlockedWal = true
        nextSeq = v.raw.writtenFrameSeq + 1'u64
        lineageId = v.raw.lineageId
        pendingCount = v.raw.pendingOps.count
        pendingData = v.raw.pendingOps.buf.data
        pendingLen = v.raw.pendingOps.buf.len
      elif not hasRoom:
        # Tight quota: batch fits only because earlier ops free old blocks.
        # Apply sequentially in this lock hold so `liveBytes <= maxBytes` holds
        # even if a concurrent snapshot opens.
        ?stageOpAllocs(allocSizes, staged)
        if effFlush:
          var batchBuf: CBuf
          defer: batchBuf.freeBuf()
          for op in batch.ops:
            appendEncodedOp(batchBuf, op)
          stageOutcome = ?stageWalBeforeRamLocked(
            v.raw, batchBuf, batch.ops.len, sync = effSync, allowUnlock = false, pendingWal, hookPlan
          )
        ?applyStagedBatchOpsLocked(v.raw, batch.ops, staged, appendPending = not effFlush)
        finishWriteHooksLocked(v.raw, VolumeWriteKind.Commit, batch.ops.len, hookPlan)
        appliedLocked = true
    if not appliedLocked:
      ?stageOpAllocsFilled(batch.ops, allocSizes, staged)
      if unlockedWal:
        var batchBuf: CBuf
        defer: batchBuf.freeBuf()
        for op in batch.ops:
          appendEncodedOp(batchBuf, op)
        let opsFlushed = pendingCount + batch.ops.len
        pendingWal.frame = ?buildWalFrameFromRawOps(
          nextSeq, lineageId, opsFlushed, pendingData, pendingLen,
          batchBuf.asOpenArray(), timestampNs = liveFrameTimestampNs(),
        )
        pendingWal.opsFlushed = opsFlushed
        pendingWal.nextSeq = nextSeq
        if isDisk:
          ?appendWalFrameDiskUnderWriteLock(v.raw, pendingWal.frame, sync = effSync)
          stageOutcome = wsoDeferredDisk
      var prep: PreparedUnlockedBatch
      if useTree:
        ?buildUnlockedBatchWorkTree(v.raw, batch.ops, staged, prep)
      var pendingPrep: PendingAppendPrep
      defer: pendingPrep.newBuf.freeBuf()
      if not effFlush:
        preparePendingAppendUnderWriteLock(v.raw, batch.ops, pendingPrep)
      var oldPendingBuf: CBuf
      defer: oldPendingBuf.freeBuf()
      var freedPending: CBuf
      defer: freedPending.freeBuf()
      var deadBlocks: CVec[ptr BlockHeader]
      defer: freeDeadBlocks(deadBlocks)
      var oldRoot: BTreeNode[string, LiveEntry] = nil
      withLock v.raw.lock:
        if stageOutcome == wsoDeferredDisk:
          finishWalFrameMetaLocked(
            v.raw, pendingWal, sync = effSync, hookPlan, outFreedPending = addr freedPending
          )
        elif unlockedWal and not isDisk:
          let frameStart = int64(v.raw.ramWal.len)
          v.raw.ramWal.addBytes(pendingWal.frame)
          finishWalFrameMetaLocked(
            v.raw, pendingWal, sync = effSync, hookPlan,
            frameStart = frameStart, outFreedPending = addr freedPending,
          )
        if useTree:
          oldRoot = v.raw.entries.swapRootDetached(prep.workTree)
        else:
          collectDeadBlocks(v.raw, deadBlocks):
            ?applyStagedBatchOpsLocked(v.raw, batch.ops, staged, appendPending = false)
        if not effFlush:
          commitPendingAppendLocked(v.raw, pendingPrep, oldPendingBuf)
        finishWriteHooksLocked(v.raw, VolumeWriteKind.Commit, batch.ops.len, hookPlan)
      if useTree:
        finishUnlockedBatchCleanup(v.raw, prep, oldRoot)
        if hookPlan.wantWrite:
          refreshEventLiveBytes(v.raw, hookPlan.writeEv)
  return runPostMutationAutoCompactAndHooks(v, hookPlan, deferAutoCompact = deferAutoCompact)

proc commit*(
    v: Volume, batch: WriteBatch, flushNow = false, sync = true
): Result[void, CowError] =
  ## Applies every op in `batch` atomically under the volume lock. Pre-validates
  ## every op's bounds, source keys, quota, and WAL frame size before mutating
  ## live RAM or writing to disk.
  ##
  ## The durability follows `VolumeConfig.durability`.
  ## * With `durSync`, the commit writes and syncs one WAL frame before RAM
  ##   changes. Passing `sync = false` returns `cowInvalidArg`.
  ## * With `durBuffered`, the commit writes one WAL frame before RAM changes
  ##   and does not sync it. `flushNow = true` also syncs it, unless
  ##   `sync = false`.
  ## * With `durManual`, the ops stay in the RAM buffer until the next flush.
  ##   With `flushNow = true`, the commit writes one WAL frame before RAM
  ##   changes, and syncs it when `sync = true`.
  ##
  ## Without `maxBytes`, a `{Put, Del, DelRange}` batch of 256 or more ops (or
  ## a smaller `{Put, Del, DelRange}` batch containing `DelRange`) builds its
  ## CoW B-tree outside `st.lock` after brief O(B) limit validation so tree
  ## mutation does not block concurrent readers, copying each touched leaf (on
  ## random RAM keys this trades single-thread throughput for reader latency; on
  ## `durSync` disk volumes, concurrent `{Put, Del}` large batches coalesce
  ## with `put` peers into one shared `fsync` and one unlocked CoW tree, while
  ## `DelRange` batches or batches queued beside `del`/`inc`/`VolumeTx` run in
  ## their own unlocked-tree group).
  ##
  ## A batch containing `patch` or `clone` is validated and applied under
  ## `st.lock` regardless of size, so readers wait for it; commit large range
  ## deletes or bulk loads separately from `patch`/`clone` operations.
  commitImpl(v, batch, flushNow, sync)

proc replaceEpoch*(v: Volume): uint64 =
  ## Internal for `Collection`. Returns a number that changes each time a
  ## wholesale state replacement (`crash`, `applySnapshot`,
  ## `applySnapshotFromFile`, or a recovery) swaps the live state of `v`.
  if v.raw.isNil:
    return 0'u64
  withLock v.raw.lock:
    return v.raw.stateEpoch

proc commitAtEpoch*(
    v: Volume, batch: WriteBatch, epoch: uint64, flushNow = false, sync = true,
    outNeedAutoCompact: ptr bool = nil,
): Result[void, CowError] =
  ## Internal for `Collection`. Like `commit`, but it fails with
  ## `cowVersionMismatch` and changes nothing if the live state was replaced
  ## after `replaceEpoch` gave `epoch`. A caller that computed the batch from
  ## values that it read after `epoch` thus never applies it to another state.
  commitImpl(
    v, batch, flushNow, sync, expectEpoch = Opt.some(epoch),
    deferAutoCompact = outNeedAutoCompact,
  )

# --- Public Durability Entry Points (`flush`, `sync`, `compact`) -------------

proc flush*(v: Volume, sync = true): Result[uint64, CowError] =
  ## Writes all buffered writes (`CowStats.pendingOps`) into one atomic
  ## CRC32C-protected WAL frame and returns the sequence of the last written
  ## frame. With `sync = true` it also calls `fsync` on `wal.cow` (and its
  ## directory), like `sync()`. If `pendingOps == 0` but earlier
  ## `flush(sync = false)` frames have not yet been synced to disk,
  ## `flush(sync = true)` fsyncs `wal.cow` + directory and emits
  ## `onFlush(opsFlushed = 0, synced = true)`. Passing `sync = false` on a
  ## `durSync` volume returns `cowInvalidArg`.
  ?checkWritable(v)
  ?checkSyncArg(v, sync)
  when compileOption("threads"):
    if v.raw.dir.len > 0 and sync and not v.raw.closingOrClosed.load(moAcquire):
      var req = GroupCommitReq(
        kind: gckFlush,
        allowDuringClosing: tlsInHookRaw(v.raw),
      )
      ?submitGroupCommit(v, req)
      return ok(req.outSeq)
  var hookPlan: PostWriteHookPlan
  var res: Result[uint64, CowError]
  withLock v.raw.writeLock:
    res = flushUnderWriteLock(
      v.raw, sync = sync, outEvents = addr hookPlan.hookEvents,
      outNeedAutoCompact = addr hookPlan.needAutoCompact,
    )
    withLock v.raw.lock:
      reservePostMutationHooksLocked(v.raw, hookPlan, allowDuringClosing = true)
  discard runPostMutationAutoCompactAndHooks(v, hookPlan)
  res

proc sync*(v: Volume): Result[void, CowError] =
  ## Makes every write durable: writes the buffered writes into one WAL
  ## frame and calls `fsync` on `wal.cow` and its directory. It is
  ## `flush(sync = true)` without the sequence number. A `durSync` volume has
  ## nothing to sync. `durBuffered` and `durManual` volumes use it for a
  ## durable point before `close()`. Concurrent synced writers share one
  ## `fsync` (group commit).
  discard ?v.flush(sync = true)
  ok()

proc compact*(v: Volume): Result[uint64, CowError] =
  ## Compacts the live volume into an atomic, deduplicated CRC32C snapshot
  ## (`snapshot.cow.tmp` -> `fsync` -> rename -> `fsyncDir`) and truncates or
  ## trims `wal.cow` only after the snapshot rename is durable. Returns the
  ## sequence number of the snapshot.
  ##
  ## On healthy directory volumes, snapshot serialization and `fsync` run
  ## **non-blocking and streaming** over an internal O(1) CoW snapshot (64 KiB
  ## buffer) so concurrent readers, writers, and `flush()` calls do not stall.
  ?checkWritable(v)
  let st = v.raw
  var reservedHooks = false
  withLock st.lock:
    if isClosedForCallerLocked(st):
      return err(volClosedErr())
    if not st.hooks.onCompact.isNil or not st.hooks.onFlush.isNil:
      reservedHooks = reserveHookLocked(st, allowDuringClosing = true)
  var events: VolumeHookEvents
  var res: Result[uint64, CowError]
  if reservedHooks:
    withReservedVolHook(st):
      res = compactNonBlocking(v, autoCompacted = false, outEvents = addr events)
      if events.flush.isSome and not st.hooks.onFlush.isNil and hookDispatchAllowed(st):
        st.hooks.onFlush(st.hooks.ctx, v, events.flush.get())
      if events.compact.isSome and not st.hooks.onCompact.isNil and hookDispatchAllowed(st):
        st.hooks.onCompact(st.hooks.ctx, v, events.compact.get())
  else:
    res = compactNonBlocking(v, autoCompacted = false, outEvents = addr events)
  res
