# ==============================================================================
# Volume Optimistic MVCC Transactions (`VolumeTx`) & Typed Codec/POD Helpers
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility).
#
# Invariants:
# - `VolumeTx` is a thread-local `ref` handle that buffers writes privately over
#   a pinned `SnapId` and validates every point read's existence, version, slot,
#   and generation atomically at commit time (via `writeLock -> st.lock`
#   or threaded group commit) to prevent write skew and delete+recreate ABA races.
# - Provides `cow/codec`-backed (`putEncoded`/`readEncoded`) and `typedesc` read wrappers.
# ==============================================================================

# --- Serializable Optimistic MVCC Transactions (`VolumeTx` / `transact`) -----

type
  VolumeTxObj = object
    vol: Volume
    snap: SnapId
    snapOwner: OwnedSnapshot
    startEpoch: uint64
    maxBytes: uint64
    readSet: Table[string, TxReadEntry]
    writeOverlay: BTree[string, Opt[seq[byte]]]
    deletedRanges: BTree[string, DelRangeStop]
    nsLocks: seq[ptr NsLockBox]
    batch: WriteBatch
    closed: bool
    didCommit: bool

  VolumeTx* = ref VolumeTxObj
    ## Optimistic serializable MVCC transaction over a `Volume`.
    ##
    ## * Reads execute against a frozen O(1) MVCC snapshot (`snap`) with
    ##   read-your-own-writes overlay and record every read key's exact
    ##   `(existed, version, slot, gen)` in `readSet`. Because `version` is a
    ##   volume-wide monotonic revision persisted across compactions and reopens,
    ##   a delete followed by a clone of the same block back to the key is a
    ##   conflict too.
    ## * Writes stage into an atomic `WriteBatch`.
    ## * `commit()` atomically validates the entire `readSet` under the volume
    ##   state lock (serialized by `writeLock` or group commit when writing),
    ##   returning `cowVersionMismatch` if any read key was created, modified,
    ##   or deleted since `beginTx()`, and atomically commits `batch` (with
    ##   WAL-before-RAM under `durSync` and `durBuffered`, or when
    ##   `flushNow = true`).
    ## * Releases its internal snapshot automatically on `commit()`, `abort()`,
    ##   or ARC/ORC destruction.
    ## * `committed(tx)` tells whether `commit()` applied the writes. A
    ##   post-commit hook error (for example from `onWrite`) does not undo them.

proc `=copy`(dest: var VolumeTxObj, src: VolumeTxObj) {.error.}
proc `=dup`(src: VolumeTxObj): VolumeTxObj {.error.}

proc beginTx*(v: Volume): Result[VolumeTx, CowError] =
  ## Begins an optimistic serializable MVCC transaction on `v` backed by an
  ## O(1) Copy-on-Write snapshot. Commit with `tx.commit(...)` or discard with
  ## `tx.abort()`.
  if v.raw.isNil:
    return err(volNilErr())
  if v.raw.readOnly:
    return err(volReadOnlyErr())
  var snap: SnapId
  var startEpoch = 0'u64
  var maxB = 0'u64
  withLock v.raw.lock:
    if v.raw.closed:
      return err(volClosedErr())
    let (snapId, slotIdx, _) = takeSnapshotLocked(v.raw)
    snap = SnapId(fVolId: v.raw.id, fSlot: slotIdx, fSnap: snapId)
    startEpoch = v.raw.stateEpoch
    maxB = v.raw.arena.maxBytes
  ok(
    VolumeTx(
      vol: v,
      snap: snap,
      snapOwner: OwnedSnapshot(vol: v, snap: snap, active: true),
      startEpoch: startEpoch,
      maxBytes: maxB,
      readSet: initTable[string, TxReadEntry](),
      writeOverlay: initBTree[string, Opt[seq[byte]]](),
      deletedRanges: initBTree[string, DelRangeStop](),
      closed: false,
    )
  )

func committed*(tx: VolumeTx): bool {.inline.} =
  ## Returns `true` once `commit()` has applied `tx`'s writes to the volume,
  ## even if `commit()` then returned an error from a post-commit hook.
  ## Retry a transaction only when this is `false`.
  not tx.isNil and tx.didCommit

proc abort*(tx: VolumeTx) =
  ## Discards staged writes and releases `tx`'s MVCC snapshot. Idempotent.
  if tx.isNil or tx.closed:
    return
  tx.closed = true
  tx.snapOwner.release()
  tx.snap = SnapId()

type TxResolveKind = enum
  trkMissing
  trkOverlay
  trkSnapshot

func txClosedErr(): CowError {.inline.} =
  cowErr(cowClosed, "transaction is closed")

proc txResolveSnapshotEntry(
    tx: VolumeTx, key: string, outSnap: var LiveEntry
): Result[TxResolveKind, CowError] {.gcsafe.} =
  ## Resolves `key` against `tx`'s staged write overlay and deleted ranges
  ## first; otherwise looks up `key` in `tx.snap` and records it in `tx.readSet`.
  if tx.isNil or tx.closed:
    return err(txClosedErr())
  var ovVal: Opt[seq[byte]]
  if tx.writeOverlay.tryGet(key, ovVal):
    return ok(if ovVal.isSome: trkOverlay else: trkMissing)
  if tx.deletedRanges.coversKey(key):
    return ok(trkMissing)
  let (existed, ent) = ?lookupEntryAt(tx.vol, tx.snap, key)
  if key notin tx.readSet:
    tx.readSet[key] = TxReadEntry(existed: existed, version: ent.version)
  if not existed:
    return ok(trkMissing)
  outSnap = ent
  ok(trkSnapshot)

proc txReadOpt(tx: VolumeTx, key: string): Result[Opt[seq[byte]], CowError] {.gcsafe.} =
  var ent: LiveEntry
  case ?txResolveSnapshotEntry(tx, key, ent)
  of trkMissing:
    return ok(Opt.none(seq[byte]))
  of trkOverlay:
    var ovVal: Opt[seq[byte]]
    discard tx.writeOverlay.tryGet(key, ovVal)
    return ok(ovVal)
  of trkSnapshot:
    let r = tx.vol.readBytesAt(tx.snap, key)
    if r.isErr:
      if r.error.kind == cowNotFound:
        return ok(Opt.none(seq[byte]))
      return err(r.error)
    return ok(Opt.some(r.value))

proc txAddNsLock*(tx: VolumeTx, box: ptr NsLockBox) {.gcsafe.} =
  ## Internal for `Collection`: registers `box` so `tx.commit()` acquires
  ## shared namespace ownership in canonical pointer order (preventing races
  ## with concurrent `rebuildIndex` / `dropCollection` / `clear` DDL without
  ## AB-BA deadlock across multiple collections).
  if tx.isNil or box.isNil:
    return
  for existing in tx.nsLocks:
    if existing == box:
      return
  tx.nsLocks.add(box)

func txVolId*(tx: VolumeTx): uint32 {.inline.} =
  ## Internal for `Collection`: returns the owning volume ID of `tx` (or `0`).
  if tx.isNil or tx.vol.raw.isNil:
    return 0'u32
  tx.vol.raw.id

func txSnap*(tx: VolumeTx): SnapId {.inline.} =
  ## Internal for `Collection`: returns `tx`'s pinned MVCC snapshot handle.
  if tx.isNil:
    return SnapId()
  tx.snap

proc txStat*(
    tx: VolumeTx, key: string
): Result[tuple[existed: bool, version: uint64], CowError] {.gcsafe.} =
  ## Internal for `Collection`: reads `key`'s existence and persisted monotonic
  ## version inside `tx` while recording `key` in `tx.readSet`.
  var ent: LiveEntry
  case ?txResolveSnapshotEntry(tx, key, ent)
  of trkMissing:
    ok((false, 0'u64))
  of trkOverlay:
    err(cowErr(cowInvalidArg, "cannot stat uncommitted staged key in VolumeTx"))
  of trkSnapshot:
    ok((true, ent.version))

proc txEnsureRead*(tx: VolumeTx, key: string): Result[void, CowError] {.gcsafe.} =
  ## Internal for `Collection`: ensures `key` is captured in `tx.readSet`
  ## before deleting or overwriting a unique index key.
  var ent: LiveEntry
  discard ?txResolveSnapshotEntry(tx, key, ent)
  ok()

proc lookup*(tx: VolumeTx, key: CowKey): Result[BlockRef, CowError] =
  ## Looks up `key`'s `BlockRef` inside `tx`'s frozen snapshot and records `key`
  ## in `tx`'s serializable read-set (returns `cowInvalidArg` if `key` has a
  ## staged uncommitted write in `tx`).
  var ent: LiveEntry
  case ?txResolveSnapshotEntry(tx, toRawKey(key), ent)
  of trkMissing:
    return err(volKeyNotFoundErr())
  of trkOverlay:
    return err(cowErr(cowInvalidArg, "cannot lookup uncommitted staged key in VolumeTx"))
  of trkSnapshot:
    return ok(entryHandle(tx.vol.raw.id, ent))

proc exists*(tx: VolumeTx, key: CowKey): Result[bool, CowError] =
  ## Checks whether `key` exists inside `tx` (recording `key` in `tx`'s
  ## conflict read-set unless already staged by `tx`).
  var ent: LiveEntry
  ok(?txResolveSnapshotEntry(tx, toRawKey(key), ent) != trkMissing)

proc readBytes*(tx: VolumeTx, key: CowKey): Result[seq[byte], CowError] =
  ## Reads `key`'s bytes inside `tx` (seeing staged writes or frozen MVCC
  ## snapshot) and records `key` in `tx`'s serializable read-set.
  let bytesOpt = ?txReadOpt(tx, toRawKey(key))
  if bytesOpt.isNone:
    return err(volKeyNotFoundErr())
  ok(bytesOpt.get())

proc readString*(tx: VolumeTx, key: CowKey): Result[string, CowError] =
  ## Reads `key` as a string inside `tx` and records `key` in `tx`'s read-set.
  ok(cowString(?tx.readBytes(key)))

proc readVal*[T](tx: VolumeTx, key: CowKey): Result[T, CowError] =
  ## Reads a POD value inside `tx` (see `validatePodType`) and records `key` in
  ## `tx`'s read-set.
  requirePodType(T)
  let r = tx.readBytes(key)
  if r.isErr:
    return cowErrResult[T](r.error)
  if r.value.len != sizeof(T):
    return cowErrResult[T](podKeySizeMismatchErr(r.value.len, sizeof(T)))
  when sizeof(T) == 0:
    var val: T
    ok(val)
  else:
    var slot {.align: alignof(T).}: array[sizeof(T), byte]
    copyMem(addr slot[0], unsafeAddr r.value[0], sizeof(T))
    ok(podFromSlot[T](addr slot[0]))

proc put*(tx: VolumeTx, key: CowKey, data: openArray[byte]) =
  ## Stages a `Put` write inside `tx` (visible immediately to subsequent reads
  ## in `tx`; committed atomically by `tx.commit()`).
  if tx.isNil or tx.closed:
    return
  let rawKey = toRawKey(key)
  tx.batch.put(rawKey, data)
  tx.writeOverlay[rawKey] = Opt.some(@data)

proc put*(tx: VolumeTx, key: CowKey, text: string) =
  ## String value overload of `put`.
  tx.put(toRawKey(key), text.toOpenArrayByte(0, text.len - 1))

proc putVal*[T](tx: VolumeTx, key: CowKey, val: T) =
  ## Stages a POD value write inside `tx` (see `validatePodType`).
  requirePodType(T)
  withPodBytes(val, buf):
    tx.put(toRawKey(key), buf)

proc patch*(
    tx: VolumeTx, key: CowKey, offset: int, delta: openArray[byte]
): Result[void, CowError] =
  ## Stages a CoW partial `patch` inside `tx`, recording `key` in `tx`'s
  ## conflict read-set and updating `tx`'s read-your-own-writes view.
  if tx.isNil or tx.closed:
    return err(txClosedErr())
  if offset < 0:
    return err(negativePatchOffsetErr())
  if int64(offset) > int64(high(uint32)):
    return err(patchOffsetLimitErr())
  let endPos64 = uint64(offset) + uint64(delta.len)
  if not blockSizeFits(endPos64):
    return err(patchBlockTooLargeErr())
  let rawKey = toRawKey(key)
  let curOpt = ?txReadOpt(tx, rawKey)
  var curBytes = if curOpt.isSome: curOpt.get() else: newSeq[byte]()
  let newLen64 = max(uint64(curBytes.len), endPos64)
  if tx.maxBytes > 0'u64 and addSatRam(newLen64, BlockMetaRamBytes) > tx.maxBytes:
    return err(volFullErr())
  if int(newLen64) > curBytes.len:
    curBytes.setLen(int(newLen64))
  if delta.len > 0:
    copyMem(addr curBytes[offset], unsafeAddr delta[0], delta.len)
  tx.batch.patch(rawKey, offset, delta)
  tx.writeOverlay[rawKey] = Opt.some(curBytes)
  ok()

proc patch*(tx: VolumeTx, key: CowKey, offset: int, delta: string): Result[void, CowError] =
  ## String delta overload of `patch`.
  tx.patch(toRawKey(key), offset, delta.toOpenArrayByte(0, delta.len - 1))

proc clone*(tx: VolumeTx, srcKey, dstKey: CowKey): Result[void, CowError] =
  ## Stages a `clone` inside `tx`, recording `srcKey` in `tx`'s conflict
  ## read-set (and copying `srcKey`'s bytes into `tx`'s read-your-own-writes
  ## overlay; the committed WAL op and block ref on `Volume` are O(1) reflink).
  let rawSrc = toRawKey(srcKey)
  let rawDst = toRawKey(dstKey)
  let srcBytes = ?tx.readBytes(rawSrc)
  tx.batch.clone(rawSrc, rawDst)
  tx.writeOverlay[rawDst] = Opt.some(srcBytes)
  ok()

proc del*(tx: VolumeTx, key: CowKey) =
  ## Stages a `Del` operation inside `tx`.
  if tx.isNil or tx.closed:
    return
  let rawKey = toRawKey(key)
  tx.batch.del(rawKey)
  tx.writeOverlay[rawKey] = Opt.none(seq[byte])

proc delRange*(
    tx: VolumeTx,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
) =
  ## Stages a `DelRange` operation `[startKey, stopKey)` inside `tx`.
  if tx.isNil or tx.closed:
    return
  let startKeyStr = startKey.get("")
  let hasStop = stopKey.isSome
  let stopKeyStr = if hasStop: stopKey.get() else: ""
  tx.batch.delRange(startKeyStr, stopKeyStr, hasStop = hasStop)
  let dr = KeyDelRange(startKey: startKeyStr, hasStop: hasStop, stopKey: stopKeyStr)
  addDelRangeSorted(tx.deletedRanges, dr)
  var toClear: seq[string]
  var cur = initBorrowedCursor(tx.writeOverlay.rootNode)
  if cur.seek(startKeyStr):
    while cur.valid:
      if hasStop and cur.cmpKey(stopKeyStr) >= 0:
        break
      toClear.add(cur.key())
      discard cur.next()
  for k in toClear:
    discard tx.writeOverlay.del(k)

proc delRange*(tx: VolumeTx, startKey, stopKey: string) =
  ## Stages a bounded half-open `DelRange` operation `[startKey, stopKey)` inside `tx`.
  tx.delRange(Opt.some(startKey), Opt.some(stopKey))

proc delPrefix*(tx: VolumeTx, prefix: string) =
  ## Stages a `DelRange` deleting all keys starting with binary `prefix` inside `tx`.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  tx.delRange(startKey = startKey, stopKey = stopKey)

proc commitTxCore(
    tx: VolumeTx, flushNow: bool, sync: bool, deferAutoCompact: ptr bool = nil
): Result[void, CowError] =
  ## Executes read-set validation and atomic WAL+RAM commit for `tx`.
  let v = tx.vol
  # Release `tx`'s own MVCC snapshot strictly outside `writeLock` and `st.lock`
  # before staging/validation: read-set validation uses `(startEpoch, version)`
  # (persisted monotonic revisions never repeat), so releasing here eliminates
  # O(M * B) CoW teardown under `st.lock` and prevents `tx`'s own snapshot from
  # pinning overwritten blocks against `maxBytes` or blocking in-place `tx.patch`.
  tx.snapOwner.release()
  tx.snap = SnapId()

  let effFlush = flushNow or v.raw.walFirst
  let effSync = v.raw.commitSyncs(flushNow, sync)
  if tx.batch.ops.len == 0:
    # Read-only transaction: pin the live B-tree root in O(1) and validate the
    # entire read-set strictly OUTSIDE `st.lock` so readers never stall.
    var pin: PinnedLiveRoot
    withLock v.raw.lock:
      if v.raw.closeState != csOpen:
        return err(volClosedErr())
      let root = v.raw.entries.rootNode
      if not root.isNil:
        retainNode(root)
        inc v.raw.activeRootPins
      pin = PinnedLiveRoot(
        root: root, epoch: v.raw.stateEpoch, count: v.raw.entries.len, volId: v.raw.id
      )
    let vr = checkTxReadSetAgainstRoot(pin.root, pin.epoch, tx.startEpoch, addr tx.readSet)
    unpinLiveRoot(v.raw, pin)
    ?vr
    tx.abort()
    tx.didCommit = true
    if flushNow:
      discard ?v.flush(sync = effSync)
    return ok()

  when compileOption("threads"):
    if v.raw.dir.len > 0 and effFlush and effSync:
      var req = GroupCommitReq(
        kind: gckTx,
        opsPtr: cast[ptr UncheckedArray[WalOp]](unsafeAddr tx.batch.ops[0]),
        opsLen: tx.batch.ops.len,
        txStartEpoch: tx.startEpoch,
        txReadSet: addr tx.readSet,
        deferAutoCompact: deferAutoCompact,
      )
      let r = submitGroupCommit(v, req)
      # A request error means the leader rejected or failed the batch. Any
      # other error comes from a hook after the writes were applied.
      tx.didCommit = not req.err.active and req.accepted
      if r.isErr:
        return err(r.error)
      return ok()

  var hookPlan: PostWriteHookPlan
  var staged: seq[ReservedBlock]
  defer: freeStaged(staged)
  let useTree = opsCanUseUnlockedTree(tx.batch.ops, v.raw.arena.maxBytes)
  withLock v.raw.writeLock:
    # Validate read-set against live B-tree strictly OUTSIDE `st.lock`
    # (`writeLock` keeps `entries` and `stateEpoch` constant).
    var liveRoot: BTreeNode[string, LiveEntry] = nil
    var liveEpoch = 0'u64
    withLock v.raw.lock:
      if v.raw.closeState != csOpen:
        return err(volClosedErr())
      liveRoot = v.raw.entries.rootNode
      liveEpoch = v.raw.stateEpoch
    ?checkTxReadSetAgainstRoot(liveRoot, liveEpoch, tx.startEpoch, addr tx.readSet)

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
      isDisk = v.raw.dir.len > 0
      if effFlush:
        ?checkWalFlushableLocked(v.raw)
      ?validateOpsBatchLocked(
        v.raw, tx.batch.ops, includePendingWal = v.raw.trackWal,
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
        ?stageOpAllocs(allocSizes, staged)
        if effFlush:
          var batchBuf: CBuf
          defer: batchBuf.freeBuf()
          for op in tx.batch.ops:
            appendEncodedOp(batchBuf, op)
          stageOutcome = ?stageWalBeforeRamLocked(
            v.raw, batchBuf, tx.batch.ops.len, sync = effSync, allowUnlock = false,
            pendingWal, hookPlan,
          )
        ?applyStagedBatchOpsLocked(v.raw, tx.batch.ops, staged, appendPending = not effFlush)
        tx.closed = true
        tx.didCommit = true
        finishWriteHooksLocked(v.raw, VolumeWriteKind.Commit, tx.batch.ops.len, hookPlan)
        appliedLocked = true
    if not appliedLocked:
      ?stageOpAllocsFilled(tx.batch.ops, allocSizes, staged)
      if unlockedWal:
        var batchBuf: CBuf
        defer: batchBuf.freeBuf()
        for op in tx.batch.ops:
          appendEncodedOp(batchBuf, op)
        let opsFlushed = pendingCount + tx.batch.ops.len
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
        ?buildUnlockedBatchWorkTree(v.raw, tx.batch.ops, staged, prep)
      var pendingPrep: PendingAppendPrep
      defer: pendingPrep.newBuf.freeBuf()
      if not effFlush:
        preparePendingAppendUnderWriteLock(v.raw, tx.batch.ops, pendingPrep)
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
            ?applyStagedBatchOpsLocked(v.raw, tx.batch.ops, staged, appendPending = false)
        if not effFlush:
          commitPendingAppendLocked(v.raw, pendingPrep, oldPendingBuf)
        tx.closed = true
        tx.didCommit = true
        finishWriteHooksLocked(v.raw, VolumeWriteKind.Commit, tx.batch.ops.len, hookPlan)
      if useTree:
        finishUnlockedBatchCleanup(v.raw, prep, oldRoot)
        if hookPlan.wantWrite:
          refreshEventLiveBytes(v.raw, hookPlan.writeEv)
  return runPostMutationAutoCompactAndHooks(v, hookPlan, deferAutoCompact = deferAutoCompact)

proc commitTxImpl(
    tx: VolumeTx,
    flushNow: bool,
    sync: bool,
    deferAutoCompact: ptr bool = nil,
    skipNsLock: ptr NsLockBox = nil,
): Result[void, CowError] =
  ## The commit of `commit(tx)`, acquiring shared namespace locks for any
  ## touched `Collection`s in canonical pointer order (deadlock-free) before
  ## running `commitTxCore`, and draining deferred auto-compaction outside them.
  if tx.isNil or tx.closed:
    return err(txClosedErr())
  let v = tx.vol
  if v.raw.isNil:
    tx.abort()
    return err(volNilErr())
  defer:
    tx.abort()
  ?checkSyncArg(v, sync)

  var heldLocks: seq[ptr NsLockBox]
  if tx.nsLocks.len > 0:
    for box in tx.nsLocks:
      if not box.isNil and box != skipNsLock:
        # Insertion sort by pointer address gives a global total lock order.
        var pos = heldLocks.len
        heldLocks.add(box)
        while pos > 0 and cast[uint](heldLocks[pos - 1]) > cast[uint](box):
          heldLocks[pos] = heldLocks[pos - 1]
          dec pos
        heldLocks[pos] = box

  if heldLocks.len == 0:
    return commitTxCore(tx, flushNow, sync, deferAutoCompact = deferAutoCompact)

  if colWriteDepth() > 0:
    return err(
      cowErr(
        cowInvalidArg,
        "cannot perform nested Collection writes inside Collection.update (or inside any hook of a Collection write)",
      )
    )

  var localNeedCompact = false
  let effDefer = if not deferAutoCompact.isNil: deferAutoCompact else: addr localNeedCompact
  var acquired = 0
  incColWriteDepth()
  var res: Result[void, CowError]
  try:
    for box in heldLocks:
      acquireNsShared(box)
      inc acquired
    res = commitTxCore(tx, flushNow, sync, deferAutoCompact = effDefer)
  finally:
    for i in countdown(acquired - 1, 0):
      releaseNsShared(heldLocks[i])
    decColWriteDepth()
  if deferAutoCompact.isNil and localNeedCompact:
    v.runDeferredAutoCompact()
  res

proc commitDeferCompact*(
    tx: VolumeTx,
    flushNow = false,
    sync = true,
    outNeedAutoCompact: ptr bool = nil,
    skipNsLock: ptr NsLockBox = nil,
): Result[void, CowError] =
  ## Internal for `Collection`: like `commit`, but defers inline auto-compaction
  ## into `outNeedAutoCompact[]` so the caller can release outer namespace locks
  ## before streaming a snapshot.
  if tx.isNil or tx.closed or tx.vol.raw.isNil:
    return commitTxImpl(
      tx, flushNow, sync, deferAutoCompact = outNeedAutoCompact, skipNsLock = skipNsLock
    )
  let st = tx.vol.raw
  let r = commitTxImpl(
    tx, flushNow, sync, deferAutoCompact = outNeedAutoCompact, skipNsLock = skipNsLock
  )
  if tx.didCommit:
    bump(st.counters.txCommits)
  elif r.isErr and r.error.kind == cowVersionMismatch:
    bump(st.counters.txConflicts)
  r

proc commit*(
    tx: VolumeTx, flushNow = false, sync = true
): Result[void, CowError] =
  ## Atomically validates `tx`'s read-set against live state and commits all
  ## staged writes in one atomic `WriteBatch` (returning `cowVersionMismatch`
  ## on any concurrent modification to a read key). Always releases `tx`'s
  ## internal snapshot on both success and failure.
  ##
  ## The durability follows `VolumeConfig.durability`.
  ## * With `durSync`, the commit writes and syncs one WAL frame before RAM
  ##   changes. Passing `sync = false` returns `cowInvalidArg`.
  ## * With `durBuffered`, the commit writes one WAL frame before RAM changes
  ##   and does not sync it. `flushNow = true` also syncs it, unless
  ##   `sync = false`.
  ## * With `durManual`, the writes stay in the RAM buffer until the next flush.
  ##   With `flushNow = true`, the commit writes one WAL frame before RAM
  ##   changes, and syncs it when `sync = true`.
  ##
  ## `CowStats.txCommits` counts a commit that applied its writes, and
  ## `CowStats.txConflicts` counts a commit that returned
  ## `cowVersionMismatch` and applied nothing.
  if tx.isNil or tx.closed or tx.vol.raw.isNil:
    return commitTxImpl(tx, flushNow, sync)
  let st = tx.vol.raw
  let r = commitTxImpl(tx, flushNow, sync)
  if tx.didCommit:
    bump(st.counters.txCommits)
  elif r.isErr and r.error.kind == cowVersionMismatch:
    bump(st.counters.txConflicts)
  r

proc transact*(
    v: Volume,
    body: proc(tx: VolumeTx): Result[void, CowError] {.gcsafe, raises: [].},
    maxRetries = 16,
    flushNow = false,
    sync = true,
): Result[void, CowError] =
  ## Runs `body` inside an optimistic serializable MVCC `VolumeTx`, retrying
  ## automatically up to `maxRetries` times on `cowVersionMismatch` conflicts.
  ## It retries only conflicts found before the commit applied the writes. A
  ## post-commit hook error returns at once and never runs `body` again.
  if maxRetries < 0:
    return err(cowErr(cowInvalidArg, "negative maxRetries"))
  ?checkSyncArg(v, sync)
  for attempt in 0 .. maxRetries:
    let tx = ?v.beginTx()
    let br = body(tx)
    if br.isErr:
      tx.abort()
      if br.error.kind == cowVersionMismatch and attempt < maxRetries:
        continue
      return err(br.error)
    let cr = tx.commit(flushNow = flushNow, sync = sync)
    if cr.isOk:
      return ok()
    if cr.error.kind == cowVersionMismatch and not tx.didCommit and attempt < maxRetries:
      continue
    return err(cr.error)
  err(cowErr(cowVersionMismatch, "transaction exceeded maxRetries"))

# --- `cow/codec` helpers on `Volume`, `VolumeTx` and `WriteBatch` -------------

proc putEncodedRef*[T](
    v: Volume, key: CowKey, val: T, maxBytes = DefaultMaxCodecBytes
): Result[BlockRef, CowError] =
  ## Encodes `val` with `cow/codec` and stores it under `key`, like
  ## `putEncoded`, and returns the `BlockRef` of the new block.
  v.putRef(key, ?cowEncodeResult(val, maxBytes = maxBytes))

proc putEncoded*[T](
    v: Volume, key: CowKey, val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] =
  ## Encodes `val` with `cow/codec` (under the `maxBytes` budget that
  ## `readEncoded` also applies) and stores it under `key`.
  v.put(key, ?cowEncodeResult(val, maxBytes = maxBytes))

proc readEncoded*[T](
    v: Volume, key: CowKey, maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] =
  ## Looks up `key` and decodes its `cow/codec` value directly from the pinned
  ## block (zero intermediate `seq[byte]` copy), after the CRC32C check.
  let rawKey = toRawKey(key)
  decodeFromView(
    T, "codec: value was not decoded", cb, v.readKeyView(rawKey, cb), bytes, cowDecode[T](bytes, maxBytes)
  )

proc readEncodedAt*[T](
    v: Volume, snap: SnapId, key: CowKey, maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] =
  ## Decodes the `cow/codec` value that `key` had inside frozen MVCC snapshot
  ## `snap`, directly from the pinned block.
  let rawKey = toRawKey(key)
  decodeFromView(
    T,
    "codec: value was not decoded",
    cb,
    v.readKeyViewAt(snap, rawKey, cb),
    bytes,
    cowDecode[T](bytes, maxBytes),
  )

proc putEncoded*[T](
    tx: VolumeTx, key: CowKey, val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] =
  ## Encodes `val` with `cow/codec` and stages it under `key` inside `tx`.
  if tx.isNil or tx.closed:
    return err(txClosedErr())
  tx.put(key, ?cowEncodeResult(val, maxBytes = maxBytes))
  ok()

proc readEncoded*[T](
    tx: VolumeTx, key: CowKey, maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] =
  ## Reads and decodes the `cow/codec` value of `key` inside `tx` (seeing
  ## staged writes) and records `key` in `tx`'s read-set.
  let r = tx.readBytes(key)
  if r.isErr:
    return cowErrResult[T](r.error)
  cowDecode[T](r.value, maxBytes)

proc putEncoded*[T](
    b: var WriteBatch, key: CowKey, val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] =
  ## Encodes `val` with `cow/codec` and stages a `Put` of it under `key`.
  ## On an encode error, `b` is unchanged.
  b.put(key, ?cowEncodeResult(val, maxBytes = maxBytes))
  ok()

# --- `typedesc` forms of the typed reads (`vol.readVal("k", T)`) ---------------

proc readVal*[T](v: Volume, h: BlockRef, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readVal[T](v, h)` in method-call form: `vol.readVal(h, Point)`.
  readVal[T](v, h)

proc readVal*[T](v: Volume, key: CowKey, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readVal[T](v, key)` in method-call form: `vol.readVal("k", Point)`.
  readVal[T](v, key)

proc readValAt*[T](v: Volume, snap: SnapId, key: CowKey, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readValAt[T](v, snap, key)` in method-call form: `vol.readValAt(snap, "k", Point)`.
  readValAt[T](v, snap, key)

proc readVal*[T](tx: VolumeTx, key: CowKey, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readVal[T](tx, key)` in method-call form: `tx.readVal("k", Point)`.
  readVal[T](tx, key)

proc readEncoded*[T](
    v: Volume, key: CowKey, _: typedesc[T], maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] {.inline.} =
  ## `readEncoded[T](v, key)` in method-call form: `vol.readEncoded("k", User)`.
  readEncoded[T](v, key, maxBytes)

proc readEncodedAt*[T](
    v: Volume, snap: SnapId, key: CowKey, _: typedesc[T], maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] {.inline.} =
  ## `readEncodedAt[T](v, snap, key)` in method-call form:
  ## `vol.readEncodedAt(snap, "k", User)`.
  readEncodedAt[T](v, snap, key, maxBytes)

proc readEncoded*[T](
    tx: VolumeTx, key: CowKey, _: typedesc[T], maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] {.inline.} =
  ## `readEncoded[T](tx, key)` in method-call form: `tx.readEncoded("k", User)`.
  readEncoded[T](tx, key, maxBytes)
