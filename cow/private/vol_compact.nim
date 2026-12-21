# ==============================================================================
# Volume Compaction (`compactNonBlocking`) & WAL Flush Engine
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility).
#
# Invariants:
# - `compactNonBlocking` pins an O(1) internal snapshot under `st.lock`, streams
#   `snapshot.cow.tmp` and fsyncs unlocked in 64-block reader-pin batches so live
#   readers and writers never stall, then swaps `snapshot.cow` and trims `wal.cow`.
# - `flushUnderWriteLock` runs under `writeLock` (never holding `st.lock` across
#   `fsync`), enforcing Linux `fsyncgate` writer poisoning on sync failure.
# ==============================================================================

type
  VolumeHookEvents = object
    flush: Opt[VolumeFlushEvent]
    compact: Opt[VolumeCompactEvent]

proc flushUnderWriteLock(
    st: ptr VolumeState,
    sync: bool,
    allowAutoCompact = true,
    outEvents: ptr VolumeHookEvents = nil,
    outNeedAutoCompact: ptr bool = nil,
    allowClosingFromHook = false,
): Result[uint64, CowError] {.gcsafe.}

const
  SnapStateChangedMsg = "volume state changed during snapshot"

func snapBlockBitRotErr(): CowError {.inline.} =
  cowErr(cowBitRot, "block checksum mismatch during snapshot")

func snapStateChangedErr(): CowError {.inline.} =
  cowErr(cowIo, SnapStateChangedMsg)

# --- Snapshot slot collection & batched reader-pin walker --------------------

proc collectSnapshotSlots(
    root: BTreeNode[string, LiveEntry],
    capHint: int,
    outSlots: var seq[SnapshotSlotRef],
    outSlotToBlock: ptr Table[uint32, uint32] = nil,
): Result[void, CowError] {.gcsafe.} =
  ## Walks `root` in sorted key order to deduplicate referenced arena slots
  ## into `outSlots` and (when `outSlotToBlock` is non-nil) populate `outSlotToBlock[]`.
  outSlots = newSeqOfCap[SnapshotSlotRef](capHint)
  var seen: HashSet[uint32]
  if not outSlotToBlock.isNil:
    outSlotToBlock[] = initTable[uint32, uint32]()
  var cur = initBorrowedCursor[string, LiveEntry](root)
  if cur.seekFirst():
    while cur.valid:
      let ent = cur.val()
      if not outSlotToBlock.isNil:
        if ent.slot notin outSlotToBlock[]:
          let bIdx = uint32(outSlots.len)
          outSlotToBlock[][ent.slot] = bIdx
          outSlots.add((ent.slot, ent.gen))
      elif not seen.containsOrIncl(ent.slot):
        outSlots.add((ent.slot, ent.gen))
      discard cur.next()
  if not outSlotToBlock.isNil and uint64(outSlots.len) > uint64(high(uint32)):
    return err(snapCountLimitErr())
  ok()

template walkPinnedSnapshotBlocks(
    st: ptr VolumeState,
    pin: PinnedSnapshot,
    slotOrder: seq[SnapshotSlotRef],
    checkRetiredVal: static[bool],
    epochMsg, missingMsg, invalidatedMsg: static[string],
    hdrSym, errSym, batchLenSym, badSlotSym: untyped,
    onBitRotBody, onBatchDoneBody, onBlockBody: untyped,
) =
  ## Walks `slotOrder` in `PinBatch`-sized unlocked reader-pin batches, checking
  ## each block's CRC32C and guaranteeing unpinning before handling bit-rot or error.
  ## Returns `err(...)` from the enclosing proc on pin failure or when `errSym` is set.
  var idx = 0
  while idx < slotOrder.len:
    let batchLenSym = min(PinBatch, slotOrder.len - idx)
    var pinned: array[PinBatch, PinnedReaderSlot]
    var pinStatus = pbsOk
    withLock st.lock:
      pinStatus = pinReaderBatchLocked(
        st, slotOrder, idx, batchLenSym, pin.startEpoch,
        checkRetired = checkRetiredVal, pinned,
      )
    case pinStatus
    of pbsOk:
      discard
    of pbsClosed:
      return err(volClosedErr())
    of pbsEpochChanged:
      return err(cowErr(cowIo, epochMsg))
    of pbsSlotMissing:
      return err(cowErr(cowIo, missingMsg))
    of pbsInvalidated:
      return err(cowErr(cowIo, invalidatedMsg))

    var badAt = -1
    var errSym = Opt.none(CowError)
    for b in 0 ..< batchLenSym:
      let hdrSym = pinned[b].hdr
      if crc32(dataPtr(hdrSym), int(hdrSym.len)) != hdrSym.crc:
        badAt = b
        break
      onBlockBody
      if errSym.isSome:
        break
    withLock st.lock:
      unpinReaderBatchLocked(st, pinned, batchLenSym, bitRot = badAt >= 0)
    if badAt >= 0:
      let badSlotSym = pinned[badAt].slot
      onBitRotBody
    if errSym.isSome:
      return err(errSym.get())
    onBatchDoneBody
    idx += batchLenSym

proc streamSnapshotEntries(
    root: BTreeNode[string, LiveEntry],
    entryCount: int,
    slotToBlock: Table[uint32, uint32],
    w: var SnapStreamWriter,
): Result[void, CowError] {.gcsafe.} =
  ## Streams the CSNP entry count and sorted `(key, version, blockIdx)` entries into `w`.
  ?w.writeU32(uint32(entryCount))
  var entryCur = initBorrowedCursor[string, LiveEntry](root)
  if entryCur.seekFirst():
    while entryCur.valid:
      let k = entryCur.key()
      let ent = entryCur.val()
      if uint64(k.len) > uint64(high(uint32)):
        return err(snapKeyTooLongErr())
      ?w.writeU32(uint32(k.len))
      ?w.writeStr(k)
      ?w.writeU64(ent.version)
      ?w.writeU32(slotToBlock.getOrDefault(ent.slot))
      discard entryCur.next()
  ok()

# --- Locked snapshot streaming & compaction ----------------------------------

proc collectValidatedSnapshotSlotsLocked(
    st: ptr VolumeState,
    targetSeq: uint64,
    slotOrder: var seq[SnapshotSlotRef],
    slotToBlock: var Table[uint32, uint32],
): Result[void, CowError] {.gcsafe.} =
  ## Validates snapshot sequence/count limits and collects unique live arena
  ## slots in deterministic B-tree order. Caller holds `st.lock`.
  if targetSeq == high(uint64):
    return err(snapSeqRangeErr())
  if uint64(st.entries.len) > uint64(high(uint32)):
    return err(snapCountLimitErr())
  collectSnapshotSlots(st.entries.rootNode, st.arena.liveBlocks, slotOrder, addr slotToBlock)

proc streamSnapshotBodyLocked(
    st: ptr VolumeState,
    targetSeq: uint64,
    slotOrder: openArray[SnapshotSlotRef],
    slotToBlock: Table[uint32, uint32],
    w: var SnapStreamWriter,
): Result[uint32, CowError] {.gcsafe.} =
  ## Streams the `CSNP` header, CRC32C-checked unique blocks, sorted entry table,
  ## and footer CRC32C into `w`, returning the final snapshot CRC32C.
  ?w.writeSnapHeader(encodeSnapshotHeader(st.lineageId, targetSeq))
  ?w.writeU32(uint32(slotOrder.len))
  for item in slotOrder:
    let hdr = st.arena.slots[int(item.slot)].hdr
    let dp = dataPtr(hdr)
    if crc32(dp, int(hdr.len)) != hdr.crc:
      inc st.bitRotDetected
      return err(snapBlockBitRotErr())
    ?w.writeU32(hdr.len)
    ?w.writeRaw(dp, int(hdr.len))
  ?streamSnapshotEntries(st.entries.rootNode, st.entries.len, slotToBlock, w)
  w.finishAndGetCrc()

proc writeSnapshotStreamingLocked(
    st: ptr VolumeState,
    targetSeq: uint64,
    tmpPath: string,
    outSnapSize: var int64,
    outSnapCrc: var uint32,
): Result[void, CowError] {.gcsafe.} =
  ## Streams a deduplicated snapshot directly from `(st.entries, st.arena)` to
  ## `tmpPath` via a 64 KiB rolling-CRC buffer (`osSync`ed before closing),
  ## avoiding full-volume `seq[byte]` copies. Caller holds `st.lock`.
  var slotOrder: seq[SnapshotSlotRef]
  var slotToBlock: Table[uint32, uint32]
  ?collectValidatedSnapshotSlotsLocked(st, targetSeq, slotOrder, slotToBlock)

  var f = ?openOsFile(tmpPath, omWriteTruncCreate)
  var w = initSnapStreamWriter(f)
  var okStream = false
  defer:
    if not okStream:
      closeOsFile(f)
      discard unlinkFileSafe(tmpPath, syncDir = false)

  let snapCrc = ?streamSnapshotBodyLocked(st, targetSeq, slotOrder, slotToBlock, w)
  ?osSync(f)
  closeOsFile(f)
  okStream = true
  outSnapSize = w.written
  outSnapCrc = snapCrc
  ok()

proc compactWalTailUnderWriteLock(
    st: ptr VolumeState, dir: string, snapSeq: uint64
): Result[void, CowError] {.gcsafe.} =
  ## Atomically rewrites `wal.cow` via `wal.cow.tmp` keeping only frames with
  ## `seqNo > snapSeq` under `st.writeLock` with `st.lock` unlocked across all
  ## disk copy / `osSync` / `rename` / `fsyncDir` syscalls.
  var startOff = 0'i64
  var curWalSize = 0'i64
  withLock st.lock:
    if st.walPoisoned:
      return err(walRecoveryErr())
    if not findWalOffsetLocked(st, snapSeq + 1'u64, startOff):
      return err(cowErr(cowIo, "cannot locate post-snapshot WAL frame offset for compaction"))
    curWalSize = st.walSize
  if startOff < 0'i64 or startOff > curWalSize:
    return err(cowErr(cowCorrupt, "tracked WAL offset out of bounds during compaction"))
  let tailLen = curWalSize - startOff
  let walFilePath = walPath(dir)
  let walTmpFilePath = walTmpPath(dir)
  closeOsFile(st.walFile)

  var srcF = ?openOsFile(walFilePath, omRead)
  defer: closeOsFile(srcF)

  var dstF = ?openOsFile(walTmpFilePath, omWriteTruncCreate)
  var okTmp = false
  defer:
    if not okTmp:
      closeOsFile(dstF)
      discard unlinkFileSafe(walTmpFilePath, syncDir = false)
  var chunk = newSeq[byte](StreamBufCap)
  var off = startOff
  var rem = tailLen
  while rem > 0'i64:
    let n = int(min(rem, int64(chunk.len)))
    ?osPreadExact(srcF, addr chunk[0], n, off)
    ?osWriteAll(dstF, chunk.toOpenArray(0, n - 1))
    off += int64(n)
    rem -= int64(n)
  let sr = osSync(dstF)
  closeOsFile(dstF)
  # Close `srcF` before atomic rename over `walFilePath` (required on Windows).
  closeOsFile(srcF)
  if sr.isErr:
    return err(sr.error)
  okTmp = true
  ?renameFileAtomic(walTmpFilePath, walFilePath)
  withLock st.lock:
    st.walSize = tailLen
    st.walPoisoned = false
    var dstIdx = 0
    for i in 0 ..< st.walFrameIndex.len:
      if st.walFrameIndex[i].seqNo > snapSeq:
        var e = st.walFrameIndex[i]
        e.fileOff -= startOff
        st.walFrameIndex[dstIdx] = e
        inc dstIdx
    st.walFrameIndex.len = dstIdx
  let dr = fsyncDir(dir)
  if dr.isErr:
    withLock st.lock:
      st.walDirSynced = false
    return err(dr.error)
  withLock st.lock:
    st.walDirSynced = true
    # The new WAL file and its name are durable now. It holds every frame
    # after `snapSeq`, so every written frame is durable.
    markWalSyncedLocked(st)
  ok()

proc preFlushPendingDiskLocked(
    st: ptr VolumeState, outEvents: ptr VolumeHookEvents
): Result[uint64, CowError] {.gcsafe.}

func canPreFlushLocked(st: ptr VolumeState): bool {.inline.} =
  uint64(st.pendingOps.buf.len) + WalOpCountPrefixBytes <= WalMaxPayloadBytes and
    uint64(st.pendingOps.count) <= uint64(high(uint32))

proc compactLocked(
    st: ptr VolumeState,
    autoCompacted = false,
    outEvents: ptr VolumeHookEvents = nil,
): Result[uint64, CowError] {.gcsafe.} =
  ## Locked streaming snapshot writer (used for RAM-only volumes, poisoned-WAL
  ## healing, >4 GiB pending-op fallback, and `close()` final auto-compact).
  ## Caller holds both `st.writeLock` and `st.lock`.
  if st.pendingOps.count > 0 and st.writtenFrameSeq >= high(uint64) - 1'u64:
    return err(walSeqExhaustedErr())
  let canPreFlush = canPreFlushLocked(st)
  var preFlushSkipped = not canPreFlush
  if st.dir.len > 0 and st.trackWal and st.pendingOps.count > 0 and
      not st.walPoisoned and canPreFlush:
    let fr = preFlushPendingDiskLocked(st, outEvents)
    if fr.isErr:
      if st.walPoisoned:
        preFlushSkipped = true
      else:
        return err(fr.error)
  let targetSeq =
    if st.pendingOps.count > 0: st.writtenFrameSeq + 1'u64
    else: st.writtenFrameSeq

  if st.dir.len > 0:
    let dir = st.dir.toString()
    beginDiskReplaceLocked(st)
    defer:
      endDiskReplaceLocked(st)
    if st.rollbackPending:
      # Finish a committed two-phase snapshot install first, so that its
      # `rollback.cow` cannot replace this newer snapshot on the next open.
      discard ?finishPendingRollbackIo(dir)
      st.rollbackPending = false
    var snapSize = 0'i64
    var snapCrc = 0'u32
    ?writeSnapshotStreamingLocked(st, targetSeq, snapTmpPath(dir), snapSize, snapCrc)
    ?renameFileAtomic(snapTmpPath(dir), snapPath(dir))
    st.writtenFrameSeq = targetSeq
    # The snapshot name is not durable yet. The WAL truncate below (or a later
    # `flush(sync = true)` after an error) makes `targetSeq` durable.
    st.walSynced = false
    st.walFrameIndex.clear()
    st.pendingOps.clear()
    st.snapBase = SnapBase(
      size: snapSize, crc: snapCrc, lineageId: st.lineageId, lastFrameSeq: targetSeq
    )
    st.walDirSynced = false
    if preFlushSkipped:
      st.walPoisoned = true
    if not outEvents.isNil:
      outEvents.compact = Opt.some(makeCompactEventLocked(st, autoCompacted = autoCompacted))
    ?fsyncDir(dir)
    ?truncateWalZeroLocked(st, walPath(dir))
    st.walDirSynced = true
    st.autoCompactFailedAtWalBytes = 0'i64
    bump(st.counters.compactions)
    return ok(st.writtenFrameSeq)

  # RAM-only volume: stream directly into one in-memory snapshot buffer.
  var slotOrder: seq[SnapshotSlotRef]
  var slotToBlock: Table[uint32, uint32]
  ?collectValidatedSnapshotSlotsLocked(st, targetSeq, slotOrder, slotToBlock)
  var w = initSnapMemWriter()
  let snapCrc = ?streamSnapshotBodyLocked(st, targetSeq, slotOrder, slotToBlock, w)
  st.ramSnap.clear()
  st.ramSnap.addBytes(w.mem)
  st.ramWal.clear()
  st.walFrameIndex.clear()
  st.writtenFrameSeq = targetSeq
  markWalSyncedLocked(st)
  st.pendingOps.clear()
  st.snapBase = SnapBase(
    size: int64(w.mem.len), crc: snapCrc, lineageId: st.lineageId, lastFrameSeq: targetSeq
  )
  st.walSize = 0'i64
  st.autoCompactFailedAtWalBytes = 0'i64
  if not outEvents.isNil:
    outEvents.compact = Opt.some(makeCompactEventLocked(st, autoCompacted = autoCompacted))
  bump(st.counters.compactions)
  ok(st.writtenFrameSeq)

# --- Non-blocking streaming compaction ---------------------------------------

proc shouldAutoCompactLocked(st: ptr VolumeState): bool {.inline, gcsafe.}

type SnapStreamResult = object
  bytes: int64      ## Image size in bytes.
  crc: uint32       ## Stored image CRC32C (footer).
  liveBytes: uint64 ## Payload bytes of the deduplicated blocks.
  blocks: int       ## Deduplicated blocks in the image.
  keys: int         ## Keys in the image.

proc streamPinnedSnapshotInto(
    st: ptr VolumeState,
    pin: PinnedSnapshot,
    w: var SnapStreamWriter,
): Result[SnapStreamResult, CowError] {.gcsafe.} =
  ## Streams the pinned internal snapshot `pin` as a CRC32C-framed `CSNP` image
  ## into `w` through its 64 KiB buffer. It holds no volume lock except brief
  ## 64-block reader pins, checks every block CRC32C (`cowBitRot`), and fails
  ## with `cowIo` if a `crash()` or snapshot install swaps the state. The
  ## caller keeps `pin` pinned (`activeCursors` and `retainSnapMem`).
  if pin.frameSeq == high(uint64):
    return err(snapSeqRangeErr())
  let liveKeys = pin.sd.count
  if uint64(liveKeys) > uint64(high(uint32)):
    return err(snapCountLimitErr())

  # Pass 1 (unlocked): walk immutable CoW B-tree root to deduplicate block slots.
  var slotOrder: seq[SnapshotSlotRef]
  var slotToBlock: Table[uint32, uint32]
  ?collectSnapshotSlots(pin.sd.root, min(liveKeys, 4096), slotOrder, addr slotToBlock)

  ?w.writeSnapHeader(encodeSnapshotHeader(pin.lineageId, pin.frameSeq))
  ?w.writeU32(uint32(slotOrder.len))

  # Pass 2 (unlocked I/O & CRC32C with batched 64-block reader pins).
  var snapLiveBytes = 0'u64
  walkPinnedSnapshotBlocks(
    st, pin, slotOrder, checkRetiredVal = true,
    SnapStateChangedMsg,
    "snapshot block slot unavailable",
    "snapshot block invalidated during compaction",
    hdr, batchWriteErr, batchLen, badSlot,
    onBitRotBody = (block:
      discard badSlot
      return err(snapBlockBitRotErr())
    ),
    onBatchDoneBody = (discard batchLen),
  ):
    snapLiveBytes += uint64(hdr.len)
    let wrLen = w.writeU32(hdr.len)
    if wrLen.isErr:
      batchWriteErr = Opt.some(wrLen.error)
    else:
      let wrData = w.writeRaw(dataPtr(hdr), int(hdr.len))
      if wrData.isErr:
        batchWriteErr = Opt.some(wrData.error)

  # Pass 3 (unlocked): stream sorted keys & metadata directly from immutable CoW root.
  ?streamSnapshotEntries(pin.sd.root, liveKeys, slotToBlock, w)

  let crc = ?w.finishAndGetCrc()
  ok(SnapStreamResult(
    bytes: w.written,
    crc: crc,
    liveBytes: snapLiveBytes,
    blocks: slotOrder.len,
    keys: liveKeys,
  ))

proc streamPinnedSnapshotToFile(
    st: ptr VolumeState,
    pin: PinnedSnapshot,
    tmpPath: string,
    sync: bool,
    createMode = omWriteTruncCreate,
): Result[SnapStreamResult, CowError] {.gcsafe.} =
  ## Streams the pinned internal snapshot `pin` (see
  ## `streamPinnedSnapshotInto`) to `tmpPath`, `fsync`ed when `sync = true`.
  ## It opens `tmpPath` with `createMode`. On error after the open, it removes
  ## `tmpPath`.
  var f = ?openOsFile(tmpPath, createMode)
  var w = initSnapStreamWriter(f)
  var okStream = false
  defer:
    if not okStream:
      closeOsFile(f)
      discard unlinkFileSafe(tmpPath, syncDir = false)
  let streamed = ?streamPinnedSnapshotInto(st, pin, w)
  if sync:
    ?osSync(f)
  closeOsFile(f)
  okStream = true
  ok(streamed)

type CompactPin = object
  snap: PinnedSnapshot
  dir: string
  usedFallback: bool
  fallbackRes: Result[uint64, CowError]

proc pinSnapshotForCompact(
    st: ptr VolumeState, autoCompacted: bool, outEvents: ptr VolumeHookEvents,
    pin: var CompactPin,
): Result[void, CowError] {.gcsafe.} =
  ## Phase 1 of `compactNonBlocking`: seals pending WAL ops if possible (falling
  ## back to `compactLocked` on RAM or poisoned/oversized WALs) and pins an O(1)
  ## internal MVCC snapshot for unlocked Phase 2 streaming.
  acquireWriteLockWaitCompact(st)
  defer:
    release(st.writeLock)
  var doPreFlush = false
  var isRam = false
  withLock st.lock:
    if st.closed or st.hooksClosingDone or isClosedForCallerLocked(st):
      return err(volClosedErr())
    if autoCompacted and not shouldAutoCompactLocked(st):
      pin.usedFallback = true
      pin.fallbackRes = Result[uint64, CowError].ok(st.writtenFrameSeq)
      return ok()
    if st.dir.len == 0:
      isRam = true
      pin.usedFallback = true
      pin.fallbackRes = compactLocked(st, autoCompacted = autoCompacted, outEvents = outEvents)
    elif st.pendingOps.count > 0 and st.writtenFrameSeq >= high(uint64) - 1'u64:
      return err(walSeqExhaustedErr())
    else:
      doPreFlush = st.trackWal and st.pendingOps.count > 0 and not st.walPoisoned and canPreFlushLocked(st)
  if isRam:
    return ok()
  if doPreFlush:
    let fr = flushUnderWriteLock(st, sync = true, allowAutoCompact = false, outEvents = outEvents)
    if fr.isErr:
      var poisonedNow = false
      withLock st.lock:
        poisonedNow = st.walPoisoned
      if poisonedNow:
        pin.usedFallback = true
      else:
        return err(fr.error)
  withLock st.lock:
    if pin.usedFallback or st.walPoisoned or st.pendingOps.count > 0:
      pin.fallbackRes = compactLocked(st, autoCompacted = autoCompacted, outEvents = outEvents)
      pin.usedFallback = true
    else:
      st.compactInProgress = true
      pin.dir = st.dir.toString()
      pin.snap = pinSnapshotLocked(st)
  ok()

proc commitCompactedSnapshot(
    st: ptr VolumeState,
    pin: CompactPin,
    tmpPath: string,
    streamed: SnapStreamResult,
    autoCompacted: bool,
    outEvents: ptr VolumeHookEvents,
): Result[void, CowError] {.gcsafe.} =
  ## Phase 3 of `compactNonBlocking`: acquires `writeLock` (keeping `st.lock`
  ## unlocked across disk I/O), atomically renames `snapshot.cow.tmp` ->
  ## `snapshot.cow`, syncs the directory, and truncates or trims `wal.cow`.
  withLock st.writeLock:
    var curWrittenSeq = 0'u64
    withLock st.lock:
      if st.closed:
        discard unlinkFileSafe(tmpPath, syncDir = false)
        return err(volClosedErr())
      if st.stateEpoch != pin.snap.startEpoch or st.lineageId != pin.snap.lineageId:
        discard unlinkFileSafe(tmpPath, syncDir = false)
        return err(snapStateChangedErr())
      if st.writtenFrameSeq != pin.snap.frameSeq and st.walPoisoned:
        # A concurrent writer poisoned the WAL tail after `frameSeq`; refuse to
        # compact or unpoison unverified tail frames. A subsequent `compact()` will
        # snapshot the latest state and replace `wal.cow` cleanly.
        discard unlinkFileSafe(tmpPath, syncDir = false)
        return err(walRecoveryErr())
      curWrittenSeq = st.writtenFrameSeq
      beginDiskReplaceLocked(st)
    defer:
      withLock st.lock:
        endDiskReplaceLocked(st)
    ?renameFileAtomic(tmpPath, snapPath(pin.dir))
    withLock st.lock:
      st.snapBase = SnapBase(
        size: streamed.bytes,
        crc: streamed.crc,
        lineageId: pin.snap.lineageId,
        lastFrameSeq: pin.snap.frameSeq,
      )
      st.walDirSynced = false
      if not outEvents.isNil:
        outEvents.compact = Opt.some(VolumeCompactEvent(
          seqNo: pin.snap.frameSeq,
          snapshotBytes: streamed.bytes,
          liveKeys: streamed.keys,
          liveBlocks: streamed.blocks,
          liveBytes: streamed.liveBytes,
          autoCompacted: autoCompacted,
        ))
    ?fsyncDir(pin.dir)
    if curWrittenSeq == pin.snap.frameSeq:
      ?truncateWalZeroUnderWriteLock(st, walPath(pin.dir), sync = true)
      withLock st.lock:
        st.walDirSynced = true
        st.autoCompactFailedAtWalBytes = 0'i64
    else:
      ?compactWalTailUnderWriteLock(st, pin.dir, pin.snap.frameSeq)
      withLock st.lock:
        st.autoCompactFailedAtWalBytes = 0'i64
  ok()

proc compactNonBlocking(
    v: Volume, autoCompacted = false, outEvents: ptr VolumeHookEvents = nil
): Result[uint64, CowError] {.gcsafe.} =
  ## Non-blocking streaming Copy-on-Write snapshot compaction for directory
  ## volumes. Pins an O(1) internal MVCC snapshot under `st.lock` and streams
  ## `snapshot.cow.tmp` + `osSync` completely unlocked (using 64-block batched
  ## reader pins and a 64 KiB rolling-CRC buffer) so concurrent readers,
  ## writers, and `flush()` calls never stall on disk compaction.
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)

  var pin: CompactPin
  ?pinSnapshotForCompact(st, autoCompacted, outEvents, pin)
  if pin.usedFallback:
    return pin.fallbackRes

  defer:
    withLock st.lock:
      unpinSnapshotLocked(st, pin.snap.snapSlot, pin.snap.snapId)
      st.compactInProgress = false
      broadcast(st.compactCond)
    releaseSnapMem(pin.snap.sd)

  let tmpPath = snapTmpPath(pin.dir)
  let streamed = ?streamPinnedSnapshotToFile(st, pin.snap, tmpPath, sync = true)

  ?commitCompactedSnapshot(st, pin, tmpPath, streamed, autoCompacted, outEvents)
  bump(st.counters.compactions)
  ok(pin.snap.frameSeq)

# --- Auto-compaction policy & WAL flush engine -------------------------------

proc shouldAutoCompactLocked(st: ptr VolumeState): bool {.inline, gcsafe.} =
  if st.autoCompactWalBytes <= 0:
    return false
  let step = st.autoCompactWalBytes
  let ratioFloor =
    if st.autoCompactRatio > 0:
      let r = uint64(st.autoCompactRatio)
      let active = st.arena.activeBytes()
      if active > uint64(high(int64)) div r:
        high(int64)
      else:
        int64(active * r)
    else:
      0'i64
  let threshold = max(step, ratioFloor)
  if st.walSize < threshold:
    return false
  if st.autoCompactFailedAtWalBytes > 0'i64:
    let nextRetry =
      if st.autoCompactFailedAtWalBytes > high(int64) - step: high(int64)
      else: st.autoCompactFailedAtWalBytes + step
    if st.walSize < nextRetry:
      return false
  true

proc hasVolatileFramesLocked(st: ptr VolumeState): bool {.inline.} =
  # RAM replay with persist=false advances the replay position but leaves the
  # snapshot and the WAL index at the last recoverable frame.
  st.dir.len == 0 and st.writtenFrameSeq > st.snapBase.lastFrameSeq and
    (st.walFrameIndex.len == 0 or
     st.walFrameIndex[st.walFrameIndex.len - 1].seqNo < st.writtenFrameSeq)

func replacedStateErr(): CowError =
  cowErr(cowVersionMismatch, "the volume state was replaced (crash or snapshot install) after the batch was read")

func volatileFrameGapErr(): CowError =
  cowErr(cowSeqGap, "volatile replay is ahead of the WAL; compact() or crash() before persisting frames")

proc checkWalFlushableLocked(st: ptr VolumeState): Result[void, CowError] {.inline, gcsafe.} =
  if not st.trackWal:
    return err(walDisabledErr())
  if hasVolatileFramesLocked(st):
    return err(volatileFrameGapErr())
  ok()

type
  FlushedFrameMeta = object
    frameStart: int64
    opsFlushed: int
    nextSeq: uint64
    markSynced: bool
    eventSynced: bool
    allowAutoCompact: bool

proc finishFlushedFrameLocked(
    st: ptr VolumeState,
    frame: openArray[byte],
    meta: FlushedFrameMeta,
    outEvents: ptr VolumeHookEvents,
    outNeedAutoCompact: ptr bool,
) {.gcsafe.} =
  ## Updates WAL metadata, emits `outEvents.flush`, and triggers or flags
  ## auto-compaction after a flushed frame has been appended. Caller holds `st.lock`.
  st.walSize += int64(frame.len)
  markWalWrittenLocked(st, meta.nextSeq, synced = meta.markSynced)
  recordWalFrameOffsetLocked(st, meta.nextSeq, meta.frameStart, frame)
  st.pendingOps.clear()
  if not outEvents.isNil:
    outEvents.flush = Opt.some(VolumeFlushEvent(
      seqNo: meta.nextSeq,
      opsFlushed: meta.opsFlushed,
      frameBytes: int64(frame.len),
      walBytes: st.walSize,
      snapshotBytes: st.snapBase.size,
      synced: meta.eventSynced,
    ))
  if meta.allowAutoCompact and shouldAutoCompactLocked(st):
    if not outNeedAutoCompact.isNil:
      outNeedAutoCompact[] = true
    else:
      var compactEvs: VolumeHookEvents
      let sr = compactLocked(st, autoCompacted = true, outEvents = addr compactEvs)
      if sr.isErr:
        st.autoCompactFailedAtWalBytes = st.walSize
      else:
        st.autoCompactFailedAtWalBytes = 0'i64
      if not outEvents.isNil and compactEvs.compact.isSome:
        outEvents.compact = compactEvs.compact

proc preFlushPendingDiskLocked(
    st: ptr VolumeState, outEvents: ptr VolumeHookEvents
): Result[uint64, CowError] {.gcsafe.} =
  ## Seals pending `durManual` WAL ops into one synced disk frame before
  ## `compactLocked` writes `snapshot.cow`. Caller holds `st.writeLock` and
  ## `st.lock` with `st.dir.len > 0`, `st.trackWal`, and `st.pendingOps.count > 0`.
  if hasVolatileFramesLocked(st):
    return err(volatileFrameGapErr())
  let opsFlushed = st.pendingOps.count
  let nextSeq = st.writtenFrameSeq + 1'u64
  let frame = ?buildWalFrameFromRawOps(
    nextSeq, st.lineageId, opsFlushed, st.pendingOps.buf.data, st.pendingOps.buf.len,
    timestampNs = liveFrameTimestampNs(),
  )
  let frameStart = st.walSize
  ?appendWalFrameDiskLocked(st, frame, sync = true)
  finishFlushedFrameLocked(
    st, frame,
    FlushedFrameMeta(
      frameStart: frameStart, opsFlushed: opsFlushed, nextSeq: nextSeq,
      markSynced: true, eventSynced: true, allowAutoCompact: false,
    ),
    outEvents = outEvents,
    outNeedAutoCompact = nil,
  )
  ok(nextSeq)

proc flushEmptyDiskUnderWriteLock(
    st: ptr VolumeState,
    target: WalCheckTarget,
    needWalSync, walDirSyncedIn: bool,
    outEvents: ptr VolumeHookEvents,
): Result[uint64, CowError] {.gcsafe.} =
  ## Syncs previously-written unsynced WAL frames and/or directory entry while
  ## holding `st.writeLock` with `st.lock` unlocked across syscalls.
  var walDirSynced = walDirSyncedIn
  if needWalSync:
    let checked = checkWalFileIo(st.walFile, walDirSynced, target, forAppend = false)
    if checked.isErr:
      withLock st.lock:
        st.walDirSynced = walDirSynced
      return err(checked.error)
    if not st.walFile.open:
      # The log is empty and `wal.cow` does not exist. No WAL data needs a
      # sync. Only the directory can hold changes that are not durable.
      walDirSynced = false
    else:
      let sr = osSync(st.walFile)
      if sr.isErr:
        closeOsFile(st.walFile)
        withLock st.lock:
          st.walDirSynced = walDirSynced
          st.walPoisoned = true
        return err(walSyncFailedErr(sr.error))
      bump(st.counters.fsyncs)
    # The frames are durable only after the directory sync below.
    withLock st.lock:
      st.walDirSynced = walDirSynced
  elif target.verifyExternal:
    ?checkSnapshotBaseIo(snapPath(target.dir), target.snapBase)
  if not walDirSynced:
    let dr = fsyncDir(target.dir)
    if dr.isErr:
      return err(walDirFsyncFailedErr(dr.error))
    withLock st.lock:
      st.walDirSynced = true
  var curSeq = 0'u64
  withLock st.lock:
    # The WAL data and the directory entries are durable now.
    markWalSyncedLocked(st)
    curSeq = st.writtenFrameSeq
    if not outEvents.isNil:
      outEvents.flush = Opt.some(VolumeFlushEvent(
        seqNo: st.writtenFrameSeq,
        opsFlushed: 0,
        frameBytes: 0'i64,
        walBytes: st.walSize,
        snapshotBytes: st.snapBase.size,
        synced: true,
      ))
  ok(curSeq)

proc flushUnderWriteLock(
    st: ptr VolumeState,
    sync: bool,
    allowAutoCompact = true,
    outEvents: ptr VolumeHookEvents = nil,
    outNeedAutoCompact: ptr bool = nil,
    allowClosingFromHook = false,
): Result[uint64, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and not `st.lock`. Releases `st.lock` across
  ## all disk WAL write/`osSync`/`fsyncDir` syscalls so readers never stall.
  var emptySyncOnly = false
  var needWalSync = false
  var walDirSynced = false
  var target: WalCheckTarget
  var opsFlushed = 0
  var nextSeq = 0'u64
  var frame: seq[byte]

  withLock st.lock:
    if st.closed:
      return err(volClosedErr())
    if not allowClosingFromHook and isClosedForCallerLocked(st):
      return err(cowErr(cowClosed, "volume is closing"))
    ?checkWalFlushableLocked(st)
    let isDisk = st.dir.len > 0
    if st.pendingOps.count == 0:
      if st.walPoisoned:
        return err(walRecoveryErr())
      let needDirSync = not st.walDirSynced and (st.snapBase.size > 0 or st.walSize > 0)
      if not (sync and isDisk and (not st.walSynced or needDirSync)):
        return ok(st.writtenFrameSeq)
      emptySyncOnly = true
      needWalSync = not st.walSynced
      walDirSynced = st.walDirSynced
      target = walCheckTargetLocked(st)
    else:
      if st.writtenFrameSeq >= high(uint64) - 1'u64:
        return err(walSeqExhaustedErr())
      opsFlushed = st.pendingOps.count
      nextSeq = st.writtenFrameSeq + 1'u64
      frame = ?buildWalFrameFromRawOps(
        nextSeq, st.lineageId, opsFlushed, st.pendingOps.buf.data, st.pendingOps.buf.len,
        timestampNs = liveFrameTimestampNs(),
      )
      if not isDisk:
        let frameStart = int64(st.ramWal.len)
        st.ramWal.addBytes(frame)
        finishFlushedFrameLocked(
          st, frame,
          FlushedFrameMeta(
            frameStart: frameStart, opsFlushed: opsFlushed, nextSeq: nextSeq,
            markSynced: true, eventSynced: sync, allowAutoCompact: allowAutoCompact,
          ),
          outEvents = outEvents, outNeedAutoCompact = outNeedAutoCompact,
        )
        return ok(nextSeq)

  if emptySyncOnly:
    return flushEmptyDiskUnderWriteLock(st, target, needWalSync, walDirSynced, outEvents)

  # Disk non-empty flush with `st.lock` unlocked across write/fsync/fsyncDir.
  ?appendWalFrameDiskUnderWriteLock(st, frame, sync = sync)
  withLock st.lock:
    finishFlushedFrameLocked(
      st, frame,
      FlushedFrameMeta(
        frameStart: st.walSize, opsFlushed: opsFlushed, nextSeq: nextSeq,
        markSynced: sync, eventSynced: sync, allowAutoCompact: allowAutoCompact,
      ),
      outEvents = outEvents, outNeedAutoCompact = outNeedAutoCompact,
    )
  ok(nextSeq)

