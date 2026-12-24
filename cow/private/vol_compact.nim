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

const UnseenBlockIdx = high(uint32)

type SlotToBlockMap = seq[uint32]
  ## Flat 4 B/slot lookup table indexed directly by arena slot (`UnseenBlockIdx`
  ## = unseen), avoiding O(N) Nim GC `Table[uint32, uint32]` overhead during
  ## compaction, backup, and snapshot export.

proc initSlotToBlockMap(slotCap: int): SlotToBlockMap {.inline, gcsafe.} =
  result = newSeq[uint32](slotCap)
  for i in 0 ..< slotCap:
    result[i] = UnseenBlockIdx

proc ensureSlotCapacity(m: var SlotToBlockMap, slot: int) {.inline, gcsafe.} =
  if slot >= m.len:
    let oldLen = m.len
    var newLen = max(oldLen * 2, slot + 1)
    m.setLen(newLen)
    for i in oldLen ..< newLen:
      m[i] = UnseenBlockIdx

proc buildSnapshotSlotMap(
    root: BTreeNode[string, LiveEntry],
    slotCapHint: int,
    outSlotToBlock: var SlotToBlockMap,
): Result[int, CowError] {.gcsafe.} =
  ## Walks immutable `root` in sorted key order to assign deterministic block
  ## indices (`0 ..< blockCount`) in `outSlotToBlock` (4 B/slot, no `slotOrder`
  ## seq). Returns the unique block count.
  outSlotToBlock = initSlotToBlockMap(slotCapHint)
  var blockCount = 0'u64
  var cur = initBorrowedCursor[string, LiveEntry](root)
  if cur.seekFirst():
    while cur.valid:
      let ent = cur.val()
      let sIdx = int(ent.slot)
      ensureSlotCapacity(outSlotToBlock, sIdx)
      if outSlotToBlock[sIdx] == UnseenBlockIdx:
        if blockCount > uint64(high(uint32)):
          return err(snapCountLimitErr())
        outSlotToBlock[sIdx] = uint32(blockCount)
        inc blockCount
      discard cur.next()
  ok(int(blockCount))

template walkPinnedSnapshotBlocks(
    st: ptr VolumeState,
    pin: PinnedSnapshot,
    slotOrder: openArray[SnapshotSlotRef],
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
      if crc32c(dataPtr(hdrSym), int(hdrSym.len)) != hdrSym.crc:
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
    slotToBlock: SlotToBlockMap,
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
      ?w.writeU32(slotToBlock[int(ent.slot)])
      discard entryCur.next()
  ok()

# --- Locked snapshot streaming & compaction ----------------------------------

proc collectValidatedSnapshotSlotsLocked(
    st: ptr VolumeState,
    targetSeq: uint64,
    slotToBlock: var SlotToBlockMap,
): Result[int, CowError] {.gcsafe.} =
  ## Validates snapshot sequence/count limits and builds the 4 B/slot map in
  ## deterministic B-tree order. Caller holds `st.lock`.
  if targetSeq == high(uint64):
    return err(snapSeqRangeErr())
  if uint64(st.entries.len) > uint64(high(uint32)):
    return err(snapCountLimitErr())
  buildSnapshotSlotMap(st.entries.rootNode, st.arena.slots.len, slotToBlock)

proc streamSnapshotBodyLocked(
    st: ptr VolumeState,
    targetSeq: uint64,
    blockCount: int,
    slotToBlock: SlotToBlockMap,
    w: var SnapStreamWriter,
): Result[uint32, CowError] {.gcsafe.} =
  ## Streams the `CSNP` header, CRC32C-checked unique blocks, sorted entry table,
  ## and footer CRC32C into `w`, returning the final snapshot CRC32C.
  ?w.writeSnapHeader(encodeSnapshotHeader(st.lineageId, targetSeq, st.nextModRev))
  ?w.writeU32(uint32(blockCount))
  var nextBlockIdx = 0'u32
  var cur = initBorrowedCursor[string, LiveEntry](st.entries.rootNode)
  if cur.seekFirst():
    while cur.valid:
      let ent = cur.val()
      if slotToBlock[int(ent.slot)] == nextBlockIdx:
        let hdr = st.arena.slots[int(ent.slot)].hdr
        let dp = dataPtr(hdr)
        if crc32c(dp, int(hdr.len)) != hdr.crc:
          inc st.bitRotDetected
          return err(snapBlockBitRotErr())
        ?w.writeU32(hdr.len)
        ?w.writeRaw(dp, int(hdr.len))
        inc nextBlockIdx
      discard cur.next()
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
  var slotToBlock: SlotToBlockMap
  let blockCount = ?collectValidatedSnapshotSlotsLocked(st, targetSeq, slotToBlock)

  var f = ?openOsFile(tmpPath, omWriteTruncCreate)
  var w = initSnapStreamWriter(f)
  var okStream = false
  defer:
    if not okStream:
      closeOsFile(f)
      discard unlinkFileSafe(tmpPath, syncDir = false)

  let snapCrc = ?streamSnapshotBodyLocked(st, targetSeq, blockCount, slotToBlock, w)
  ?osSync(f)
  closeOsFile(f)
  okStream = true
  outSnapSize = w.written
  outSnapCrc = snapCrc
  ok()

const PreCopyWalTailThreshold = 1024'i64 * 1024'i64
  ## Copy WAL tails >= 1 MiB into `wal.cow.tmp` in unlocked pre-copy rounds
  ## before acquiring `writeLock` so concurrent writers do not stall at Phase 3.

type WalTailPreCopy = object
  active: bool
  startOff: int64
  copiedBytes: int64

proc preCopyWalTailUnlocked(
    st: ptr VolumeState, dir: string, startEpoch, lineageId, snapSeq: uint64
): WalTailPreCopy {.gcsafe.} =
  ## Best-effort unlocked pre-copy of post-snapshot WAL bytes into `wal.cow.tmp`
  ## (up to 4 rounds until remaining bytes < 1 MiB). Never acquires `writeLock`
  ## and never reads past the committed `st.walSize`. On any error or epoch
  ## change, cleans up `wal.cow.tmp` and returns an inactive handle so Phase 3
  ## falls back to a fresh copy under `writeLock`.
  var startOff = 0'i64
  var curWalSize = 0'i64
  withLock st.lock:
    if st.closed or st.walPoisoned or st.stateEpoch != startEpoch or
        st.lineageId != lineageId or st.writtenFrameSeq <= snapSeq:
      return
    if not findWalOffsetLocked(st, snapSeq + 1'u64, startOff):
      return
    curWalSize = st.walSize
  if startOff < 0'i64 or curWalSize - startOff < PreCopyWalTailThreshold:
    return
  let walFilePath = walPath(dir)
  let walTmpFilePath = walTmpPath(dir)
  let srcRes = openOsFile(walFilePath, omRead)
  if srcRes.isErr:
    return
  var srcF = srcRes.value
  defer: closeOsFile(srcF)
  let dstRes = openOsFile(walTmpFilePath, omWriteTruncCreate)
  if dstRes.isErr:
    return
  var dstF = dstRes.value
  var okPre = false
  defer:
    closeOsFile(dstF)
    if not okPre:
      discard unlinkFileSafe(walTmpFilePath, syncDir = false)
  var chunk = newSeq[byte](StreamBufCap)
  var copied = 0'i64
  for round in 0 ..< 4:
    if round > 0:
      withLock st.lock:
        if st.closed or st.walPoisoned or st.stateEpoch != startEpoch or
            st.lineageId != lineageId:
          return
        curWalSize = st.walSize
    let targetLen = curWalSize - startOff
    if targetLen < copied:
      return
    var off = startOff + copied
    var rem = targetLen - copied
    while rem > 0'i64:
      let n = int(min(rem, int64(chunk.len)))
      if osPreadExact(srcF, addr chunk[0], n, off).isErr:
        return
      if osWriteAll(dstF, chunk.toOpenArray(0, n - 1)).isErr:
        return
      off += int64(n)
      rem -= int64(n)
      copied += int64(n)
    if osSync(dstF).isErr:
      return
    var latestWalSize = 0'i64
    withLock st.lock:
      if st.closed or st.walPoisoned or st.stateEpoch != startEpoch:
        return
      latestWalSize = st.walSize
    if latestWalSize - (startOff + copied) < PreCopyWalTailThreshold:
      break
  okPre = true
  WalTailPreCopy(active: true, startOff: startOff, copiedBytes: copied)

proc compactWalTailUnderWriteLock(
    st: ptr VolumeState, dir: string, snapSeq: uint64,
    preCopy = WalTailPreCopy(),
): Result[void, CowError] {.gcsafe.} =
  ## Atomically rewrites `wal.cow` via `wal.cow.tmp` keeping only frames with
  ## `seqNo > snapSeq` under `st.writeLock` with `st.lock` unlocked across all
  ## disk copy / `osSync` / `rename` / `fsyncDir` syscalls. Reuses any unlocked
  ## `preCopy` bytes already synced into `wal.cow.tmp` to minimize `writeLock` hold.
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

  let reusePre = preCopy.active and preCopy.startOff == startOff and
    preCopy.copiedBytes >= 0'i64 and preCopy.copiedBytes <= tailLen
  var srcF = ?openOsFile(walFilePath, omRead)
  defer: closeOsFile(srcF)

  var dstF =
    if reusePre:
      ?openOsFile(walTmpFilePath, omReadWrite)
    else:
      ?openOsFile(walTmpFilePath, omWriteTruncCreate)
  var okTmp = false
  defer:
    if not okTmp:
      closeOsFile(dstF)
      discard unlinkFileSafe(walTmpFilePath, syncDir = false)
  var off = startOff + (if reusePre: preCopy.copiedBytes else: 0'i64)
  var dstOff = if reusePre: preCopy.copiedBytes else: 0'i64
  var rem = tailLen - (if reusePre: preCopy.copiedBytes else: 0'i64)
  if rem > 0'i64:
    var chunk = newSeq[byte](StreamBufCap)
    while rem > 0'i64:
      let n = int(min(rem, int64(chunk.len)))
      ?osPreadExact(srcF, addr chunk[0], n, off)
      if reusePre:
        ?osPwriteAll(dstF, chunk.toOpenArray(0, n - 1), dstOff)
      else:
        ?osWriteAll(dstF, chunk.toOpenArray(0, n - 1))
      off += int64(n)
      dstOff += int64(n)
      rem -= int64(n)
    let sr = osSync(dstF)
    if sr.isErr:
      return err(sr.error)
  elif not reusePre:
    let sr = osSync(dstF)
    if sr.isErr:
      return err(sr.error)
  closeOsFile(dstF)
  # Close `srcF` before atomic rename over `walFilePath` (required on Windows).
  closeOsFile(srcF)
  okTmp = true
  ?renameFileAtomic(walTmpFilePath, walFilePath)
  var oldIndex: CVec[WalFrameIndexEntry]
  # Caller holds `writeLock`, and only `writeLock` holders mutate `walFrameIndex`,
  # so build `kept` strictly outside `st.lock` and swap in O(1) under `st.lock`.
  let keepFrom = lowerBoundWalIndexLocked(st, snapSeq + 1'u64)
  let tailCount = st.walFrameIndex.len - keepFrom
  var kept: CVec[WalFrameIndexEntry]
  if tailCount > 0:
    kept.reserve(max(tailCount, 256))
    for i in keepFrom ..< st.walFrameIndex.len:
      var e = st.walFrameIndex[i]
      e.fileOff -= startOff
      kept.addUnzeroed(e)
  withLock st.lock:
    st.walSize = tailLen
    st.walPoisoned = false
    oldIndex = st.walFrameIndex
    st.walFrameIndex = kept
  # Free the old WAL frame index strictly outside `st.lock`.
  oldIndex.freeVec()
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
    let flushedPendingBytes = st.pendingOps.buf.len
    st.pendingOps.clear()
    st.pendingOps.buf.shrinkAfterFlush(flushedPendingBytes)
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
    st.arena.shrinkTrailingFreeSlots()
    bump(st.counters.compactions)
    return ok(st.writtenFrameSeq)

  # RAM-only volume: stream directly into one in-memory snapshot buffer.
  var slotToBlock: SlotToBlockMap
  let blockCount = ?collectValidatedSnapshotSlotsLocked(st, targetSeq, slotToBlock)
  var w = initSnapMemWriter()
  let snapCrc = ?streamSnapshotBodyLocked(st, targetSeq, blockCount, slotToBlock, w)
  st.ramSnap.freeBuf()
  st.ramSnap.reserveExact(w.mem.len)
  st.ramSnap.addBytes(w.mem)
  # When `maxBytes` is active, buffer capacities count against the quota, so
  # release cleared WAL/pending buffers back to libc immediately.
  let hasQuota = st.arena.maxBytes > 0'u64
  if hasQuota:
    st.ramWal.freeBuf()
  else:
    st.ramWal.clear()
  st.walFrameIndex.clear()
  st.walFrameIndex.shrinkToFit(minCap = 256)
  st.writtenFrameSeq = targetSeq
  markWalSyncedLocked(st)
  let flushedPendingBytes = st.pendingOps.buf.len
  st.pendingOps.clear()
  if hasQuota:
    st.pendingOps.buf.freeBuf()
  else:
    st.pendingOps.buf.shrinkAfterFlush(flushedPendingBytes)
  st.snapBase = SnapBase(
    size: int64(w.mem.len), crc: snapCrc, lineageId: st.lineageId, lastFrameSeq: targetSeq
  )
  st.walSize = 0'i64
  st.autoCompactFailedAtWalBytes = 0'i64
  st.arena.shrinkTrailingFreeSlots()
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

  # Pass 1 (unlocked): walk immutable CoW B-tree root to map unique arena slots
  # using 4 B/slot (`slotToBlock`) without allocating a 16-24 B/block `slotOrder`.
  var slotCapHint = 0
  withLock st.lock:
    if not st.closed:
      slotCapHint = st.arena.slots.len
  var slotToBlock: SlotToBlockMap
  let blockCount = ?buildSnapshotSlotMap(pin.sd.root, slotCapHint, slotToBlock)

  ?w.writeSnapHeader(encodeSnapshotHeader(pin.lineageId, pin.frameSeq, pin.modRev))
  ?w.writeU32(uint32(blockCount))

  # Pass 2 (unlocked I/O & CRC32C with batched 64-block reader pins).
  var snapLiveBytes = 0'u64
  var batch: array[PinBatch, SnapshotSlotRef]
  var batchCount = 0
  template flushBlockBatch() =
    if batchCount > 0:
      walkPinnedSnapshotBlocks(
        st, pin, batch.toOpenArray(0, batchCount - 1), checkRetiredVal = true,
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
      batchCount = 0

  var nextBlockIdx = 0'u32
  var blkCur = initBorrowedCursor[string, LiveEntry](pin.sd.root)
  if blkCur.seekFirst():
    while blkCur.valid:
      let ent = blkCur.val()
      if slotToBlock[int(ent.slot)] == nextBlockIdx:
        batch[batchCount] = (ent.slot, ent.gen)
        inc batchCount
        inc nextBlockIdx
        if batchCount == PinBatch:
          flushBlockBatch()
      discard blkCur.next()
  flushBlockBatch()

  # Pass 3 (unlocked): stream sorted keys & metadata directly from immutable CoW root.
  ?streamSnapshotEntries(pin.sd.root, liveKeys, slotToBlock, w)

  let crc = ?w.finishAndGetCrc()
  ok(SnapStreamResult(
    bytes: w.written,
    crc: crc,
    liveBytes: snapLiveBytes,
    blocks: blockCount,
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
  estSnapBytes: uint64
  usedFallback: bool
  fallbackRes: Result[uint64, CowError]

proc estimatedSnapshotBytesLocked(st: ptr VolumeState): uint64 {.inline, gcsafe.} =
  ## Estimates the `CSNP` snapshot image size in bytes for compaction ratios,
  ## free-space pre-checks, retry backoff, and `exportSnapshot` buffer sizing.
  st.arena.activeBytes() +
    4'u64 * uint64(st.arena.liveBlocks) +
    uint64(st.entries.keyBytes) +
    SnapEntryWireOverhead * uint64(st.entries.len)

proc pinSnapshotForCompact(
    st: ptr VolumeState, autoCompacted: bool, outEvents: ptr VolumeHookEvents,
    pin: var CompactPin,
): Result[void, CowError] {.gcsafe.} =
  ## Phase 1 of `compactNonBlocking`: seals pending WAL ops if possible (falling
  ## back to `compactLocked` on RAM or poisoned/oversized WALs) and pins an O(1)
  ## internal MVCC snapshot for unlocked Phase 2 streaming.
  ## An automatic compaction never blocks waiting on an already-running
  ## compaction so concurrent writers continue unblocked.
  if autoCompacted:
    acquire(st.writeLock)
  else:
    acquireWriteLockWaitCompact(st)
  defer:
    release(st.writeLock)
  if autoCompacted:
    var busy = false
    withLock st.lock:
      busy = st.compactInProgress
      if busy:
        pin.usedFallback = true
        pin.fallbackRes = Result[uint64, CowError].ok(st.writtenFrameSeq)
    if busy:
      return ok()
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
    # A poisoned WAL accepts no new frames, so the pinned state stays at
    # `writtenFrameSeq` and phase 3 replaces the log cleanly while streaming
    # unlocked. Only a pending two-phase snapshot install or buffered writes
    # need the locked fallback.
    if pin.usedFallback or st.rollbackPending or st.pendingOps.count > 0:
      pin.fallbackRes = compactLocked(st, autoCompacted = autoCompacted, outEvents = outEvents)
      pin.usedFallback = true
    else:
      st.compactInProgress = true
      pin.dir = st.dir.toString()
      pin.estSnapBytes = estimatedSnapshotBytesLocked(st)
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
  ## Phase 3 of `compactNonBlocking`: pre-copies large post-snapshot WAL tails
  ## outside `writeLock`, then acquires `writeLock` (keeping `st.lock` unlocked
  ## across disk I/O), atomically renames `snapshot.cow.tmp` -> `snapshot.cow`,
  ## syncs the directory, and truncates or trims `wal.cow`.
  let preCopy = preCopyWalTailUnlocked(
    st, pin.dir, pin.snap.startEpoch, pin.snap.lineageId, pin.snap.frameSeq
  )
  var preCopyConsumed = false
  defer:
    if preCopy.active and not preCopyConsumed:
      discard unlinkFileSafe(walTmpPath(pin.dir), syncDir = false)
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
        st.arena.shrinkTrailingFreeSlots()
    else:
      preCopyConsumed = true
      ?compactWalTailUnderWriteLock(st, pin.dir, pin.snap.frameSeq, preCopy)
      withLock st.lock:
        st.autoCompactFailedAtWalBytes = 0'i64
        st.arena.shrinkTrailingFreeSlots()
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
    # Detach and reclaim any displaced CoW B-tree leaves outside `st.lock` so
    # readers never stall at the end of a busy compaction.
    unpinSnapshot(st, pin.snap)
    withLock st.lock:
      st.compactInProgress = false
      broadcast(st.compactCond)

  if autoCompacted and pin.dir.len > 0 and pin.estSnapBytes > 0'u64:
    # Avoid filling a nearly-full disk (which causes transient ENOSPC on
    # concurrent writers) by checking available filesystem space before streaming.
    let avail = osDirAvailableBytes(pin.dir)
    if avail.isSome and avail.get() < pin.estSnapBytes:
      return err(
        cowErr(
          cowFull,
          "insufficient free disk space for automatic compaction (need ~" &
            $pin.estSnapBytes & " B, available " & $avail.get() & " B)",
        )
      )

  let tmpPath = snapTmpPath(pin.dir)
  let streamed = ?streamPinnedSnapshotToFile(st, pin.snap, tmpPath, sync = true)

  ?commitCompactedSnapshot(st, pin, tmpPath, streamed, autoCompacted, outEvents)
  bump(st.counters.compactions)
  ok(pin.snap.frameSeq)

# --- Auto-compaction policy & WAL flush engine -------------------------------

const DefaultCompactWalBytes = 16'i64 * 1024 * 1024
  ## Default WAL compaction threshold used by `needsCompact()` when
  ## `autoCompactWalBytes == 0` disables inline auto-compaction.

proc walPastLimitLocked(
    st: ptr VolumeState, step: int64, respectBackoff = true
): bool {.gcsafe.} =
  ## Returns `true` when `st.walSize` has reached `max(step, estimatedSnapshotBytes * autoCompactRatio)`
  ## and (when `respectBackoff = true`) cleared any prior failure backoff.
  ## Caller holds `st.lock`.
  let snapEst = estimatedSnapshotBytesLocked(st)
  let ratioFloor =
    if st.autoCompactRatio > 0:
      let r = uint64(st.autoCompactRatio)
      if snapEst > uint64(high(int64)) div r:
        high(int64)
      else:
        int64(snapEst * r)
    else:
      0'i64
  let threshold = max(step, ratioFloor)
  if st.walSize < threshold:
    return false
  if respectBackoff and st.autoCompactFailedAtWalBytes > 0'i64:
    # Scale retry wait with a quarter of the estimated snapshot size so failed
    # compactions on large volumes never cause retry storms.
    let quarter = min(snapEst div 4'u64, uint64(high(int64)))
    let wait = max(step, int64(quarter))
    let nextRetry =
      if st.autoCompactFailedAtWalBytes > high(int64) - wait: high(int64)
      else: st.autoCompactFailedAtWalBytes + wait
    if st.walSize < nextRetry:
      return false
  true

const QuotaCompactMinFrames = 64
  ## Minimum `walFrameIndex` capacity before quota-driven auto-compaction can
  ## fire, preventing a volume full of live data from compacting on every write.

proc walIndexNeedsCompactLocked(st: ptr VolumeState, respectBackoff = true): bool {.gcsafe.} =
  ## Returns `true` when the WAL frame index is >= 3/4 full and its next
  ## capacity doubling would exceed `maxBytes`. Compaction clears the index.
  let quota = st.arena.maxBytes
  let cap = st.walFrameIndex.cap
  if quota == 0'u64 or st.dir.len == 0 or cap < QuotaCompactMinFrames or
      st.walFrameIndex.len < cap - cap div 4:
    return false
  if respectBackoff and st.autoCompactFailedAtWalBytes > 0'i64:
    return false
  let growth = uint64(cap) * uint64(sizeof(WalFrameIndexEntry))
  growth > quota or quotaUsedRamLocked(st) > quota - growth

proc shouldAutoCompactLocked(st: ptr VolumeState): bool {.inline, gcsafe.} =
  st.autoCompactWalBytes > 0 and (
    walPastLimitLocked(st, st.autoCompactWalBytes, respectBackoff = true) or
    walIndexNeedsCompactLocked(st, respectBackoff = true)
  )

proc needsCompact*(v: Volume): bool =
  ## Returns `true` when `wal.cow` has reached the compaction threshold
  ## (`max(autoCompactWalBytes, estimatedSnapshotBytes * autoCompactRatio)`) or
  ## when the WAL frame index is approaching a `maxBytes` limit,
  ## regardless of automatic-compaction failure backoff so monitors still see
  ## that compaction is needed. When `autoCompactWalBytes == 0` disables inline
  ## auto-compaction, checks against the 16 MiB default threshold so async
  ## event-loop callers can poll `needsCompact()` and schedule `compact()` on a
  ## worker thread. Returns `false` while a compaction is already running (so a
  ## polling loop never queues redundant compactions), and for read-only or
  ## closed volumes. After an explicit `compact()` fails, back off before retrying.
  if v.raw.isNil:
    return false
  withLock v.raw.lock:
    if v.raw.closed or v.raw.readOnly or v.raw.compactInProgress:
      return false
    let step =
      if v.raw.autoCompactWalBytes > 0: v.raw.autoCompactWalBytes
      else: DefaultCompactWalBytes
    return walPastLimitLocked(v.raw, step, respectBackoff = false) or
      walIndexNeedsCompactLocked(v.raw, respectBackoff = false)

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

when defined(cowFaultHooks):
  var gLockedPendingFrees: Atomic[uint64]

  proc resetLockedPendingFrees*() {.gcsafe.} =
    gLockedPendingFrees.store(0'u64, moRelease)

  proc lastLockedPendingFrees*(): uint64 {.gcsafe.} =
    gLockedPendingFrees.load(moAcquire)

proc finishFlushedFrameLocked(
    st: ptr VolumeState,
    frame: openArray[byte],
    meta: FlushedFrameMeta,
    outEvents: ptr VolumeHookEvents,
    outNeedAutoCompact: ptr bool,
    outFreedPending: ptr CBuf = nil,
) {.gcsafe.} =
  ## Updates WAL metadata, emits `outEvents.flush`, and triggers or flags
  ## auto-compaction after a flushed frame has been appended. Caller holds `st.lock`.
  st.walSize += int64(frame.len)
  markWalWrittenLocked(st, meta.nextSeq, synced = meta.markSynced)
  recordWalFrameOffsetLocked(st, meta.nextSeq, meta.frameStart, frame)
  let flushedPendingBytes = st.pendingOps.buf.len
  st.pendingOps.clear()
  if not outFreedPending.isNil and st.pendingOps.buf.cap > 1024 * 1024:
    # Detach oversized buffer so `cFree` runs strictly outside `st.lock`.
    outFreedPending[] = st.pendingOps.buf
    st.pendingOps.buf = default(CBuf)
  elif st.dir.len == 0 and st.arena.maxBytes > 0'u64:
    # On quota-bounded RAM volumes, `ramWal` now holds the flushed bytes and
    # both buffer capacities count against `maxBytes`, so free `pendingOps`.
    st.pendingOps.buf.freeBuf()
  else:
    when defined(cowFaultHooks):
      if st.pendingOps.buf.cap > 1024 * 1024:
        discard gLockedPendingFrees.fetchAdd(1'u64, moRelaxed)
    st.pendingOps.buf.shrinkAfterFlush(flushedPendingBytes)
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
        bump(st.counters.autoCompactFailures)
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
  ## WAL frame copy/CRC32C, disk WAL write/`osSync`/`fsyncDir`, and oversized
  ## pending-buffer frees so readers never stall on O(pending bytes) work.
  var emptySyncOnly = false
  var needWalSync = false
  var walDirSynced = false
  var target: WalCheckTarget
  var isDisk = false
  var opsFlushed = 0
  var nextSeq = 0'u64
  var lineageId = 0'u64
  var pendingData: ptr UncheckedArray[byte] = nil
  var pendingLen = 0

  withLock st.lock:
    if st.closed:
      return err(volClosedErr())
    if not allowClosingFromHook and isClosedForCallerLocked(st):
      return err(cowErr(cowClosed, "volume is closing"))
    ?checkWalFlushableLocked(st)
    isDisk = st.dir.len > 0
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
      lineageId = st.lineageId
      pendingData = st.pendingOps.buf.data
      pendingLen = st.pendingOps.buf.len

  if emptySyncOnly:
    return flushEmptyDiskUnderWriteLock(st, target, needWalSync, walDirSynced, outEvents)

  # `writeLock` keeps `pendingOps` immutable while `st.lock` is released so
  # concurrent readers never wait on O(pending bytes) frame copy + CRC32C.
  let frame = ?buildWalFrameFromRawOps(
    nextSeq, lineageId, opsFlushed, pendingData, pendingLen,
    timestampNs = liveFrameTimestampNs(),
  )
  var freedPending: CBuf
  defer: freedPending.freeBuf()
  if not isDisk:
    withLock st.lock:
      let frameStart = int64(st.ramWal.len)
      st.ramWal.addBytes(frame)
      finishFlushedFrameLocked(
        st, frame,
        FlushedFrameMeta(
          frameStart: frameStart, opsFlushed: opsFlushed, nextSeq: nextSeq,
          markSynced: true, eventSynced: sync, allowAutoCompact: allowAutoCompact,
        ),
        outEvents = outEvents, outNeedAutoCompact = outNeedAutoCompact,
        outFreedPending = addr freedPending,
      )
    return ok(nextSeq)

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
      outFreedPending = addr freedPending,
    )
  ok(nextSeq)

proc sealForCloseUnderWriteLock(
    st: ptr VolumeState, outEvents: ptr VolumeHookEvents = nil
): Result[uint64, CowError] {.gcsafe.} =
  ## Persists all buffered `durManual` writes during `close()`. Caller holds
  ## `writeLock` from `acquireWriteLockWaitCompact`. When buffered ops exceed a
  ## single 4 GiB WAL frame, falls back to `compactLocked` (`snapshot.cow`)
  ## instead of losing the writes with `cowFull`.
  withLock st.lock:
    if st.dir.len > 0 and not st.closed and not st.walPoisoned and
        st.pendingOps.count > 0 and not canPreFlushLocked(st):
      return compactLocked(st, outEvents = outEvents)
  flushUnderWriteLock(st, sync = true, outEvents = outEvents)

