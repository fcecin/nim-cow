# ==============================================================================
# SegmentStore Append, Sync, Sealing (`sealIndex`/`sealSegment`) & `appendAuto`
# ==============================================================================
# Included by `cow/segments.nim` (module-private visibility).
#
# Invariants:
# - All writes, seals, and automatic rotations execute under `writeLock` without
#   holding `st.lock` across blocking disk I/O or `fsync`.
# - Partial write failures roll back to `preSize`; failed `fsync` poisons the
#   segment writer (Linux `fsyncgate`) until reopened or dropped.
# ==============================================================================

# --- Append & sync (checked raw OS descriptors, rollback & poison guard) -----

const SmallRecordWriteBytes = 4096
  ## Payloads up to this size are coalesced with their header(s) on the stack
  ## into a single `write` syscall; larger payloads skip the extra copy.

func segPendingDropErr(segId: uint64): CowError {.inline.} =
  cowErr(
    cowIo,
    "segment " & $segId & " has a pending drop marker; retry dropSegment before appending",
  )

func segRecordTooLargeErr(): CowError {.inline.} =
  cowErr(cowFull, "record exceeds maximum 4 GiB segment limit")

proc poisonSegWriterUnderWriteLock(st: ptr SegmentStoreState, segId: uint64) {.inline, gcsafe.} =
  ## Closes the active write descriptor and marks `segId` poisoned and unsynced
  ## (`fsyncgate`) under `st.lock`. Caller holds `st.writeLock`.
  closeWriteUnderWriteLock(st)
  withLock st.lock:
    markSegPoisonedLocked(st, segId)
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx >= 0:
      st.datSizes[datIdx].synced = false

proc ensureWriteOpenUnderWriteLock(
    st: ptr SegmentStoreState,
    dir: string,
    verifyExternal: bool,
    tracked: Opt[SegSizeEntry],
    segId: uint64,
): Result[bool, CowError] {.gcsafe.} =
  ## Opens or reuses `st.writeFile` for `segId` under `st.writeLock` with
  ## `st.lock` unlocked so concurrent `SegmentStore.read()` calls never stall.
  ## Returns `true` if a new empty segment file was just opened.
  var isNewFile = false
  if verifyExternal:
    if ?fileExistsStrict(dropMarkerPath(dir, segId)):
      return err(segPendingDropErr(segId))
  if st.writeFile.open and st.writeSegId == segId:
    return ok(false)
  closeWriteUnderWriteLock(st)
  if tracked.isNone and st.hasUnsyncedDropUnlink:
    # Flush any prior un-fsynced `unlink(.drop)` before creating a fresh
    # segment file so a resurrected `.drop` can never wipe a new incarnation.
    ?fsyncDir(dir)
    markDirSyncedUnderWriteLock(st)
  let path = datPath(dir, segId)
  let fRes = openOsFile(path, if tracked.isSome: omAppendExisting else: omAppendCreate)
  if fRes.isErr:
    if tracked.isSome:
      return err(trackedDataErr(fRes.error, path))
    return err(fRes.error)
  var f = fRes.value
  let szRes = osFileSize(f)
  if szRes.isErr:
    closeOsFile(f)
    return err(szRes.error)
  let sz = uint64(max(0'i64, szRes.value))
  var segIdent = SegIdentity()
  if tracked.isSome:
    let entry = tracked.get
    segIdent = entryIdentity(entry)
    st.writeSize = entry.size
  elif sz == 0'u64:
    segIdent = SegIdentity(incarnation: newRandomId64(), tailTruncCount: 0'u32)
    st.writeSize = 0'u64
    isNewFile = true
  else:
    closeOsFile(f)
    return err(cowErr(cowCorrupt, "unexpected nonempty segment file " & path))
  st.writeFile = f
  st.writeSegId = segId
  st.writeIdent = segIdent
  # A tracked segment whose directory entry is already durable needs no repeat `fsyncDir`.
  st.writeDirSynced = tracked.isSome and tracked.get.dirSynced
  ok(isNewFile)

proc rollbackSegAppendUnderWriteLock(
    st: ptr SegmentStoreState, dir: string, segId: uint64, preSize: uint64
) {.gcsafe.} =
  ## Rolls back a failed disk append under `st.writeLock` with `st.lock` unlocked,
  ## acquiring `st.lock` only if rollback/sync fails and requires segment poisoning.
  if st.writeFile.open:
    if osTruncate(st.writeFile, int64(preSize)).isOk:
      if osSync(st.writeFile).isOk:
        return
      # fsyncgate: never retry fsync on a fresh fd after an osSync error.
      poisonSegWriterUnderWriteLock(st, segId)
      return
    closeWriteUnderWriteLock(st)
  if truncateFileInPlace(datPath(dir, segId), int64(preSize), sync = true).isErr:
    withLock st.lock:
      markSegPoisonedLocked(st, segId)

type
  SegWriteSpan = object
    preSize: uint64
    offset: uint32
    nextSize: uint64

  AppendOutcome = object
    loc: SegmentLoc
    appEv: SegmentAppendEvent
    reservedAppendHook: bool

proc makeAppendOutcomeLocked(
    st: ptr SegmentStoreState, segId: uint64, loc: SegmentLoc, segDataBytes: uint64,
    sync: bool,
): AppendOutcome {.inline, gcsafe.} =
  result.loc = loc
  if not st.hooks.onAppend.isNil and reserveHookLocked(st, allowDuringClosing = false):
    result.reservedAppendHook = true
    result.appEv = SegmentAppendEvent(
      segId: segId,
      loc: loc,
      segDataBytes: segDataBytes,
      totalBytes: st.trackedBytes,
      segmentCount: st.datSizes.len,
      synced: sync,
    )

proc appendRamLocked(
    st: ptr SegmentStoreState,
    segId: uint64,
    data: openArray[byte],
    sync: bool,
    payloadLen, crc: uint32,
): Result[AppendOutcome, CowError] {.gcsafe.} =
  if findBySegId(st.ramIdx, segId) >= 0:
    return err(segSealedAppendErr(segId))
  var idx = findBySegId(st.ramData, segId)
  let curLen = if idx < 0: SegHeaderSize else: st.ramData[idx].buf.len
  if uint64(curLen) + uint64(SegRecordHeaderSize) + uint64(data.len) > MaxSegmentBytes:
    return err(segFullErr())
  var segIdent = SegIdentity()
  if idx < 0:
    segIdent = SegIdentity(incarnation: newRandomId64(), tailTruncCount: 0'u32)
    var entry = RamSegEntry(segId: segId)
    let hdrBytes = makeDataHeader(segIdent)
    entry.buf.addBytes(hdrBytes)
    idx = insertRamSegLocked(st.ramData, entry)
  else:
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx >= 0 and st.datSizes[datIdx].incarnation != 0'u64:
      segIdent = entryIdentity(st.datSizes[datIdx])
    elif st.ramData[idx].buf.len >= SegHeaderSize:
      let pr = parseDataHeader(
        st.ramData[idx].buf.data.toOpenArray(0, SegHeaderSize - 1),
        "segment " & $segId,
      )
      if pr.isOk:
        segIdent = pr.value
  let off = uint32(curLen)
  let recHdrBytes = buildRecordHeader(payloadLen, segIdent.tailTruncCount, crc)
  st.ramData[idx].buf.addBytes(recHdrBytes)
  if data.len > 0:
    st.ramData[idx].buf.addBytes(data)
  let nextLen = uint64(st.ramData[idx].buf.len)
  setDatIdentityLocked(st, segId, nextLen, segIdent, synced = sync)
  let loc = SegmentLoc(
    fSegId: segId, fOffset: off, fLen: payloadLen, fIncarnation: segIdent.incarnation,
    fPayloadCrc: crc, fTailTruncCount: segIdent.tailTruncCount,
  )
  ok(makeAppendOutcomeLocked(st, segId, loc, nextLen, sync))

proc writeNewSegmentFirstRecordUnderWriteLock(
    st: ptr SegmentStoreState, dir: string, segId: uint64,
    recHdrBytes: array[SegRecordHeaderSize, byte], data: openArray[byte],
): Result[SegWriteSpan, CowError] {.gcsafe.} =
  let totalNew = uint64(SegHeaderSize) + uint64(SegRecordHeaderSize) + uint64(data.len)
  if totalNew > MaxSegmentBytes:
    closeWriteUnderWriteLock(st)
    return err(segFullErr())
  let span = SegWriteSpan(preSize: 0'u64, offset: uint32(SegHeaderSize), nextSize: totalNew)
  let hdrBytes = makeDataHeader(st.writeIdent)
  var w: Result[void, CowError]
  if data.len <= SmallRecordWriteBytes:
    var stackNew: array[SegHeaderSize + SegRecordHeaderSize + SmallRecordWriteBytes, byte]
    copyMem(addr stackNew[0], unsafeAddr hdrBytes[0], SegHeaderSize)
    copyMem(addr stackNew[SegHeaderSize], unsafeAddr recHdrBytes[0], SegRecordHeaderSize)
    if data.len > 0:
      copyMem(addr stackNew[SegHeaderSize + SegRecordHeaderSize], unsafeAddr data[0], data.len)
    w = osWriteAll(st.writeFile, stackNew.toOpenArray(0, int(totalNew) - 1))
  else:
    var combined = newSeq[byte](int(totalNew))
    copyMem(addr combined[0], unsafeAddr hdrBytes[0], SegHeaderSize)
    copyMem(addr combined[SegHeaderSize], unsafeAddr recHdrBytes[0], SegRecordHeaderSize)
    copyMem(addr combined[SegHeaderSize + SegRecordHeaderSize], unsafeAddr data[0], data.len)
    w = osWriteAll(st.writeFile, combined)
  if w.isErr:
    rollbackSegAppendUnderWriteLock(st, dir, segId, 0'u64)
    closeWriteUnderWriteLock(st)
    return err(w.error)
  ok(span)

proc writeExistingSegmentRecordUnderWriteLock(
    st: ptr SegmentStoreState, dir: string, segId: uint64, verifyExternal: bool,
    recHdrBytes: array[SegRecordHeaderSize, byte], data: openArray[byte],
): Result[SegWriteSpan, CowError] {.gcsafe.} =
  if verifyExternal:
    let expected = SegSizeEntry(
      segId: segId, size: st.writeSize,
      incarnation: st.writeIdent.incarnation, tailTruncCount: st.writeIdent.tailTruncCount,
    )
    let verified = verifyDataFile(st.writeFile, datPath(dir, segId), expected)
    if verified.isErr:
      closeWriteUnderWriteLock(st)
      return err(verified.error)
    when defined(windows):
      # Reading a header on a synchronous Windows handle moves its file pointer.
      ?st.writeFile.seekAppendEnd()
  if st.writeSize + uint64(SegRecordHeaderSize) + uint64(data.len) > MaxSegmentBytes:
    return err(segFullErr())
  let preSize = st.writeSize
  let span = SegWriteSpan(
    preSize: preSize,
    offset: uint32(preSize),
    nextSize: preSize + uint64(SegRecordHeaderSize) + uint64(data.len),
  )
  if data.len <= SmallRecordWriteBytes:
    var stackRec: array[SegRecordHeaderSize + SmallRecordWriteBytes, byte]
    copyMem(addr stackRec[0], unsafeAddr recHdrBytes[0], SegRecordHeaderSize)
    if data.len > 0:
      copyMem(addr stackRec[SegRecordHeaderSize], unsafeAddr data[0], data.len)
    let w = osWriteAll(st.writeFile, stackRec.toOpenArray(0, SegRecordHeaderSize + data.len - 1))
    if w.isErr:
      rollbackSegAppendUnderWriteLock(st, dir, segId, preSize)
      return err(w.error)
  else:
    let hdrWrite = osWriteAll(st.writeFile, recHdrBytes)
    if hdrWrite.isErr:
      rollbackSegAppendUnderWriteLock(st, dir, segId, preSize)
      return err(hdrWrite.error)
    let payloadWrite = osWriteAll(st.writeFile, data)
    if payloadWrite.isErr:
      rollbackSegAppendUnderWriteLock(st, dir, segId, preSize)
      return err(payloadWrite.error)
  ok(span)

type DiskAppendPlan = object
  dir: string
  verifyExternal: bool
  tracked: Opt[SegSizeEntry]

proc planAppendLocked(
    st: ptr SegmentStoreState,
    segId: uint64,
    data: openArray[byte],
    sync: bool,
    payloadLen, crc: uint32,
    plan: var DiskAppendPlan,
    ramOutcome: var AppendOutcome,
): Result[bool, CowError] {.gcsafe.} =
  ## Validates `append` under `st.lock`. For RAM stores, executes `appendRamLocked`
  ## and returns `ok(false)`; for disk stores, publishes `inFlightAppendTargetSize`,
  ## populates `plan`, and returns `ok(true)`.
  withLock st.lock:
    if st.closeState != csOpen:
      return err(segClosedErr())
    if isSegPoisonedLocked(st, segId):
      return err(segRecoveryErr(segId, "appending"))
    plan.dir = st.dir.toString()
    if plan.dir.len == 0:
      ramOutcome = ?appendRamLocked(st, segId, data, sync, payloadLen, crc)
      return ok(false)
    plan.verifyExternal = st.verifyExternalChanges
    if findBySegId(st.idxSizes, segId) >= 0:
      return err(segSealedAppendErr(segId))
    if not plan.verifyExternal and isSegPendingDropLocked(st, segId):
      return err(segPendingDropErr(segId))
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx >= 0:
      plan.tracked = Opt.some(st.datSizes[datIdx])
    let targetSize =
      if plan.tracked.isSome: plan.tracked.get.size + uint64(SegRecordHeaderSize) + uint64(data.len)
      else: uint64(SegHeaderSize) + uint64(SegRecordHeaderSize) + uint64(data.len)
    if targetSize > MaxSegmentBytes:
      return err(segFullErr())
    st.inFlightAppendSegId = segId
    st.inFlightAppendTargetSize = targetSize
  ok(true)

proc appendUnderWriteLock(
    st: ptr SegmentStoreState,
    segId: uint64,
    data: openArray[byte],
    sync: bool,
    payloadLen, crc: uint32,
): Result[AppendOutcome, CowError] {.gcsafe.} =
  ## Writes one record of `append`. The caller holds `st.writeLock` and not
  ## `st.lock`.
  var plan: DiskAppendPlan
  var ramOutcome: AppendOutcome
  if not ?planAppendLocked(st, segId, data, sync, payloadLen, crc, plan, ramOutcome):
    return ok(ramOutcome)
  var inFlightSet = true
  defer:
    if inFlightSet:
      withLock st.lock:
        st.inFlightAppendTargetSize = 0'u64

  if plan.verifyExternal:
    let sealed = ?fileExistsStrict(idxPath(plan.dir, segId))
    if sealed:
      return err(segSealedAppendErr(segId))
  let isNewFile = ?ensureWriteOpenUnderWriteLock(st, plan.dir, plan.verifyExternal, plan.tracked, segId)
  # Every record stamps the segment's current `tailTruncCount`.
  let recHdrBytes = buildRecordHeader(payloadLen, st.writeIdent.tailTruncCount, crc)
  if sync and not st.writeDirSynced:
    # Sync the segment file's directory entry before writing any bytes so
    # an `fsyncDir` error leaves zero uncommitted bytes and needs zero rollback.
    let dr = fsyncDir(plan.dir)
    if dr.isErr:
      if isNewFile:
        closeWriteUnderWriteLock(st)
      return err(dr.error)
    st.writeDirSynced = true
    markDirSyncedUnderWriteLock(st)
  let span =
    if isNewFile:
      ?writeNewSegmentFirstRecordUnderWriteLock(st, plan.dir, segId, recHdrBytes, data)
    else:
      ?writeExistingSegmentRecordUnderWriteLock(
        st, plan.dir, segId, plan.verifyExternal, recHdrBytes, data
      )
  if sync:
    let sr = osSync(st.writeFile)
    if sr.isErr:
      # fsyncgate (Linux): after an fsync error, dirty pages from earlier
      # unflushed appends (or the newly written segment header) may have been
      # evicted and the fd error cleared. Always poison & close the writer.
      rollbackSegAppendUnderWriteLock(st, plan.dir, segId, span.preSize)
      poisonSegWriterUnderWriteLock(st, segId)
      return err(wrapErr(sr.error, "segment append sync failed"))
  st.writeSize = span.nextSize
  let segIdent = st.writeIdent
  var outcome: AppendOutcome
  withLock st.lock:
    st.inFlightAppendTargetSize = 0'u64
    inFlightSet = false
    setDatIdentityLocked(st, segId, st.writeSize, segIdent, synced = sync)
    let loc = SegmentLoc(
      fSegId: segId, fOffset: span.offset, fLen: payloadLen, fIncarnation: segIdent.incarnation,
      fPayloadCrc: crc, fTailTruncCount: segIdent.tailTruncCount,
    )
    outcome = makeAppendOutcomeLocked(st, segId, loc, st.writeSize, sync)
  ok(outcome)

proc append*(
    s: SegmentStore, segId: uint64, data: openArray[byte]
): Result[SegmentLoc, CowError] =
  ## Appends one CRC32C-framed record to segment `segId` and returns its 32-byte
  ## `SegmentLoc`. Rolls back partial writes cleanly on `ENOSPC` / I/O error
  ## (and poisons the segment against subsequent appends if rollback fails).
  ##
  ## Durability follows `SegmentStoreConfig.durability`: `durSync` calls `fsync`
  ## before returning; `durBuffered` (default) writes to the OS page cache until
  ## `syncSegment()`, `syncAll()`, `sealIndex(sync = true)`, or `closeChecked()`.
  ##
  ## Disk I/O (`write`, `fsync`, `fsyncDir`) runs under the outer `writeLock`
  ## with the inner state lock unlocked so concurrent `read()` calls never stall.
  ##
  ## `SegmentHooks.onBeforeAppend` runs first, outside the store locks. If it
  ## fails, the record is not written and a retry cannot duplicate it.
  ##
  ## The record header holds the segment `tailTruncCount` as `truncGen`. The
  ## returned locator holds the record CRC and the same `tailTruncCount`, so
  ## that `read` can detect a locator of a record that a later tail repair
  ## cut.
  if s.raw.isNil:
    return err(segNilErr())
  if s.raw.readOnly:
    return err(segReadOnlyErr())
  if uint64(data.len) > MaxRecordPayloadBytes:
    return err(segRecordTooLargeErr())
  let payloadLen = uint32(data.len)
  let crc = computeRecordCrc(payloadLen, data)
  let sync = s.raw.syncEachAppend
  if not s.raw.hooks.onBeforeAppend.isNil:
    var reservedBefore = false
    withLock s.raw.lock:
      if s.raw.closeState != csOpen:
        return err(segClosedErr())
      reservedBefore = reserveHookLocked(s.raw, allowDuringClosing = false)
    if reservedBefore:
      let hr = withReservedSegHook(s.raw):
        s.raw.hooks.onBeforeAppend(s.raw.hooks.ctx, s, segId)
      ?hr
  var outcome: AppendOutcome
  withLock s.raw.writeLock:
    outcome = ?appendUnderWriteLock(s.raw, segId, data, sync, payloadLen, crc)
  if outcome.reservedAppendHook:
    let hr = withReservedSegHook(s.raw):
      s.raw.hooks.onAppend(s.raw.hooks.ctx, s, outcome.appEv)
    ?hr
  ok(outcome.loc)

proc append*(
    s: SegmentStore, segId: uint64, val: string
): Result[SegmentLoc, CowError] =
  ## String convenience overload for `append`.
  s.append(segId, val.toOpenArrayByte(0, val.len - 1))

proc syncSegmentUnderWriteLock(
    st: ptr SegmentStoreState, segId: uint64, reservedSyncHook: var bool, reserveHook = true
): Result[void, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and not `st.lock`. Sets
  ## `reservedSyncHook` when the caller must fire `onSync` after it releases
  ## `writeLock`. With `reserveHook = false` it reserves no hook call.
  var dir = ""
  var expected: SegSizeEntry
  var verifyExternal = false
  var isDisk = false
  withLock st.lock:
    if isClosedForCallerLocked(st):
      return err(segClosedErr())
    if isSegPoisonedLocked(st, segId):
      return err(segRecoveryErr(segId, "syncing"))
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx < 0:
      return ok()
    dir = st.dir.toString()
    if dir.len == 0:
      st.datSizes[datIdx].synced = true
      if reserveHook and not st.hooks.onSync.isNil:
        reservedSyncHook = reserveHookLocked(st, allowDuringClosing = true)
    else:
      expected = st.datSizes[datIdx]
      verifyExternal = st.verifyExternalChanges
      isDisk = true
  if isDisk:
    ?checkSegmentDiskUnderWriteLock(
      st,
      datPath(dir, segId),
      expected,
      sync = true,
      verifyExternal = verifyExternal,
    )
    ?fsyncDir(dir)
    st.hasUnsyncedDropUnlink = false
    if st.writeFile.open and st.writeSegId == segId:
      st.writeDirSynced = true
    withLock st.lock:
      markAllDatDirSyncedLocked(st)
      let datIdx = findBySegId(st.datSizes, segId)
      if datIdx >= 0:
        st.datSizes[datIdx].synced = true
        st.datSizes[datIdx].syncedBytes = st.datSizes[datIdx].size
      if reserveHook and not st.hooks.onSync.isNil:
        reservedSyncHook = reserveHookLocked(st, allowDuringClosing = true)
  ok()

proc syncSegment*(s: SegmentStore, segId: uint64): Result[void, CowError] =
  ## Flushes & fsyncs segment `segId` (whether active or rotated, on both POSIX
  ## and Windows) and syncs its directory entry. Unknown or dropped IDs are
  ## harmless, but a missing or changed file for a tracked ID is an error.
  ##
  ## Runs `osSync` and `fsyncDir` under `writeLock` with the inner state lock
  ## unlocked so concurrent `read()` calls never stall on `fsync()`.
  if s.raw.isNil:
    return err(segNilErr())
  if s.raw.readOnly:
    return err(segReadOnlyErr())
  var reservedSyncHook = false
  var res: Result[void, CowError]
  withLock s.raw.writeLock:
    res = syncSegmentUnderWriteLock(s.raw, segId, reservedSyncHook)
  if reservedSyncHook:
    withReservedSegHook(s.raw):
      s.raw.hooks.onSync(s.raw.hooks.ctx, s, segId)
  res

proc syncSealedSegUnlocked(
    st: ptr SegmentStoreState,
    dir: string,
    e: SegSizeEntry,
    verifyExternal: bool,
    outSynced: var bool,
): Result[void, CowError] {.gcsafe.} =
  ## Syncs one sealed `.dat` file outside `writeLock` and `st.lock` under
  ## `activeReads` protection. Skips silently if the segment was concurrently
  ## dropped, replaced, or already synced. Poisons the segment on `osSync` error.
  outSynced = false
  withLock st.lock:
    when defined(windows):
      waitWinReadDrainLocked(st)
    if isClosedForCallerLocked(st):
      return err(segClosedErr())
    if isSegPoisonedLocked(st, e.segId):
      return err(segRecoveryErr(e.segId, "syncing"))
    let datIdx = findBySegId(st.datSizes, e.segId)
    if datIdx < 0 or st.datSizes[datIdx].synced or
        st.datSizes[datIdx].incarnation != e.incarnation or
        st.datSizes[datIdx].datEpoch != e.datEpoch or
        st.datSizes[datIdx].size != e.size:
      return ok()
    inc st.activeReads
  defer:
    releaseActiveRead(st)

  let path = datPath(dir, e.segId)
  let mode = when defined(windows): omReadWrite else: omRead
  let opened = openOsFile(path, mode)
  if opened.isErr:
    if opened.error.kind == cowNotFound:
      var stillSame = false
      withLock st.lock:
        let datIdx = findBySegId(st.datSizes, e.segId)
        stillSame = datIdx >= 0 and
          st.datSizes[datIdx].incarnation == e.incarnation and
          st.datSizes[datIdx].datEpoch == e.datEpoch
      if not stillSame:
        return ok()
    return err(trackedDataErr(opened.error, path))
  var f = opened.value
  defer:
    closeOsFile(f)
  if verifyExternal:
    let verified = verifyDataFile(f, path, e)
    if verified.isErr:
      var stillSame = false
      withLock st.lock:
        let datIdx = findBySegId(st.datSizes, e.segId)
        stillSame = datIdx >= 0 and
          st.datSizes[datIdx].incarnation == e.incarnation and
          st.datSizes[datIdx].datEpoch == e.datEpoch
      if not stillSame:
        return ok()
      return err(verified.error)
  let sr = osSync(f)
  if sr.isErr:
    withLock st.lock:
      markSegPoisonedLocked(st, e.segId)
    return err(sr.error)
  outSynced = true
  ok()

proc syncAll*(s: SegmentStore): Result[int, CowError] =
  ## Syncs every segment that has bytes `fsync` did not make durable and returns
  ## how many it synced. Sealed segments sync outside `writeLock` so concurrent
  ## `append()` calls do not stall after reopening a large cold archive;
  ## unsealed segments and a single directory `fsync` run under `writeLock`.
  ## It tries every segment, then returns the first error. A poisoned segment
  ## is an error (`cowIo`) until recovery. Fires `onSync` once per synced
  ## segment after releasing `writeLock`, reserving each call just before
  ## dispatch so a callback can close the store cleanly. Also syncs the
  ## directory if a `writeMeta` or a `deleteMeta` left it not synced.
  if s.raw.isNil:
    return err(segNilErr())
  if s.raw.readOnly:
    return err(segReadOnlyErr())
  let st = s.raw
  retainSegRef(st)
  defer:
    dropSegRef(st)
  var synced: seq[uint64]
  var count = 0
  var firstErr = Opt.none(CowError)

  # Phase 1: sync dirty sealed segments outside `writeLock` (immutable files).
  var dir = ""
  var verifyExternal = false
  var sealedTargets: seq[SegSizeEntry]
  withLock st.lock:
    if isClosedForCallerLocked(st):
      return err(segClosedErr())
    dir = st.dir.toString()
    verifyExternal = st.verifyExternalChanges
    if dir.len > 0:
      for i in 0 ..< st.datSizes.len:
        let e = st.datSizes[i]
        if not e.synced and findBySegId(st.idxSizes, e.segId) >= 0:
          sealedTargets.add(e)

  var syncedSealed: seq[SegSizeEntry]
  if dir.len > 0 and sealedTargets.len > 0:
    syncedSealed = newSeqOfCap[SegSizeEntry](sealedTargets.len)
    for e in sealedTargets:
      var didSync = false
      let r = syncSealedSegUnlocked(st, dir, e, verifyExternal, didSync)
      if r.isErr:
        if firstErr.isNone:
          firstErr = Opt.some(r.error)
        if r.error.kind == cowClosed:
          break
      elif didSync:
        syncedSealed.add(e)

  # Phase 2: sync remaining dirty (unsealed / newly sealed) segments + ONE `fsyncDir`.
  withLock st.writeLock:
    var ramDone = false
    var unsealedTargets: seq[SegSizeEntry]
    var metaUnsynced = false
    var dropUnsynced = false
    var sealedDoneSet = initHashSet[uint64](syncedSealed.len)
    for e in syncedSealed:
      sealedDoneSet.incl(e.segId)
    withLock st.lock:
      if isClosedForCallerLocked(st):
        return err(segClosedErr())
      dir = st.dir.toString()
      verifyExternal = st.verifyExternalChanges
      if dir.len == 0:
        for i in 0 ..< st.datSizes.len:
          if not st.datSizes[i].synced:
            let sid = st.datSizes[i].segId
            if isSegPoisonedLocked(st, sid):
              if firstErr.isNone:
                firstErr = Opt.some(segRecoveryErr(sid, "syncing"))
              continue
            st.datSizes[i].synced = true
            inc count
            synced.add(sid)
        ramDone = true
      else:
        for i in 0 ..< st.datSizes.len:
          let e = st.datSizes[i]
          if not e.synced and e.segId notin sealedDoneSet:
            if isSegPoisonedLocked(st, e.segId):
              if firstErr.isNone:
                firstErr = Opt.some(segRecoveryErr(e.segId, "syncing"))
              continue
            unsealedTargets.add(e)
        metaUnsynced = not st.metaDirSynced
        dropUnsynced = st.hasUnsyncedDropUnlink
    if not ramDone:
      var syncedUnsealed = newSeqOfCap[SegSizeEntry](unsealedTargets.len)
      for e in unsealedTargets:
        let r = checkSegmentDiskUnderWriteLock(
          st, datPath(dir, e.segId), e, sync = true, verifyExternal = verifyExternal
        )
        if r.isErr:
          if firstErr.isNone:
            firstErr = Opt.some(r.error)
        else:
          syncedUnsealed.add(e)
      if syncedSealed.len > 0 or syncedUnsealed.len > 0 or metaUnsynced or dropUnsynced:
        let dr = fsyncDir(dir)
        if dr.isErr:
          if firstErr.isNone:
            firstErr = Opt.some(dr.error)
        else:
          st.hasUnsyncedDropUnlink = false
          if st.writeFile.open:
            st.writeDirSynced = true
          withLock st.lock:
            st.metaDirSynced = true
            markAllDatDirSyncedLocked(st)
            for e in syncedSealed:
              let datIdx = findBySegId(st.datSizes, e.segId)
              if datIdx >= 0 and not st.datSizes[datIdx].synced and
                  st.datSizes[datIdx].incarnation == e.incarnation and
                  st.datSizes[datIdx].datEpoch == e.datEpoch and
                  st.datSizes[datIdx].size == e.size:
                st.datSizes[datIdx].synced = true
                st.datSizes[datIdx].syncedBytes = st.datSizes[datIdx].size
                inc count
                synced.add(e.segId)
            for e in syncedUnsealed:
              let datIdx = findBySegId(st.datSizes, e.segId)
              if datIdx >= 0:
                st.datSizes[datIdx].synced = true
                st.datSizes[datIdx].syncedBytes = st.datSizes[datIdx].size
                inc count
                synced.add(e.segId)

  for segId in synced:
    var reserved = false
    withLock st.lock:
      # `allowDuringClosing` lets `syncAll` in `onClose` (on the closing
      # thread) fire `onSync`. Another thread whose `syncAll` ends while the
      # store closes must not fire `onSync` at the same time as `onClose`.
      if not isClosedForCallerLocked(st) and not st.hooks.onSync.isNil:
        reserved = reserveHookLocked(st, allowDuringClosing = true)
    if not reserved:
      break
    withReservedSegHook(st):
      st.hooks.onSync(st.hooks.ctx, s, segId)
  if firstErr.isSome:
    return err(firstErr.get())
  ok(count)

# --- Sidecar index (`.idx`) sealing ------------------------------------------

proc sealIndexDiskUnderWriteLock(
    st: ptr SegmentStoreState,
    dir: string,
    segId: uint64,
    entry: SegSizeEntry,
    framed: openArray[byte],
    sync: bool,
    reservedSealHook: var bool,
): Result[void, CowError] {.gcsafe.} =
  ## Unlocked-on-`st.lock` disk sealing pipeline: syncs `.dat` + parent dir
  ## first, writes & fsyncs `.idx.tmp`, atomically renames to `.idx` (with
  ## Windows NTFS reader drain), optionally fsyncs the directory, and reserves
  ## `onSealIndex`.
  var sealRes: Result[void, CowError] = ok()
  if ?fileExistsStrict(dropMarkerPath(dir, segId)):
    return err(
      cowErr(
        cowIo,
        "segment " & $segId & " has a pending drop marker; retry dropSegment",
      )
    )
  # Important: once `.idx` appears on disk, `seg_<id>.dat` is permanently
  # sealed and refuses torn-tail repair on reopen. Therefore `.dat` bytes
  # AND `.dat`'s directory entry must be durable on platter before `.idx`
  # is atomically renamed into place — even when `sealIndex(..., sync=false)`.
  let needDatSync = sync or not entry.synced
  ?checkSegmentDiskUnderWriteLock(
    st, datPath(dir, segId), entry, sync = needDatSync, verifyExternal = true
  )
  if not entry.dirSynced:
    ?fsyncDir(dir)
    markDirSyncedUnderWriteLock(st)
  if needDatSync:
    withLock st.lock:
      let datIdx = findBySegId(st.datSizes, segId)
      if datIdx >= 0:
        st.datSizes[datIdx].syncedBytes = st.datSizes[datIdx].size
  if st.writeFile.open and st.writeSegId == segId:
    closeWriteUnderWriteLock(st)
  let tmpIdxPath = idxTmpPath(dir, segId)
  let dstIdxPath = idxPath(dir, segId)
  # Always fsync the temp `.idx` before atomic rename (matching `atomicWriteFile`)
  # so a power loss never leaves a 0-byte live `.idx` file on disk.
  let wr = writeAllBytes(tmpIdxPath, framed, sync = true)
  if wr.isErr:
    discard unlinkFileSafe(tmpIdxPath)
    return wr
  when defined(windows):
    # On Windows NTFS, MoveFileExW(..., MOVEFILE_REPLACE_EXISTING) fails with
    # ERROR_ACCESS_DENIED if any concurrent reader holds a HANDLE to `dstIdxPath`.
    # Keep the slow temp write+fsync unlocked on `st.lock`, then drain
    # in-flight pure readers under `writeLock` via `winReadDrainWaiters` for
    # only the fast atomic rename + tracked size update (zero livelock/rewrite).
    block winRenameIdx:
      beginWinReadDrainUnderWriteLock(st)
      defer:
        endWinReadDrainLocked(st)
      if st.closed:
        discard unlinkFileSafe(tmpIdxPath)
        return err(segClosedErr())
      # Close any cached `.idx` handle before `MoveFileExW` replaces `dstIdxPath`
      # (`st.lock` stays held so no new reader can reopen it before the rename).
      closeIdxReadForSegLocked(st, segId)
      ?renameFileAtomic(tmpIdxPath, dstIdxPath)
      setIdxSizeLocked(st, segId, uint64(framed.len))
  else:
    ?renameFileAtomic(tmpIdxPath, dstIdxPath)
    # Update tracked index size immediately once rename makes `.idx` live on disk
    # so trailing `fsyncDir` EIO cannot desync `segmentBytes` / `totalBytes`.
    withLock st.lock:
      closeIdxReadForSegLocked(st, segId)
      setIdxSizeLocked(st, segId, uint64(framed.len))
  if sync:
    let dr = fsyncDir(dir)
    if dr.isErr:
      sealRes = dr
    else:
      st.hasUnsyncedDropUnlink = false
  withLock st.lock:
    if sync and sealRes.isOk:
      markAllDatDirSyncedLocked(st)
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx >= 0:
      let didSync = sync and sealRes.isOk
      st.datSizes[datIdx].synced = didSync
      st.datSizes[datIdx].syncedBytes = st.datSizes[datIdx].size
    if not st.hooks.onSealIndex.isNil:
      reservedSealHook = reserveHookLocked(st, allowDuringClosing = true)
  sealRes

proc sealIndexUnderWriteLock(
    st: ptr SegmentStoreState,
    segId: uint64,
    idxData: openArray[byte],
    sync: bool,
    reservedSealHook: var bool,
    framedLen: var int,
): Result[void, CowError] {.gcsafe.} =
  ## Core of `sealIndex`. The caller holds `st.writeLock` and not
  ## `st.lock`, and fires `onSealIndex` after it releases `writeLock` when
  ## `reservedSealHook` is set.
  var framed: seq[byte]
  defer:
    framedLen = framed.len
  var dir = ""
  var expected: SegSizeEntry
  var isDisk = false
  withLock st.lock:
    if isClosedForCallerLocked(st):
      return err(segClosedErr())
    if isSegPoisonedLocked(st, segId):
      return err(segRecoveryErr(segId, "sealing"))
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx < 0:
      return err(segNotFoundErr(segId))
    if st.datSizes[datIdx].incarnation == 0'u64:
      return err(segInvalidHeaderErr(segId))
    dir = st.dir.toString()
    expected = st.datSizes[datIdx]
    isDisk = dir.len > 0
  # Encode and CRC32C-seal the `.idx` body under `writeLock` with `st.lock`
  # unlocked so concurrent `read()` calls never stall on multi-megabyte indexes.
  framed = encodeIdxFrame(
    expected.incarnation, expected.size, expected.tailTruncCount, idxData
  )
  if isDisk:
    return sealIndexDiskUnderWriteLock(st, dir, segId, expected, framed, sync, reservedSealHook)
  withLock st.lock:
    if isClosedForCallerLocked(st):
      return err(segClosedErr())
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx < 0:
      return err(segNotFoundErr(segId))
    let idx = findBySegId(st.ramIdx, segId)
    if idx >= 0:
      st.ramIdx[idx].buf.clear()
      st.ramIdx[idx].buf.addBytes(framed)
    else:
      var entry = RamSegEntry(segId: segId)
      entry.buf.addBytes(framed)
      discard insertRamSegLocked(st.ramIdx, entry)
    setIdxSizeLocked(st, segId, uint64(framed.len))
    st.datSizes[datIdx].synced = sync
    if not st.hooks.onSealIndex.isNil:
      reservedSealHook = reserveHookLocked(st, allowDuringClosing = true)
  ok()

proc sealIndex*(
    s: SegmentStore, segId: uint64, idxData: openArray[byte], sync = true
): Result[void, CowError] =
  ## Seals an existing segment by fsyncing & closing its `.dat` file (even if its
  ## write handle was rotated away) and atomically writing its CRC32C-protected
  ## `.idx` sidecar (`tmp -> fsync -> rename -> fsyncDir`).
  ##
  ## Disk I/O (`osSync`, temp write, rename, `fsyncDir`) runs under `writeLock`
  ## with the inner state lock unlocked so concurrent `read()` calls never stall.
  if s.raw.isNil:
    return err(segNilErr())
  if s.raw.readOnly:
    return err(segReadOnlyErr())
  var reservedSealHook = false
  var framedLen = 0
  var sealRes: Result[void, CowError]
  withLock s.raw.writeLock:
    sealRes = sealIndexUnderWriteLock(s.raw, segId, idxData, sync, reservedSealHook, framedLen)
  if reservedSealHook:
    withReservedSegHook(s.raw):
      s.raw.hooks.onSealIndex(s.raw.hooks.ctx, s, segId, uint64(framedLen))
  sealRes

# --- Automatic segment rotation (`appendAuto`) ---------------------------------

type AutoTarget = object
  segId: uint64    ## Segment that gets the record.
  sealSeg: uint64  ## Full segment that `appendAuto` seals first when `hasSealSeg`.
  hasSealSeg: bool ## True iff `sealSeg` must be sealed before appending (allows segment `0`).

proc firstIdWithoutPendingDropLocked(
    st: ptr SegmentStoreState, startId: uint64
): Result[uint64, CowError] {.gcsafe.} =
  ## Returns the first segment ID >= `startId` with no pending drop marker.
  var id = startId
  while isSegPendingDropLocked(st, id):
    if id == high(uint64):
      return err(cowErr(cowFull, "segment IDs are exhausted"))
    inc id
  ok(id)

proc chooseAutoTargetLocked(
    st: ptr SegmentStoreState, recBytes: uint64
): Result[AutoTarget, CowError] {.gcsafe.} =
  ## Caller holds `st.lock`. `recBytes` is the record size with its header.
  ## The record goes to the highest segment `h` if `h` is not sealed, not
  ## dropped, and is empty or stays within `targetSegmentBytes` with the
  ## record. Else it goes to `h + 1` (skipping any IDs with pending drops), and
  ## a full `h` is sealed first when `sealOnRotate` is set.
  if st.datSizes.len == 0:
    let firstId = ?firstIdWithoutPendingDropLocked(st, 1'u64)
    return ok(AutoTarget(segId: firstId))
  let last = st.datSizes[st.datSizes.len - 1]
  let h = last.segId
  let usable = findBySegId(st.idxSizes, h) < 0 and not isSegPendingDropLocked(st, h)
  if usable:
    let used = max(last.size, uint64(SegHeaderSize))
    let hasRecords = last.size > uint64(SegHeaderSize)
    let limit = if hasRecords: st.targetSegmentBytes else: MaxSegmentBytes
    if recBytes <= limit and used <= limit - recBytes:
      return ok(AutoTarget(segId: h))
  if h == high(uint64):
    return err(cowErr(cowFull, "segment IDs are exhausted"))
  let doSeal = usable and st.sealOnRotate
  let nextId = ?firstIdWithoutPendingDropLocked(st, h + 1'u64)
  ok(AutoTarget(segId: nextId, sealSeg: if doSeal: h else: 0'u64, hasSealSeg: doSeal))

type AutoAppendOutcome = object
  app: AppendOutcome
  sealedSeg: uint64
  reservedSealHook: bool
  sealFramedLen: int

proc appendAutoUnderWriteLock(
    st: ptr SegmentStoreState,
    data: openArray[byte],
    sync: bool,
    payloadLen, crc: uint32,
    hookSegId: Opt[uint64],
    outcome: var AutoAppendOutcome,
): Result[bool, CowError] {.gcsafe.} =
  ## Executes one attempt of `appendAuto` under `st.writeLock` (not
  ## `st.lock`). Returns `ok(false)` if `onBeforeAppend` must re-run because
  ## the chosen target segment changed before `writeLock` was acquired.
  var target: AutoTarget
  withLock st.lock:
    if st.closeState != csOpen:
      return err(segClosedErr())
    target = ?chooseAutoTargetLocked(
      st, uint64(SegRecordHeaderSize) + uint64(payloadLen)
    )
    if hookSegId.isSome and hookSegId.get() != target.segId:
      return ok(false)
  if target.hasSealSeg:
    # A sealed segment must be durable so reopen can skip scanning it.
    let sr = sealIndexUnderWriteLock(
      st, target.sealSeg, [], sync = true, outcome.reservedSealHook, outcome.sealFramedLen
    )
    if outcome.reservedSealHook:
      outcome.sealedSeg = target.sealSeg
    if sr.isErr:
      return err(sr.error)
  outcome.app = ?appendUnderWriteLock(st, target.segId, data, sync, payloadLen, crc)
  ok(true)

proc appendAuto*(
    s: SegmentStore, data: openArray[byte]
): Result[SegmentLoc, CowError] =
  ## Appends one record like `append`, choosing the target segment
  ## automatically. Writes to the highest segment unless it is sealed, pending
  ## drop, or adding this record would exceed `SegmentStoreConfig.targetSegmentBytes`
  ## (64 MiB default) or the 4 GiB segment limit, in which case it advances to
  ## the next segment ID. A record larger than `targetSegmentBytes` is placed
  ## alone in an empty segment; an empty store starts at segment `1`.
  ##
  ## Durability follows `SegmentStoreConfig.durability` (`durSync` calls `fsync`
  ## on each append; `durBuffered` buffers until rotation seal, `syncSegment()`,
  ## `syncAll()`, or `closeChecked()`).
  ##
  ## When `SegmentStoreConfig.sealOnRotate` is enabled (the default), the full
  ## segment is sealed via `sealSegment(sync = true)` before writing the first
  ## record of the next segment so reopens skip scanning it. If sealing fails,
  ## the record is not written and the error is returned.
  ##
  ## Segment selection, rotation seal, and append execute under a single
  ## `writeLock` hold on the calling thread (no background thread), preventing
  ## concurrent callers from overfilling or writing into a freshly sealed
  ## segment. Works on disk and RAM stores and fires the same hooks as `append`
  ## and `sealSegment`.
  if s.raw.isNil:
    return err(segNilErr())
  if s.raw.readOnly:
    return err(segReadOnlyErr())
  if uint64(data.len) > MaxRecordPayloadBytes:
    return err(segRecordTooLargeErr())
  let payloadLen = uint32(data.len)
  let crc = computeRecordCrc(payloadLen, data)
  let sync = s.raw.syncEachAppend
  var outcome: AutoAppendOutcome
  let hasBefore = not s.raw.hooks.onBeforeAppend.isNil
  var res: Result[bool, CowError]
  while true:
    var hookSegId = Opt.none(uint64)
    if hasBefore:
      var reservedBefore = false
      var peek: Result[AutoTarget, CowError]
      withLock s.raw.lock:
        if s.raw.closeState != csOpen:
          return err(segClosedErr())
        peek = chooseAutoTargetLocked(s.raw, uint64(SegRecordHeaderSize) + uint64(payloadLen))
        if peek.isOk:
          reservedBefore = reserveHookLocked(s.raw, allowDuringClosing = false)
      if peek.isErr:
        return err(peek.error)
      hookSegId = Opt.some(peek.value.segId)
      if reservedBefore:
        let hr = withReservedSegHook(s.raw):
          s.raw.hooks.onBeforeAppend(s.raw.hooks.ctx, s, peek.value.segId)
        ?hr
    withLock s.raw.writeLock:
      res = appendAutoUnderWriteLock(
        s.raw, data, sync, payloadLen, crc, hookSegId, outcome
      )
    if res.isErr or res.value:
      break
  template fireSealHook() =
    if outcome.reservedSealHook:
      withReservedSegHook(s.raw):
        s.raw.hooks.onSealIndex(s.raw.hooks.ctx, s, outcome.sealedSeg, uint64(outcome.sealFramedLen))
  var appendHookRes = Result[void, CowError].ok()
  if outcome.app.reservedAppendHook:
    # Enter the `onAppend` hook scope before invoking `onSealIndex` so a
    # `closeChecked()` inside `onSealIndex` counts both reservations on this
    # thread and never deadlocks waiting for its own unentered `onAppend`.
    withReservedSegHook(s.raw):
      fireSealHook()
      var closedByCallback = false
      withLock s.raw.lock:
        closedByCallback = s.raw.closeState == csClosed
      if not closedByCallback:
        appendHookRes = s.raw.hooks.onAppend(s.raw.hooks.ctx, s, outcome.app.appEv)
  else:
    fireSealHook()
  if res.isErr:
    return err(res.error)
  ?appendHookRes
  ok(outcome.app.loc)

# --- String & empty-index convenience overloads ------------------------------

proc appendAuto*(s: SegmentStore, val: string): Result[SegmentLoc, CowError] =
  ## String convenience overload for `appendAuto`.
  s.appendAuto(val.toOpenArrayByte(0, val.len - 1))

proc sealIndex*(
    s: SegmentStore, segId: uint64, idxData: string, sync = true
): Result[void, CowError] =
  ## String convenience overload for `sealIndex`.
  s.sealIndex(segId, idxData.toOpenArrayByte(0, idxData.len - 1), sync = sync)

proc sealSegment*(s: SegmentStore, segId: uint64, sync = true): Result[void, CowError] =
  ## Seals `segId` with an empty `.idx` body (`sealIndex(segId, [], sync)`),
  ## so that `openSegmentStore` skips its recovery scan.
  var empty: array[0, byte]
  s.sealIndex(segId, empty, sync = sync)
