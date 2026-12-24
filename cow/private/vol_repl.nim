# ==============================================================================
# Volume Hot Backup, Replication, Snapshot Install & Frame Decoding
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility).
#
# Invariants:
# - `backupTo` streams a consistent `CSNP` image unlocked from an O(1) snapshot.
# - `exportFrames` / `applyFrames` enforce strict sequence continuity and lineage
#   matching (supporting `stopAtSeq` point-in-time recovery).
# - `applySnapshot` / `applySnapshotFromFile` stage crash-atomically via
#   `rollback.cow` so crashes mid-install land cleanly on old or new history.
# ==============================================================================

# --- Hot Backup, Replication & Time-Travel ----------------------------------

proc checkBackupTargetIo(volDir, dest: string): Result[void, CowError] {.gcsafe.} =
  ## Refuses a `backupTo` target that names a file of the volume in `volDir`
  ## under any path, for example through a symbolic link to the directory,
  ## another letter case or a hard link. It also refuses the directory itself. The names are compared without letter
  ## case, because a filesystem that ignores letter case maps both names to
  ## one file.
  let refuse = err(cowErr(cowInvalidArg, "backup path `" & dest & "` names a file of the volume"))
  let volId = ?pathIdentity(volDir)
  let parentId = ?pathIdentity(parentDirOrDot(dest))
  if volId.isSome and parentId.isSome and volId.get() == parentId.get():
    let name = toLowerAscii(extractFilename(dest))
    for owned in VolumeOwnedFileNames:
      if name == owned:
        return refuse
  let destId = ?pathIdentity(dest)
  if destId.isSome:
    let dstIdent = destId.get()
    if volId.isSome and volId.get() == dstIdent:
      return refuse
    for owned in VolumeOwnedFileNames:
      let origIdent = ?pathIdentity(volDir / owned)
      if origIdent.isSome and origIdent.get() == dstIdent:
        return refuse
  ok()

proc sealForImageUnderWriteLock(
    st: ptr VolumeState, sync: bool, hookEvents: var VolumeHookEvents
): Result[void, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock`. An image must match a WAL frame sequence.
  ## Thus this seals the unflushed writes (and, with `sync = true`, the frames
  ## that `fsync` has not made durable) with one `flush(sync = sync)`. A
  ## read-only volume never writes.
  var needFlush = false
  withLock st.lock:
    if st.closed or st.hooksClosingDone or isClosedForCallerLocked(st):
      return err(volClosedErr())
    needFlush = not st.readOnly and st.trackWal and
      (st.pendingOps.count > 0 or (sync and st.dir.len > 0 and not st.walSynced))
  if needFlush:
    discard ?flushUnderWriteLock(st, sync = sync, allowAutoCompact = false, outEvents = addr hookEvents)
  ok()

proc pinLiveImageLocked(st: ptr VolumeState, pin: var PinnedSnapshot): Result[void, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and `st.lock`, after
  ## `sealForImageUnderWriteLock`. Pins an internal snapshot of the live
  ## state at the last written frame. Release it with `unpinSnapshot`.
  if st.closed:
    return err(volClosedErr())
  if st.pendingOps.count > 0:
    return err(cowErr(cowIo, "unflushed writes remain after the image flush"))
  pin = pinSnapshotLocked(st)
  ok()

proc backupTo*(v: Volume, destPath: string, sync = true): Result[uint64, CowError] =
  ## Hot online backup: writes the live state as a CRC32C-verified `CSNP`
  ## snapshot file at `destPath` and returns its sequence number. It pins an
  ## O(1) internal snapshot and streams it through the 64 KiB `compact()` writer
  ## to a unique temporary file beside `destPath`, `fsync`s it (`sync = true`),
  ## renames it to `destPath`, and syncs the parent directory (`sync = true`). The stream
  ## holds no volume lock, so concurrent readers and writers do not stall,
  ## and it never truncates, compacts or renames `wal.cow` or `snapshot.cow`.
  ##
  ## The image must match a WAL frame sequence. Thus, if the volume holds
  ## unflushed writes (or, with `sync = true`, frames that `fsync` has not
  ## made durable), `backupTo` first seals them with one `flush(sync = sync)`
  ## and fires `onFlush`, like `compact()`. A read-only volume never writes.
  ## Works on disk, read-only and RAM volumes. Restore the image with
  ## `applySnapshotFromFile`, or open it as the `snapshot.cow` of a new
  ## directory.
  ##
  ## `destPath` must not name a file that this volume owns, also through a
  ## symbolic link, a hard link or another letter case (`cowInvalidArg`).
  ## The temporary file is `destPath & ".tmp." & <16 random hex digits>`. It
  ## is a new file (`O_EXCL` on POSIX, `CREATE_NEW` on Windows), so it never
  ## writes through an existing name. On error, `backupTo` removes only the
  ## temporary file that it made.
  if v.raw.isNil:
    return err(volNilErr())
  if destPath.len == 0:
    return err(cowErr(cowInvalidArg, "backup path is empty"))
  let dest = ?resolveAbsPath(destPath)
  let st = v.raw
  if st.dir.len > 0:
    ?checkBackupTargetIo(st.dir.toString(), dest)
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)

  var hookPlan: PostWriteHookPlan
  var pin: PinnedSnapshot
  acquire(st.writeLock)
  block pinPhase:
    defer:
      release(st.writeLock)
    ?sealForImageUnderWriteLock(st, sync, hookPlan.hookEvents)
    withLock st.lock:
      ?pinLiveImageLocked(st, pin)
      reservePostMutationHooksLocked(st, hookPlan)
  defer:
    unpinSnapshot(st, pin)
  if hookPlan.reservedHooks:
    discard runPostMutationAutoCompactAndHooks(v, hookPlan)

  # A new random name for each try. The exclusive create fails on a name that
  # exists, so a retry never removes a file of another writer.
  var tmpPath = ""
  var streamed: Result[SnapStreamResult, CowError]
  for attempt in 0 ..< MaxStagingCreateRetries:
    tmpPath = randomStagingPath(dest)
    streamed = streamPinnedSnapshotToFile(
      st, pin, tmpPath, sync = sync, createMode = omCreateExclusive
    )
    if streamed.isOk:
      break
    let exists = fileExistsStrict(tmpPath)
    if exists.isErr or not exists.value:
      break
  if streamed.isErr:
    return err(streamed.error)
  ?renameFileAtomic(tmpPath, dest)
  if sync:
    ?fsyncParentDir(dest)
  ok(pin.frameSeq)

proc copySnapshotImage*(
    srcPath, destPath: string, volDir = "", sync = true
): Result[uint64, CowError] {.gcsafe.} =
  ## Internal helper for `cowctl backup`: verifies header + full-file CRC32C of
  ## an existing `CSNP` snapshot image at `srcPath` and atomically copies it to
  ## `destPath` through a 64 KiB buffer (O(1) RAM), refusing targets that alias
  ## `volDir`'s owned files or `srcPath` itself.
  if destPath.len == 0:
    return err(cowErr(cowInvalidArg, "backup path is empty"))
  let dest = ?resolveAbsPath(destPath)
  if volDir.len > 0:
    ?checkBackupTargetIo(volDir, dest)
  else:
    let srcId = ?pathIdentity(srcPath)
    let dstId = ?pathIdentity(dest)
    if srcId.isSome and dstId.isSome and srcId.get() == dstId.get():
      return err(cowErr(cowInvalidArg, "backup path `" & dest & "` names the source snapshot image"))

  var sf = ?openOsFile(srcPath, omRead)
  defer: closeOsFile(sf)
  let fileLen = ?osFileSize(sf)
  var hdr: SnapshotHeader
  var hdrBytes: array[SnapHeaderSize, byte]
  ?streamReadSnapshotHeader(sf, fileLen, hdr, hdrBytes)
  if fileLen < int64(SnapMinSize):
    return err(snapTooShortErr())

  var tmpPath = ""
  var df: OsFile
  var created = false
  var createErr = Opt.none(CowError)
  for _ in 0 ..< MaxStagingCreateRetries:
    tmpPath = randomStagingPath(dest)
    let opened = openOsFile(tmpPath, omCreateExclusive)
    if opened.isOk:
      df = opened.value
      created = true
      break
    createErr = Opt.some(opened.error)
    let exists = fileExistsStrict(tmpPath)
    if exists.isErr or not exists.value:
      break
  if not created:
    return err(createErr.get(cowErr(cowIo, "cannot create backup staging file")))

  var okTmp = false
  defer:
    if df.open:
      closeOsFile(df)
    if not okTmp:
      discard unlinkFileSafe(tmpPath)

  ?osWriteAll(df, hdrBytes)
  var buf = newSeq[byte](StreamBufCap)
  let bodyEnd = fileLen - 4'i64
  var crc = snapCrcSeed(hdrBytes)
  var pos = int64(SnapHeaderSize)
  while pos < bodyEnd:
    let n = int(min(bodyEnd - pos, int64(buf.len)))
    ?osPreadExact(sf, addr buf[0], n, pos)
    crc = crc32cUpdate(crc, buf.toOpenArray(0, n - 1))
    ?osWriteAll(df, buf.toOpenArray(0, n - 1))
    pos += int64(n)
  var footer: array[4, byte]
  ?osPreadExact(sf, addr footer[0], 4, bodyEnd)
  if (not crc) != storedSnapshotCrc(footer):
    return err(snapChecksumErr())
  ?osWriteAll(df, footer)
  if sync:
    ?osSync(df)
  closeOsFile(df)
  ?renameFileAtomic(tmpPath, dest)
  okTmp = true
  if sync:
    ?fsyncParentDir(dest)
  ok(hdr.lastFrameSeq)

type
  WalExport* = object
    ## WAL frames that `exportFrames` returns.
    bytes*: seq[byte] ## Raw CRC32C-framed WAL frames. `applyFrames` applies them.
    lastSeq*: uint64  ## Sequence number of the last frame in `bytes` (`sinceSeq` if empty).

  SnapshotExport* = object
    ## A snapshot image that `exportSnapshot` returns.
    bytes*: seq[byte] ## A `CSNP` snapshot image. `applySnapshot` installs it.
    snapSeq*: uint64  ## Sequence number of the last WAL frame in the image.

type WalExportPlan = object
  isDisk: bool
  empty: bool
  walFilePath: string
  targetEndSeq: uint64
  walSize: int64
  startOff: int64
  endOff: int64
  haveFastRange: bool
  idxLo: int
  idxHi: int
  frameIdx: seq[WalFrameIndexEntry]
  ramBuf: seq[byte]
  ramFallbackBuf: seq[byte]

proc planWalExportLocked(
    st: ptr VolumeState,
    sinceSeq: uint64,
    includeUnsynced: bool,
    maxBytes: int64,
    plan: var WalExportPlan,
    copyIdxNow = true,
): Result[void, CowError] {.gcsafe.} =
  ## Caller holds `st.lock`. Validates `sinceSeq`, computes the export limit
  ## and fast-path WAL slice bounds in O(log F) when `maxBytes <= 0`, and
  ## records `[idxLo, idxHi)` (copying immediately only when `copyIdxNow`).
  if st.closed:
    return err(volClosedErr())
  if st.walPoisoned:
    return err(walRecoveryErr())
  if sinceSeq < st.snapBase.lastFrameSeq:
    return err(
      cowErr(
        cowSeqGap,
        "WAL compacted past sinceSeq #" & $sinceSeq &
        " (walBaseSeq=" & $st.snapBase.lastFrameSeq & "); snapshot catch-up required",
      )
    )
  if sinceSeq > st.writtenFrameSeq:
    return err(
      cowErr(
        cowSeqGap,
        "sinceSeq #" & $sinceSeq & " exceeds writtenFrameSeq #" & $st.writtenFrameSeq,
      )
    )
  let limitSeq =
    if includeUnsynced: st.writtenFrameSeq
    else: st.durableFrameSeq
  if sinceSeq >= limitSeq:
    plan.empty = true
    return ok()

  plan.targetEndSeq = limitSeq
  plan.walSize = st.walSize
  plan.isDisk = st.dir.len > 0
  if plan.isDisk:
    plan.walFilePath = walPath(st.dir.toString())

  let idxLen = st.walFrameIndex.len
  if idxLen > 0:
    let lo =
      if sinceSeq < high(uint64): lowerBoundWalIndexLocked(st, sinceSeq + 1'u64)
      else: idxLen
    if lo < idxLen and st.walFrameIndex[lo].seqNo == sinceSeq + 1'u64 and
        st.walFrameIndex[idxLen - 1].seqNo >= plan.targetEndSeq:
      plan.startOff = st.walFrameIndex[lo].fileOff
      var i = lo
      var budgetEnd = plan.targetEndSeq
      if maxBytes <= 0'i64:
        # Unbounded export: binary-search upper bound in O(log F) under `st.lock`.
        i =
          if plan.targetEndSeq < high(uint64):
            lowerBoundWalIndexLocked(st, plan.targetEndSeq + 1'u64)
          else:
            idxLen
        if i > lo:
          let lastE = st.walFrameIndex[i - 1]
          budgetEnd = lastE.seqNo
          plan.endOff = lastE.fileOff + int64(lastE.frameLen)
      else:
        var total = 0'i64
        while i < idxLen and st.walFrameIndex[i].seqNo <= plan.targetEndSeq:
          let e = st.walFrameIndex[i]
          let fl = int64(e.frameLen)
          if total > 0'i64 and total + fl > maxBytes:
            break
          total += fl
          budgetEnd = e.seqNo
          plan.endOff = e.fileOff + fl
          inc i
      plan.idxLo = lo
      plan.idxHi = i
      plan.targetEndSeq = budgetEnd
      plan.haveFastRange = i > lo
    elif lo < idxLen:
      plan.idxLo = lo
      plan.idxHi = idxLen
    else:
      plan.idxLo = idxLen - 1
      plan.idxHi = idxLen

    if copyIdxNow and plan.idxHi > plan.idxLo:
      let copyLen = plan.idxHi - plan.idxLo
      plan.frameIdx = newSeqUninit[WalFrameIndexEntry](copyLen)
      copyMem(
        addr plan.frameIdx[0],
        addr st.walFrameIndex.data[plan.idxLo],
        copyLen * sizeof(WalFrameIndexEntry),
      )

  if not plan.isDisk:
    if plan.haveFastRange and plan.startOff >= 0'i64 and plan.endOff > plan.startOff and
        plan.endOff <= int64(st.ramWal.len):
      let n = int(plan.endOff - plan.startOff)
      plan.ramBuf = newSeq[byte](n)
      copyMem(addr plan.ramBuf[0], addr st.ramWal.data[int(plan.startOff)], n)
    else:
      plan.ramFallbackBuf = st.ramWal.toSeq()
  ok()

proc copyWalFrameIndexChunked(
    st: ptr VolumeState,
    plan: var WalExportPlan,
    stopOnReplacer: bool,
): bool {.gcsafe.} =
  ## Copies `st.walFrameIndex[plan.idxLo ..< plan.idxHi]` into `plan.frameIdx`
  ## in 4,096-entry `st.lock` chunks (allocating `plan.frameIdx` outside
  ## `st.lock`) so `exportFrames(maxBytes = 0)` over millions of frames never
  ## stalls concurrent readers. Returns `false` if interrupted by close or
  ## concurrent file replacement (`stopOnReplacer = true`).
  let copyLen = plan.idxHi - plan.idxLo
  if copyLen <= 0:
    return true
  const ChunkEntries = 4096
  plan.frameIdx = newSeqUninit[WalFrameIndexEntry](copyLen)
  var copied = 0
  while copied < copyLen:
    let chunk = min(ChunkEntries, copyLen - copied)
    var okChunk = true
    withLock st.lock:
      if st.closed or (stopOnReplacer and st.diskReplacers > 0) or
          plan.idxLo + copied + chunk > st.walFrameIndex.len:
        okChunk = false
      else:
        copyMem(
          addr plan.frameIdx[copied],
          addr st.walFrameIndex.data[plan.idxLo + copied],
          chunk * sizeof(WalFrameIndexEntry),
        )
    if not okChunk:
      plan.frameIdx.setLen(0)
      return false
    copied += chunk
    if copied < copyLen:
      yieldBetweenReleaseBatches()
  true

proc readFileRangeGatedIo(
    path: string,
    startOff, length, exactFileSize: int64,
    gate: ptr ScrubGate,
    outBuf: var seq[byte],
    clampToEof = false,
): Result[bool, CowError] {.gcsafe.} =
  ## Reads `[startOff, startOff + length)` from `path` in 64 KiB steps outside
  ## `writeLock` and `st.lock`, checking `scrubMustStop(gate)` before each step.
  ## Returns `ok(false)` when `path` does not exist; enforces `fileLen == exactFileSize`
  ## when `exactFileSize >= 0`. When `clampToEof = true`, stops at `fileLen`
  ## instead of erroring on a shorter file.
  if scrubMustStop(gate):
    return err(scrubStoppedErr())
  let fOpt = ?openOsFileIfExists(path, omRead)
  if fOpt.isNone:
    return ok(false)
  var f = fOpt.get()
  defer: closeOsFile(f)
  let fileLen = ?osFileSize(f)
  if exactFileSize >= 0'i64 and fileLen != exactFileSize:
    return err(
      cowErr(
        cowCorrupt,
        "file size changed for `" & path & "` (expected " & $exactFileSize & ", got " & $fileLen & ")",
      )
    )
  if startOff < 0'i64 or length < 0'i64:
    return err(cowErr(cowCorrupt, "file `" & path & "` is shorter than tracked size"))
  let effLen =
    if clampToEof:
      if startOff >= fileLen: 0'i64 else: min(length, fileLen - startOff)
    else:
      if startOff > fileLen - length:
        return err(cowErr(cowCorrupt, "file `" & path & "` is shorter than tracked size"))
      length
  if uint64(effLen) > uint64(high(int)):
    return err(cowErr(cowUnsupportedFormat, "export slice exceeds platform memory limit"))
  outBuf = newSeqUninit[byte](int(effLen))
  var off = 0'i64
  while off < effLen:
    if scrubMustStop(gate):
      return err(scrubStoppedErr())
    let n = int(min(int64(StreamBufCap), effLen - off))
    ?osPreadExact(f, addr outBuf[int(off)], n, startOff + off)
    off += int64(n)
  ok(true)

proc releaseDiskScrub(st: ptr VolumeState) {.inline, gcsafe.} =
  withLock st.lock:
    dec st.diskScrubs
    if st.diskScrubs == 0:
      broadcast(st.scrubCond)

when defined(cowFaultHooks):
  var gLastExportFramesBufAddr: Atomic[uint]
  var gLastReplStagedReservedCount: Atomic[int]

  proc lastExportFramesBufAddr*(): uint {.gcsafe.} =
    gLastExportFramesBufAddr.load(moAcquire)

  proc lastReplStagedReservedCount*(): int {.gcsafe.} =
    gLastReplStagedReservedCount.load(moAcquire)

proc executeWalExportDisk(
    st: ptr VolumeState,
    plan: WalExportPlan,
    sinceSeq: uint64,
    maxBytes: int64,
    gate: ptr ScrubGate,
    releaseScrubAfterIo = false,
): Result[WalExport, CowError] {.gcsafe.} =
  ## Reads WAL bytes (under `diskScrubs` when `releaseScrubAfterIo = true`),
  ## releases `diskScrubs` BEFORE CPU-bound CRC32C slicing so concurrent
  ## compactions do not wait on CRC work, and surfaces on-disk WAL damage via
  ## `bitRotDetected` + diagnostic `cowSeqGap` without re-reading the whole WAL.
  var scrubReleased = not releaseScrubAfterIo
  defer:
    if not scrubReleased:
      releaseDiskScrub(st)

  template releaseScrubNow() =
    if not scrubReleased:
      scrubReleased = true
      releaseDiskScrub(st)

  template fastSliceOk(sl: untyped, bufLen: int): bool =
    sl.bytesLen > 0 and sl.bytesLen == bufLen and sl.slicedFirstSeq == sinceSeq + 1'u64 and
      sl.lastSeq == plan.targetEndSeq

  template fallbackSliceOk(sl: untyped): bool =
    sl.bytes.len > 0 and sl.slicedFirstSeq == sinceSeq + 1'u64 and
      (sl.lastSeq == plan.targetEndSeq or (sl.budgetCut and sl.lastSeq < plan.targetEndSeq))

  if plan.haveFastRange and plan.startOff >= 0'i64 and plan.endOff > plan.startOff and
      plan.endOff <= plan.walSize and (plan.endOff - plan.startOff) <= int64(high(int)):
    var tailBuf: seq[byte]
    let pr = readFileRangeGatedIo(
      plan.walFilePath, plan.startOff, plan.endOff - plan.startOff,
      exactFileSize = -1'i64, gate, tailBuf,
    )
    if not gate.isNil and gate.stopped:
      return err(scrubStoppedErr())
    if pr.isOk and pr.value:
      releaseScrubNow()
      let sliced = sliceWalFramesAfter(
        tailBuf, sinceSeq, plan.frameIdx, stopAtSeq = plan.targetEndSeq, checkOnly = true
      )
      if fastSliceOk(sliced, tailBuf.len):
        when defined(cowFaultHooks):
          if tailBuf.len > 0:
            gLastExportFramesBufAddr.store(cast[uint](addr tailBuf[0]), moRelease)
        return ok(WalExport(bytes: move(tailBuf), lastSeq: sliced.lastSeq))
      # Tracked range bytes existed on disk but failed CRC/continuity/identity:
      # record on-disk damage and avoid re-reading the entire WAL.
      withLock st.lock:
        inc st.bitRotDetected
      let badSeq =
        if sliced.bytesLen == 0 or sliced.slicedFirstSeq != sinceSeq + 1'u64:
          sinceSeq + 1'u64
        else:
          sliced.lastSeq + 1'u64
      return err(
        cowErr(
          cowSeqGap,
          "WAL frame #" & $badSeq & " on disk is damaged; call compact() on this volume " &
          "before a restart, and send a snapshot to the follower",
        )
      )

  var walBytes: seq[byte]
  let fr = readFileRangeGatedIo(
    plan.walFilePath, 0'i64, plan.walSize, exactFileSize = -1'i64, gate, walBytes,
    clampToEof = true,
  )
  releaseScrubNow()
  if fr.isErr:
    return err(fr.error)
  if not fr.value:
    walBytes.setLen(0)
  let sliced = sliceWalFramesAfter(
    walBytes, sinceSeq, plan.frameIdx, stopAtSeq = plan.targetEndSeq, maxBytes = maxBytes
  )
  if not fallbackSliceOk(sliced):
    return err(
      cowErr(
        cowSeqGap,
        "WAL does not contain continuous frames starting at #" & $(sinceSeq + 1'u64) &
        "; snapshot catch-up required",
      )
    )
  ok(WalExport(bytes: sliced.bytes, lastSeq: sliced.lastSeq))

proc exportFrames*(
    v: Volume, sinceSeq: uint64 = 0'u64, includeUnsynced = false, maxBytes = 0'i64
): Result[WalExport, CowError] =
  ## Exports raw CRC32C-framed WAL bytes for the frames after `sinceSeq`,
  ## together with the exact `lastSeq` captured atomically under the volume lock
  ## (avoiding the race of reading `v.stats()` after export). Ship `bytes` to
  ## a follower with `applyFrames`, and pass `lastSeq` as the next `sinceSeq`.
  ##
  ## * By default it exports only frames that `fsync` made durable
  ##   (`<= stats().durableFrameSeq`), so a follower never receives a frame
  ##   that a power loss on the leader can still erase. Set
  ##   `includeUnsynced = true` to also export frames written with
  ##   `flush(sync = false)` (up to `stats().writtenFrameSeq`).
  ## * `maxBytes > 0` stops before the frame that would make the result larger
  ##   than `maxBytes`. The result always holds at least one complete frame
  ##   when a frame is available, even if that frame is larger than `maxBytes`.
  ## * If `sinceSeq` is not before the export limit, the result is empty and
  ##   `lastSeq == sinceSeq`.
  ##
  ## Uses an in-memory per-frame WAL offset index so incremental shipping reads
  ## only the requested tail (`O(newBytes)` via 64 KiB chunked `pread`) outside
  ## both `writeLock` and `v.raw.lock` via the scrub gate, so concurrent
  ## readers and writers never stall. Returns `cowSeqGap` if the leader has
  ## already compacted past `sinceSeq`, or if `sinceSeq` is after the last
  ## written frame.
  if v.raw.isNil:
    return err(volNilErr())
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)

  template fastSliceOk(sl: untyped, bufLen: int): bool =
    sl.bytesLen > 0 and sl.bytesLen == bufLen and sl.slicedFirstSeq == sinceSeq + 1'u64 and
      sl.lastSeq == plan.targetEndSeq

  template fallbackSliceOk(sl: untyped): bool =
    sl.bytes.len > 0 and sl.slicedFirstSeq == sinceSeq + 1'u64 and
      (sl.lastSeq == plan.targetEndSeq or (sl.budgetCut and sl.lastSeq < plan.targetEndSeq))

  const MaxUnlockedDiskExports = 4
  var gate = ScrubGate(raw: st)
  for _ in 0 ..< MaxUnlockedDiskExports:
    var plan: WalExportPlan
    withLock st.lock:
      while st.diskReplacers > 0 and not st.closed:
        wait(st.scrubCond, st.lock)
      ?planWalExportLocked(
        st, sinceSeq, includeUnsynced, maxBytes, plan, copyIdxNow = (st.dir.len == 0)
      )
      if plan.empty:
        return ok(WalExport(lastSeq: sinceSeq))
      if plan.isDisk:
        inc st.diskScrubs
    if not plan.isDisk:
      if plan.ramBuf.len > 0:
        let sliced = sliceWalFramesAfter(
          plan.ramBuf, sinceSeq, plan.frameIdx, stopAtSeq = plan.targetEndSeq, checkOnly = true
        )
        if fastSliceOk(sliced, plan.ramBuf.len):
          when defined(cowFaultHooks):
            gLastExportFramesBufAddr.store(cast[uint](addr plan.ramBuf[0]), moRelease)
          return ok(WalExport(bytes: move(plan.ramBuf), lastSeq: sliced.lastSeq))
        withLock st.lock:
          plan.ramFallbackBuf = st.ramWal.toSeq()
      let sliced = sliceWalFramesAfter(
        plan.ramFallbackBuf, sinceSeq, plan.frameIdx, stopAtSeq = plan.targetEndSeq, maxBytes = maxBytes
      )
      if not fallbackSliceOk(sliced):
        return err(
          cowErr(
            cowSeqGap,
            "RAM WAL does not contain continuous frames starting at #" & $(sinceSeq + 1'u64) &
            "; snapshot catch-up required",
          )
        )
      return ok(WalExport(bytes: sliced.bytes, lastSeq: sliced.lastSeq))

    if not copyWalFrameIndexChunked(st, plan, stopOnReplacer = true):
      releaseDiskScrub(st)
      continue

    gate.stopped = false
    let res = executeWalExportDisk(
      st, plan, sinceSeq, maxBytes, addr gate, releaseScrubAfterIo = true
    )
    if not gate.stopped:
      return res

  # Repeated concurrent compactions/installs replaced `wal.cow`; serialize under `writeLock`.
  withLock st.writeLock:
    var plan: WalExportPlan
    withLock st.lock:
      ?planWalExportLocked(st, sinceSeq, includeUnsynced, maxBytes, plan, copyIdxNow = false)
    if plan.empty:
      return ok(WalExport(lastSeq: sinceSeq))
    if not copyWalFrameIndexChunked(st, plan, stopOnReplacer = false):
      return err(volClosedErr())
    return executeWalExportDisk(st, plan, sinceSeq, maxBytes, nil, releaseScrubAfterIo = false)

func noDurableSnapErr(): CowError {.inline.} =
  cowErr(cowNotFound, "the volume has no durable snapshot image")

func snapChangedDuringInstallErr(): CowError {.inline.} =
  cowErr(cowCorrupt, "snapshot file changed while it was installed")

proc baseSnapshotExportUnderWriteLock(st: ptr VolumeState): Result[SnapshotExport, CowError] =
  ## Caller holds `st.writeLock`. Returns the verified base snapshot
  ## (`snapshot.cow`, a committed `rollback.cow`, or the RAM snapshot) and the
  ## sequence in its header, or `cowNotFound` if the volume has none.
  var dir = ""
  var expectedSize = 0'i64
  var expectedCrc = 0'u32
  var ramOut: seq[byte]
  var snapFilePath = ""
  withLock st.lock:
    if st.closed:
      return err(volClosedErr())
    dir = st.dir.toString()
    if dir.len > 0:
      expectedSize = st.snapBase.size
      expectedCrc = st.snapBase.crc
      snapFilePath = snapOrRollbackPath(dir, st.snapFromRollback)
    else:
      ramOut = st.ramSnap.toSeq()
  var hdr: SnapshotHeader
  if dir.len == 0:
    if ramOut.len == 0:
      return err(noDurableSnapErr())
    ?checkSnapshotHeader(ramOut, hdr)
    return ok(SnapshotExport(bytes: ramOut, snapSeq: hdr.lastFrameSeq))
  let snapRead = ?readFileIfExists(snapFilePath, expectedSize = expectedSize)
  if not snapRead.exists:
    if expectedSize != 0:
      return err(missingSnapAtErr(snapFilePath))
    return err(noDurableSnapErr())
  if ?verifySnapshotCrc(snapRead.data, hdr) != expectedCrc:
    return err(snapChangedAtErr(snapFilePath))
  ok(SnapshotExport(bytes: snapRead.data, snapSeq: hdr.lastFrameSeq))

type SnapshotExportPrep = object
  hookPlan: PostWriteHookPlan
  pin: PinnedSnapshot
  pinned: bool
  estSnapBytes: int
  hasBase: bool
  fromBase: bool
  diskBase: bool
  basePath: string
  baseSize: int64
  baseCrc: uint32
  baseCurSeq: uint64
  baseLiveDurable: bool
  baseOut: SnapshotExport
  firstErr: Opt[CowError]

proc prepareSnapshotExportUnderWriteLock(
    st: ptr VolumeState, prep: var SnapshotExportPrep, doSeal = true
): Result[void, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and not `st.lock`. Seals unflushed writes,
  ## decides between returning the base snapshot (scheduling an unlocked
  ## scrub-gated read for disk `snapshot.cow`) or pinning an O(1) internal
  ## snapshot for unlocked streaming, and reserves post-flush hooks.
  if doSeal:
    ?sealForImageUnderWriteLock(st, sync = true, prep.hookPlan.hookEvents)
  var useBase = false
  var isDisk = false
  var liveDurable = false
  var curSeq = 0'u64
  withLock st.lock:
    if st.closed:
      return err(volClosedErr())
    curSeq = st.writtenFrameSeq
    isDisk = st.dir.len > 0
    # Only a volume with a WAL advances the frame sequence on every write.
    prep.hasBase = st.trackWal and
      (if isDisk: st.snapBase.size > 0'i64 else: st.ramSnap.len > 0)
    liveDurable = not st.trackWal or
      (st.pendingOps.count == 0 and st.durableFrameSeq == curSeq)
    # Never hold `diskScrubs` across an `onFlush` hook (the hook may call
    # `compact()`, `close()`, or `exportFrames()`, which wait on `diskScrubs`).
    # When the seal on disk produced a flush event, live state is durable, so
    # pin live state and stream unlocked without taking `diskScrubs`.
    let sealedOnDisk = isDisk and prep.hookPlan.hookEvents.flush.isSome
    useBase = prep.hasBase and
      ((st.snapBase.lastFrameSeq == curSeq and not sealedOnDisk) or not liveDurable)
    if useBase and isDisk:
      # Hold `diskScrubs` (caller owns `writeLock`, so `diskReplacers == 0`)
      # and read `snapshot.cow` outside `writeLock` so concurrent writers never stall.
      prep.diskBase = true
      prep.basePath = snapOrRollbackPath(st.dir.toString(), st.snapFromRollback)
      prep.baseSize = st.snapBase.size
      prep.baseCrc = st.snapBase.crc
      prep.baseCurSeq = curSeq
      prep.baseLiveDurable = liveDurable
      inc st.diskScrubs
  if useBase and not isDisk:
    let br = baseSnapshotExportUnderWriteLock(st)
    if br.isErr:
      prep.firstErr = Opt.some(br.error)
    elif br.value.snapSeq == curSeq or not liveDurable:
      prep.baseOut = br.value
      prep.fromBase = true
  elif not useBase and not liveDurable:
    prep.firstErr = Opt.some(
      cowErr(
        cowNotFound,
        "the live state holds frames that are not durable, and the volume has no snapshot image",
      )
    )
  withLock st.lock:
    if not prep.fromBase and not prep.diskBase and prep.firstErr.isNone:
      let pr = pinLiveImageLocked(st, prep.pin)
      if pr.isErr:
        prep.firstErr = Opt.some(pr.error)
      else:
        prep.pinned = true
        let est = estimatedSnapshotBytesLocked(st) + 64'u64
        prep.estSnapBytes = int(min(est, uint64(high(int))))
    if doSeal:
      reservePostMutationHooksLocked(st, prep.hookPlan)
  ok()

proc readDiskBaseSnapshotUnlocked(
    st: ptr VolumeState,
    basePath: string,
    expectedSize: int64,
    expectedCrc: uint32,
    gate: ptr ScrubGate,
    outReleasedScrub: var bool,
): Result[SnapshotExport, CowError] {.gcsafe.} =
  ## Reads a base `snapshot.cow` / `rollback.cow` file in 64 KiB scrub-gated
  ## steps outside both `writeLock` and `st.lock`, releasing `st.diskScrubs`
  ## immediately after disk I/O finishes so concurrent compactions do not wait
  ## on full-image CRC32C verification.
  var buf: seq[byte]
  let rd = readFileRangeGatedIo(
    basePath, 0'i64, expectedSize, exactFileSize = expectedSize, gate, buf
  )
  releaseDiskScrub(st)
  outReleasedScrub = true
  if rd.isErr:
    return err(rd.error)
  if not rd.value:
    if expectedSize != 0'i64:
      return err(missingSnapAtErr(basePath))
    return err(noDurableSnapErr())
  var hdr: SnapshotHeader
  if ?verifySnapshotCrc(buf, hdr) != expectedCrc:
    return err(snapChangedAtErr(basePath))
  ok(SnapshotExport(bytes: move buf, snapSeq: hdr.lastFrameSeq))

when defined(cowFaultHooks):
  var gLastExportStreamAddr: Atomic[uint]

  proc lastExportStreamAddr*(): uint {.gcsafe.} =
    gLastExportStreamAddr.load(moAcquire)

proc streamPinnedSnapshotMem(
    st: ptr VolumeState,
    pin: PinnedSnapshot,
    capHint = 0,
): Result[seq[byte], CowError] {.gcsafe.} =
  ## Streams the pinned internal snapshot `pin` (see
  ## `streamPinnedSnapshotInto`) into a pre-sized `seq[byte]`.
  var w = initSnapMemWriter(capHint = capHint)
  discard ?streamPinnedSnapshotInto(st, pin, w)
  when defined(cowFaultHooks):
    if w.mem.len > 0:
      gLastExportStreamAddr.store(cast[uint](addr w.mem[0]), moRelease)
  ok(move w.mem)

proc exportSnapshot*(v: Volume): Result[SnapshotExport, CowError] =
  ## Exports a durable `CSNP` snapshot image of the volume together with its
  ## last WAL frame sequence number. Install `bytes` on a follower with
  ## `applySnapshot`, then resume frame shipping with
  ## `exportFrames(sinceSeq = snapSeq)`.
  ##
  ## Like `backupTo`, seals any unflushed or unsynced writes with a single
  ## `flush(sync = true)` (firing `onFlush`) so the exported image matches a
  ## durable WAL sequence. Read-only volumes never write.
  ##
  ## * If the base snapshot (`snapshot.cow` or RAM snapshot) already covers the
  ##   latest frame, reads and verifies it outside `writeLock` (64 KiB gated
  ##   chunks on disk) so concurrent readers and writers never stall.
  ## * Otherwise pins an O(1) internal snapshot of live state and streams it
  ##   unlocked via the 64 KiB `compact()` writer without touching
  ##   `snapshot.cow`, so concurrent readers and writers never stall — even on
  ##   a volume that has never run `compact()`.
  ## * If live state contains unsynced frames that cannot be synced (read-only
  ##   volumes or RAM volumes after `applyFrames(persist = false)`), or if a
  ##   live block fails CRC32C (`cowBitRot`), falls back to the verified base
  ##   snapshot (the WAL preserves subsequent frames for `exportFrames`), or
  ##   returns `cowNotFound` / `cowBitRot` if no base snapshot exists.
  if v.raw.isNil:
    return err(volNilErr())
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)

  var prep: SnapshotExportPrep
  withLock st.writeLock:
    ?prepareSnapshotExportUnderWriteLock(st, prep, doSeal = true)
  var releasedDiskScrub = not prep.diskBase
  defer:
    if not releasedDiskScrub:
      withLock st.lock:
        dec st.diskScrubs
        if st.diskScrubs == 0:
          broadcast(st.scrubCond)
    if prep.pinned:
      unpinSnapshot(st, prep.pin)
  if prep.hookPlan.reservedHooks:
    discard runPostMutationAutoCompactAndHooks(v, prep.hookPlan)
  if prep.firstErr.isSome:
    return err(prep.firstErr.get())
  if prep.fromBase:
    return ok(move prep.baseOut)

  if prep.diskBase:
    var gate = ScrubGate(raw: st)
    let br = readDiskBaseSnapshotUnlocked(
      st, prep.basePath, prep.baseSize, prep.baseCrc, addr gate, releasedDiskScrub
    )
    if not gate.stopped:
      if br.isErr:
        return err(br.error)
      if br.value.snapSeq == prep.baseCurSeq or not prep.baseLiveDurable:
        return br
    # Interrupted by a concurrent compaction/install/close, or base seq did not
    # match live seq: retry via unlocked pin or fallback under `writeLock`.
    withLock st.writeLock:
      var canPin = false
      withLock st.lock:
        if st.closed:
          return err(volClosedErr())
        let liveDur = not st.trackWal or
          (st.pendingOps.count == 0 and st.durableFrameSeq == st.writtenFrameSeq)
        if liveDur:
          let pr = pinLiveImageLocked(st, prep.pin)
          if pr.isErr:
            return err(pr.error)
          prep.pinned = true
          let est = estimatedSnapshotBytesLocked(st) + 64'u64
          prep.estSnapBytes = int(min(est, uint64(high(int))))
          canPin = true
      if not canPin:
        return baseSnapshotExportUnderWriteLock(st)

  var streamed = streamPinnedSnapshotMem(st, prep.pin, capHint = prep.estSnapBytes)
  if streamed.isOk:
    return ok(SnapshotExport(bytes: move(streamed.value), snapSeq: prep.pin.frameSeq))
  if streamed.error.kind == cowBitRot and prep.hasBase:
    # The durable base snapshot and the WAL after it still hold good bytes.
    withLock st.writeLock:
      let br = baseSnapshotExportUnderWriteLock(st)
      if br.isOk:
        return br
  err(streamed.error)

type SnapImageSource = object
  ## The bytes of a verified snapshot image that an install writes to disk.
  case isFile: bool
  of true:
    file: OsFile ## Open source file; the install reads it again.
  of false:
    data: ptr UncheckedArray[byte]
  base: SnapBase

proc copyFileImageIo(
    src: SnapImageSource, dstFile: ptr OsFile, dstBuf: ptr CBuf
): Result[void, CowError] {.gcsafe.} =
  ## Copies the file image `src` to `dstFile` or to `dstBuf` through a 64 KiB
  ## buffer. It writes the header that the verification pass checked, the
  ## body, and then the verified CRC as the footer. It reads the source again,
  ## so it returns `cowCorrupt` if the header, the body or the footer of the
  ## source changed after the verification pass.
  if src.base.size < int64(SnapMinSize):
    return err(snapTooShortErr())
  var hdrBytes: array[SnapHeaderSize, byte]
  ?osPreadExact(src.file, addr hdrBytes[0], SnapHeaderSize, 0'i64)
  var hdr: SnapshotHeader
  if checkSnapshotHeader(hdrBytes, hdr).isErr or hdr.lineageId != src.base.lineageId or
      hdr.lastFrameSeq != src.base.lastFrameSeq:
    return err(snapChangedDuringInstallErr())

  template emit(data: openArray[byte]): untyped =
    if not dstFile.isNil:
      ?osWriteAll(dstFile[], data)
    else:
      dstBuf[].addBytes(data)

  emit(hdrBytes)
  var buf = newSeq[byte](StreamBufCap)
  let bodyEnd = src.base.size - 4'i64
  var crc = snapCrcSeed(hdrBytes)
  var pos = int64(SnapHeaderSize)
  while pos < bodyEnd:
    let n = int(min(bodyEnd - pos, int64(buf.len)))
    ?osPreadExact(src.file, addr buf[0], n, pos)
    crc = crc32cUpdate(crc, buf.toOpenArray(0, n - 1))
    emit(buf.toOpenArray(0, n - 1))
    pos += int64(n)
  var footer: array[4, byte]
  ?osPreadExact(src.file, addr footer[0], 4, bodyEnd)
  if (not crc) != src.base.crc or storedSnapshotCrc(footer) != src.base.crc:
    return err(snapChangedDuringInstallErr())
  emit(footer)
  ok()

proc copyImageToFileIo(src: SnapImageSource, dst: string): Result[void, CowError] {.gcsafe.} =
  ## Writes the image to `dst` and syncs it. A file source must still match
  ## the verified header and CRC32C (see `copyFileImageIo`).
  if not src.isFile:
    return writeAllBytes(dst, toOpenArray(src.data, 0, int(src.base.size) - 1), sync = true)
  var df = ?openOsFile(dst, omWriteTruncCreate)
  defer: closeOsFile(df)
  ?copyFileImageIo(src, addr df, nil)
  osSync(df)

proc copyImageToCBuf(src: SnapImageSource, dst: var CBuf): Result[void, CowError] {.gcsafe.} =
  ## Copies the image into libc memory for a RAM volume with exact capacity.
  ## A file source must still match the verified header and CRC32C.
  if src.base.size > 0'i64:
    dst.reserveExact(int(src.base.size))
  if not src.isFile:
    dst.addRaw(src.data, int(src.base.size))
    return ok()
  copyFileImageIo(src, nil, addr dst)

func nextSafeGenBase(maxGen: uint64): uint64 {.inline.} =
  ## Generation base for an arena that a caller builds under `writeLock` but
  ## without `lock`. While `writeLock` is held, no block is allocated or
  ## patched, so only reclaims of old slots move `maxGen`, and each slot by at
  ## most 1. Thus `maxGen + 2` stays above every old handle generation.
  ## At `high(uint64) - 2`, `maxGen + 2` would land on `high(uint64)`, where
  ## `advanceGen` wraps directly back to `1`; wrapping here keeps `genBase`
  ## strictly below `high(uint64)`.
  if maxGen == high(uint64) - 2'u64: 1'u64 else: nextGenBase(maxGen, margin = 2'u64)

type StagedSnapshot = object
  ## Replacement arena and B-tree built off-line before installing a snapshot.
  arena: BlockArena
  entries: BTree[string, LiveEntry]
  builtSeq: uint64
  builtModRev: uint64
  newLineage: uint64
  installed: bool

proc swapInStagedSnapshotLocked(
    st: ptr VolumeState,
    src: SnapImageSource,
    staged: var StagedSnapshot,
    walSize = 0'i64,
    outDetached: ptr DetachedSwapState = nil,
) {.inline, gcsafe.} =
  ## Atomically swaps `staged` into `st`, transfers ownership (`staged.installed`),
  ## and updates `st.lineageId`. Caller holds `st.lock`.
  swapInStateLocked(
    st, staged.arena, staged.entries,
    SwapStateMeta(
      builtSeq: staged.builtSeq,
      builtModRev: staged.builtModRev,
      snapBase: SnapBase(
        size: src.base.size, crc: src.base.crc,
        lineageId: src.base.lineageId, lastFrameSeq: staged.builtSeq,
      ),
      walSize: walSize,
    ),
    outDetached = outDetached,
  )
  staged.installed = true
  st.lineageId = staged.newLineage

proc markRollbackInstallPendingLocked(st: ptr VolumeState) {.inline, gcsafe.} =
  ## Records that `rollback.cow` remains pending on disk and blocks WAL writes
  ## until `compact()` or a reopen completes the install. Caller holds `st.lock`.
  st.rollbackPending = true
  st.walPoisoned = true
  st.walSynced = false
  st.walDirSynced = false

proc installRollbackSnapshotUnderWriteLock(
    st: ptr VolumeState,
    dir: string,
    src: SnapImageSource,
    staged: var StagedSnapshot,
): Result[uint64, CowError] {.gcsafe.} =
  ## Crash-atomic two-phase rollback/history-change install via `rollback.cow`.
  let tmpPath = rollbackTmpPath(dir)
  let rollbackFilePath = rollbackPath(dir)
  # Phase 1: write the image to `rollback.cow` and make the name durable.
  let wt = copyImageToFileIo(src, tmpPath)
  if wt.isErr:
    discard unlinkFileSafe(tmpPath, syncDir = false)
    return err(wt.error)
  ?renameFileAtomic(tmpPath, rollbackFilePath)
  let dr = fsyncDir(dir)
  if dr.isErr:
    # The commit point is not durable. Try to cancel the install.
    if unlinkFileSafe(rollbackFilePath, syncDir = false).isOk:
      # The unlink is not durable yet, so a power loss can bring back
      # `rollback.cow`. The next durable WAL write syncs the directory
      # first, so no new frame can become durable before the cancel.
      withLock st.lock:
        st.walDirSynced = false
      return err(dr.error)
    # `rollback.cow` stays, so a reopen installs it. Its name is possibly
    # not durable, so the old WAL must stay until a directory sync
    # succeeds. Show the image in RAM and block WAL writes. Then `compact()`
    # or a reopen syncs the directory first and finishes the install.
    closeOsFile(st.walFile)
    var detached: DetachedSwapState
    withLock st.lock:
      swapInStagedSnapshotLocked(st, src, staged, outDetached = addr detached)
      markRollbackInstallPendingLocked(st)
      # `swapInStateLocked` marked the image durable. But a power loss can
      # remove the name `rollback.cow` and bring back the old history. No
      # frame of the history in RAM is durable yet.
      st.durableFrameSeq = 0'u64
    reclaimDetachedSwapUnlocked(st, detached)
    return err(
      cowErr(
        dr.error.kind,
        $dr.error & " (the snapshot install is pending, and compact() or a reopen finishes it)",
        dr.error.osCode,
      )
    )
  # Phase 2: the install is committed. Empty the old WAL, then rename.
  closeOsFile(st.walFile)
  let fin = finishPendingRollbackIo(dir, nameDurable = true)
  var detached: DetachedSwapState
  withLock st.lock:
    swapInStagedSnapshotLocked(st, src, staged, outDetached = addr detached)
    if fin.isErr:
      # Live RAM already shows the committed image. Block WAL writes until
      # `compact()` or a reopen finishes the install on disk.
      markRollbackInstallPendingLocked(st)
    else:
      st.rollbackPending = false
      st.walDirSynced = true
  reclaimDetachedSwapUnlocked(st, detached)
  if fin.isErr:
    let e = fin.error
    return err(
      cowErr(e.kind, $e & " (snapshot install passed its commit point; compact() or reopen finishes it)", e.osCode)
    )
  ok(staged.builtSeq)

proc installForwardSnapshotUnderWriteLock(
    st: ptr VolumeState,
    dir: string,
    src: SnapImageSource,
    staged: var StagedSnapshot,
    sync: bool,
): Result[uint64, CowError] {.gcsafe.} =
  ## Forward install in the same history: rename the snapshot first and empty
  ## the WAL after, so a rename failure or a kill never drops acknowledged WAL
  ## frames (reopen ignores stale frames <= builtSeq).
  let tmpPath = snapTmpPath(dir)
  let wt = copyImageToFileIo(src, tmpPath)
  if wt.isErr:
    discard unlinkFileSafe(tmpPath, syncDir = false)
    return err(wt.error)
  ?renameFileAtomic(tmpPath, snapPath(dir))
  var detached: DetachedSwapState
  withLock st.lock:
    let oldWalSize = st.walSize
    let oldWalPoisoned = st.walPoisoned
    let priorDurable = st.durableFrameSeq
    swapInStagedSnapshotLocked(st, src, staged, walSize = oldWalSize, outDetached = addr detached)
    st.walPoisoned = oldWalPoisoned
    st.walDirSynced = false
    # Until the directory sync below succeeds, a power loss can bring back the
    # old snapshot with the old WAL. That state holds the frames up to
    # `priorDurable` only. Other threads read `durableFrameSeq` while the sync
    # runs, so set it before `lock` is released.
    st.walSynced = false
    st.durableFrameSeq = min(priorDurable, st.writtenFrameSeq)
  reclaimDetachedSwapUnlocked(st, detached)
  # Sync the new name before the WAL shrinks, also with `sync = false`. If a
  # power loss keeps the empty WAL and the old snapshot, durable frames go.
  ?fsyncDir(dir)
  withLock st.lock:
    st.walDirSynced = true
    # The new snapshot name is durable now, and it holds every frame up to
    # `builtSeq`.
    markWalSyncedLocked(st)
  ?truncateWalZeroUnderWriteLock(st, walPath(dir), sync = sync)
  ok(staged.builtSeq)

proc installSnapshotUnderWriteLock(
    st: ptr VolumeState,
    src: SnapImageSource,
    staged: var StagedSnapshot,
    sync: bool,
    keepRamSnap = true,
): Result[uint64, CowError] {.gcsafe.} =
  ## Installs a verified, fully built replacement state. The caller holds
  ## `writeLock` (from `acquireWriteLockWaitCompact`) and not `lock`, and checked
  ## the install under `lock`. Every writer needs `writeLock`, so the checks
  ## stay true. Disk I/O runs without `lock`, so readers never stall. Readers
  ## see the old state until the swap. Destroys `staged` arena/entries on
  ## failure.
  defer:
    if not staged.installed:
      staged.entries.clear()
      staged.arena.destroyArena()
  var dir = ""
  var curSeq = 0'u64
  var curLineage = 0'u64
  var pendingRollback = false
  withLock st.lock:
    if st.closeState != csOpen:
      return err(volClosedErr())
    dir = st.dir.toString()
    curSeq = st.writtenFrameSeq
    curLineage = st.lineageId
    pendingRollback = st.rollbackPending

  if dir.len == 0:
    var buf: CBuf
    if keepRamSnap:
      let cr = copyImageToCBuf(src, buf)
      if cr.isErr:
        buf.freeBuf()
        return err(cr.error)
    var detached: DetachedSwapState
    withLock st.lock:
      st.ramSnap.freeBuf()
      st.ramSnap = buf
      st.ramWal.clear()
      swapInStagedSnapshotLocked(st, src, staged, outDetached = addr detached)
    reclaimDetachedSwapUnlocked(st, detached)
    return ok(staged.builtSeq)

  withLock st.lock:
    beginDiskReplaceLocked(st)
  defer:
    withLock st.lock:
      endDiskReplaceLocked(st)
  if pendingRollback:
    # Finish an earlier committed install first, so that its `rollback.cow`
    # cannot replace this newer image on the next open.
    discard ?finishPendingRollbackIo(dir)
    withLock st.lock:
      st.rollbackPending = false

  if staged.builtSeq < curSeq or staged.newLineage != curLineage:
    return installRollbackSnapshotUnderWriteLock(st, dir, src, staged)
  installForwardSnapshotUnderWriteLock(st, dir, src, staged, sync)

type SnapshotInstallPrep = object
  genBase: uint64
  maxBytes: uint64
  maxKeys: uint64
  curLineage: uint64

proc prepareSnapshotInstallLocked(
    st: ptr VolumeState, imageSeq: uint64, allowRollback: bool
): Result[SnapshotInstallPrep, CowError] {.gcsafe.} =
  if st.closeState != csOpen:
    return err(volClosedErr())
  if st.pendingOps.count > 0:
    return err(
      cowErr(cowInvalidArg, "cannot apply snapshot while local unflushed writes are pending")
    )
  if imageSeq < st.writtenFrameSeq and not allowRollback:
    return err(
      cowErr(
        cowSeqGap,
        "snapshot seq #" & $imageSeq & " is older than local writtenFrameSeq #" &
        $st.writtenFrameSeq & " (pass allowRollback = true to force)",
      )
    )
  ok(
    SnapshotInstallPrep(
      genBase: nextSafeGenBase(st.arena.maxGen),
      maxBytes: st.arena.maxBytes,
      maxKeys: st.maxKeys,
      curLineage: st.lineageId,
    )
  )

proc applySnapshot*(
    v: Volume, raw: openArray[byte], sync = true, allowRollback = false
): Result[uint64, CowError] =
  ## Installs a CRC32C-verified snapshot image exported from a leader, replacing
  ## the follower's live state and resetting its WAL cleanly for catch-up. The
  ## volume takes the snapshot's `lineageId` (it keeps its own if the image
  ## has none).
  ## * Rejects pending local unflushed writes (`cowInvalidArg`) and sequence
  ##   rollbacks (`cowSeqGap`) unless `allowRollback = true`.
  ## * Validates `maxBytes` and builds the replacement arena/B-tree off-line
  ##   before touching disk or mutating live state. Writers wait on
  ##   `writeLock`. Readers never wait for the build or the disk I/O.
  ## * Forward install in the same history: writes and syncs
  ##   `snapshot.cow.tmp`, renames it to `snapshot.cow` and syncs the directory
  ##   (when `sync = true`) before it empties `wal.cow`. Reopen skips WAL frames
  ##   that the snapshot already holds.
  ## * Rollback (`allowRollback = true`) or a change of history: uses a
  ##   crash-atomic two-phase install that always syncs, even with
  ##   `sync = false`:
  ##   1. Write and sync `rollback.cow.tmp`.
  ##   2. Rename it to `rollback.cow` and sync the directory. This is the
  ##      commit point.
  ##   3. Empty `wal.cow` and sync it.
  ##   4. Rename `rollback.cow` to `snapshot.cow` and sync the directory.
  ##
  ##   A crash before step 2 keeps the old state. After step 2, `openVolume`
  ##   (or `compact()`) finishes steps 3 and 4. Thus a crash never mixes the old
  ##   WAL with the new snapshot and never loses both states.
  ## * An earlier install that passed its commit point but did not finish is
  ##   finished first.
  ?checkWritable(v)
  if raw.len == 0:
    return err(cowErr(cowCorrupt, "snapshot payload is empty"))
  var hdr: SnapshotHeader
  let verifiedCrc = ?verifySnapshotCrc(raw, hdr)
  acquireWriteLockWaitCompact(v.raw)
  defer:
    release(v.raw.writeLock)
  var prep: SnapshotInstallPrep
  withLock v.raw.lock:
    prep = ?prepareSnapshotInstallLocked(v.raw, hdr.lastFrameSeq, allowRollback)

  # Stream directly from `raw` into the replacement arena & B-tree without
  # materializing intermediate `blocks`/`entries`/`seenKeys` copies.
  var staged: StagedSnapshot
  staged.arena = initArena(v.raw.id, prep.maxBytes, genBase = prep.genBase)
  staged.entries = initBTree[string, LiveEntry]()
  let target = RecoveryTarget(
    arena: addr staged.arena,
    entries: addr staged.entries,
    volId: v.raw.id,
    modRev: addr staged.builtModRev,
    maxKeys: prep.maxKeys,
    maxBytes: prep.maxBytes,
  )
  let lr = streamLoadSnapshotMemInto(raw, hdr, target, staged.builtSeq)
  if lr.isErr:
    staged.entries.clear()
    staged.arena.destroyArena()
    return err(lr.error)
  staged.newLineage = if hdr.lineageId != 0'u64: hdr.lineageId else: prep.curLineage
  let src = SnapImageSource(
    isFile: false,
    data: cast[ptr UncheckedArray[byte]](unsafeAddr raw[0]),
    base: SnapBase(
      size: int64(raw.len),
      crc: verifiedCrc,
      lineageId: hdr.lineageId,
      lastFrameSeq: hdr.lastFrameSeq,
    ),
  )
  installSnapshotUnderWriteLock(v.raw, src, staged, sync)

proc applySnapshotFromFileImpl(
    v: Volume, srcPath: string, sync: bool, allowRollback: bool, keepRamSnap: bool
): Result[uint64, CowError] =
  ?checkWritable(v)
  if srcPath.len == 0:
    return err(cowErr(cowInvalidArg, "snapshot path is empty"))
  let absPath = ?resolveAbsPath(srcPath)
  var sf = ?openOsFile(absPath, omRead)
  defer: closeOsFile(sf)
  let size = ?osFileSize(sf)
  if size == 0'i64:
    return err(snapEmptyErr())
  var verifiedCrc = 0'u32
  var hdr: SnapshotHeader
  ?streamVerifySnapshotFile(sf, size, verifiedCrc, hdr)

  acquireWriteLockWaitCompact(v.raw)
  defer:
    release(v.raw.writeLock)
  var prep: SnapshotInstallPrep
  withLock v.raw.lock:
    prep = ?prepareSnapshotInstallLocked(v.raw, hdr.lastFrameSeq, allowRollback)

  var staged: StagedSnapshot
  staged.arena = initArena(v.raw.id, maxBytes = prep.maxBytes, genBase = prep.genBase)
  staged.entries = initBTree[string, LiveEntry]()
  var loadedCrc = 0'u32
  let target = RecoveryTarget(
    arena: addr staged.arena,
    entries: addr staged.entries,
    volId: v.raw.id,
    modRev: addr staged.builtModRev,
    maxKeys: prep.maxKeys,
    maxBytes: prep.maxBytes,
  )
  let lr = streamLoadSnapshotInto(
    sf, size, target, staged.builtSeq, outBodyCrc = addr loadedCrc,
  )
  if lr.isErr or loadedCrc != verifiedCrc:
    staged.entries.clear()
    staged.arena.destroyArena()
    if lr.isErr:
      return err(lr.error)
    return err(cowErr(cowCorrupt, "snapshot file changed while it was loaded"))
  staged.newLineage = if hdr.lineageId != 0'u64: hdr.lineageId else: prep.curLineage
  let src = SnapImageSource(
    isFile: true,
    file: sf,
    base: SnapBase(
      size: size, crc: verifiedCrc, lineageId: hdr.lineageId, lastFrameSeq: hdr.lastFrameSeq
    ),
  )
  installSnapshotUnderWriteLock(v.raw, src, staged, sync, keepRamSnap = keepRamSnap)

proc applySnapshotFromFile*(
    v: Volume, srcPath: string, sync = true, allowRollback = false
): Result[uint64, CowError] =
  ## Installs the `CSNP` snapshot file at `srcPath` (for example a `backupTo`
  ## image) like `applySnapshot`, without ever holding the whole file in a
  ## `seq[byte]`: it verifies the header and the whole-file CRC32C through a
  ## 64 KiB buffer, streams the image into a new arena (peak RAM is about the
  ## old state plus the new state), then copies the file into place with the
  ## same forward or crash-atomic two-phase `rollback.cow` protocol. A file
  ## that changes after its verification gives `cowCorrupt`.
  applySnapshotFromFileImpl(v, srcPath, sync, allowRollback, keepRamSnap = true)

proc applySnapshotFromFileNoCache*(
    v: Volume, srcPath: string
): Result[uint64, CowError] =
  ## Internal for `cowctl`: installs `srcPath` into a RAM volume without keeping
  ## a redundant raw copy in `ramSnap` (saves 1 full file pass and >50% RAM).
  applySnapshotFromFileImpl(v, srcPath, sync = false, allowRollback = true, keepRamSnap = false)

type ReplFollowerState = object
  writtenFrameSeq: uint64
  durableFrameSeq: uint64
  entriesLen: int
  snapBaseSize: int64
  lineageId: uint64
  maxBytes: uint64
  maxKeys: uint64

proc validateReplicationStream(
    fs: ReplFollowerState,
    decoded: WalDecodeResult,
    stopSeq: uint64,
    firstIdx, lastIdx: var int,
    adoptLineage: var uint64,
): Result[void, CowError] {.gcsafe.} =
  ## Validates lineage, monotonicity, and strict sequence continuity across
  ## an already-decoded WAL stream strictly OUTSIDE `st.lock` (under `writeLock`
  ## so `fs` is immutable), returning `[firstIdx, lastIdx)` up to `stopSeq`.
  firstIdx = 0
  lastIdx = 0
  if decoded.unsupported:
    return err(cowErr(cowUnsupportedFormat, "replication stream holds a frame with an unsupported format"))
  if decoded.truncatedTail or decoded.corruptMiddle:
    return err(cowErr(cowCorrupt, "corrupted or truncated WAL frame in stream"))
  if decoded.mixedLineage:
    return err(cowErr(cowSeqGap, "replication stream mixes two database histories"))

  # Every frame must belong to the follower's history. An empty follower
  # takes the history of the stream. A follower with a snapshot keeps the
  # lineage of that snapshot, also if the snapshot is empty at seq 0.
  let followerEmpty =
    fs.writtenFrameSeq == 0'u64 and fs.durableFrameSeq == 0'u64 and
    fs.entriesLen == 0 and fs.snapBaseSize == 0'i64
  var expectLineage = fs.lineageId
  if followerEmpty and decoded.lineageId != 0'u64:
    expectLineage = decoded.lineageId
  for i in 0 ..< decoded.frames.len:
    let fSeq = decoded.frames[i].seqNo
    let fLin = decoded.frames[i].lineageId
    if fLin == 0'u64:
      return err(cowErr(cowCorrupt, "replication frame #" & $fSeq & " has no lineage ID"))
    if fLin != expectLineage:
      return err(
        cowErr(
          cowSeqGap,
          "replication frame #" & $fSeq & " belongs to another database history (lineage " &
          $fLin & ", follower " & $fs.lineageId & "); snapshot catch-up required",
        )
      )

  # Check the order and the continuity of the whole stream before the stop
  # point applies, so a gap that skips `stopAtSeq` is an error.
  var prevStreamSeq = 0'u64
  var expectedNext = fs.writtenFrameSeq + 1'u64
  var haveFirst = false
  for i in 0 ..< decoded.frames.len:
    let fSeq = decoded.frames[i].seqNo
    if prevStreamSeq > 0'u64 and fSeq <= prevStreamSeq:
      return err(
        cowErr(
          cowSeqGap,
          "non-monotonic or duplicate WAL frame sequence #" & $fSeq &
          " after #" & $prevStreamSeq,
        )
      )
    prevStreamSeq = fSeq
    if fSeq <= fs.writtenFrameSeq:
      continue
    if fSeq != expectedNext:
      return err(
        cowErr(
          cowSeqGap,
          "WAL replication sequence gap: expected #" & $expectedNext &
          ", got #" & $fSeq,
        )
      )
    inc expectedNext
    if fSeq <= stopSeq:
      if not haveFirst:
        firstIdx = i
        haveFirst = true
      lastIdx = i + 1
  if lastIdx > firstIdx and followerEmpty and expectLineage != fs.lineageId:
    adoptLineage = expectLineage
  ok()

type ReplicatedBatchPlan = object
  isDisk: bool
  persist: bool
  sync: bool
  canUnlockIo: bool
  firstIdx: int
  lastIdx: int
  adoptLineage: uint64
  sliceStart: int
  sliceEnd: int
  opCount: int

proc applyReplicatedFramesLocked(
    st: ptr VolumeState,
    raw: openArray[byte],
    frames: openArray[WalFrame],
    repl: ReplicatedBatchPlan,
    staged: var seq[ReservedBlock],
    hookPlan: var PostWriteHookPlan,
): Result[int, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and `st.lock`. Applies a validated replication
  ## slice directly from `frames[repl.firstIdx ..< repl.lastIdx]` (zero deep
  ## copy) into live RAM and records WAL offsets, sequence numbers, and hooks.
  let baseOff =
    if repl.isDisk: st.walSize
    else: int64(st.ramWal.len)
  if not repl.isDisk and repl.persist:
    st.ramWal.addBytes(raw.toOpenArray(repl.sliceStart, repl.sliceEnd - 1))
  var opIdx = 0
  for fi in repl.firstIdx ..< repl.lastIdx:
    let fSeq = frames[fi].seqNo
    let fOff = frames[fi].fileOff
    let fLen = frames[fi].frameLen
    for oi in 0 ..< frames[fi].ops.len:
      let r = applyOpLocked(st, frames[fi].ops[oi], stagedAt(staged, opIdx))
      inc opIdx
      if r.isErr:
        return err(
          wrapErr(r.error, "applyFrames failed at seq #" & $fSeq)
        )
    if repl.isDisk or repl.persist:
      let fStart = int(fOff)
      recordWalFrameOffsetLocked(
        st, fSeq, baseOff + int64(fStart - repl.sliceStart),
        raw.toOpenArray(fStart, fStart + fLen - 1),
      )
  if repl.isDisk:
    st.walSize += int64(repl.sliceEnd - repl.sliceStart)
  elif repl.persist:
    st.walSize = int64(st.ramWal.len)
  if repl.adoptLineage != 0'u64:
    st.lineageId = repl.adoptLineage
  let lastAppliedSeq = frames[repl.lastIdx - 1].seqNo
  if repl.isDisk or repl.persist:
    markWalWrittenLocked(st, lastAppliedSeq, repl.sync or not repl.isDisk)
    # Volatile RAM replay (`persist = false`) records no frame, so it fires no
    # `onFlush` and never compacts.
    hookPlan.hookEvents.flush = Opt.some(VolumeFlushEvent(
      seqNo: lastAppliedSeq,
      opsFlushed: repl.opCount,
      frameBytes: int64(repl.sliceEnd - repl.sliceStart),
      walBytes: st.walSize,
      snapshotBytes: st.snapBase.size,
      synced: repl.sync or not repl.isDisk,
    ))
    hookPlan.needAutoCompact = shouldAutoCompactLocked(st)
    reservePostMutationHooksLocked(st, hookPlan)
  else:
    # Volatile replay records no frame, so a `crash()` returns to the last
    # recoverable frame. `durableFrameSeq` stays there until `compact()`.
    st.writtenFrameSeq = lastAppliedSeq
    st.walSynced = false
  ok(repl.lastIdx - repl.firstIdx)

proc precheckApplyFramesLocked(
    st: ptr VolumeState, persist: bool, rawLen: int, isDisk: var bool
): Result[bool, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and `st.lock`. Validates volume state and
  ## persistence mode for `applyFrames`. Returns `ok(false)` when `rawLen == 0`.
  if st.closeState != csOpen:
    return err(volClosedErr())
  isDisk = st.dir.len > 0
  if isDisk and not persist:
    return err(cowErr(cowInvalidArg, "persist=false is only valid for RAM-only volumes"))
  if not isDisk and not st.trackWal and persist:
    return err(
      cowErr(
        cowInvalidArg,
        "WAL tracking is disabled on this RAM volume; pass persist = false",
      )
    )
  if st.pendingOps.count > 0:
    return err(
      cowErr(
        cowInvalidArg,
        "cannot apply replication frames while local unflushed writes are pending",
      )
    )
  if rawLen == 0:
    return ok(false)
  if persist and hasVolatileFramesLocked(st):
    return err(volatileFrameGapErr())
  ok(true)

proc finishOneReplFrameLocked(
    st: ptr VolumeState,
    raw: openArray[byte],
    repl: ReplicatedBatchPlan,
    baseOff: int64,
    fSeq: uint64,
    fStart, fLen: int,
    isFirst, isLast: bool,
    hookPlan: var PostWriteHookPlan,
) {.gcsafe.} =
  ## Advances `walSize`, `walFrameIndex`, `writtenFrameSeq` (and `durableFrameSeq`),
  ## and `lineageId` atomically for one applied replication frame under `st.lock`.
  ## On the last frame of the stream, populates `onFlush` and auto-compact hooks.
  if repl.isDisk:
    recordWalFrameOffsetLocked(
      st, fSeq, baseOff + int64(fStart - repl.sliceStart),
      raw.toOpenArray(fStart, fStart + fLen - 1),
    )
    st.walSize += int64(fLen)
  elif repl.persist:
    let ramOff = int64(st.ramWal.len)
    st.ramWal.addBytes(raw.toOpenArray(fStart, fStart + fLen - 1))
    recordWalFrameOffsetLocked(
      st, fSeq, ramOff, raw.toOpenArray(fStart, fStart + fLen - 1),
    )
    st.walSize = int64(st.ramWal.len)
  if isFirst and repl.adoptLineage != 0'u64:
    st.lineageId = repl.adoptLineage
  if repl.isDisk or repl.persist:
    markWalWrittenLocked(st, fSeq, repl.sync or not repl.isDisk)
    if isLast:
      hookPlan.hookEvents.flush = Opt.some(VolumeFlushEvent(
        seqNo: fSeq,
        opsFlushed: repl.opCount,
        frameBytes: int64(repl.sliceEnd - repl.sliceStart),
        walBytes: st.walSize,
        snapshotBytes: st.snapBase.size,
        synced: repl.sync or not repl.isDisk,
      ))
      hookPlan.needAutoCompact = shouldAutoCompactLocked(st)
      reservePostMutationHooksLocked(st, hookPlan)
  else:
    st.writtenFrameSeq = fSeq
    st.walSynced = false

proc stageReplAllocsFilledUnlocked(
    frames: openArray[WalFrame],
    firstIdx, lastIdx: int,
    allocSizes: openArray[int64],
    staged: var seq[ReservedBlock],
): Result[void, CowError] {.gcsafe.} =
  ## Reserves all blocks for `frames[firstIdx ..< lastIdx]` and pre-fills
  ## payload bytes + CRC32C for every non-empty `Put` strictly outside `st.lock`.
  staged.setLen(allocSizes.len)
  var opIdx = 0
  var reservedCount = 0
  for fi in firstIdx ..< lastIdx:
    for oi in 0 ..< frames[fi].ops.len:
      let sz = allocSizes[opIdx]
      if sz >= 0'i64:
        inc reservedCount
        if frames[fi].ops[oi].kind == CowOpKind.Put and frames[fi].ops[oi].data.len > 0 and
            int64(frames[fi].ops[oi].data.len) == sz:
          staged[opIdx] = ?reserveBlockFilled(frames[fi].ops[oi].data)
        else:
          staged[opIdx] = ?reserveBlock(uint64(sz))
      inc opIdx
  when defined(cowFaultHooks):
    gLastReplStagedReservedCount.store(reservedCount, moRelease)
  ok()

proc applyReplicatedFramesPerFrameUnlocked(
    st: ptr VolumeState,
    raw: openArray[byte],
    frames: openArray[WalFrame],
    repl: ReplicatedBatchPlan,
    staged: var seq[ReservedBlock],
    hookPlan: var PostWriteHookPlan,
): Result[int, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and NOT `st.lock`. Applies each frame in
  ## `frames[repl.firstIdx ..< repl.lastIdx]` in its own brief `st.lock` hold
  ## (routing `DelRange` or large `{Put, Del}` frames through
  ## `buildUnlockedBatchWorkTree` outside `st.lock`) and yields between frames
  ## so standby readers never stall during multi-frame catch-up.
  var baseOff = 0'i64
  withLock st.lock:
    baseOff = if repl.isDisk: st.walSize else: int64(st.ramWal.len)
  let maxBytes = st.arena.maxBytes
  var opIdx = 0
  for fi in repl.firstIdx ..< repl.lastIdx:
    let fSeq = frames[fi].seqNo
    let fStart = int(frames[fi].fileOff)
    let fLen = frames[fi].frameLen
    let opLen = frames[fi].ops.len
    let isFirst = (fi == repl.firstIdx)
    let isLast = (fi == repl.lastIdx - 1)
    if opLen > 0 and opsCanUseUnlockedTree(frames[fi].ops, maxBytes):
      var prep: PreparedUnlockedBatch
      let br = buildUnlockedBatchWorkTree(st, frames[fi].ops, staged, prep, stagedBase = opIdx)
      if br.isErr:
        return err(wrapErr(br.error, "applyFrames failed at seq #" & $fSeq))
      var oldRoot: BTreeNode[string, LiveEntry] = nil
      withLock st.lock:
        oldRoot = st.entries.swapRootDetached(prep.workTree)
        finishOneReplFrameLocked(
          st, raw, repl, baseOff, fSeq, fStart, fLen, isFirst, isLast, hookPlan
        )
      finishUnlockedBatchCleanup(st, prep, oldRoot)
    else:
      var deadBlocks: CVec[ptr BlockHeader]
      defer: freeDeadBlocks(deadBlocks)
      withLock st.lock:
        collectDeadBlocks(st, deadBlocks):
          for oi in 0 ..< opLen:
            let r = applyOpLocked(st, frames[fi].ops[oi], stagedAt(staged, opIdx + oi))
            if r.isErr:
              return err(wrapErr(r.error, "applyFrames failed at seq #" & $fSeq))
        finishOneReplFrameLocked(
          st, raw, repl, baseOff, fSeq, fStart, fLen, isFirst, isLast, hookPlan
        )
    opIdx += opLen
    if not isLast:
      yieldBetweenReleaseBatches()
  ok(repl.lastIdx - repl.firstIdx)

when defined(cowFaultHooks):
  var gApplySimMaxOpsInHold: Atomic[int]

  proc resetApplySimMaxHoldOps*() {.gcsafe.} =
    gApplySimMaxOpsInHold.store(0, moRelease)

  proc lastApplySimMaxHoldOps*(): int {.gcsafe.} =
    gApplySimMaxOpsInHold.load(moAcquire)

proc verifyPinnedPatchBlocksUnlocked(
    st: ptr VolumeState, hdrs: var seq[ptr BlockHeader], doVerify: bool
): Result[void, CowError] {.gcsafe.} =
  ## Verifies CRC32C of live patched blocks strictly outside `st.lock`, then
  ## releases every pinned `readerRefs` / `activeReaderPins` under `st.lock`.
  if hdrs.len == 0:
    return ok()
  var bitRot = false
  if doVerify:
    for hdr in hdrs:
      if crc32c(dataPtr(hdr), int(hdr.len)) != hdr.crc:
        bitRot = true
        break
  withLock st.lock:
    for hdr in hdrs:
      dec hdr.readerRefs
      if st.arena.activeReaderPins > 0:
        dec st.arena.activeReaderPins
    if bitRot:
      inc st.bitRotDetected
  hdrs.setLen(0)
  if bitRot:
    return err(blockBitRotErr())
  ok()

proc applyFrames*(
    v: Volume,
    raw: openArray[byte],
    stopAtSeq = 0'u64,
    sync = true,
    persist = true,
): Result[int, CowError] =
  ## Applies a replication stream from `exportFrames`, returning the number
  ## of frames applied.
  ## * Verifies every frame first: CRC32C, format, strict sequence continuity
  ##   (`seqNo == writtenFrameSeq + 1`), lineage, and op/quota validity.
  ## * Every frame must carry the follower's `lineageId`, or `cowSeqGap`
  ##   returns (ship a snapshot with `applySnapshot` instead). An empty
  ##   follower (no frames, no keys and no snapshot) takes the stream's
  ##   lineage. A follower with a snapshot, also an empty one at seq 0, keeps
  ##   the lineage of that snapshot.
  ## * `stopAtSeq > 0` stops after frame `stopAtSeq` (point-in-time recovery).
  ##   `0` applies every frame. The order, the continuity and the lineage of
  ##   the whole stream are checked first, also after `stopAtSeq`.
  ## * Validates stream continuity and metadata outside `st.lock`, simulates
  ##   one frame per brief `st.lock` hold (verifying patched block CRCs unlocked),
  ##   reserves and pre-fills all new value blocks outside `st.lock`, appends
  ##   all new frames to `wal.cow` in ONE write and (with `sync = true`) ONE
  ##   `fsync`, and applies one frame per brief `st.lock` hold (routing
  ##   `{Put, Del, DelRange}` frames with `DelRange` or `>= 256` ops through
  ##   the unlocked tree builder; frames containing `Patch` or `Clone` apply
  ##   under `st.lock`) so standby readers stay responsive. Tight `maxBytes` quotas whose fit depends
  ##   on intermediate frees fall back to one atomic `st.lock` hold. An I/O
  ##   error leaves the follower unchanged.
  ## * Fires `onFlush` and runs `autoCompactWalBytes` compaction outside the
  ##   locks, like `flush()`.
  ## * On RAM volumes, `persist = false` replays without recording the frames.
  ##   It advances `writtenFrameSeq` but not `durableFrameSeq`. Before resuming
  ##   durable writes, use `compact()` to keep the replayed state or `crash()` to
  ##   return to the last durable state.
  ?checkWritable(v)
  let stopSeq = if stopAtSeq == 0'u64: high(uint64) else: stopAtSeq
  # Decode and CRC32C-verify the incoming replication stream strictly OUTSIDE
  # `writeLock` and `v.raw.lock` so concurrent readers never stall on decode.
  var preDecoded: WalDecodeResult
  var streamHasPatchOrClone = false
  if raw.len > 0:
    preDecoded = decodeWalFrames(raw, sinceSeq = 0'u64, stopAtSeq = high(uint64))
    for fi in 0 ..< preDecoded.frames.len:
      for oi in 0 ..< preDecoded.frames[fi].ops.len:
        if preDecoded.frames[fi].ops[oi].kind in {CowOpKind.Patch, CowOpKind.Clone}:
          streamHasPatchOrClone = true
          break
      if streamHasPatchOrClone:
        break
  var applied = 0
  var hookPlan: PostWriteHookPlan
  var staged: seq[ReservedBlock]
  defer: freeStaged(staged)
  withLock v.raw.writeLock:
    var plan = ReplicatedBatchPlan(persist: persist, sync: sync)
    var allocSizes: seq[int64]
    var needStageUnlocked = false
    var canUnlockApply = false
    var fs: ReplFollowerState
    withLock v.raw.lock:
      if not ?precheckApplyFramesLocked(v.raw, persist, raw.len, plan.isDisk):
        return ok(0)
      fs = ReplFollowerState(
        writtenFrameSeq: v.raw.writtenFrameSeq,
        durableFrameSeq: v.raw.durableFrameSeq,
        entriesLen: v.raw.entries.len,
        snapBaseSize: v.raw.snapBase.size,
        lineageId: v.raw.lineageId,
        maxBytes: v.raw.arena.maxBytes,
        maxKeys: v.raw.maxKeys,
      )
    # `writeLock` holds follower sequence/lineage/entries constant, so stream
    # continuity and op counting run strictly outside `st.lock`.
    ?validateReplicationStream(
      fs, preDecoded, stopSeq, plan.firstIdx, plan.lastIdx, plan.adoptLineage
    )
    if plan.lastIdx <= plan.firstIdx:
      return ok(0)
    plan.sliceStart = int(preDecoded.frames[plan.firstIdx].fileOff)
    let lastFr = plan.lastIdx - 1
    plan.sliceEnd = int(preDecoded.frames[lastFr].fileOff) + preDecoded.frames[lastFr].frameLen

    var totalOps = 0
    for fi in plan.firstIdx ..< plan.lastIdx:
      totalOps += preDecoded.frames[fi].ops.len
    plan.opCount = totalOps

    let hasQuota = fs.maxBytes > 0'u64 or fs.maxKeys > 0'u64
    if not hasQuota and not streamHasPatchOrClone:
      # No quota and no Patch/Clone: skip simulator and reserve/fill outside `st.lock`.
      needStageUnlocked = true
      canUnlockApply = true
      plan.canUnlockIo = plan.isDisk
    else:
      var worstAlloc = 0'u64
      var splitHitFull = false
      if totalOps > 0:
        var sim: BatchSimState
        withLock v.raw.lock:
          sim = initBatchSimLocked(v.raw, includePendingWal = false)
        allocSizes = newSeqOfCap[int64](totalOps)
        var frameSizes: seq[int64]
        var patchVerifyHdrs: seq[ptr BlockHeader]
        for fi in plan.firstIdx ..< plan.lastIdx:
          let opLen = preDecoded.frames[fi].ops.len
          if opLen > 0:
            # Each frame applies in its own `st.lock` hold, so a reader or
            # snapshot can pin a block between two frames.
            sim.hold = fi - plan.firstIdx + 1
            var needSplit = false
            var sr: Result[void, CowError]
            withLock v.raw.lock:
              sr = simValidateAndApplyOpsLocked(
                sim, v.raw,
                cast[ptr UncheckedArray[WalOp]](unsafeAddr preDecoded.frames[fi].ops[0]),
                opLen,
                SimOpts(
                  checkWalPayload: false, allowSplit: false,
                  trackMutated: false, hardOpCountLimit: false,
                  laterRequestsShareSim: fi + 1 < plan.lastIdx,
                ),
                outNeedSplit = needSplit, outAllocSizes = addr frameSizes,
                outPatchVerifyHdrs = addr patchVerifyHdrs,
              )
              when defined(cowFaultHooks):
                if opLen > gApplySimMaxOpsInHold.load(moRelaxed):
                  gApplySimMaxOpsInHold.store(opLen, moRelease)
            let vr = verifyPinnedPatchBlocksUnlocked(v.raw, patchVerifyHdrs, doVerify = sr.isOk)
            if sr.isErr:
              if sr.error.kind == cowFull and fs.maxBytes > 0'u64:
                splitHitFull = true
                break
              return err(sr.error)
            ?vr
            allocSizes.add(frameSizes)
          if fi + 1 < plan.lastIdx:
            yieldBetweenReleaseBatches()
        worstAlloc = sim.worstAlloc

      if not splitHitFull:
        withLock v.raw.lock:
          canUnlockApply = quotaCoversAllocLocked(v.raw, worstAlloc)
      plan.canUnlockIo = plan.isDisk and canUnlockApply
      if not canUnlockApply:
        # Tight `maxBytes` quota (depends on intermediate frees or racing pins):
        # re-validate, reserve, write WAL, and apply atomically in one `st.lock` hold.
        withLock v.raw.lock:
          if totalOps > 0:
            var sim2 = initBatchSimLocked(v.raw, includePendingWal = false)
            allocSizes.setLen(0)
            var frameSizes: seq[int64]
            var holdOps = 0
            for fi in plan.firstIdx ..< plan.lastIdx:
              let opLen = preDecoded.frames[fi].ops.len
              if opLen > 0:
                var needSplit = false
                ?simValidateAndApplyOpsLocked(
                  sim2, v.raw,
                  cast[ptr UncheckedArray[WalOp]](unsafeAddr preDecoded.frames[fi].ops[0]),
                  opLen,
                  SimOpts(
                    checkWalPayload: false, allowSplit: false,
                    trackMutated: false, hardOpCountLimit: false,
                    laterRequestsShareSim: fi + 1 < plan.lastIdx,
                  ),
                  outNeedSplit = needSplit, outAllocSizes = addr frameSizes,
                )
                allocSizes.add(frameSizes)
                holdOps += opLen
            when defined(cowFaultHooks):
              if holdOps > gApplySimMaxOpsInHold.load(moRelaxed):
                gApplySimMaxOpsInHold.store(holdOps, moRelease)
            ?stageOpAllocs(allocSizes, staged)
          if plan.isDisk:
            ?appendWalFrameDiskLocked(
              v.raw, raw.toOpenArray(plan.sliceStart, plan.sliceEnd - 1), sync = sync
            )
          applied = ?applyReplicatedFramesLocked(
            v.raw, raw, preDecoded.frames, plan, staged, hookPlan
          )

    if canUnlockApply:
      if needStageUnlocked and plan.opCount > 0:
        allocSizes = newSeqOfCap[int64](plan.opCount)
        for fi in plan.firstIdx ..< plan.lastIdx:
          for oi in 0 ..< preDecoded.frames[fi].ops.len:
            let op = addr preDecoded.frames[fi].ops[oi]
            if op.kind == CowOpKind.Put:
              let need = uint64(op.data.len)
              if not blockSizeFits(need):
                return err(volBlockTooLargeErr())
              allocSizes.add(int64(need))
            else:
              allocSizes.add(-1'i64)
      if plan.opCount > 0:
        ?stageReplAllocsFilledUnlocked(
          preDecoded.frames, plan.firstIdx, plan.lastIdx, allocSizes, staged
        )
      if plan.isDisk:
        ?appendWalFrameDiskUnderWriteLock(
          v.raw, raw.toOpenArray(plan.sliceStart, plan.sliceEnd - 1), sync = sync
        )
      applied = ?applyReplicatedFramesPerFrameUnlocked(
        v.raw, raw, preDecoded.frames, plan, staged, hookPlan
      )

  ?runPostMutationAutoCompactAndHooks(v, hookPlan)
  ok(applied)

# --- Read-only WAL frame decoder (`decodeFrames`) ----------------------------

type DecodedWalFrame* = object
  ## One `CWAL` frame that `decodeFrames` read (see `docs/FORMAT.md`).
  frameSeq*: uint64  ## Sequence number of the frame. The frames of a history count up from `1`.
  lineageId*: uint64 ## ID of the database history (`0` means not known).
  timestampNs*: int64
    ## Wall-clock time when the writer built the frame, in nanoseconds since
    ## the Unix epoch (UTC). `0` means not known. The order of the frames
    ## comes from `frameSeq`, not from this time.
  ops*: seq[WalOp]   ## The operations of the frame, in the order of the batch (see `WalOp`).
  frameBytes*: int   ## Size of the encoded frame, header included.

proc decodeFrames*(
    bytes: openArray[byte], allowTornTail = false
): Result[seq[DecodedWalFrame], CowError] =
  ## Decodes a `CWAL` byte stream, for example the bytes of `exportFrames`
  ## or a copy of `wal.cow`, for audit and change-data-capture tools. It
  ## checks the magic, the header CRC, the version and the flags, the frame
  ## CRC32C and the op list of each frame, and that the frames have one
  ## `lineageId`. It does not check the order of `frameSeq`, and it changes
  ## nothing.
  ##
  ## A frame of a newer format gives `cowUnsupportedFormat`. A frame of
  ## another history gives `cowCorrupt`. Damaged or incomplete bytes give
  ## `cowCorrupt`, with the byte offset of the first frame that failed. With
  ## `allowTornTail = true`, damaged or incomplete bytes at the end that no
  ## intact frame follows are a torn tail, which a writable open cuts. Then
  ## the result holds the frames before them, and their `frameBytes` sum to
  ## the offset of the torn tail.
  let dec = decodeWalFrames(bytes)
  let at = $dec.validBytes
  if dec.unsupported:
    return err(cowErr(cowUnsupportedFormat, "WAL frame at byte " & at & " has an unsupported format"))
  if dec.mixedLineage:
    return err(cowErr(cowCorrupt, "WAL frame at byte " & at & " belongs to another database history"))
  if dec.corruptMiddle:
    return err(
      cowErr(cowCorrupt, "damaged WAL frame at byte " & at & ", and intact frames follow it")
    )
  if dec.truncatedTail and not allowTornTail:
    return err(
      cowErr(
        cowCorrupt,
        "incomplete or damaged WAL frame at byte " & at & " (" &
          $(bytes.len - dec.validBytes) & " bytes to the end)",
      )
    )
  var frames = newSeqOfCap[DecodedWalFrame](dec.frames.len)
  for fr in dec.frames:
    frames.add(
      DecodedWalFrame(
        frameSeq: fr.seqNo,
        lineageId: fr.lineageId,
        timestampNs: fr.timestampNs,
        ops: fr.ops,
        frameBytes: fr.frameLen,
      )
    )
  ok(frames)

