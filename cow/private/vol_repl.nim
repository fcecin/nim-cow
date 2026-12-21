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
  frameIdx: seq[WalFrameIndexEntry]
  ramBuf: seq[byte]
  ramFallbackBuf: seq[byte]

proc planWalExportLocked(
    st: ptr VolumeState,
    sinceSeq: uint64,
    includeUnsynced: bool,
    maxBytes: int64,
    plan: var WalExportPlan,
): Result[void, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and `st.lock`. Validates `sinceSeq`, computes
  ## the export limit and byte-budgeted fast-path WAL slice bounds, and copies
  ## the minimal RAM slice (for RAM volumes) before `st.lock` is released.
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
    if lo < idxLen:
      let copyLen = idxLen - lo
      plan.frameIdx = newSeq[WalFrameIndexEntry](copyLen)
      copyMem(addr plan.frameIdx[0], addr st.walFrameIndex.data[lo], copyLen * sizeof(WalFrameIndexEntry))
    else:
      plan.frameIdx = @[st.walFrameIndex[idxLen - 1]]
    if lo < idxLen and st.walFrameIndex[lo].seqNo == sinceSeq + 1'u64 and
        st.walFrameIndex[idxLen - 1].seqNo >= plan.targetEndSeq:
      # Walk the index to the export limit and the byte budget.
      plan.startOff = st.walFrameIndex[lo].fileOff
      var i = lo
      var budgetEnd = plan.targetEndSeq
      var total = 0'i64
      while i < idxLen and st.walFrameIndex[i].seqNo <= plan.targetEndSeq:
        let e = st.walFrameIndex[i]
        let fl = int64(e.frameLen)
        if maxBytes > 0'i64 and total > 0'i64 and total + fl > maxBytes:
          break
        total += fl
        budgetEnd = e.seqNo
        plan.endOff = e.fileOff + fl
        inc i
      plan.targetEndSeq = budgetEnd
      plan.haveFastRange = true

  if not plan.isDisk:
    if plan.haveFastRange and plan.startOff >= 0'i64 and plan.endOff > plan.startOff and
        plan.endOff <= int64(st.ramWal.len):
      let n = int(plan.endOff - plan.startOff)
      plan.ramBuf = newSeq[byte](n)
      copyMem(addr plan.ramBuf[0], addr st.ramWal.data[int(plan.startOff)], n)
    else:
      plan.ramFallbackBuf = st.ramWal.toSeq()
  ok()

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
  ## only the requested tail (`O(newBytes)` via `pread`) outside `v.raw.lock`
  ## (serialized under `writeLock`, so concurrent readers never stall). Returns
  ## `cowSeqGap` if the leader has already compacted past `sinceSeq`, or if
  ## `sinceSeq` is after the last written frame.
  if v.raw.isNil:
    return err(volNilErr())
  acquire(v.raw.writeLock)
  defer:
    release(v.raw.writeLock)

  var plan: WalExportPlan
  withLock v.raw.lock:
    ?planWalExportLocked(v.raw, sinceSeq, includeUnsynced, maxBytes, plan)
  if plan.empty:
    return ok(WalExport(lastSeq: sinceSeq))

  template fastSliceOk(sl: untyped): bool =
    sl.bytes.len > 0 and sl.slicedFirstSeq == sinceSeq + 1'u64 and
      sl.lastSeq == plan.targetEndSeq

  template fallbackSliceOk(sl: untyped): bool =
    sl.bytes.len > 0 and sl.slicedFirstSeq == sinceSeq + 1'u64 and
      (sl.lastSeq == plan.targetEndSeq or (sl.budgetCut and sl.lastSeq < plan.targetEndSeq))

  # Unlocked disk I/O & CRC32C verification (under `writeLock`, `v.raw.lock` free).
  if plan.isDisk:
    if plan.haveFastRange and plan.startOff >= 0'i64 and plan.endOff > plan.startOff and
        plan.endOff <= plan.walSize and (plan.endOff - plan.startOff) <= int64(high(int)):
      var rf = ?openOsFile(plan.walFilePath, omRead)
      var tailBuf = newSeq[byte](int(plan.endOff - plan.startOff))
      let pr = osPreadExact(rf, addr tailBuf[0], tailBuf.len, plan.startOff)
      closeOsFile(rf)
      if pr.isOk:
        let sliced = sliceWalFramesAfter(tailBuf, sinceSeq, plan.frameIdx, stopAtSeq = plan.targetEndSeq)
        if fastSliceOk(sliced):
          return ok(WalExport(bytes: sliced.bytes, lastSeq: sliced.lastSeq))
    let walBytes = ?readAllBytes(plan.walFilePath)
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
    return ok(WalExport(bytes: sliced.bytes, lastSeq: sliced.lastSeq))

  if plan.ramBuf.len > 0:
    let sliced = sliceWalFramesAfter(plan.ramBuf, sinceSeq, plan.frameIdx, stopAtSeq = plan.targetEndSeq)
    if fastSliceOk(sliced):
      return ok(WalExport(bytes: sliced.bytes, lastSeq: sliced.lastSeq))
    # Fallback full RAM scan only if fast slice failed.
    withLock v.raw.lock:
      plan.ramFallbackBuf = v.raw.ramWal.toSeq()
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
  ok(WalExport(bytes: sliced.bytes, lastSeq: sliced.lastSeq))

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
  hasBase: bool
  fromBase: bool
  baseOut: SnapshotExport
  firstErr: Opt[CowError]

proc prepareSnapshotExportUnderWriteLock(
    st: ptr VolumeState, prep: var SnapshotExportPrep
): Result[void, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and not `st.lock`. Seals unflushed writes,
  ## decides between returning the base snapshot or pinning an O(1) internal
  ## snapshot for unlocked streaming, and reserves post-flush hooks.
  ?sealForImageUnderWriteLock(st, sync = true, prep.hookPlan.hookEvents)
  var useBase = false
  var liveDurable = false
  var curSeq = 0'u64
  withLock st.lock:
    if st.closed:
      return err(volClosedErr())
    curSeq = st.writtenFrameSeq
    # Only a volume with a WAL advances the frame sequence on every write.
    prep.hasBase = st.trackWal and
      (if st.dir.len > 0: st.snapBase.size > 0'i64 else: st.ramSnap.len > 0)
    liveDurable = not st.trackWal or
      (st.pendingOps.count == 0 and st.durableFrameSeq == curSeq)
    useBase = prep.hasBase and (st.snapBase.lastFrameSeq == curSeq or not liveDurable)
  if useBase:
    let br = baseSnapshotExportUnderWriteLock(st)
    if br.isErr:
      prep.firstErr = Opt.some(br.error)
    elif br.value.snapSeq == curSeq or not liveDurable:
      prep.baseOut = br.value
      prep.fromBase = true
  elif not liveDurable:
    prep.firstErr = Opt.some(
      cowErr(
        cowNotFound,
        "the live state holds frames that are not durable, and the volume has no snapshot image",
      )
    )
  withLock st.lock:
    if not prep.fromBase and prep.firstErr.isNone:
      let pr = pinLiveImageLocked(st, prep.pin)
      if pr.isErr:
        prep.firstErr = Opt.some(pr.error)
      else:
        prep.pinned = true
    reservePostMutationHooksLocked(st, prep.hookPlan)
  ok()

proc streamPinnedSnapshotMem(
    st: ptr VolumeState,
    pin: PinnedSnapshot,
): Result[seq[byte], CowError] {.gcsafe.} =
  ## Streams the pinned internal snapshot `pin` (see
  ## `streamPinnedSnapshotInto`) into a new `seq[byte]`.
  var w = initSnapMemWriter()
  discard ?streamPinnedSnapshotInto(st, pin, w)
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
  ##   latest frame, returns its verified bytes directly.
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
    ?prepareSnapshotExportUnderWriteLock(st, prep)
  defer:
    if prep.pinned:
      unpinSnapshot(st, prep.pin)
  if prep.hookPlan.reservedHooks:
    discard runPostMutationAutoCompactAndHooks(v, prep.hookPlan)
  if prep.firstErr.isSome:
    return err(prep.firstErr.get())
  if prep.fromBase:
    return ok(move prep.baseOut)
  let streamed = streamPinnedSnapshotMem(st, prep.pin)
  if streamed.isOk:
    return ok(SnapshotExport(bytes: streamed.value, snapSeq: prep.pin.frameSeq))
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
    crc = crc32Update(crc, buf.toOpenArray(0, n - 1))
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
  ## Copies the image into libc memory for a RAM volume. A file source must
  ## still match the verified header and CRC32C (see `copyFileImageIo`).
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
  newLineage: uint64
  installed: bool

proc swapInStagedSnapshotLocked(
    st: ptr VolumeState,
    src: SnapImageSource,
    staged: var StagedSnapshot,
    walSize = 0'i64,
) {.inline, gcsafe.} =
  ## Atomically swaps `staged` into `st`, transfers ownership (`staged.installed`),
  ## and updates `st.lineageId`. Caller holds `st.lock`.
  swapInStateLocked(
    st, staged.arena, staged.entries,
    SwapStateMeta(
      builtSeq: staged.builtSeq,
      snapBase: SnapBase(
        size: src.base.size, crc: src.base.crc,
        lineageId: src.base.lineageId, lastFrameSeq: staged.builtSeq,
      ),
      walSize: walSize,
    ),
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
    withLock st.lock:
      swapInStagedSnapshotLocked(st, src, staged)
      markRollbackInstallPendingLocked(st)
      # `swapInStateLocked` marked the image durable. But a power loss can
      # remove the name `rollback.cow` and bring back the old history. No
      # frame of the history in RAM is durable yet.
      st.durableFrameSeq = 0'u64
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
  withLock st.lock:
    swapInStagedSnapshotLocked(st, src, staged)
    if fin.isErr:
      # Live RAM already shows the committed image. Block WAL writes until
      # `compact()` or a reopen finishes the install on disk.
      markRollbackInstallPendingLocked(st)
    else:
      st.rollbackPending = false
      st.walDirSynced = true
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
  withLock st.lock:
    let oldWalSize = st.walSize
    let oldWalPoisoned = st.walPoisoned
    let priorDurable = st.durableFrameSeq
    swapInStagedSnapshotLocked(st, src, staged, walSize = oldWalSize)
    st.walPoisoned = oldWalPoisoned
    st.walDirSynced = false
    # Until the directory sync below succeeds, a power loss can bring back the
    # old snapshot with the old WAL. That state holds the frames up to
    # `priorDurable` only. Other threads read `durableFrameSeq` while the sync
    # runs, so set it before `lock` is released.
    st.walSynced = false
    st.durableFrameSeq = min(priorDurable, st.writtenFrameSeq)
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
    let cr = copyImageToCBuf(src, buf)
    if cr.isErr:
      buf.freeBuf()
      return err(cr.error)
    withLock st.lock:
      st.ramSnap.freeBuf()
      st.ramSnap = buf
      st.ramWal.clear()
      swapInStagedSnapshotLocked(st, src, staged)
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
  let decSnap = ?decodeSnapshot(raw)
  acquireWriteLockWaitCompact(v.raw)
  defer:
    release(v.raw.writeLock)
  var prep: SnapshotInstallPrep
  withLock v.raw.lock:
    prep = ?prepareSnapshotInstallLocked(v.raw, decSnap.lastFrameSeq, allowRollback)

  # Build the complete replacement arena & B-tree off-line before touching disk.
  var staged: StagedSnapshot
  var emptyFrames: array[0, WalFrame]
  ?buildStateFromDecoded(
    BuildStateSpec(
      volId: v.raw.id,
      maxBytes: prep.maxBytes,
      maxKeys: prep.maxKeys,
      genBase: prep.genBase,
      hasSnap: true,
      bindSeq: addr v.raw.nextBindSeq,
    ),
    decSnap,
    emptyFrames,
    staged.arena,
    staged.entries,
    staged.builtSeq,
  )
  staged.newLineage = if decSnap.lineageId != 0'u64: decSnap.lineageId else: prep.curLineage
  let src = SnapImageSource(
    isFile: false,
    data: cast[ptr UncheckedArray[byte]](unsafeAddr raw[0]),
    base: SnapBase(
      size: int64(raw.len),
      crc: storedSnapshotCrc(raw),
      lineageId: decSnap.lineageId,
      lastFrameSeq: decSnap.lastFrameSeq,
    ),
  )
  installSnapshotUnderWriteLock(v.raw, src, staged, sync)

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
    bindSeq: addr v.raw.nextBindSeq,
    maxKeys: prep.maxKeys,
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
  installSnapshotUnderWriteLock(v.raw, src, staged, sync)

proc validateReplicationStreamLocked(
    st: ptr VolumeState,
    raw: openArray[byte],
    stopSeq: uint64,
    toApply: var seq[WalFrame],
    adoptLineage: var uint64,
): Result[void, CowError] {.gcsafe.} =
  ## Decodes and verifies CRC32C, lineage, monotonicity, and strict sequence
  ## continuity across the ENTIRE incoming stream before selecting frames up to
  ## `stopSeq` for application.
  let decoded = decodeWalFrames(raw, sinceSeq = 0'u64, stopAtSeq = high(uint64))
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
    st.writtenFrameSeq == 0'u64 and st.durableFrameSeq == 0'u64 and
    st.entries.len == 0 and st.snapBase.size == 0'i64
  var expectLineage = st.lineageId
  if followerEmpty and decoded.lineageId != 0'u64:
    expectLineage = decoded.lineageId
  for frame in decoded.frames:
    if frame.lineageId == 0'u64:
      return err(cowErr(cowCorrupt, "replication frame #" & $frame.seqNo & " has no lineage ID"))
    if frame.lineageId != expectLineage:
      return err(
        cowErr(
          cowSeqGap,
          "replication frame #" & $frame.seqNo & " belongs to another database history (lineage " &
          $frame.lineageId & ", follower " & $st.lineageId & "); snapshot catch-up required",
        )
      )

  # Check the order and the continuity of the whole stream before the stop
  # point applies, so a gap that skips `stopAtSeq` is an error.
  var prevStreamSeq = 0'u64
  var expectedNext = st.writtenFrameSeq + 1'u64
  for frame in decoded.frames:
    if prevStreamSeq > 0'u64 and frame.seqNo <= prevStreamSeq:
      return err(
        cowErr(
          cowSeqGap,
          "non-monotonic or duplicate WAL frame sequence #" & $frame.seqNo &
          " after #" & $prevStreamSeq,
        )
      )
    prevStreamSeq = frame.seqNo
    if frame.seqNo <= st.writtenFrameSeq:
      continue
    if frame.seqNo != expectedNext:
      return err(
        cowErr(
          cowSeqGap,
          "WAL replication sequence gap: expected #" & $expectedNext &
          ", got #" & $frame.seqNo,
        )
      )
    inc expectedNext
    if frame.seqNo <= stopSeq:
      toApply.add(frame)
  if toApply.len > 0 and followerEmpty and expectLineage != st.lineageId:
    adoptLineage = expectLineage
  ok()

type ReplicatedBatchPlan = object
  isDisk: bool
  persist: bool
  sync: bool
  canUnlockIo: bool
  toApply: seq[WalFrame]
  adoptLineage: uint64
  sliceStart: int
  sliceEnd: int
  opCount: int

proc applyReplicatedFramesLocked(
    st: ptr VolumeState,
    raw: openArray[byte],
    repl: ReplicatedBatchPlan,
    staged: var seq[ReservedBlock],
    hookPlan: var PostWriteHookPlan,
): Result[int, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and `st.lock`. Applies a validated replication
  ## slice into live RAM and records WAL offsets, sequence numbers, and
  ## post-mutation hook reservations.
  let baseOff =
    if repl.isDisk: st.walSize
    else: int64(st.ramWal.len)
  if not repl.isDisk and repl.persist:
    st.ramWal.addBytes(raw.toOpenArray(repl.sliceStart, repl.sliceEnd - 1))
  var opIdx = 0
  for frame in repl.toApply:
    for op in frame.ops:
      let r = applyOpLocked(st, op, stagedAt(staged, opIdx))
      inc opIdx
      if r.isErr:
        return err(
          wrapErr(r.error, "applyFrames failed at seq #" & $frame.seqNo)
        )
    if repl.isDisk or repl.persist:
      let fStart = int(frame.fileOff)
      recordWalFrameOffsetLocked(
        st, frame.seqNo, baseOff + int64(fStart - repl.sliceStart),
        raw.toOpenArray(fStart, fStart + frame.frameLen - 1),
      )
  if repl.isDisk:
    st.walSize += int64(repl.sliceEnd - repl.sliceStart)
  elif repl.persist:
    st.walSize = int64(st.ramWal.len)
  if repl.adoptLineage != 0'u64:
    st.lineageId = repl.adoptLineage
  if repl.isDisk or repl.persist:
    markWalWrittenLocked(st, repl.toApply[^1].seqNo, repl.sync or not repl.isDisk)
    # Volatile RAM replay (`persist = false`) records no frame, so it fires no
    # `onFlush` and never compacts.
    hookPlan.hookEvents.flush = Opt.some(VolumeFlushEvent(
      seqNo: repl.toApply[^1].seqNo,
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
    st.writtenFrameSeq = repl.toApply[^1].seqNo
    st.walSynced = false
  ok(repl.toApply.len)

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
  ## * Reserves all new value blocks, then appends all new frames to
  ##   `wal.cow` in ONE write and (with `sync = true`) ONE `fsync`, before it
  ##   changes live RAM. An I/O error leaves the follower unchanged.
  ## * Fires `onFlush` and runs `autoCompactWalBytes` compaction outside the
  ##   locks, like `flush()`.
  ## * On RAM volumes, `persist = false` replays without recording the frames.
  ##   It advances `writtenFrameSeq` but not `durableFrameSeq`. Before resuming
  ##   durable writes, use `compact()` to keep the replayed state or `crash()` to
  ##   return to the last durable state.
  ?checkWritable(v)
  let stopSeq = if stopAtSeq == 0'u64: high(uint64) else: stopAtSeq
  var applied = 0
  var hookPlan: PostWriteHookPlan
  var staged: seq[ReservedBlock]
  defer: freeStaged(staged)
  withLock v.raw.writeLock:
    var plan = ReplicatedBatchPlan(persist: persist, sync: sync)
    withLock v.raw.lock:
      if not ?precheckApplyFramesLocked(v.raw, persist, raw.len, plan.isDisk):
        return ok(0)
      # Decode every frame in the incoming stream (sinceSeq = 0) so we can detect
      # out-of-order, duplicate, or gapped sequence numbers before applying anything.
      ?validateReplicationStreamLocked(v.raw, raw, stopSeq, plan.toApply, plan.adoptLineage)
      if plan.toApply.len == 0:
        return ok(0)
      plan.sliceStart = int(plan.toApply[0].fileOff)
      plan.sliceEnd = int(plan.toApply[^1].fileOff) + plan.toApply[^1].frameLen

      # Pre-validate all frames' ops and reserve their blocks before any write.
      var allOps: seq[WalOp]
      for frame in plan.toApply:
        for op in frame.ops:
          allOps.add(op)
      plan.opCount = allOps.len
      var worstAlloc = 0'u64
      if allOps.len > 0:
        var allocSizes: seq[int64]
        ?validateOpsBatchLocked(
          v.raw, allOps, includePendingWal = false, outWorstAlloc = addr worstAlloc,
          outAllocSizes = addr allocSizes,
        )
        ?stageOpAllocs(allocSizes, staged)
      plan.canUnlockIo = plan.isDisk and canUnlockForQuotaLocked(v.raw, worstAlloc)

      if not plan.canUnlockIo:
        # Write-before-apply: persist before mutating live RAM.
        if plan.isDisk:
          ?appendWalFrameDiskLocked(
            v.raw, raw.toOpenArray(plan.sliceStart, plan.sliceEnd - 1), sync = sync
          )
        applied = ?applyReplicatedFramesLocked(v.raw, raw, plan, staged, hookPlan)

    if plan.canUnlockIo:
      # Disk mode with quota headroom: persist the verified slice with
      # `v.raw.lock` unlocked across `osSync`, then apply under lock.
      ?appendWalFrameDiskUnderWriteLock(
        v.raw, raw.toOpenArray(plan.sliceStart, plan.sliceEnd - 1), sync = sync
      )
      withLock v.raw.lock:
        applied = ?applyReplicatedFramesLocked(v.raw, raw, plan, staged, hookPlan)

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

