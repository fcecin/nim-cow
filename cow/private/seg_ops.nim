# ==============================================================================
# SegmentStore Hot `backupTo`, Online `verify`, Offline Scrub & Fault Injection
# ==============================================================================
# Included by `cow/segments.nim` (module-private visibility).
#
# Invariants:
# - `backupTo` copies committed byte ranges unlocked into a staging directory and
#   atomically renames it into place; `close()` drains active backups cleanly.
# - `verify()` and `scrubSegmentStoreDir()` are strictly non-mutating.
# - `crashImpl` is a private testing hook invoked via `import ./segments {.all.}`
#   from `cow/testing.nim`.
# ==============================================================================

# --- Hot backup (`backupTo`) -------------------------------------------------

const
  BackupChunkBytes = 1024 * 1024
    ## Size of each read of a `.dat` file that `backupTo` copies.
  BackupSegmentTries = 3
    ## `backupTo` copies a segment again at most this many times when a tail
    ## repair changes it during the copy.

type
  BackupSegState = enum
    bssCopied  ## The copy holds the bytes of the snapshot entry.
    bssGone    ## A drop removed the segment. The backup does not hold it.
    bssChanged ## A tail repair changed the segment during the copy.

  BackupSegPlan = object
    entry: SegSizeEntry ## The `.dat` entry when the backup started.
    sealed: bool        ## The segment had an `.idx` when the backup started.

  BackupFiles = object
    ## The files that `backupTo` made in its staging directory.
    dir: string
    paths: seq[string]

func backupSegStateLocked(st: ptr SegmentStoreState, entry: SegSizeEntry): BackupSegState =
  ## Caller holds `st.lock`. Compares the live entry of the segment with the
  ## entry that the backup copies.
  if isSegPendingDropLocked(st, entry.segId):
    return bssGone
  let datIdx = findBySegId(st.datSizes, entry.segId)
  if datIdx < 0 or st.datSizes[datIdx].incarnation != entry.incarnation:
    return bssGone
  let live = st.datSizes[datIdx]
  if live.datEpoch != entry.datEpoch or live.tailTruncCount != entry.tailTruncCount or live.size < entry.size:
    return bssChanged
  bssCopied

proc backupSegState(st: ptr SegmentStoreState, entry: SegSizeEntry): Result[BackupSegState, CowError] =
  withLock st.lock:
    if st.closed:
      return err(segClosedErr())
    return ok(backupSegStateLocked(st, entry))

proc discardBackupFiles(files: BackupFiles) =
  ## Removes the files and the staging directory of a backup that failed.
  ## It never removes a file that it did not make.
  for p in files.paths:
    discard unlinkFileSafe(p, syncDir = false)
  discard removeEmptyDir(files.dir)

proc createBackupFile(files: var BackupFiles, path: string): Result[OsFile, CowError] =
  ## Makes the new file `path` in the staging directory (`O_EXCL` on POSIX,
  ## `CREATE_NEW` on Windows), so a backup never writes through a name.
  let f = openOsFile(path, omCreateExclusive)
  if f.isOk:
    files.paths.add(path)
  f

proc finishBackupFile(f: var OsFile, sync: bool): Result[void, CowError] =
  let sr = if sync: osSync(f) else: Result[void, CowError].ok()
  closeOsFile(f)
  sr

proc writeBackupFile(
    files: var BackupFiles, path: string, data: openArray[byte], sync: bool
): Result[void, CowError] =
  var f = ?files.createBackupFile(path)
  let w = osWriteAll(f, data)
  if w.isErr:
    closeOsFile(f)
    return err(w.error)
  finishBackupFile(f, sync)

proc dropBackupFile(files: var BackupFiles, path: string) =
  ## Removes `path`, which this backup made, before a new try or a skip.
  discard unlinkFileSafe(path, syncDir = false)
  let i = files.paths.find(path)
  if i >= 0:
    files.paths.del(i)

proc readBackupFilePinned(st: ptr SegmentStoreState, path: string): Result[tuple[exists: bool, data: seq[byte]], CowError] =
  ## Reads a whole `.idx` or `.meta` file under an `activeReads` pin, as
  ## `readIndex` and `readMeta` do. On Windows, a writer that replaces such a
  ## file first waits for the readers, so the pin is short.
  withLock st.lock:
    when defined(windows):
      waitWinReadDrainLocked(st)
    if st.closed:
      return err(segClosedErr())
    inc st.activeReads
  defer:
    releaseActiveRead(st)
  readFileIfExists(path)

proc copyDatDisk(
    st: ptr SegmentStoreState, storeDir: string, entry: SegSizeEntry, dst: var OsFile,
    buf: var seq[byte], written: var uint64,
): Result[BackupSegState, CowError] =
  ## Copies the first `entry.size` bytes of the `.dat` file of `entry` to `dst`
  ## from a descriptor of its own (no store lock is held, so no writer
  ## waits). A drop or a tail repair during the copy shows in the entry
  ## state. Any other failure is an error.
  let path = datPath(storeDir, entry.segId)
  let opened = openOsFile(path, omRead)
  if opened.isErr:
    let copyState = ?backupSegState(st, entry)
    if copyState != bssCopied:
      return ok(copyState)
    return err(trackedDataErr(opened.error, path))
  var src = opened.value
  defer: closeOsFile(src)
  if entry.incarnation != 0'u64 and entry.size >= uint64(SegHeaderSize):
    # A drop and a new segment with the same ID can occur before the open.
    var hdrBytes: array[SegHeaderSize, byte]
    let hr = osPreadExact(src, addr hdrBytes[0], SegHeaderSize, 0'i64)
    let segIdent = if hr.isOk: parseDataHeader(hdrBytes, "segment " & $entry.segId) else: Result[SegIdentity, CowError].err(hr.error)
    if segIdent.isErr or segIdent.value.incarnation != entry.incarnation:
      let copyState = ?backupSegState(st, entry)
      if copyState != bssCopied:
        return ok(copyState)
      if segIdent.isErr:
        return err(segIdent.error)
      return err(cowErr(cowCorrupt, "segment " & $entry.segId & " header does not match its tracked identity in " & path))
  var off = 0'u64
  while off < entry.size:
    let n = int(min(uint64(buf.len), entry.size - off))
    let pr = osPreadExact(src, addr buf[0], n, int64(off))
    if pr.isErr:
      let copyState = ?backupSegState(st, entry)
      if copyState != bssCopied:
        return ok(copyState)
      return err(pr.error)
    ?osWriteAll(dst, buf.toOpenArray(0, n - 1))
    off += uint64(n)
    written += uint64(n)
  ok(bssCopied)

proc copyDatRam(
    st: ptr SegmentStoreState, entry: SegSizeEntry, dst: var OsFile, buf: var seq[byte],
    written: var uint64,
): Result[BackupSegState, CowError] =
  ## Copies the first `entry.size` bytes of the RAM segment of `entry` to `dst`,
  ## one chunk per brief hold of the store lock.
  var off = 0'u64
  while off < entry.size:
    let n = int(min(uint64(buf.len), entry.size - off))
    var copyState = bssCopied
    withLock st.lock:
      if st.closed:
        return err(segClosedErr())
      copyState = backupSegStateLocked(st, entry)
      if copyState == bssCopied:
        let idx = findBySegId(st.ramData, entry.segId)
        if idx < 0 or uint64(st.ramData[idx].buf.len) < off + uint64(n):
          copyState = bssChanged
        else:
          copyMem(addr buf[0], addr st.ramData[idx].buf.data[int(off)], n)
    if copyState != bssCopied:
      return ok(copyState)
    ?osWriteAll(dst, buf.toOpenArray(0, n - 1))
    off += uint64(n)
    written += uint64(n)
  ok(bssCopied)

proc backupSegmentIdx(
    st: ptr SegmentStoreState, storeDir: string, entry: SegSizeEntry, idxDst: string,
    files: var BackupFiles, sync: bool, outIdxBytes: var uint64,
): Result[BackupSegState, CowError] =
  ## Copies and verifies the sealed `.idx` sidecar of `entry` into `idxDst`.
  var idxRaw: seq[byte]
  var hasIdx = false
  if storeDir.len == 0:
    withLock st.lock:
      if st.closed:
        return err(segClosedErr())
      let i = findBySegId(st.ramIdx, entry.segId)
      if i >= 0:
        idxRaw = st.ramIdx[i].buf.toSeq()
        hasIdx = true
  else:
    let r = ?readBackupFilePinned(st, idxPath(storeDir, entry.segId))
    hasIdx = r.exists
    idxRaw = r.data
  if not hasIdx:
    let state = ?backupSegState(st, entry)
    if state == bssCopied:
      return err(cowErr(cowCorrupt, "sealed segment " & $entry.segId & " lost its `.idx` during the backup"))
    return ok(state)
  let cb = verifyIdxBufBinding(idxRaw, entry)
  if cb.isErr:
    # A concurrent `dropSegment` + ID reuse + `sealIndex` can swap the
    # `.idx` file before we check `backupSegState`. Treat that as gone or
    # changed instead of aborting the backup with `cowCorrupt`.
    let state = ?backupSegState(st, entry)
    if state == bssCopied:
      return err(cb.error)
    return ok(state)
  ?files.writeBackupFile(idxDst, idxRaw, sync)
  outIdxBytes = uint64(idxRaw.len)
  ok(bssCopied)

proc backupMetaFile(
    st: ptr SegmentStoreState, storeDir, name: string,
    files: var BackupFiles, sync: bool, report: var SegmentBackupReport,
): Result[void, CowError] =
  ## Copies and CRC32C-verifies one metadata file into `files.dir`, skipping it
  ## if a concurrent `deleteMeta` removed it.
  var metaRaw: seq[byte]
  var hasMeta = false
  if storeDir.len == 0:
    withLock st.lock:
      if st.closed:
        return err(segClosedErr())
      let i = findRamMetaIdx(st.ramMeta, name)
      if i >= 0:
        metaRaw = st.ramMeta[i].buf.toSeq()
        hasMeta = true
  else:
    let r = ?readBackupFilePinned(st, metaPath(storeDir, name))
    hasMeta = r.exists
    metaRaw = r.data
  if not hasMeta:
    return ok() # `deleteMeta` removed it during the backup.
  ?checkTaggedFrame(SegMetaMagic, "segment metadata `" & name & "`", metaRaw, SegTaggedHeaderSize)
  ?files.writeBackupFile(metaPath(files.dir, name), metaRaw, sync)
  inc report.metasBackedUp
  report.totalBytes += uint64(metaRaw.len)
  ok()

proc backupSegment(
    st: ptr SegmentStoreState, storeDir: string, plan: BackupSegPlan, files: var BackupFiles,
    sync: bool, buf: var seq[byte], report: var SegmentBackupReport,
): Result[void, CowError] =
  ## Copies one segment (`.dat`, and `.idx` if it was sealed) into the
  ## staging directory. A segment that a drop removes is left out. A segment
  ## that a tail repair changes is copied again from its new entry.
  var entry = plan.entry
  let isRam = storeDir.len == 0
  for _ in 0 ..< BackupSegmentTries:
    let datDst = datPath(files.dir, entry.segId)
    let idxDst = idxPath(files.dir, entry.segId)
    var written = 0'u64
    var dst = ?files.createBackupFile(datDst)
    let copied =
      if isRam: copyDatRam(st, entry, dst, buf, written)
      else: copyDatDisk(st, storeDir, entry, dst, buf, written)
    if copied.isErr:
      closeOsFile(dst)
      return err(copied.error)
    var state = copied.value
    if state == bssCopied:
      ?finishBackupFile(dst, sync)
    else:
      closeOsFile(dst)
    var idxBytes = 0'u64 # An `.idx` file is never empty, so `0` means no copy.
    if state == bssCopied and plan.sealed:
      state = ?backupSegmentIdx(st, storeDir, entry, idxDst, files, sync, idxBytes)
    if state == bssCopied:
      # The copy ends at the entry of the snapshot only if no drop or repair
      # ran while it read the bytes.
      state = ?backupSegState(st, entry)
    case state
    of bssCopied:
      inc report.segmentsBackedUp
      report.totalBytes += written + idxBytes
      if idxBytes > 0'u64:
        inc report.indexesBackedUp
      return ok()
    of bssGone:
      files.dropBackupFile(datDst)
      if idxBytes > 0'u64:
        files.dropBackupFile(idxDst)
      return ok()
    of bssChanged:
      files.dropBackupFile(datDst)
      if idxBytes > 0'u64:
        files.dropBackupFile(idxDst)
      withLock st.lock:
        if st.closed:
          return err(segClosedErr())
        let datIdx = findBySegId(st.datSizes, entry.segId)
        if datIdx < 0 or st.datSizes[datIdx].incarnation != entry.incarnation:
          return ok()
        entry = st.datSizes[datIdx]
  err(cowErr(cowIo, "segment " & $entry.segId & " changed during each try of the backup"))

proc checkBackupDirIo(storeDir, dest: string): Result[void, CowError] =
  ## Refuses a backup directory that is the store directory or a directory in
  ## it (under any path, for example a symbolic link), a path that is not a
  ## directory, and a directory that is not empty.
  let destId = ?pathIdentity(dest)
  if storeDir.len > 0:
    let storeId = ?pathIdentity(storeDir)
    if storeId.isSome:
      if destId.isSome and destId.get() == storeId.get():
        return err(cowErr(cowInvalidArg, "backup directory `" & dest & "` is the segment store directory"))
      var cur = parentDir(dest)
      while cur.len > 0:
        let probe =
          when defined(windows):
            if cur.len >= 2 and cur[^1] == ':': cur & "\\"
            else: cur
          else:
            cur
        let curId = ?pathIdentity(probe)
        if curId.isSome and curId.get() == storeId.get():
          return err(cowErr(cowInvalidArg, "backup directory `" & dest & "` is inside the segment store directory"))
        let next = parentDir(cur)
        if next == cur:
          break
        cur = next
  if destId.isSome:
    if not dirExists(dest):
      return err(cowErr(cowInvalidArg, "backup path `" & dest & "` is not a directory"))
    try:
      for _ in walkDir(dest):
        return err(cowErr(cowInvalidArg, "backup directory `" & dest & "` is not empty"))
    except OSError as e:
      return err(osExcErr("cannot list backup directory `" & dest & "`", e))
  ok()

proc backupTo*(
    s: SegmentStore, destDir: string, sync = true
): Result[SegmentBackupReport, CowError] =
  ## Creates a consistent hot backup in `destDir` while readers and writers
  ## continue, producing a directory that `openSegmentStore(destDir)` opens
  ## and `verify()` passes. Works on disk, read-only, and RAM stores (backing
  ## up a RAM store writes a disk copy).
  ##
  ## 1. Under one brief lock hold, captures the active segments (with their
  ##    committed sizes) and metadata filenames, skipping segments pending drop.
  ## 2. Streams each `.dat` up to its committed size via an independent file
  ##    descriptor (never blocking writers or copying torn/in-flight tails),
  ##    and copies each sealed `.idx` and `.meta` file under a brief reader pin
  ##    while verifying its CRC32C.
  ## 3. Skips any segment dropped concurrently, retries segments altered by a
  ##    tail repair, and excludes records appended after step 1.
  ##
  ## Stages files in a unique sibling directory (`destDir & ".tmp." & <16 hex>`)
  ## and atomically renames it to `destDir` (fsyncing files, staging dir, and
  ## parent dir when `sync = true`), so `destDir` never exposes a partial
  ## backup. Cleans up staged files on error; an abrupt crash may leave a
  ## `.tmp.*` directory that can be deleted safely.
  ##
  ## `destDir` must not exist or must be an empty directory, and must not alias
  ## or lie inside the store directory (otherwise returns `cowInvalidArg`).
  ## Missing parent directories of `destDir` are created automatically.
  if s.raw.isNil:
    return err(segNilErr())
  if destDir.len == 0:
    return err(cowErr(cowInvalidArg, "backup directory is empty"))
  let dest = ?resolveAbsPath(destDir)
  let st = s.raw
  retainSegRef(st)
  var hasIterRef = false
  defer:
    if hasIterRef:
      leaveActiveIter(st)
    dropSegRef(st)
  var storeDir = ""
  withLock st.lock:
    if isClosedForCallerLocked(st):
      return err(segClosedErr())
    enterActiveIterLocked(st)
    hasIterRef = true
    storeDir = st.dir.toString()
  ?checkBackupDirIo(storeDir, dest)
  let parent = parentDir(dest)
  if parent.len > 0 and not dirExists(parent):
    ?createDirDurable(parent)
  var files: BackupFiles
  for _ in 0 ..< MaxStagingCreateRetries:
    let candidate = randomStagingPath(dest)
    if ?createDirExclusive(candidate):
      files.dir = candidate
      break
  if files.dir.len == 0:
    return err(cowErr(cowIo, "cannot make a staging directory beside `" & dest & "`"))
  var published = false
  defer:
    if not published:
      discardBackupFiles(files)

  var plans: seq[BackupSegPlan]
  var metaNames: seq[string]
  withLock st.lock:
    if st.closed:
      return err(segClosedErr())
    for i in 0 ..< st.datSizes.len:
      let e = st.datSizes[i]
      if not isSegPendingDropLocked(st, e.segId):
        plans.add(BackupSegPlan(entry: e, sealed: findBySegId(st.idxSizes, e.segId) >= 0))
    metaNames = snapshotMetaNamesLocked(st)

  var report: SegmentBackupReport
  var buf = newSeqUninit[byte](BackupChunkBytes)
  for plan in plans:
    ?backupSegment(st, storeDir, plan, files, sync, buf, report)
  for name in metaNames:
    ?backupMetaFile(st, storeDir, name, files, sync, report)

  if sync:
    ?fsyncDir(files.dir)
  ?renameDirAtomic(files.dir, dest)
  published = true
  if sync:
    ?fsyncParentDir(dest)
  ok(report)

# --- Non-mutating bit-rot scrubber -------------------------------------------

func verifyRecProbeErr(
    stProbe: RecProbeStatus, segId: uint64, label: string, pos: int64, distinctTruncHeader: bool
): CowError =
  case stProbe
  of rpsTruncHeader:
    let prefix = if distinctTruncHeader: "truncated record header in " else: "bad record header in "
    cowErr(cowCorrupt, prefix & label & " at byte " & $pos)
  of rpsUnsupported:
    unsupportedRecordErr(segId, pos)
  of rpsTruncPayload:
    cowErr(cowCorrupt, "record in " & label & " at byte " & $pos & " passes the end")
  of rpsBadCrc:
    cowErr(cowBitRot, "record checksum mismatch in " & label & " at byte " & $pos)
  of rpsValid, rpsBadHeader, rpsPlatformLimit, rpsEof:
    cowErr(cowCorrupt, "bad record header in " & label & " at byte " & $pos)

proc verifyRecordsBuf(
    buf: openArray[byte], endPos: int, segId: uint64, outRecords: var uint64
): Result[void, CowError] =
  let label = "segment " & $segId
  var pos = SegHeaderSize
  while pos < endPos:
    var recHdr: RecHeader
    var bodyEnd = 0
    let stProbe = probeRecordAtBuf(buf, pos, endPos, recHdr, bodyEnd)
    if stProbe != rpsValid:
      return err(verifyRecProbeErr(stProbe, segId, label, int64(pos), distinctTruncHeader = false))
    inc outRecords
    pos = bodyEnd
  ok()

func badHeaderSlotErr(slot: int, label: string): CowError =
  ## The other slot still holds the identity, but the header has no second
  ## copy until a writable open repairs the bad slot.
  ## NOTE: `tools/cowctl.nim` (`segIssueBlocksOpen`) matches `"a writable open repairs it"`.
  cowErr(
    cowCorrupt,
    "header slot " & $slot & " is damaged in " & label & " (a writable open repairs it)",
  )

proc verifySegmentDisk(
    f: OsFile, path: string, entry: SegSizeEntry, prevIdent: SegIdentity, outRecords: var uint64
): Result[void, CowError] {.gcsafe.} =
  ## Streams the header and every record of `f` up to `entry.size`.
  let fileLen = ?osFileSize(f)
  if fileLen < int64(entry.size) or entry.size < uint64(SegHeaderSize):
    return err(cowErr(cowCorrupt, "segment file is shorter than its tracked size: " & path))
  var hdrBytes: array[SegHeaderSize, byte]
  ?osPreadExact(f, addr hdrBytes[0], SegHeaderSize, 0'i64)
  let parsed = ?parseDataHeaderSlots(hdrBytes, path)
  if parsed.segIdent != entryIdentity(entry) and not isRepairPrevIdent(parsed.segIdent, prevIdent):
    return err(cowErr(cowCorrupt, "segment identity changed in " & path))
  if parsed.tornSlot >= 0:
    return err(badHeaderSlotErr(parsed.tornSlot, path))
  let endPos = int64(entry.size)
  var pos = int64(SegHeaderSize)
  var chunk = newSeq[byte](StreamBufCap)
  var ra = initReadAheadReader(f, endPos)
  while pos < endPos:
    var recHdr: RecHeader
    var bodyEnd = 0'i64
    let stProbe = ?probeRecordAtDisk(
      f, pos, endPos, exactRead = true, checkPlatformLimit = false, recHdr, bodyEnd, chunk,
      ra = addr ra,
    )
    if stProbe != rpsValid:
      return err(verifyRecProbeErr(stProbe, entry.segId, path, pos, distinctTruncHeader = true))
    inc outRecords
    pos = bodyEnd
  ok()

proc segChangedDuringVerify(st: ptr SegmentStoreState, entry: SegSizeEntry): bool {.gcsafe.} =
  withLock st.lock:
    if st.closed:
      return false
    let datIdx = findBySegId(st.datSizes, entry.segId)
    return datIdx < 0 or entryIdentity(st.datSizes[datIdx]) != entryIdentity(entry) or
      st.datSizes[datIdx].datEpoch != entry.datEpoch or
      st.datSizes[datIdx].size < entry.size

template returnOrSkipIfSegChanged(
    st: ptr SegmentStoreState, entry: SegSizeEntry, errExpr: CowError
) =
  if segChangedDuringVerify(st, entry):
    return ok()
  return err(errExpr)

proc verifySegmentRam(
    st: ptr SegmentStoreState, entry: SegSizeEntry, sealed: bool, report: var SegmentVerifyReport
): Result[void, CowError] {.gcsafe.} =
  var buf: seq[byte]
  var idxBuf: seq[byte]
  withLock st.lock:
    let i = findBySegId(st.ramData, entry.segId)
    if i >= 0:
      buf = st.ramData[i].buf.toSeq()
    let j = findBySegId(st.ramIdx, entry.segId)
    if j >= 0:
      idxBuf = st.ramIdx[j].buf.toSeq()
  if buf.len < int(entry.size):
    returnOrSkipIfSegChanged(
      st, entry, cowErr(cowCorrupt, "segment " & $entry.segId & " is shorter than its tracked size")
    )
  let label = "segment " & $entry.segId
  let hp = parseDataHeaderSlots(buf, label)
  if hp.isErr or hp.value.segIdent != entryIdentity(entry) or hp.value.tornSlot >= 0:
    returnOrSkipIfSegChanged(
      st,
      entry,
      if hp.isErr: hp.error
      elif hp.value.tornSlot >= 0: badHeaderSlotErr(hp.value.tornSlot, label)
      else: cowErr(cowCorrupt, label & " identity changed"),
    )
  var records = 0'u64
  let vr = verifyRecordsBuf(buf, int(entry.size), entry.segId, records)
  if vr.isErr:
    returnOrSkipIfSegChanged(st, entry, vr.error)
  inc report.segmentsChecked
  report.recordsChecked += records
  report.totalBytesChecked += entry.size
  if sealed and idxBuf.len > 0:
    let vb = verifyIdxBufBinding(idxBuf, entry)
    if vb.isErr:
      returnOrSkipIfSegChanged(st, entry, vb.error)
    inc report.indexesChecked
    report.totalBytesChecked += uint64(idxBuf.len)
  ok()

proc verifySegmentEntryDisk(
    st: ptr SegmentStoreState, dir: string, entry: SegSizeEntry, prevIdent: SegIdentity,
    sealed: bool, report: var SegmentVerifyReport,
): Result[void, CowError] {.gcsafe.} =
  let path = datPath(dir, entry.segId)
  let fRes = openOsFile(path, omRead)
  if fRes.isErr:
    if fRes.error.kind == cowNotFound and segChangedDuringVerify(st, entry):
      return ok()
    return err(trackedDataErr(fRes.error, path))
  var f = fRes.value
  var records = 0'u64
  let vr = verifySegmentDisk(f, path, entry, prevIdent, records)
  closeOsFile(f)
  if vr.isErr:
    returnOrSkipIfSegChanged(st, entry, vr.error)
  inc report.segmentsChecked
  report.recordsChecked += records
  report.totalBytesChecked += entry.size
  if sealed:
    let idxFilePath = idxPath(dir, entry.segId)
    var idxBytes = 0'u64
    let ib = verifyIdxDiskBinding(idxFilePath, entry.segId, entry, addr idxBytes)
    if ib.isErr:
      # A concurrent drop, recreate or repair changes the binding too.
      returnOrSkipIfSegChanged(st, entry, ib.error)
    inc report.indexesChecked
    report.totalBytesChecked += idxBytes
  ok()

proc pinVerifyFile(st: ptr SegmentStoreState): Result[void, CowError] {.gcsafe.} =
  ## Pins `activeReads` for a single file during `SegmentStore.verify()`.
  ## Releasing between files lets Windows draining writers (`dropSegment`,
  ## `sealIndex`, `writeMeta`) and `close()` make progress after at most one file.
  withLock st.lock:
    when defined(windows):
      waitWinReadDrainLocked(st)
    if st.closed:
      return err(segClosedErr())
    inc st.activeReads
  ok()

proc verify*(s: SegmentStore): Result[SegmentVerifyReport, CowError] =
  ## Scrubs the entire store without modifying disk: verifies every `.dat`
  ## header (both slots; a single damaged slot reports `cowCorrupt` since no
  ## redundant copy remains until a writable open repairs it), every record's
  ## header and payload CRC32C, every `.idx` file's CRC32C and `.dat` binding
  ## (incarnation, size, `tailTruncCount`), and every `meta_*.meta` file's
  ## CRC32C. A missing tracked metadata file returns an error unless removed by
  ## a concurrent `deleteMeta`.
  ##
  ## Never truncates or repairs; torn tails past the tracked size (e.g., on a
  ## read-only store) are not scanned. Returns `cowCorrupt`, `cowBitRot`, or
  ## `cowUnsupportedFormat` on the first defect, skipping segments concurrently
  ## dropped, recreated, or repaired during the scrub. Disk I/O runs unlocked
  ## one file at a time; `close()` stops an active scrub after its current file
  ## with `cowClosed`.
  if s.raw.isNil:
    return err(segNilErr())
  let st = s.raw
  retainSegRef(st)
  defer:
    dropSegRef(st)
  var dir = ""
  var entries: seq[tuple[entry: SegSizeEntry, prevIdent: SegIdentity, sealed: bool]]
  var metaNames: seq[string]
  withLock st.lock:
    if st.closed:
      return err(segClosedErr())
    dir = st.dir.toString()
    for i in 0 ..< st.datSizes.len:
      let e = st.datSizes[i]
      entries.add((e, repairPrevIdentLocked(st, e.segId), findBySegId(st.idxSizes, e.segId) >= 0))
    metaNames = snapshotMetaNamesLocked(st)

  var report: SegmentVerifyReport
  for item in entries:
    if dir.len == 0:
      ?verifySegmentRam(st, item.entry, item.sealed, report)
    else:
      ?pinVerifyFile(st)
      let vr = verifySegmentEntryDisk(st, dir, item.entry, item.prevIdent, item.sealed, report)
      releaseActiveRead(st)
      ?vr

  for name in metaNames:
    if dir.len == 0:
      var rawBytes: seq[byte]
      var found = false
      withLock st.lock:
        if st.closed:
          return err(segClosedErr())
        let i = findRamMetaIdx(st.ramMeta, name)
        if i >= 0:
          rawBytes = st.ramMeta[i].buf.toSeq()
          found = true
      if not found:
        # Only `deleteMeta` removes a RAM metadata blob.
        continue
      ?checkTaggedFrame(SegMetaMagic, "segment metadata `" & name & "`", rawBytes, SegTaggedHeaderSize)
      inc report.metasChecked
      report.totalBytesChecked += uint64(rawBytes.len)
    else:
      var exists = false
      var metaBytes = 0'u64
      var tracked = true
      # Concurrent `deleteMeta` + `writeMeta` can recreate the file after the
      # first open returned ENOENT; probe once more before reporting cowCorrupt.
      for _ in 0 ..< 2:
        ?pinVerifyFile(st)
        let mr = streamCheckTaggedFrameDisk(
          metaPath(dir, name), SegMetaMagic, SegTaggedHeaderSize,
          "segment metadata `" & name & "`", exists, metaBytes,
        )
        releaseActiveRead(st)
        ?mr
        if exists:
          break
        withLock st.lock:
          tracked = not st.closed and findMetaSizeLocked(st, name) >= 0
        if not tracked:
          break
      if not exists:
        if tracked:
          return err(cowErr(cowCorrupt, "missing metadata file `meta_" & name & ".meta`"))
        continue
      inc report.metasChecked
      report.totalBytesChecked += metaBytes
  ok(report)

# --- Offline directory scrub (`scrubSegmentStoreDir`) ---------------------------

proc addIssue(
    report: var SegmentVerifyReport, label: string, kind: CowErrorKind, msg: string
) {.inline.} =
  report.issues.add(cowErr(kind, label & ": " & msg))

func scrubIoErr(label: string): CowError {.inline.} =
  scrubReadIoErr(label)

proc scrubSegmentRecordsIo(
    f: OsFile, fileLen: int64, segId: uint64, sealed: bool, label: string,
    report: var SegmentVerifyReport,
): Result[void, CowError] {.gcsafe.} =
  ## Checks each record of a `.dat` file after its header, and goes on after
  ## a defect to find the next one. In an unsealed segment, damaged or
  ## incomplete bytes that no intact record follows are a torn tail, which a
  ## writable open cuts. A sealed segment must hold intact records up to its
  ## end. Returns an error only if an I/O error stops the scrub.
  var pos = int64(SegHeaderSize)
  var chunk = newSeq[byte](StreamBufCap)
  var ra = initReadAheadReader(f, fileLen)
  while pos < fileLen:
    var recHdr: RecHeader
    var bodyEnd = 0'i64
    case ?probeRecordAtDisk(
      f, pos, fileLen, exactRead = true, checkPlatformLimit = false, recHdr, bodyEnd, chunk,
      ra = addr ra,
    )
    of rpsTruncHeader:
      if sealed:
        report.addIssue(label, cowCorrupt, "truncated record header at byte " & $pos & " of a sealed segment")
      else:
        report.tornTailBytes += uint64(fileLen - pos)
      break
    of rpsUnsupported:
      report.issues.add(unsupportedRecordErr(segId, pos))
      break
    of rpsBadHeader:
      var next = -1'i64
      let found = findValidRecordDisk(f, fileLen, pos + 1'i64, next)
      if found == tsIoErr:
        return err(scrubIoErr(label))
      if found == tsClean:
        if sealed:
          report.addIssue(label, cowCorrupt, "bad record header at byte " & $pos & " of a sealed segment")
        else:
          report.tornTailBytes += uint64(fileLen - pos)
        break
      report.addIssue(label, cowCorrupt, "bad record header at byte " & $pos & ", and intact records follow it")
      if next < 0'i64:
        report.addIssue(label, cowCorrupt, "the scrub stopped at byte " & $pos & " and did not check the later records")
        break
      pos = next
      continue
    of rpsTruncPayload:
      if sealed:
        report.addIssue(label, cowCorrupt, "the record at byte " & $pos & " passes the end of a sealed segment")
      else:
        report.tornTailBytes += uint64(fileLen - pos)
      break
    of rpsBadCrc:
      var damage = sealed
      if not sealed:
        let probe = scanCorruptMiddleRecordDisk(f, fileLen, bodyEnd)
        if probe == tsIoErr:
          return err(scrubIoErr(label))
        damage = probe == tsFoundValid
      if not damage:
        report.tornTailBytes += uint64(fileLen - pos)
        break
      # The header CRC is correct, so the next record starts at `bodyEnd`.
      report.addIssue(label, cowBitRot, "record checksum mismatch at byte " & $pos)
      pos = bodyEnd
    of rpsPlatformLimit, rpsEof:
      break
    of rpsValid:
      inc report.recordsChecked
      pos = bodyEnd
  ok()

proc scrubSegmentDataIo(
    absDir: string, segId: uint64, sealed: bool, report: var SegmentVerifyReport
): Result[void, CowError] {.gcsafe.} =
  ## Checks one `.dat` file (both header slots and each record) and, for a
  ## sealed segment, its `.idx` file and the binding of the two files.
  let path = datPath(absDir, segId)
  let label = "`" & extractFilename(path) & "`"
  let fOpt = ?openOsFileIfExists(path, omRead)
  if fOpt.isNone:
    if sealed:
      report.issues.add(segMissingSealedDatErr(segId))
    return ok()
  var f = fOpt.get()
  defer: closeOsFile(f)
  let fileLen = ?osFileSize(f)
  report.totalBytesChecked += uint64(fileLen)
  var segIdent: SegIdentity
  var identKnown = false
  if fileLen < int64(SegHeaderSize):
    if sealed:
      report.addIssue(label, cowCorrupt, "the data header of a sealed segment is missing")
    else:
      # A writable open cuts a file without a complete header to 0 bytes.
      report.tornTailBytes += uint64(fileLen)
  else:
    var hdrBytes: array[SegHeaderSize, byte]
    ?osPreadExact(f, addr hdrBytes[0], SegHeaderSize, 0'i64)
    let parsed = parseDataHeaderSlots(hdrBytes, label)
    if parsed.isErr:
      var allZero = false
      if not sealed and parsed.error.kind != cowUnsupportedFormat:
        # A power cut can leave a newly created unsealed file all zeroes,
        # which a writable open truncates cleanly to 0 bytes.
        allZero = ?isAllZeroRange(f, 0'i64, fileLen)
      if allZero:
        report.tornTailBytes += uint64(fileLen)
      else:
        report.issues.add(parsed.error)
    else:
      segIdent = parsed.value.segIdent
      identKnown = true
      if parsed.value.tornSlot >= 0:
        report.issues.add(badHeaderSlotErr(parsed.value.tornSlot, label))
      ?scrubSegmentRecordsIo(f, fileLen, segId, sealed, label, report)
      inc report.segmentsChecked
  if sealed:
    let idxFilePath = idxPath(absDir, segId)
    let ilabel = "`" & extractFilename(idxFilePath) & "`"
    var idxBytes = 0'u64
    if identKnown:
      let bound = SegSizeEntry(
        segId: segId, size: uint64(fileLen), incarnation: segIdent.incarnation,
        tailTruncCount: segIdent.tailTruncCount,
      )
      let vb = verifyIdxDiskBinding(idxFilePath, segId, bound, addr idxBytes)
      if vb.isErr:
        if vb.error.kind notin ScrubDefectKinds:
          return err(vb.error)
        report.addIssue(ilabel, vb.error.kind, $vb.error)
    else:
      # The data header is damaged, so only the index file's own checksum applies.
      var exists = false
      let dr = streamCheckTaggedFrameDisk(
        idxFilePath, SegIdxMagic, SegIdxHeaderSize, "segment index", exists, idxBytes
      )
      if dr.isErr:
        if dr.error.kind notin ScrubDefectKinds:
          return err(dr.error)
        report.addIssue(ilabel, dr.error.kind, $dr.error)
      elif not exists:
        report.addIssue(ilabel, cowCorrupt, "segment index truncated")
    inc report.indexesChecked
    report.totalBytesChecked += idxBytes
  ok()

proc scrubSegmentStoreDir*(dir: string): Result[SegmentVerifyReport, CowError] =
  ## Offline read-only scrubber for a segment store directory (`dir`):
  ## validates all files without opening a `SegmentStore` or modifying disk,
  ## working even on read-only mounts or directories that `openSegmentStore`
  ## rejects. Collects every defect into `report.issues` so callers can report
  ## all problems in one pass; an empty `issues` list means a writable open
  ## will accept the directory.
  ##
  ## Acquires a shared lock on `<dir>/.lock` like `openSegmentStoreReadOnly`
  ## (returning `cowAlreadyLocked` if a live writer holds the exclusive lock;
  ## use `SegmentStore.verify` inside the writer process). Checks:
  ## * Every `seg_*.dat`: both header slots and every record's header and
  ##   payload CRC32C. Unsealed torn tails recoverable on open are counted in
  ##   `report.tornTailBytes` rather than `report.issues`.
  ## * Every `seg_*.idx`: CRC32C and binding to its `.dat`'s incarnation, size,
  ##   and `tailTruncCount`.
  ## * Every `meta_*.meta`: CRC32C.
  ##
  ## Skips segments marked with `.drop` (reclaimed on next writable open).
  ## Returns `cowNotFound` if `dir` does not exist and propagates OS I/O errors.
  if dir.len == 0:
    return err(segEmptyDirErr())
  let absDir = ?resolveAbsPath(dir)
  if not ?dirExistsStrict(absDir):
    return err(dirNotFoundErr("segment", absDir))
  var lk = ?acquireDirLockShared(absDir)
  defer: releaseDirLock(lk)
  let listing = ?scanSegmentDirFiles(absDir)
  var datIds, idxIds: seq[uint64]
  var datSet, idxSet, dropSet: HashSet[uint64]
  var metaNames: seq[string]
  for item in listing.datFiles:
    datIds.add(item.segId)
    datSet.incl(item.segId)
  for item in listing.idxFiles:
    idxIds.add(item.segId)
    idxSet.incl(item.segId)
  for segId in listing.dropIds:
    dropSet.incl(segId)
  for item in listing.metaFiles:
    metaNames.add(item.name)
  datIds.sort()
  idxIds.sort()
  metaNames.sort()
  var report: SegmentVerifyReport
  for segId in datIds:
    if segId notin dropSet:
      ?scrubSegmentDataIo(absDir, segId, sealed = segId in idxSet, report)
  for segId in idxIds:
    if segId notin dropSet and segId notin datSet:
      report.issues.add(segMissingSealedDatErr(segId))
  for name in metaNames:
    var exists = false
    var metaBytes = 0'u64
    let label = "`" & name & "`"
    let cr = streamCheckTaggedFrameDisk(
      absDir / name, SegMetaMagic, SegTaggedHeaderSize,
      "segment metadata " & label, exists, metaBytes,
    )
    if cr.isErr:
      if cr.error.kind notin ScrubDefectKinds:
        return err(cr.error)
      report.totalBytesChecked += metaBytes
      inc report.metasChecked
      report.issues.add(cr.error)
      continue
    if not exists:
      continue
    report.totalBytesChecked += metaBytes
    inc report.metasChecked
  ok(report)

proc verifySegmentStoreDir*(dir: string): Result[SegmentVerifyReport, CowError] =
  ## Runs `scrubSegmentStoreDir(dir)` and returns the first recorded defect as
  ## an error (`cowCorrupt`, `cowBitRot`, or `cowUnsupportedFormat`). Use
  ## `scrubSegmentStoreDir` to collect all issues.
  let report = ?scrubSegmentStoreDir(dir)
  if report.issues.len > 0:
    return err(report.issues[0])
  ok(report)

# --- Deterministic Fault Injection (Simulation / Chaos) ----------------------

proc injectCrashTailLocked(
    st: ptr SegmentStoreState, dir: string, corruptSegId: uint64
): Result[void, CowError] {.gcsafe.} =
  ## Appends a torn partial record frame to `corruptSegId` (or the latest
  ## unsealed segment when `corruptSegId == 0`) and poisons that segment.
  ## Caller holds both `st.writeLock` and `st.lock`.
  var targetId = corruptSegId
  var hasTarget = corruptSegId != 0'u64
  if not hasTarget:
    # Auto-select the latest UNSEALED segment (sealed segments are immutable,
    # so a realistic power-cut torn append can only happen on an unsealed segment).
    if dir.len == 0:
      for idx in countdown(st.ramData.len - 1, 0):
        let segId = st.ramData[idx].segId
        if findBySegId(st.ramIdx, segId) < 0:
          targetId = segId
          hasTarget = true
          break
    else:
      for idx in countdown(st.datSizes.len - 1, 0):
        let segId = st.datSizes[idx].segId
        if findBySegId(st.idxSizes, segId) < 0:
          targetId = segId
          hasTarget = true
          break
  if not hasTarget:
    return ok()
  let recHdrBytes = buildRecordHeader(64'u32, 0'u32, 0xDEADBEEF'u32)
  var torn: array[SegRecordHeaderSize + 12, byte]
  for i in 0 ..< SegRecordHeaderSize:
    torn[i] = recHdrBytes[i]
  for i in 0 ..< 12:
    torn[SegRecordHeaderSize + i] = byte(i + 1)
  if dir.len == 0:
    let idx = findBySegId(st.ramData, targetId)
    if idx >= 0:
      st.ramData[idx].buf.addBytes(torn)
      markSegPoisonedLocked(st, targetId)
  else:
    let datFilePath = datPath(dir, targetId)
    if ?fileExistsStrict(datFilePath):
      var f = ?openOsFile(datFilePath, omAppendCreate)
      let w = osWriteAll(f, torn)
      closeOsFile(f)
      if w.isErr:
        return err(w.error)
      markSegPoisonedLocked(st, targetId)
  ok()

# Called via `import ./segments {.all.}` from `cow/testing.nim`.
proc crashImpl(
    s: SegmentStore, corruptSegId: uint64 = 0'u64, corruptTail = false
): Result[void, CowError] =
  ## Fault injection for `cow/testing.crash`. Deterministic power-loss fault
  ## injection: closes open handles and
  ## optionally appends a torn partial record frame to `corruptSegId` (or the
  ## latest unsealed segment when `corruptSegId == 0`) so `recoverSegment` recovery is
  ## exercised cleanly. A read-only store returns `cowReadOnly`.
  if s.raw.isNil:
    return err(segNilErr())
  if s.raw.readOnly:
    return err(segReadOnlyErr())
  var reservedCrashHook = false
  let myIterDepth = tlsCountIterRaw(s.raw)
  while true:
    acquire(s.raw.writeLock)
    acquire(s.raw.lock)
    if s.raw.closeState != csOpen or s.raw.closed:
      release(s.raw.lock)
      release(s.raw.writeLock)
      return err(segClosedErr())
    if s.raw.activeReads == 0 and s.raw.activeIters <= myIterDepth:
      # Keep both `writeLock` and `lock` continuously held straight into `runCrash`
      # so no concurrent reader can enter between drain and file/metadata reset.
      break
    if myIterDepth > 0 and s.raw.activeIters > myIterDepth:
      # Never block waiting on another thread's `iterRecords` while inside our
      # own `iterRecords` callback (two callbacks calling `crash()` would deadlock).
      release(s.raw.lock)
      release(s.raw.writeLock)
      return err(cowErr(cowIo, "cannot call crash() from iterRecords while another iterator is active"))
    # Never hold `writeLock` while waiting on `closeCond` (prevents AB-BA deadlock
    # if an active `iterRecords` callback invokes `append`/`syncSegment`/`dropSegment`).
    release(s.raw.lock)
    release(s.raw.writeLock)
    withLock s.raw.lock:
      while s.raw.closeState == csOpen and not s.raw.closed and
          (s.raw.activeReads > 0 or s.raw.activeIters > myIterDepth):
        wait(s.raw.closeCond, s.raw.lock)
  block runCrash:
    defer:
      release(s.raw.lock)
      release(s.raw.writeLock)
    closeAllFdsLocked(s.raw)
    let dir = s.raw.dir.toString()
    if corruptTail:
      ?injectCrashTailLocked(s.raw, dir, corruptSegId)
    ?refreshSizesFromDiskLocked(s.raw)
    # Preserve poison on still-present segments (so unrecovered torn tails remain
    # blocked from append/sealIndex across crash() calls); prune only removed IDs.
    var i = 0
    while i < s.raw.poisonedSegs.len:
      if findBySegId(s.raw.datSizes, s.raw.poisonedSegs[i]) < 0:
        s.raw.poisonedSegs.delSwapAt(i)
      else:
        inc i
    if not s.raw.hooks.onCrash.isNil:
      reservedCrashHook = reserveHookLocked(s.raw, allowDuringClosing = false)
  if reservedCrashHook:
    withReservedSegHook(s.raw):
      s.raw.hooks.onCrash(s.raw.hooks.ctx, s)
  ok()
