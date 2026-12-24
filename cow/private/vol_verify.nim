# ==============================================================================
# Volume Online `verify` & Offline `scrubVolumeDir` Integrity Scrubbing
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility).
#
# Invariants:
# - `verify()` is strictly non-mutating: checks RAM block CRC32Cs in 64-block
#   unlocked batches and streams disk files unlocked via scrub-gate retry.
# - `scrubVolumeDir` / `verifyVolumeDir` inspect closed directories offline
#   without opening or repairing files, collecting every defect.
# ==============================================================================

# --- Non-mutating online bit-rot scrubber (`verify`) -------------------------

type VolumeVerifyReport* = object
  ## Result of a `Volume.verify` scrub, or of a `scrubVolumeDir` scrub of a
  ## directory. It counts what the scrub checked.
  ramBlocksChecked*: int    ## Live RAM blocks whose CRC32C was checked (`verify` only).
  ramBytesChecked*: uint64  ## Payload bytes of those blocks.
  snapshotVerified*: bool   ## `snapshot.cow` (or a committed `rollback.cow`) passed its checks.
  walFramesVerified*: int   ## `wal.cow` frames whose header CRC and frame CRC32C were checked.
  walBytesVerified*: int64  ## Bytes of those frames.
  rollbackPending*: bool
    ## The base snapshot is a valid `rollback.cow`, which holds a committed
    ## snapshot install. `wal.cow` and the old `snapshot.cow` belong to the
    ## history that the install replaced, so the scrub does not read them.
    ## The next writable open finishes the install.
  tornTailBytes*: int64
    ## `scrubVolumeDir` only. The bytes after the last intact WAL frame that
    ## no intact frame follows. A crash can leave them, and a writable open
    ## cuts them. They are not an issue.
  issues*: seq[CowError]
    ## `scrubVolumeDir` only. Each defect that the scrub found, in file
    ## order. `verify` returns its first defect as an error.

func keyPreview(key: string): string =
  ## Returns a short printable form of `key` for an error message. It shows
  ## at most 64 bytes in backquotes, and each byte that is not printable
  ## ASCII as `\xHH`.
  const MaxShown = 64
  result = "`"
  for i in 0 ..< min(key.len, MaxShown):
    let c = key[i]
    if c in {' ' .. '~'} and c != '`' and c != '\\':
      result.add(c)
    else:
      result.add("\\x" & toHex(ord(c), 2).toLowerAscii())
  result.add('`')
  if key.len > MaxShown:
    result.add(" (" & $key.len & " bytes)")

proc verifyWalPrefixDisk(
    f: OsFile, walSize: int64, lineageId, walBaseSeq, writtenFrameSeq: uint64, outFrames: var int,
    gate: ptr ScrubGate = nil,
): Result[void, CowError] {.gcsafe.} =
  ## Streams every frame in `[0, walSize)` and checks its header CRC, its
  ## frame CRC32C, its lineage, and that the frames after `walBaseSeq` (the
  ## snapshot sequence) follow each other, with a 64 KiB buffer.
  ##
  ## Frames at or below `walBaseSeq` can only come before the first frame after
  ## `walBaseSeq`. The last frame must be `writtenFrameSeq`, the last frame that the
  ## volume wrote. Thus an older log of the same size and history, which a
  ## recovery replays to a different state, fails with `cowCorrupt`. With a
  ## `gate`, it stops with `scrubStoppedErr` when `scrubMustStop` asks it to.
  var prevSeq = walBaseSeq
  var hdrBytes: array[WalHeaderSize, byte]
  var chunk = newSeq[byte](StreamBufCap)
  var ra = initReadAheadReader(f, walSize)
  var lastGateRefill = high(uint64)
  var pos = 0'i64
  while pos < walSize:
    if ra.refills != lastGateRefill:
      if scrubMustStop(gate):
        return err(scrubStoppedErr())
      lastGateRefill = ra.refills
    var hdr: WalHeader
    var frameEnd = 0'i64
    case ?probeWalFrameHeaderAtDisk(
      f, pos, walSize, exactRead = true, checkPlatformLimit = false, hdrBytes, hdr, frameEnd,
      ra = addr ra,
    )
    of wpsTruncHeader, wpsEof:
      return err(cowErr(cowCorrupt, "truncated WAL frame header at byte " & $pos))
    of wpsBadHeader, wpsBadCrc, wpsPlatformLimit:
      return err(cowErr(cowCorrupt, "corrupted WAL frame header at byte " & $pos))
    of wpsUnsupported:
      return err(cowErr(cowUnsupportedFormat, "WAL frame at byte " & $pos & " has an unsupported format"))
    of wpsTruncPayload:
      return err(cowErr(cowCorrupt, "WAL frame #" & $hdr.seqNo & " passes the end of the WAL"))
    of wpsValid:
      discard
    let payloadStart = pos + int64(WalHeaderSize)
    if hdr.lineageId != 0'u64 and lineageId != 0'u64 and hdr.lineageId != lineageId:
      return err(cowErr(cowCorrupt, "WAL frame #" & $hdr.seqNo & " belongs to another database history"))
    if hdr.seqNo > walBaseSeq:
      if hdr.seqNo != prevSeq + 1'u64:
        return err(
          cowErr(cowCorrupt, "WAL frame #" & $hdr.seqNo & " does not follow frame #" & $prevSeq)
        )
      prevSeq = hdr.seqNo
    elif prevSeq > walBaseSeq:
      return err(
        cowErr(cowCorrupt, "stale WAL frame #" & $hdr.seqNo & " follows frame #" & $prevSeq)
      )
    var c = walFrameCrcSeed(hdrBytes)
    var off = payloadStart
    while off < frameEnd:
      let n = int(min(int64(chunk.len), frameEnd - off))
      if n > ReadAheadBufCap div 2 and scrubMustStop(gate):
        return err(scrubStoppedErr())
      ?ra.readExactAt(addr chunk[0], n, off)
      c = crc32cUpdate(c, chunk.toOpenArray(0, n - 1))
      off += int64(n)
    if (not c) != hdr.frameCrc:
      return err(cowErr(cowBitRot, "WAL frame #" & $hdr.seqNo & " checksum mismatch"))
    inc outFrames
    pos = frameEnd
  if prevSeq != writtenFrameSeq:
    return err(
      cowErr(
        cowCorrupt,
        "WAL ends at frame #" & $prevSeq & ", but the volume wrote frame #" & $writtenFrameSeq,
      )
    )
  ok()

type TrackedDiskPlan = object
  ## What a `verify` disk scrub expects to find in the files, read under `lock`.
  dir: string
  snapBase: SnapBase
  fromRollback: bool
  rollbackPending: bool ## Live snapshot install passed commit point but did not finish rename.
  walSize: int64
  lineageId: uint64
  writtenFrameSeq: uint64

proc trackedDiskPlanLocked(st: ptr VolumeState): TrackedDiskPlan {.gcsafe.} =
  TrackedDiskPlan(
    dir: st.dir.toString(),
    snapBase: st.snapBase,
    fromRollback: st.snapFromRollback,
    rollbackPending: st.rollbackPending,
    walSize: st.walSize,
    lineageId: st.lineageId,
    writtenFrameSeq: st.writtenFrameSeq,
  )

proc verifyTrackedFilesDisk(
    plan: TrackedDiskPlan, gate: ptr ScrubGate, report: var VolumeVerifyReport
): Result[void, CowError] {.gcsafe.} =
  ## Streams `snapshot.cow` (or `rollback.cow` for a read-only open or unfinished
  ## committed install) and the tracked prefix of `wal.cow`, comparing with `plan`.
  ## It truncates nothing.
  var fromRollback = plan.fromRollback
  if plan.rollbackPending and not fromRollback:
    fromRollback = ?fileExistsStrict(rollbackPath(plan.dir))
  let snapFilePath = snapOrRollbackPath(plan.dir, fromRollback)
  let sfOpt = ?openOsFileIfExists(snapFilePath, omRead)
  if sfOpt.isNone:
    if plan.snapBase.size != 0'i64:
      return err(missingSnapAtErr(snapFilePath))
  else:
    var sf = sfOpt.get()
    defer: closeOsFile(sf)
    if plan.snapBase.size == 0'i64:
      return err(unexpectedSnapAtErr(snapFilePath))
    let snapFileLen = ?osFileSize(sf)
    var crc = 0'u32
    var hdr: SnapshotHeader
    ?streamVerifySnapshotFile(sf, snapFileLen, crc, hdr, gate)
    if snapFileLen != plan.snapBase.size or crc != plan.snapBase.crc or
        hdr.lineageId != plan.snapBase.lineageId or hdr.lastFrameSeq != plan.snapBase.lastFrameSeq:
      return err(snapChangedAtErr(snapFilePath))
    report.snapshotVerified = true
  if fromRollback:
    # The WAL belongs to the history that the committed install replaced.
    report.rollbackPending = true
    return ok()
  let walFilePath = walPath(plan.dir)
  let wfOpt = ?openOsFileIfExists(walFilePath, omRead)
  if wfOpt.isNone:
    if plan.walSize != 0'i64:
      return err(cowErr(cowCorrupt, "missing WAL at " & walFilePath))
    return ok()
  var walFile = wfOpt.get()
  defer: closeOsFile(walFile)
  if ?osFileSize(walFile) < plan.walSize:
    return err(cowErr(cowCorrupt, "WAL is shorter than its tracked size at " & walFilePath))
  var frames = 0
  ?verifyWalPrefixDisk(
    walFile, plan.walSize, plan.lineageId, plan.snapBase.lastFrameSeq, plan.writtenFrameSeq, frames, gate
  )
  report.walFramesVerified = frames
  report.walBytesVerified = plan.walSize
  ok()

proc verifyRamBlocks(st: ptr VolumeState, report: var VolumeVerifyReport): Result[void, CowError] {.gcsafe.} =
  ## Pins an O(1) internal snapshot and verifies the CRC32C of every unique
  ## live block in 64-block reader-pin batches outside `st.lock`, using a
  ## 1-bit-per-slot bitset instead of an O(N) `seq` + `HashSet`.
  var pin: PinnedSnapshot
  var slotCap = 0
  withLock st.lock:
    if st.closed:
      return err(volClosedErr())
    pin = pinSnapshotLocked(st)
    slotCap = st.arena.slots.len
  defer:
    unpinSnapshot(st, pin)

  var seenBits = newSeq[uint64]((slotCap + 63) div 64)
  var chunk: seq[SnapshotSlotRef] = newSeqOfCap[SnapshotSlotRef](PinBatch)

  proc verifyChunk(
      st: ptr VolumeState,
      pin: PinnedSnapshot,
      chunk: seq[SnapshotSlotRef],
      report: var VolumeVerifyReport,
  ): Result[void, CowError] {.gcsafe.} =
    var batchBytes = 0'u64
    walkPinnedSnapshotBlocks(
      st, pin, chunk, checkRetiredVal = false,
      "volume state changed during verify",
      "verify block slot unavailable",
      "verify block invalidated",
      hdr, unusedErr, batchLen, badSlot,
      onBitRotBody = (block:
        let badKey = findKeyForSlot(pin.sd.root, badSlot)
        let keyText =
          if badKey.isSome: "of key " & keyPreview(badKey.get())
          else: "of an unknown key"
        return err(
          cowErr(
            cowBitRot,
            "checksum mismatch in the block " & keyText & " at arena slot " & $badSlot &
              " (bit-rot detected)",
          )
        )
      ),
      onBatchDoneBody = (block:
        report.ramBlocksChecked += batchLen
        report.ramBytesChecked += batchBytes
        batchBytes = 0'u64
      ),
    ):
      discard unusedErr
      batchBytes += uint64(hdr.len)
    ok()

  var cur = initBorrowedCursor[string, LiveEntry](pin.sd.root)
  if cur.seekFirst():
    while cur.valid:
      let ent = cur.val()
      let wordIdx = int(ent.slot shr 6)
      let bitMask = 1'u64 shl (ent.slot and 63'u32)
      if wordIdx >= seenBits.len:
        seenBits.setLen(wordIdx + 1)
      if (seenBits[wordIdx] and bitMask) == 0'u64:
        seenBits[wordIdx] = seenBits[wordIdx] or bitMask
        chunk.add((ent.slot, ent.gen))
        if chunk.len == PinBatch:
          ?verifyChunk(st, pin, chunk, report)
          chunk.setLen(0)
      discard cur.next()
  if chunk.len > 0:
    ?verifyChunk(st, pin, chunk, report)
  ok()

proc verifyDiskFiles(st: ptr VolumeState, report: var VolumeVerifyReport): Result[void, CowError] {.gcsafe.} =
  ## Scrubs tracked `snapshot.cow` and `wal.cow` files outside `st.lock`,
  ## retrying up to 4 times if concurrent compactions/installs replace files
  ## before falling back to `st.writeLock`.
  const MaxUnlockedDiskScrubs = 4
  var gate = ScrubGate(raw: st)
  for _ in 0 ..< MaxUnlockedDiskScrubs:
    var plan: TrackedDiskPlan
    withLock st.lock:
      while st.diskReplacers > 0 and not st.closed:
        wait(st.scrubCond, st.lock)
      if st.closed:
        return err(volClosedErr())
      plan = trackedDiskPlanLocked(st)
      inc st.diskScrubs
    gate.stopped = false
    var diskReport = report
    let r = verifyTrackedFilesDisk(plan, addr gate, diskReport)
    withLock st.lock:
      dec st.diskScrubs
      if st.diskScrubs == 0:
        broadcast(st.scrubCond)
    if not gate.stopped:
      if r.isErr:
        return err(r.error)
      report = diskReport
      return ok()
  # Writers repeatedly replaced disk files; serialize under `writeLock` so the scrub finishes.
  withLock st.writeLock:
    var plan: TrackedDiskPlan
    withLock st.lock:
      if st.closed:
        return err(volClosedErr())
      plan = trackedDiskPlanLocked(st)
    ?verifyTrackedFilesDisk(plan, nil, report)
  ok()

proc verify*(v: Volume, checkDisk = true): Result[VolumeVerifyReport, CowError] =
  ## Scrubs the volume without modifying RAM or disk.
  ## * RAM: pins an O(1) internal snapshot and verifies the CRC32C of every
  ##   live block outside the volume lock (even when `verifyOnRead = false`)
  ##   in 64-block reader-pin batches. A mismatch returns `cowBitRot` naming
  ##   a referencing key and arena slot, and increments `stats().bitRotDetected`.
  ## * Disk (`checkDisk = true` on a directory volume): streams `snapshot.cow`
  ##   (header and whole-file CRC32C matching the loaded/written image) and the
  ##   valid prefix of `wal.cow` (header CRC32C, frame CRC32C, lineage) through
  ##   a 64 KiB buffer without truncating. Returns `cowCorrupt`, `cowBitRot`,
  ##   or `cowUnsupportedFormat` on defect.
  ##
  ## Disk scrubbing runs unlocked so concurrent readers and writers do not
  ## stall. If `compact()`, a snapshot install, or `crash()` replaces a file
  ## mid-scrub, the scrub yields and restarts with the new files (falling back
  ## to `writeLock` after 4 restarts). `close()` aborts an active scrub with
  ## `cowClosed`. Use `scrubVolumeDir` for offline inspection of a closed directory.
  if v.raw.isNil:
    return err(volNilErr())
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  var report: VolumeVerifyReport
  ?verifyRamBlocks(st, report)
  if checkDisk and st.dir.len > 0:
    ?verifyDiskFiles(st, report)
  ok(report)

# --- Offline directory scrub (`scrubVolumeDir`, `verifyVolumeDir`) ----------

const WalScrubLabel = "`wal.cow`"

proc addIssue(
    report: var VolumeVerifyReport, label: string, kind: CowErrorKind, msg: string
) {.inline.} =
  report.issues.add(cowErr(kind, label & ": " & msg))

func scrubWalIoErr(): CowError {.inline.} =
  scrubReadIoErr(WalScrubLabel)

type SnapScrubState = enum
  sssMissing       ## The file does not exist.
  sssValid         ## The file passed each check.
  sssDamagedHeader ## A check failed, and the header is not known.
  sssDamagedBody   ## The header passed its checks, and a later check failed.

proc streamCheckSnapshotLayout(
    f: OsFile, fileLen: int64, outBodyCrc: ptr uint32 = nil
): Result[void, CowError] {.gcsafe.} =
  ## Walks the body of a snapshot without copying its blocks. Checks counts,
  ## lengths, block indices, unique keys, and trailing bytes. When `outBodyCrc`
  ## is non-nil, computes the rolling CRC32C in the same single pass on sorted
  ## snapshots (halving offline scrub I/O).
  let bodyLen = fileLen - 4'i64
  var rd = initSnapStreamReader(f, bodyLen, trackCrc = not outBodyCrc.isNil)
  var hdrBytes: array[SnapHeaderSize, byte]
  ?rd.readExact(addr hdrBytes[0], SnapHeaderSize)
  if not outBodyCrc.isNil:
    rd.crc = snapCrcSeed(hdrBytes)
  readSnapshotBlockCount(rd, "", blockCount)
  walkSnapshotBlocks(rd, "", blockCount, valLenU):
    ?rd.skip(int64(valLenU))
  readSnapshotEntryCount(rd, "", entryCount)
  let entriesAt = rd.fileOff - int64(rd.bufLen - rd.bufPos)
  # Pass 1 (sorted fast path): reuses `rd` so the rolling CRC covers the full
  # snapshot in one disk pass. Falls back to HashSet only for unsorted images.
  var prev = ""
  var unsorted = false
  walkSnapshotEntries(rd, "", blockCount, entryCount, i, key, kVer, blkIdx):
    discard (kVer, blkIdx)
    if i > 0'u32 and key <= prev:
      unsorted = true
      break
    prev = key
  if not unsorted:
    checkSnapshotNoTrailing(rd, "")
    if not outBodyCrc.isNil:
      outBodyCrc[] = not rd.crc
    return ok()

  # Out-of-order keys are usually bit-rot. Verify the whole-file CRC first so
  # only an intact unsorted image from an external writer enters the O(N) set.
  var verifiedCrc = 0'u32
  ?streamVerifySnapshotBody(f, fileLen, hdrBytes, verifiedCrc)
  var er = initSnapStreamReader(f, bodyLen)
  er.fileOff = entriesAt
  var keys: HashSet[string]
  walkSnapshotEntries(er, "", blockCount, entryCount, i, key, kVer, blkIdx):
    discard (i, kVer, blkIdx)
    if keys.containsOrIncl(key):
      return err(snapDupKeyErr())
  checkSnapshotNoTrailing(er, "")
  if not outBodyCrc.isNil:
    outBodyCrc[] = verifiedCrc
  ok()

proc scrubSnapshotFileIo(
    path, label: string, report: var VolumeVerifyReport, outHdr: var SnapshotHeader
): Result[SnapScrubState, CowError] {.gcsafe.} =
  ## Checks the `CSNP` file at `path` like an open does: the header, the
  ## footer CRC32C and the layout in a single pass on healthy sorted snapshots.
  ## Adds a defect to `report.issues`, after `label`. Returns an error only if
  ## an I/O error stops the scrub of the file.
  let fOpt = ?openOsFileIfExists(path, omRead)
  if fOpt.isNone:
    return ok(sssMissing)
  var f = fOpt.get()
  defer: closeOsFile(f)
  let fileLen = ?osFileSize(f)
  if fileLen == 0'i64:
    report.issues.add(cowErr(cowCorrupt, label & " is empty (0 bytes)"))
    return ok(sssDamagedHeader)
  var hdrBytes: array[SnapHeaderSize, byte]
  let hr = streamReadSnapshotHeader(f, fileLen, outHdr, hdrBytes)
  if hr.isErr:
    if hr.error.kind notin ScrubDefectKinds:
      return err(hr.error)
    report.addIssue(label, hr.error.kind, $hr.error)
    return ok(sssDamagedHeader)
  var bodyCrc = 0'u32
  var check = streamCheckSnapshotLayout(f, fileLen, addr bodyCrc)
  if check.isErr:
    if check.error.kind notin ScrubDefectKinds:
      return err(check.error)
    # Classify bit-rot before layout corruption, matching `loadRecoverySnapshotIo`.
    var verifyCrc = 0'u32
    let vr = streamVerifySnapshotBody(f, fileLen, hdrBytes, verifyCrc)
    if vr.isErr:
      if vr.error.kind notin ScrubDefectKinds:
        return err(vr.error)
      report.addIssue(label, vr.error.kind, $vr.error)
      return ok(sssDamagedBody)
    report.addIssue(label, check.error.kind, $check.error)
    return ok(sssDamagedBody)
  var footer: array[4, byte]
  ?osPreadExact(f, addr footer[0], 4, fileLen - 4'i64)
  if bodyCrc != storedSnapshotCrc(footer):
    report.addIssue(label, cowBitRot, $snapChecksumErr())
    return ok(sssDamagedBody)
  ok(sssValid)

type
  WalScrubFrameAction = enum
    wsfaValid
    wsfaDamaged
    wsfaTornTail

  WalScrubState = object
    walFile: OsFile
    fileLen: int64
    ra: ReadAheadReader
    payloadBuf: seq[byte]
    snapKnown: bool
    snapSeq: uint64
    snapLineage: uint64
    walLineage: uint64
    lastSeenSeq: uint64
    prevSeq: uint64 ## The last frame above the snapshot.
    continuityKnown: bool
    afterLive: bool

proc scrubWalFrameBodyIo(
    frameStart, frameEnd: int64,
    hdrBytes: array[WalHeaderSize, byte],
    hdr: WalHeader,
    scrub: var WalScrubState,
    report: var VolumeVerifyReport,
): Result[WalScrubFrameAction, CowError] {.gcsafe.} =
  ## Verifies frame CRC32C and decodes ops for a header-valid WAL frame,
  ## distinguishing a recoverable torn tail from mid-WAL corruption.
  if ?probeWalFramePayloadAtDisk(
      scrub.walFile, frameStart, hdrBytes, hdr, exactRead = true, scrub.payloadBuf,
      ra = addr scrub.ra,
    ) != wpsValid:
    let probe = scanCorruptMiddleWalFrameDisk(
      scrub.walFile, scrub.fileLen, frameEnd, scrub.lastSeenSeq, scrub.snapSeq
    )
    if probe == tsIoErr:
      return err(scrubWalIoErr())
    if probe != tsFoundValid:
      report.tornTailBytes = scrub.fileLen - frameStart
      return ok(wsfaTornTail)
    report.addIssue(
      WalScrubLabel, cowBitRot,
      "frame #" & $hdr.seqNo & " at byte " & $frameStart & " has a checksum mismatch",
    )
    return ok(wsfaDamaged)

  var ops: seq[WalOp]
  case decodeWalFrameOps(scrub.payloadBuf, 0, scrub.payloadBuf.len, ops)
  of wocUnsupported:
    report.addIssue(
      WalScrubLabel, cowUnsupportedFormat,
      "frame #" & $hdr.seqNo & " has an unsupported op kind",
    )
    return ok(wsfaDamaged)
  of wocMalformed:
    let scan = scanValidWalFrameAfterDisk(
      scrub.walFile, scrub.fileLen, frameEnd, scrub.lastSeenSeq, scrub.snapSeq
    )
    if scan == tsIoErr:
      return err(scrubWalIoErr())
    if scan == tsClean:
      report.tornTailBytes = scrub.fileLen - frameStart
      return ok(wsfaTornTail)
    report.addIssue(
      WalScrubLabel, cowCorrupt,
      "frame #" & $hdr.seqNo & " at byte " & $frameStart & " has a malformed op list",
    )
    return ok(wsfaDamaged)
  of wocValid:
    ok(wsfaValid)

proc recordWalScrubFrameProgress(
    hdr: WalHeader,
    frameStart, frameEnd: int64,
    damaged: bool,
    scrub: var WalScrubState,
    report: var VolumeVerifyReport,
) {.gcsafe.} =
  if not damaged:
    if hdr.lineageId != 0'u64:
      if (scrub.walLineage != 0'u64 and hdr.lineageId != scrub.walLineage) or
          (scrub.snapLineage != 0'u64 and hdr.lineageId != scrub.snapLineage):
        report.addIssue(
          WalScrubLabel, cowCorrupt,
          "frame #" & $hdr.seqNo & " belongs to another database history (lineage " &
            $hdr.lineageId & ")",
        )
      elif scrub.walLineage == 0'u64:
        scrub.walLineage = hdr.lineageId
    inc report.walFramesVerified
    report.walBytesVerified += frameEnd - frameStart
    if hdr.seqNo > scrub.lastSeenSeq:
      scrub.lastSeenSeq = hdr.seqNo
  # The header of a damaged frame is intact, so its sequence number counts.
  if hdr.seqNo > scrub.snapSeq or not scrub.snapKnown:
    if not scrub.continuityKnown:
      scrub.continuityKnown = true
    elif hdr.seqNo != scrub.prevSeq + 1'u64:
      # Contract: `tools/cowctl.nim` matches "continuity gap" + "follows frame #0"
      # to hint at a missing `snapshot.cow` during offline `cowctl verify`.
      report.addIssue(
        WalScrubLabel, cowCorrupt,
        "continuity gap: frame #" & $hdr.seqNo & " follows frame #" & $scrub.prevSeq &
          " (expected #" & $(scrub.prevSeq + 1'u64) & ")",
      )
    scrub.prevSeq = hdr.seqNo
    scrub.afterLive = true
  elif scrub.afterLive:
    report.addIssue(
      WalScrubLabel, cowCorrupt,
      "stale frame #" & $hdr.seqNo & " follows frame #" & $scrub.prevSeq,
    )

proc scrubWalFileIo(
    path: string, snapKnown: bool, snapSeq, snapLineage: uint64,
    report: var VolumeVerifyReport,
): Result[void, CowError] {.gcsafe.} =
  ## Checks each frame of `wal.cow` like a writable open does, and goes on
  ## after a defect to find the next one. Adds each defect to
  ## `report.issues`, and the bytes of a torn tail to `report.tornTailBytes`.
  ## `snapKnown = false` means that the base snapshot has a damaged header,
  ## so the scrub does not compare the sequence numbers with the snapshot.
  ## Returns an error only if an I/O error stops the scrub of the file.
  let fOpt = ?openOsFileIfExists(path, omRead)
  if fOpt.isNone:
    return ok()
  var f = fOpt.get()
  defer: closeOsFile(f)
  let fileLen = ?osFileSize(f)
  var pos = 0'i64
  var scrub = WalScrubState(
    walFile: f,
    fileLen: fileLen,
    ra: initReadAheadReader(f, fileLen),
    snapKnown: snapKnown,
    snapSeq: snapSeq,
    snapLineage: snapLineage,
    prevSeq: snapSeq,
    continuityKnown: snapKnown,
  )
  var hdrBytes: array[WalHeaderSize, byte]
  while pos < fileLen:
    let frameStart = pos
    var hdr: WalHeader
    var frameEnd = 0'i64
    case ?probeWalFrameHeaderAtDisk(
      f, frameStart, fileLen, exactRead = true, checkPlatformLimit = true,
      hdrBytes, hdr, frameEnd, ra = addr scrub.ra,
    )
    of wpsTruncHeader, wpsTruncPayload, wpsEof:
      report.tornTailBytes = fileLen - frameStart
      break
    of wpsUnsupported:
      report.addIssue(
        WalScrubLabel, cowUnsupportedFormat,
        "the frame at byte " & $frameStart & " has an unsupported format (version " &
          $hdr.version & ", flags " & $hdr.flags & ")",
      )
      if hdr.version != FormatVersion:
        # Only `magic`, `version`, `flags` and `headerCrc32c` have fixed offsets
        # across format versions, so `payloadLen` cannot be trusted to skip ahead.
        break
      # Same format version with unknown flags: the header CRC is valid, so the
      # frame length is known, but we cannot assert continuity across the skipped frame.
      let skipEnd = frameStart + int64(WalHeaderSize) + int64(hdr.payloadLen)
      if skipEnd > fileLen:
        break
      scrub.continuityKnown = false
      pos = skipEnd
      continue
    of wpsBadHeader, wpsBadCrc:
      var next = -1'i64
      let found = findValidWalFrameDisk(
        f, fileLen, frameStart + 1'i64, minNextWalSeq(scrub.lastSeenSeq, scrub.snapSeq), next
      )
      if found == tsIoErr:
        return err(scrubWalIoErr())
      if found == tsClean:
        report.tornTailBytes = fileLen - frameStart
        break
      report.addIssue(
        WalScrubLabel, cowCorrupt,
        "damaged frame header at byte " & $frameStart & ", and intact frames follow it",
      )
      if next < 0'i64:
        report.addIssue(
          WalScrubLabel, cowCorrupt,
          "the scrub stopped at byte " & $frameStart & " and did not check the later frames",
        )
        break
      # The sequence number of the lost frame is not known.
      scrub.continuityKnown = false
      pos = next
      continue
    of wpsPlatformLimit:
      report.addIssue(
        WalScrubLabel, cowUnsupportedFormat,
        "frame #" & $hdr.seqNo & " has a payload of " & $hdr.payloadLen &
          " bytes, which this platform cannot hold",
      )
      scrub.continuityKnown = false
      pos = frameEnd
      continue
    of wpsValid:
      discard
    let action = ?scrubWalFrameBodyIo(frameStart, frameEnd, hdrBytes, hdr, scrub, report)
    if action == wsfaTornTail:
      break
    recordWalScrubFrameProgress(
      hdr, frameStart, frameEnd, damaged = action == wsfaDamaged, scrub, report
    )
    pos = frameEnd
  ok()

proc scrubVolumeDir*(dir: string): Result[VolumeVerifyReport, CowError] =
  ## Scrubs the volume directory `dir` offline without opening a `Volume` or
  ## modifying disk, working even on read-only mounts or directories rejected
  ## by `openVolume`. Collects every defect into `report.issues` so callers
  ## can display all problems at once; an empty `issues` list means a writable
  ## open will accept the files.
  ##
  ## Acquires a shared lock on `<dir>/.lock` like `openVolumeReadOnly`
  ## (returning `cowAlreadyLocked` if a live writer holds the exclusive lock;
  ## use `Volume.verify` or `backupTo` inside the writer process). Checks:
  ## * `rollback.cow`: header, footer CRC32C, and layout. If valid, indicates
  ##   a committed pending install (`report.rollbackPending`) and skips the
  ##   superseded `snapshot.cow` and `wal.cow`.
  ## * `snapshot.cow`: header, footer CRC32C, and layout.
  ## * `wal.cow`: header CRC32C, frame CRC32C, op list, lineage, and sequence
  ##   continuity, resuming at the next intact frame after mid-WAL damage.
  ##   Recoverable torn tails are reported in `report.tornTailBytes`.
  ##
  ## Does not replay operations, so a structurally valid frame referencing a
  ## missing key passes scrub but fails open. Returns `cowNotFound` if `dir`
  ## does not exist and propagates OS I/O errors.
  if dir.len == 0:
    return err(volEmptyDirErr())
  let absDir = ?resolveAbsPath(dir)
  if not ?dirExistsStrict(absDir):
    return err(dirNotFoundErr("volume", absDir))
  var lk = ?acquireDirLockShared(absDir)
  defer: releaseDirLock(lk)
  var report: VolumeVerifyReport
  var rbHdr: SnapshotHeader
  let rb = ?scrubSnapshotFileIo(
    rollbackPath(absDir), "`rollback.cow` (a pending snapshot install)", report, rbHdr
  )
  if rb == sssValid:
    report.rollbackPending = true
    report.snapshotVerified = true
    return ok(report)
  # A damaged `rollback.cow` stops each open until an operator removes it.
  # The scrub goes on with the files that an open uses without it.
  var snapHdr: SnapshotHeader
  let sn = ?scrubSnapshotFileIo(snapPath(absDir), "`snapshot.cow`", report, snapHdr)
  if sn == sssValid:
    report.snapshotVerified = true
  let snapKnown = sn != sssDamagedHeader
  let snapSeq = if sn in {sssValid, sssDamagedBody}: snapHdr.lastFrameSeq else: 0'u64
  let snapLineage = if sn in {sssValid, sssDamagedBody}: snapHdr.lineageId else: 0'u64
  ?scrubWalFileIo(walPath(absDir), snapKnown, snapSeq, snapLineage, report)
  ok(report)

proc verifyVolumeDir*(dir: string): Result[VolumeVerifyReport, CowError] =
  ## Runs `scrubVolumeDir(dir)` and returns the first recorded defect as an
  ## error (`cowCorrupt`, `cowBitRot`, or `cowUnsupportedFormat`). Use
  ## `scrubVolumeDir` to collect all issues.
  let report = ?scrubVolumeDir(dir)
  if report.issues.len > 0:
    return err(report.issues[0])
  ok(report)

