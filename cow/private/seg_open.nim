# ==============================================================================
# SegmentStore Startup Recovery, Open/Close Lifecycle & Directory Wipe
# ==============================================================================
# Included by `cow/segments.nim` (module-private visibility).
#
# Invariants:
# - `openSegmentStoreImpl` acquires `<dir>/.lock` before touching segment files
#   and initializes all state before publication; `closeChecked` transitions
#   `csClosing` under `writeLock -> st.lock` and drains hooks/reads/iters on
#   `closeCond` without holding `writeLock`.
# - Close state protocol (all transitions under `st.lock`):
#   - `csOpen`    (`closed = false`): reads and writes proceed normally.
#   - `csClosing` (`closed = false`): `append` rejects (`closeState != csOpen`),
#     external mutators reject via `isClosedForCallerLocked`, while reads and
#     `onClose` hook / `closingTid` syncs/drops remain allowed until drain.
#   - `csClosed`  (`closed = true`): all operations return `cowClosed`; read FDs,
#     write fd, and `.lock` are released.
# - Startup linearly CRC32C-verifies only unsealed `.dat` files (`O(active + .idx)`),
#   bumping dual-copy `CSEG` headers on tail truncation so surviving `SegmentLoc`
#   bookmarks stay valid while truncated offsets cannot alias newer writes.
# - `readOnly = true` opens issue zero mutating syscalls.
# ==============================================================================

# --- Deterministic mid-segment corruption detection helpers ------------------

const MagicProbeBudgetCost = 8'i64
  ## Per-candidate header-CRC budget cost charged on each `"CREC"` magic match.

proc isValidRecordAtBuf(buf: openArray[byte], pos: int, outEnd: var int): bool =
  ## Returns `true` if an intact record starts at `pos`, or a record header
  ## with unknown flags and a correct header CRC (a record of a newer writer).
  ## Sets `outEnd` only for an intact record.
  var recHdr: RecHeader
  var bodyEnd = 0
  case probeRecordAtBuf(buf, pos, buf.len, recHdr, bodyEnd)
  of rpsValid:
    outEnd = bodyEnd
    true
  of rpsUnsupported:
    true
  else:
    false

proc hasValidRecordAfterBuf(buf: openArray[byte], startPos: int): bool =
  ## Scans `buf[startPos ..< buf.len]` for an intact `"CREC"` record (verified
  ## by both `headerCrc` and `payloadCrc`), or for a record header with unknown
  ## flags and a correct header CRC. Conservatively returns `true` if the
  ## CRC budget is exhausted so crafted data can never force silent truncation.
  if startPos < 0 or startPos > buf.len - SegRecordHeaderSize:
    return false
  var budget = max(ScanBudgetMinBytes, int64(buf.len - startPos) * 2'i64)
  for i in startPos .. (buf.len - SegRecordHeaderSize):
    if not hasMagicAt(buf, i, SegRecMagic):
      continue
    if MagicProbeBudgetCost > budget:
      return true
    budget -= MagicProbeBudgetCost
    var recHdr: RecHeader
    let hc = checkRecordHeader(buf.toOpenArray(i, i + SegRecordHeaderSize - 1), recHdr)
    if hc == rhcUnsupported:
      return true
    if hc != rhcValid:
      continue
    let avail = buf.len - (i + SegRecordHeaderSize)
    if uint64(recHdr.payloadLen) > uint64(avail):
      continue
    let work = int64(SegRecordHeaderSize) + int64(recHdr.payloadLen)
    if work > budget:
      return true
    budget -= work
    if recordPayloadCrcAtBuf(buf, i + SegRecordHeaderSize, recHdr.payloadLen) == recHdr.payloadCrc:
      return true
  false

proc scanValidRecordAtDisk(f: OsFile, fileLen, pos: int64, outEnd: var int64): TailScan =
  var recHdr: RecHeader
  var bodyEnd = 0'i64
  var chunk: seq[byte]
  let pr = probeRecordAtDisk(
    f, pos, fileLen, exactRead = false, checkPlatformLimit = true, recHdr, bodyEnd, chunk
  )
  if pr.isErr:
    return tsIoErr
  case pr.value
  of rpsValid:
    outEnd = bodyEnd
    tsFoundValid
  of rpsUnsupported:
    # A record of a newer writer. Never cut the data before it.
    tsFoundValid
  else:
    tsClean

proc findValidRecordDisk(
    f: OsFile, fileLen, startPos: int64, outPos: var int64
): TailScan =
  ## Streams across the ENTIRE remaining file `[startPos, fileLen)` in bounded
  ## chunks up to 1 MiB looking for the first intact `"CREC"`
  ## record, or a record header with unknown flags and a correct header CRC,
  ## and sets `outPos` to its offset.
  ## Propagates OS I/O errors strictly as `tsIoErr`, distinguishes genuine
  ## EOF (concurrent tail truncation) cleanly as `tsClean` without `fstat` TOCTOU,
  ## and conservatively returns `tsFoundValid` with `outPos = -1` on budget
  ## exhaustion.
  outPos = -1'i64
  var budget = max(ScanBudgetMinBytes, (fileLen - startPos) * 2'i64)
  walkDiskMagicChunks(f, fileLen, startPos, SegRecordHeaderSize, SegRecMagic, chunk, i, candOff, effLen):
    if MagicProbeBudgetCost > budget:
      return tsFoundValid
    budget -= MagicProbeBudgetCost
    var recHdr: RecHeader
    let hc = checkRecordHeader(chunk.toOpenArray(i, i + SegRecordHeaderSize - 1), recHdr)
    if hc == rhcUnsupported:
      outPos = candOff
      return tsFoundValid
    if hc != rhcValid:
      continue
    let bodyEnd = candOff + int64(SegRecordHeaderSize) + int64(recHdr.payloadLen)
    if bodyEnd < candOff or bodyEnd > effLen:
      continue
    let work = int64(SegRecordHeaderSize) + int64(recHdr.payloadLen)
    if work > budget:
      return tsFoundValid
    budget -= work
    var dummyEnd = 0'i64
    let rv = scanValidRecordAtDisk(f, effLen, candOff, dummyEnd)
    if rv == tsFoundValid:
      outPos = candOff
    if rv != tsClean:
      return rv
  tsClean

proc scanValidRecordAfterDisk(f: OsFile, fileLen, startPos: int64): TailScan =
  ## Returns `tsFoundValid` if `findValidRecordDisk` finds an intact record
  ## (or a record of a newer writer) after `startPos`, also when its CRC
  ## budget is exhausted.
  var pos = 0'i64
  findValidRecordDisk(f, fileLen, startPos, pos)

proc scanCorruptMiddleRecordDisk(f: OsFile, fileLen, endPos: int64): TailScan =
  ## Probes `endPos` first in O(1), then scans forward from `endPos + 1` for
  ## any intact later record (or newer-writer header).
  if endPos >= fileLen:
    return tsClean
  var dummyEnd = 0'i64
  let rv = scanValidRecordAtDisk(f, fileLen, endPos, dummyEnd)
  if rv != tsClean:
    return rv
  scanValidRecordAfterDisk(f, fileLen, endPos + 1'i64)

proc classifyBadRecordTailBuf(
    buf: openArray[byte], pos, endPos: int, stProbe: RecProbeStatus
): bool =
  ## Returns `true` if intact records (or newer-writer headers) follow a bad
  ## record at `pos` inside an in-RAM segment buffer (mid-segment corruption).
  case stProbe
  of rpsBadHeader:
    hasValidRecordAfterBuf(buf, pos + 1)
  of rpsBadCrc:
    if endPos < buf.len:
      var dummyEnd = 0
      isValidRecordAtBuf(buf, endPos, dummyEnd) or hasValidRecordAfterBuf(buf, endPos + 1)
    else:
      false
  else:
    false

proc classifyBadRecordTailDisk(
    f: OsFile, fileLen: int64, segId: uint64, pos, endPos: int64, stProbe: RecProbeStatus
): Result[bool, CowError] {.gcsafe.} =
  ## Returns `ok(true)` if intact records (or newer-writer headers) follow a
  ## bad record at `pos` on disk (mid-segment corruption vs. torn tail).
  let scanRes =
    if stProbe == rpsBadHeader:
      scanValidRecordAfterDisk(f, fileLen, pos + 1'i64)
    else:
      scanCorruptMiddleRecordDisk(f, fileLen, endPos)
  if scanRes == tsIoErr:
    return err(cowErr(cowIo, "I/O error scanning segment " & $segId & " tail"))
  ok(scanRes == tsFoundValid)

# --- Unsealed segment startup recovery ---------------------------------------

proc repairTornHeaderSlotIo(path: string): Result[void, CowError] {.gcsafe.} =
  ## Writes the identity of the valid header slot into a bad slot of the
  ## `.dat` file at `path` and syncs it. A torn header write (a crash during
  ## a tail repair) can leave one bad slot. Without this repair, a second torn
  ## write of the other slot would destroy the header.
  var f = ?openOsFile(path, omReadWrite)
  defer: closeOsFile(f)
  var hdrBytes: array[SegHeaderSize, byte]
  ?osPreadExact(f, addr hdrBytes[0], SegHeaderSize, 0'i64)
  let parsed = ?parseDataHeaderSlots(hdrBytes, path)
  if parsed.tornSlot < 0:
    return ok()
  writeHeaderSlotIo(f, parsed.tornSlot, parsed.segIdent)

proc isAllZeroRange(f: OsFile, startPos, fileLen: int64): Result[bool, CowError] {.gcsafe.} =
  ## Returns `true` if every byte of `f` in `[startPos, fileLen)` is `0x00`.
  var zbuf: array[4096, byte]
  var zpos = startPos
  while zpos < fileLen:
    let n = int(min(int64(zbuf.len), fileLen - zpos))
    ?osPreadExact(f, addr zbuf[0], n, zpos)
    for i in 0 ..< n:
      if zbuf[i] != 0'u8:
        return ok(false)
    zpos += int64(n)
  ok(true)

type UnsealedScanResult = object
  validBytes: int64
  truncated: bool
  corruptMiddle: bool

proc scanUnsealedSegmentRecordsIo(
    f: OsFile, fileLen: int64, segId: uint64
): Result[UnsealedScanResult, CowError] {.gcsafe.} =
  ## Scans `CREC` records from `SegHeaderSize` to `fileLen`, classifying a torn
  ## tail vs. mid-file corruption without mutating disk.
  var pos = int64(SegHeaderSize)
  var scan = UnsealedScanResult(validBytes: pos)
  var payloadBuf, unusedChunk: seq[byte]
  var ra = initReadAheadReader(f, fileLen)
  while pos < fileLen:
    var recHdr: RecHeader
    var endPos = 0'i64
    let stProbe = ?probeRecordAtDisk(
      f, pos, fileLen, exactRead = true, checkPlatformLimit = true,
      recHdr, endPos, unusedChunk, addr payloadBuf, ra = addr ra,
    )
    case stProbe
    of rpsTruncHeader, rpsTruncPayload:
      # Genuine torn tail (header incomplete, or header CRC passed and file ended mid-record).
      scan.truncated = true
      break
    of rpsUnsupported:
      # A newer writer made this record. Change nothing on disk.
      return err(unsupportedRecordErr(segId, pos))
    of rpsBadHeader, rpsBadCrc:
      scan.truncated = true
      scan.corruptMiddle = ?classifyBadRecordTailDisk(f, fileLen, segId, pos, endPos, stProbe)
      break
    of rpsPlatformLimit:
      # The record is complete on disk, but this build cannot hold it.
      return err(recordPlatformLimitErr(segId, pos))
    of rpsEof:
      break
    of rpsValid:
      pos = endPos
      scan.validBytes = pos
  ok(scan)

proc applyUnsealedTailRepairLocked(
    st: ptr SegmentStoreState,
    path: string,
    segId: uint64,
    fileLen, validBytes: int64,
    segIdent: SegIdentity,
): Result[void, CowError] {.gcsafe.} =
  ## Finalizes a torn-tail discovery during open: read-only opens record the
  ## logical boundary in memory; writable opens rotate `tailTruncCount` in the
  ## dual-slot `CSEG` header before truncating and syncing `.dat`.
  if st.readOnly:
    # Stop at the torn tail in memory only. The file keeps its bytes, so
    # remember its size for the checks of `verifyExternalChanges`.
    setDatIdentityLocked(st, segId, uint64(validBytes), segIdent)
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx >= 0:
      st.datSizes[datIdx].diskSize = uint64(fileLen)
    return ok()
  # Make the next `tailTruncCount` durable before the truncate. The
  # incarnation stays, so locators of the surviving records stay valid,
  # while zone maps and the locators of cut records become stale.
  var datFile = ?openOsFile(path, omReadWrite)
  defer: closeOsFile(datFile)
  let nextSegIdent = nextRepairIdentity(segIdent)
  ?writeSegHeaderIo(datFile, nextSegIdent)
  ?osTruncate(datFile, validBytes)
  ?osSync(datFile)
  setDatIdentityLocked(st, segId, uint64(validBytes), nextSegIdent)
  ok()

proc reDirtySegmentRange(
    scanned, targetFile: OsFile, fromOff, validBytes: int64
): Result[void, CowError] {.gcsafe.} =
  ## Re-writes `[fromOff ..< validBytes)` in 64 KiB chunks back to `targetFile` via
  ## `osPwriteAll` so Linux clean-page amnesia after a failed `fsync` can never
  ## let a fresh `osSync` return 0 without flushing unconfirmed bytes to media.
  if validBytes <= fromOff:
    return ok()
  var buf = newSeq[byte](int(min(int64(StreamBufCap), validBytes - fromOff)))
  var off = fromOff
  while off < validBytes:
    let n = int(min(int64(buf.len), validBytes - off))
    ?osPreadExact(scanned, addr buf[0], n, off)
    ?osPwriteAll(targetFile, buf.toOpenArray(0, n - 1), off)
    off += int64(n)
  ok()

proc reDirtyRecoveredSegmentIo(
    path: string, validBytes: int64
): Result[void, CowError] {.gcsafe.} =
  ## Rewrites the recovered valid prefix of an unsealed `.dat` file in place so
  ## pages left clean in the OS page cache after a prior failed `fsync` become
  ## dirty again before any future `syncSegment` / `sealSegment` certifies them.
  var f = ?openOsFile(path, omReadWrite)
  defer: closeOsFile(f)
  reDirtySegmentRange(f, f, 0'i64, validBytes)

proc recoverUnsealedSegmentDiskLocked(
    st: ptr SegmentStoreState, segId: uint64
): Result[void, CowError] =
  ## Validates an existing unsealed `.dat` file on open: truncates a genuine
  ## torn tail via `ftruncate` + `fsync`, or returns `cowCorrupt` if intact
  ## later records follow corruption. A read-only store changes no byte on
  ## disk: it only records the valid length in memory.
  let path = datPath(st.dir.toString(), segId)
  let readOnly = st.readOnly
  let fOpt = ?openOsFileIfExists(path, omRead)
  if fOpt.isNone:
    return ok()
  var f = fOpt.get()
  defer:
    closeOsFile(f)
  let fileLen = ?osFileSize(f)
  if fileLen == 0'i64:
    return ok()
  if fileLen < int64(SegHeaderSize):
    closeOsFile(f)
    if not readOnly:
      ?truncateFileInPlace(path, 0'i64, sync = true)
    setDatSizeLocked(st, segId, 0'u64)
    return ok()
  var hdrBytes: array[SegHeaderSize, byte]
  ?osReadExact(f, addr hdrBytes[0], SegHeaderSize)
  let hdrRes = parseDataHeader(hdrBytes, "`" & path & "`")
  if hdrRes.isErr:
    # An unsealed `.dat` consisting entirely of 0x00 bytes can result from a
    # power cut on `ext4 data=writeback` / NTFS before Sector 0 of a newly
    # created un-fsynced segment reached disk; truncate cleanly to 0 bytes.
    var allZero = true
    for b in hdrBytes:
      if b != 0'u8:
        allZero = false
        break
    if allZero and fileLen > int64(SegHeaderSize):
      let zr = isAllZeroRange(f, int64(SegHeaderSize), fileLen)
      allZero = zr.isOk and zr.value
    closeOsFile(f)
    if allZero:
      if not readOnly:
        ?truncateFileInPlace(path, 0'i64, sync = true)
      setDatSizeLocked(st, segId, 0'u64)
      return ok()
    return err(hdrRes.error)
  let segIdent = hdrRes.value
  let scan = ?scanUnsealedSegmentRecordsIo(f, fileLen, segId)
  closeOsFile(f)
  if scan.corruptMiddle:
    return err(segCorruptMiddleErr(segId, scan.validBytes))
  if scan.truncated:
    ?applyUnsealedTailRepairLocked(st, path, segId, fileLen, scan.validBytes, segIdent)
  if not readOnly and reDirtyRecoveredSegmentIo(path, scan.validBytes).isErr:
    # Keep data readable; `recoverSegment` re-dirties from `syncedBytes == 0` and heals poison.
    markSegPoisonedLocked(st, segId)
  ok()

# --- Store configuration, open & directory wipe ------------------------------

const
  DefaultTargetSegmentBytes* = 64'u64 * 1024'u64 * 1024'u64
    ## The `appendAuto` segment size when `targetSegmentBytes` is `0`.

func effectiveTargetSegmentBytes(target: uint64): uint64 {.inline.} =
  if target == 0'u64: DefaultTargetSegmentBytes
  else: min(target, MaxSegmentBytes)

type SegmentStoreConfig* = object
  ## Options of `openSegmentStore` and `openMemorySegmentStore`.
  ##
  ## Make a value with `defaultSegmentStoreConfig()` or an object constructor
  ## such as `SegmentStoreConfig(maxOpenReadFds: 8)`. They give each field
  ## that you do not name the default below. A declaration without a value
  ## (`var cfg: SegmentStoreConfig`) zeroes every field — turning off
  ## `createDir`, `sealOnRotate` (causing slow full-history unsealed scans on
  ## reopen), `verifyIndexesOnOpen`, and `maxOpenReadFds` — so `openSegmentStore`
  ## rejects `maxOpenReadFds <= 0` with `cowInvalidArg`.
  createDir*: bool = true
    ## Creates a missing directory and its missing ancestors, and syncs their
    ## parents. If a sync fails, the open removes the empty directories that
    ## it made. While the store holds no data, each open syncs the parent of
    ## the directory again, so a retry after a failed sync is durable.
  readOnly*: bool = false
    ## Opens an existing directory without any change on disk, so it works on
    ## a read-only mount (see `openSegmentStoreReadOnly`). The open never
    ## creates `<dir>/.lock`. It takes a shared lock on an existing `.lock`,
    ## so a running writer gives `cowAlreadyLocked`. Without `.lock` it takes
    ## no lock, so do not open a writer on the directory while a read-only
    ## handle reads it. It removes no `*.tmp` file, treats a segment with a
    ## `.drop` marker as absent (also for `readIndex` and `preadIndexBody`),
    ## and stops at a torn tail in memory only. `append`, `syncSegment`,
    ## `syncAll`, `sealIndex`, `sealSegment`, `dropSegment`, `writeMeta`,
    ## `deleteMeta` and `crash` return `cowReadOnly`.
  maxOpenReadFds*: int = 64
    ## Size of the cache of read descriptors for unlocked `pread()` calls
    ## (must be `>= 1`, else `openSegmentStore` returns `cowInvalidArg`).
  verifyExternalChanges*: bool = false
    ## Checks on each `read`, `append` and `syncSegment` (`fstat`, `stat` and
    ## a header `pread`) that no other process changed or removed a segment
    ## file. The default relies on the exclusive `<dir>/.lock`, the record
    ## checksums and the checks at open, recovery and seal.
  verifyIndexesOnOpen*: bool = true
    ## Streams and CRC32C-verifies every sealed `.idx` body during
    ## `openSegmentStore`. Set to `false` on large cold archives with thousands
    ## of multi-megabyte `.idx` files to validate only each `.idx` header and
    ## `.dat` binding in O(1) at open (full body CRC still runs on `readIndex`,
    ## `verify`, and `scrubSegmentStoreDir`).
  targetSegmentBytes*: uint64 = 0
    ## The size at which `appendAuto` starts a new segment. A record that
    ## would make a segment with records larger goes to the next segment.
    ## `0` means `DefaultTargetSegmentBytes` (64 MiB). The 4 GiB limit of a
    ## segment applies to every value. `append` does not use this field.
  sealOnRotate*: bool = true
    ## When `appendAuto` starts a new segment, it first seals the full one
    ## with `sealSegment(sync = true)`, so that a later open does not scan it.
  durability*: Durability = durBuffered
    ## Controls when `append` / `appendAuto` calls `fsync` on the segment file:
    ## * `durBuffered` (default): writes to the OS page cache; `syncSegment()`,
    ##   `syncAll()`, `sealIndex(sync = true)`, and clean `closeChecked()` make
    ##   appends durable.
    ## * `durSync`: calls `fsync` on every `append` / `appendAuto` so an `ok()`
    ##   return survives power loss immediately.
    ## `durManual` and `durMemory` are rejected with `cowInvalidArg`.
  hooks*: SegmentHooks
    ## Layer 0 callback table (or `chainSegmentHooks(...)`). The open takes
    ## ownership at the call. If the open or `onAttach` fails, it runs
    ## `hooks.onDestroy(hooks.ctx)`. Thus do not give one hook table to two
    ## opens.

func defaultSegmentStoreConfig*(): SegmentStoreConfig =
  ## Returns the default options. They set `createDir`, 64 read descriptors,
  ## 64 MiB segments with `sealOnRotate` for `appendAuto`, `durBuffered`
  ## durability (synced on `closeChecked()`), and no hooks.
  ## `openMemorySegmentStore` uses them too.
  SegmentStoreConfig()

proc finishInterruptedDropsOnOpen(absDir: string): Result[void, CowError] {.gcsafe.} =
  ## Cleans stray temp files and completes any interrupted `dropSegment`
  ## markers under the exclusive directory lock before scanning live segments.
  try:
    var pendingDrops: seq[uint64]
    for kind, path in walkDir(absDir, checkDir = true):
      if kind != pcFile:
        continue
      let name = extractFilename(path)
      var dropId: uint64
      if parseSegFilename(name, SegDropExt, dropId):
        pendingDrops.add(dropId)
      elif isCowTempFile(name):
        discard unlinkFileSafe(path, syncDir = false)
    # Complete any interrupted dropSegment cleanly — never unlink `.drop`
    # until after `.idx`, `.idx.tmp`, and `.dat` unlinks are durably synced
    # via `fsyncDir(absDir)` so a power cut mid-recovery can never resurrect old
    # `.idx`/`.dat` without `.drop`.
    if pendingDrops.len > 0:
      for dropId in pendingDrops:
        for target in [
          idxPath(absDir, dropId),
          idxTmpPath(absDir, dropId),
          datPath(absDir, dropId),
        ]:
          ?unlinkFileSafe(target, syncDir = false)
      ?fsyncDir(absDir)
      for dropId in pendingDrops:
        ?unlinkFileSafe(dropMarkerPath(absDir, dropId), syncDir = false)
      ?fsyncDir(absDir)
  except CatchableError as e:
    return err(osExcErr("cannot initialize segment directory `" & absDir & "`", e))
  ok()

proc dropDamagedSegmentsDiskIo(
    absDir: string, segIds: openArray[uint64]
): Result[void, CowError] {.gcsafe.} =
  ## Crash-atomically deletes `segIds` on disk using the `.drop` marker
  ## protocol (create `.drop` -> fsyncDir -> unlink `.idx`/`.idx.tmp`/`.dat` ->
  ## fsyncDir -> unlink `.drop` -> fsyncDir). Caller holds the exclusive `.lock`.
  if segIds.len == 0:
    return ok()
  for segId in segIds:
    var mf = ?openOsFile(dropMarkerPath(absDir, segId), omReadWriteCreate)
    closeOsFile(mf)
  ?fsyncDir(absDir)
  for segId in segIds:
    for target in [
      idxPath(absDir, segId),
      idxTmpPath(absDir, segId),
      datPath(absDir, segId),
    ]:
      ?unlinkFileSafe(target, syncDir = false)
  ?fsyncDir(absDir)
  for segId in segIds:
    ?unlinkFileSafe(dropMarkerPath(absDir, segId), syncDir = false)
  ?fsyncDir(absDir)
  ok()

proc addUniqueSegId(ids: var seq[uint64], segId: uint64) =
  for existing in ids:
    if existing == segId:
      return
  ids.add(segId)

proc recoverSegmentStoreDiskLocked(
    st: ptr SegmentStoreState,
    absDir: string,
    readOnly: bool,
    skipCorrupt = false,
    outSkipped: ptr seq[uint64] = nil,
): Result[void, CowError] {.gcsafe.} =
  var allIdxIds: seq[uint64]
  var tornHdrIds: seq[uint64]
  var damagedIds: seq[uint64]
  ?refreshSizesFromDiskLocked(
    st, addr allIdxIds, addr tornHdrIds,
    outDamagedIds = if skipCorrupt: addr damagedIds else: nil,
  )
  if absDir.len == 0:
    return ok()
  if not readOnly:
    # 0. Repair any bad header slot left by an interrupted header write.
    for segId in tornHdrIds:
      if segId in damagedIds:
        continue
      let rr = repairTornHeaderSlotIo(datPath(absDir, segId))
      if rr.isErr:
        if skipCorrupt and rr.error.kind in {cowCorrupt, cowBitRot}:
          damagedIds.addUniqueSegId(segId)
        else:
          return err(rr.error)
  # 1. Verify every `.idx` file's `.dat` binding (and streaming CRC32C when `verifyIndexesOnOpen`).
  for segId in allIdxIds:
    if segId in damagedIds:
      continue
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx < 0 or st.datSizes[datIdx].incarnation == 0'u64:
      if skipCorrupt:
        damagedIds.addUniqueSegId(segId)
        continue
      return err(segMissingSealedDatErr(segId))
    let vr = verifyIdxDiskBinding(
      idxPath(absDir, segId), segId, st.datSizes[datIdx],
      verifyBodyCrc = st.verifyIndexesOnOpen,
    )
    if vr.isErr and vr.error.kind != cowNotFound:
      if skipCorrupt and vr.error.kind in {cowCorrupt, cowBitRot}:
        damagedIds.addUniqueSegId(segId)
      else:
        return err(vr.error)
  # 2. Recover unsealed segments on open so later appends never land behind a torn tail.
  var unsealedIds: seq[uint64]
  for i in 0 ..< st.datSizes.len:
    let segId = st.datSizes[i].segId
    let sealed = findBySegId(st.idxSizes, segId) >= 0
    if not sealed:
      unsealedIds.add(segId)
  for segId in unsealedIds:
    if segId in damagedIds:
      continue
    let ur = recoverUnsealedSegmentDiskLocked(st, segId)
    if ur.isErr:
      if skipCorrupt and ur.error.kind in {cowCorrupt, cowBitRot}:
        damagedIds.addUniqueSegId(segId)
      else:
        return err(ur.error)
  # 3. In opt-in recovery mode (`recoverSegmentStore`), crash-atomically drop
  #    every damaged segment and refresh tracking from the surviving files.
  if skipCorrupt and damagedIds.len > 0:
    damagedIds.sort()
    ?dropDamagedSegmentsDiskIo(absDir, damagedIds)
    ?refreshSizesFromDiskLocked(st)
    if not outSkipped.isNil:
      outSkipped[] = damagedIds
  ok()

proc drainSegActivityLocked(st: ptr SegmentStoreState) {.inline, gcsafe.} =
  ## Caller holds `st.lock`. Waits for all hooks, reads, and iterators outside
  ## the current thread's re-entrant scopes to exit.
  let myDepth = tlsCountHookRaw(st)
  let myIterDepth = tlsCountIterRaw(st)
  while st.activeHookCalls > myDepth or st.activeReads > 0 or st.activeIters > myIterDepth:
    wait(st.closeCond, st.lock)

proc abortFailedSegAttach(st: ptr SegmentStoreState) {.gcsafe.} =
  ## Tears down a newly opened segment store whose `onAttach` hook failed
  ## without invoking `onClose`, draining active hooks/reads/iters first.
  unregisterSegStore(st.id)
  withLock st.writeLock:
    withLock st.lock:
      st.closed = true
      bumpSegChangeEpochLocked(st)
      if st.closeState == csOpen:
        st.closeState = csClosing
        when compileOption("threads"):
          st.closingTid = getThreadId()
      st.hooksClosingDone = true
      broadcast(st.closeCond)
  withLock st.lock:
    drainSegActivityLocked(st)
  withLock st.writeLock:
    withLock st.lock:
      closeAllFdsLocked(st)
      releaseDirLock(st.dirLock)
      st.closeState = csClosed
      broadcast(st.closeCond)

proc openSegmentStoreImpl(
    dir: string,
    cfg: SegmentStoreConfig,
    skipCorrupt = false,
    outSkipped: ptr seq[uint64] = nil,
): Result[SegmentStore, CowError] =
  ## Opens a segment store on `dir`, or in RAM when `dir == ""`. It owns
  ## `cfg.hooks` from the start.
  var ownedHooks = cfg.hooks
  var hooksTransferred = false
  var dirLock: DirLock
  var dirLockTransferred = false
  defer:
    if not dirLockTransferred:
      releaseDirLock(dirLock)
    if not hooksTransferred:
      destroy(ownedHooks)
  let readOnly = cfg.readOnly
  if cfg.durability notin {durBuffered, durSync}:
    return err(
      cowErr(
        cowInvalidArg,
        "SegmentStoreConfig.durability must be durBuffered or durSync",
      )
    )
  if cfg.maxOpenReadFds <= 0:
    return err(
      cowErr(
        cowInvalidArg,
        "SegmentStoreConfig.maxOpenReadFds must be >= 1 " &
        "(if declared with `var cfg: SegmentStoreConfig`, use `SegmentStoreConfig(...)`)",
      )
    )
  if readOnly and dir.len == 0:
    return err(cowErr(cowInvalidArg, "readOnly = true needs a segment directory"))
  let absDir = ?resolveAbsPath(dir)
  dirLock = ?acquireStoreDir(absDir, readOnly, cfg.createDir, "segment")
  if absDir.len > 0 and not readOnly:
    ?finishInterruptedDropsOnOpen(absDir)

  let st = cast[ptr SegmentStoreState](cCalloc(1, sizeof(SegmentStoreState)))
  st.dir = initCBytes(absDir)
  st.dirLock = dirLock
  dirLockTransferred = true
  st.maxOpenReadFds = max(1, cfg.maxOpenReadFds)
  st.verifyExternalChanges = cfg.verifyExternalChanges
  st.verifyIndexesOnOpen = cfg.verifyIndexesOnOpen
  st.targetSegmentBytes = effectiveTargetSegmentBytes(cfg.targetSegmentBytes)
  st.sealOnRotate = cfg.sealOnRotate
  st.syncEachAppend = cfg.durability == durSync
  st.readOnly = readOnly
  # A stopped process can leave a `deleteMeta` unlink without a durable
  # directory sync, so the first `deleteMeta(sync = true)` or `syncAll` syncs.
  st.metaDirSynced = false
  st.hooks = ownedHooks
  ownedHooks = default(SegmentHooks)
  hooksTransferred = true
  # Keep handleRefs = 0 until validation & recovery finish so `segmentStoreById`
  # can never hand out a handle to a half-opened store.
  st.handleRefs.store(0, moRelaxed)
  initLock(st.writeLock)
  initLock(st.lock)
  initCond(st.closeCond)
  discard allocAndRegisterSegStore(st)
  var openRes: Result[void, CowError]
  withLock st.lock:
    openRes = recoverSegmentStoreDiskLocked(
      st, absDir, readOnly, skipCorrupt = skipCorrupt, outSkipped = outSkipped
    )
  if openRes.isErr:
    destroySegState(st)
    return err(openRes.error)
  if absDir.len > 0 and cfg.createDir and not readOnly and st.datSizes.len == 0 and
      st.idxSizes.len == 0 and st.metaSizes.len == 0:
    let dr = syncEmptyStoreParentDir(absDir, "segment")
    if dr.isErr:
      destroySegState(st)
      return err(dr.error)

  st.handleRefs.store(1, moRelease)
  let store = SegmentStore(raw: st)
  if not st.hooks.onAttach.isNil:
    let ar = st.hooks.onAttach(st.hooks.ctx, store)
    if ar.isErr:
      abortFailedSegAttach(st)
      return err(ar.error)
    var closedInAttach = false
    withLock st.lock:
      closedInAttach = st.closed or st.closeState != csOpen
    if closedInAttach:
      return err(cowErr(cowClosed, "segment store was closed during onAttach"))
  ok(store)

proc openSegmentStore*(
    dir: string, cfg = defaultSegmentStoreConfig()
): Result[SegmentStore, CowError] =
  ## Opens or creates the segment store in directory `dir`, under an
  ## exclusive OS lock on `<dir>/.lock` (`cowAlreadyLocked` if another handle
  ## holds it). `dir` is made absolute before any use. See
  ## `SegmentStoreConfig` for each option.
  ##
  ## The open finishes interrupted drops, verifies sealed data headers and
  ## `.idx` checksums, and recovers torn tails on unsealed `.dat` segments. A
  ## tail repair keeps the incarnation and adds 1 to the `tailTruncCount` in
  ## the `.dat` header, so locators of surviving records stay valid.
  ##
  ## An empty `dir` gives `cowInvalidArg`. Use `openMemorySegmentStore` for a
  ## store in RAM.
  if dir.len == 0:
    var hooks = cfg.hooks
    destroy(hooks)
    return err(cowErr(cowInvalidArg, "segment directory is empty (use openMemorySegmentStore for a RAM store)"))
  openSegmentStoreImpl(dir, cfg)

proc openMemorySegmentStore*(
    cfg = defaultSegmentStoreConfig()
): Result[SegmentStore, CowError] =
  ## Opens a segment store that lives only in RAM, with the same file layout
  ## and checks in memory. It is gone after `close()`. `crash(corruptTail =
  ## true)` injects torn tails for tests. `readOnly = true` gives
  ## `cowInvalidArg`, and `createDir` and `verifyExternalChanges` have no
  ## effect.
  openSegmentStoreImpl("", cfg)

proc openSegmentStoreReadOnly*(dir: string): Result[SegmentStore, CowError] =
  ## Opens the existing segment store in `dir` with
  ## `SegmentStoreConfig(readOnly: true)`. Nothing on disk changes.
  openSegmentStore(dir, SegmentStoreConfig(readOnly: true))

proc recoverSegmentStore*(
    dir: string, cfg = defaultSegmentStoreConfig()
): Result[tuple[store: SegmentStore, skippedSegments: seq[uint64]], CowError] =
  ## Opt-in recovery open for a segment store that `openSegmentStore` refused
  ## due to one or more damaged segments (bad `.idx` checksum or `.dat` binding,
  ## missing or damaged sealed `.dat` header, or mid-segment corruption in an
  ## unsealed segment). Crash-atomically drops each damaged segment via the
  ## `.drop` marker protocol so the remaining healthy segments open cleanly,
  ## returning both the open handle and the sorted IDs of all dropped segments.
  ##
  ## Never drops segments written by an unsupported newer format version
  ## (`cowUnsupportedFormat`). Rejects empty `dir` and `readOnly = true` with
  ## `cowInvalidArg`.
  if dir.len == 0 or cfg.readOnly:
    var hooks = cfg.hooks
    destroy(hooks)
    return err(
      cowErr(
        cowInvalidArg,
        if dir.len == 0: "segment directory is empty"
        else: "recoverSegmentStore requires a writable open (readOnly = false)",
      )
    )
  var skipped: seq[uint64]
  let store = ?openSegmentStoreImpl(dir, cfg, skipCorrupt = true, outSkipped = addr skipped)
  ok((store, skipped))

proc dropSegmentOffline*(dir: string, segId: uint64): Result[uint64, CowError] =
  ## Internal for `cowctl seg-drop`: acquires the exclusive directory lock on
  ## `dir` and crash-atomically drops `segId` (`.dat`, `.idx`, `.idx.tmp`,
  ## `.drop`) without requiring `openSegmentStore` to pass validation first.
  ## Returns the total bytes removed, `cowNotFound` if no files exist for
  ## `segId`, or `cowAlreadyLocked` if a live store holds the lock.
  if dir.len == 0:
    return err(segEmptyDirErr())
  let absDir = ?resolveAbsPath(dir)
  if not ?dirExistsStrict(absDir):
    return err(cowErr(cowNotFound, "segment directory does not exist: `" & dir & "`"))
  var lk = ?acquireDirLock(absDir)
  defer: releaseDirLock(lk)
  var foundAny = false
  var totalBytes = 0'u64
  for p in [
    datPath(absDir, segId),
    idxPath(absDir, segId),
    idxTmpPath(absDir, segId),
    dropMarkerPath(absDir, segId),
  ]:
    let szOpt = ?statDiskFileSizeOpt(p)
    if szOpt.isSome:
      foundAny = true
      totalBytes += szOpt.get()
  if not foundAny:
    return err(cowErr(cowNotFound, "segment " & segHex(segId) & " not found in `" & dir & "`"))
  ?dropDamagedSegmentsDiskIo(absDir, [segId])
  ok(totalBytes)

proc listCowStoreFiles(absDir: string): Result[seq[string], CowError] =
  ## Returns the filenames of segment store files in `absDir`.
  var names: seq[string]
  try:
    for kind, path in walkDir(absDir, checkDir = true):
      if kind == pcFile:
        let name = extractFilename(path)
        if isCowStoreFile(name):
          names.add(name)
  except CatchableError as e:
    return err(osExcErr("cannot list segment directory `" & absDir & "`", e))
  ok(names)

proc wipeSegmentStoreDir*(dir: string): Result[void, CowError] =
  ## Deletes all segment store files in `dir`: `seg_*.dat`, `seg_*.idx`,
  ## `seg_*.drop`, tombstones, `meta_*.meta`, and their `*.tmp` files.
  ## Acquires the exclusive lock on `<dir>/.lock` first so an open store fails
  ## with `cowAlreadyLocked` without modifying anything. Leaves unrelated files
  ## and `.lock` intact; a missing directory or a directory containing no store
  ## files and no `.lock` returns `ok()` untouched.
  ##
  ## Deletes in three phases, syncing `dir` after each: (1) indexes, metadata,
  ## and temp files; (2) `.dat` files; (3) `.drop` markers. An interrupted wipe
  ## therefore never leaves an `.idx` without its `.dat` or a dropped `.dat`
  ## without its `.drop` marker, so a subsequent open succeeds cleanly.
  if dir.len == 0:
    return err(segEmptyDirErr())
  let absDir = ?resolveAbsPath(dir)
  if not ?dirExistsStrict(absDir):
    return ok()
  let hasLock = ?fileExistsStrict(absDir / LockFileName)
  let before = ?listCowStoreFiles(absDir)
  if not hasLock and before.len == 0:
    return ok()
  var lk = ?acquireDirLock(absDir)
  defer: releaseDirLock(lk)
  # List again under the lock, because a writer can add files before the lock.
  let listed = ?listCowStoreFiles(absDir)
  var steps: array[3, seq[string]]
  for name in listed:
    var segId: uint64
    if parseSegFilename(name, SegDatExt, segId):
      steps[1].add(name)
    elif parseSegFilename(name, SegDropExt, segId):
      steps[2].add(name)
    else:
      steps[0].add(name)
  for step in steps:
    if step.len == 0:
      continue
    for name in step:
      ?unlinkFileSafe(absDir / name, syncDir = false)
    ?fsyncDir(absDir)
  ok()

# --- Ordered close teardown --------------------------------------------------

proc syncAll*(s: SegmentStore): Result[int, CowError] {.gcsafe.}

proc claimSegCloseSlot(
    st: ptr SegmentStoreState, runOnClose: var bool
): Result[bool, CowError] {.gcsafe.} =
  ## Transitions `st` from `csOpen` -> `csClosing` and returns `ok(true)`
  ## for the winning thread. Concurrent and repeat callers wait for `csClosed`
  ## and return the cached close result (`ok(false)` or `err(...)`).
  var waitForClose = false
  withLock st.writeLock:
    withLock st.lock:
      if st.closeState == csClosed:
        if st.closeErr.active:
          return err(st.closeErr.toCowError())
        return ok(false)
      if st.closeState == csClosing:
        when compileOption("threads"):
          if getThreadId() == st.closingTid or tlsInHookRaw(st) or tlsCountIterRaw(st) > 0:
            return ok(false)
          waitForClose = true
        else:
          if st.closeErr.active:
            return err(st.closeErr.toCowError())
          return ok(false)
      else:
        st.closeState = csClosing
        when compileOption("threads"):
          st.closingTid = getThreadId()
        runOnClose = not st.hooks.onClose.isNil
        broadcast(st.closeCond)
  if waitForClose:
    withLock st.lock:
      while st.closeState != csClosed:
        wait(st.closeCond, st.lock)
      if st.closeErr.active:
        return err(st.closeErr.toCowError())
      return ok(false)
  ok(true)

proc finalizeSegClose(
    st: ptr SegmentStoreState, closeErr: Opt[CowError]
): Result[void, CowError] {.gcsafe.} =
  ## Marks `st` closed, drains in-flight hooks/reads/iters, closes all FDs,
  ## releases `.lock`, unregisters `st.id`, and wakes waiting closers.
  withLock st.writeLock:
    withLock st.lock:
      st.hooksClosingDone = true
      if closeErr.isSome:
        st.closeErr.setError(closeErr.get())
      st.closed = true
      bumpSegChangeEpochLocked(st)
      broadcast(st.closeCond)

  withLock st.lock:
    drainSegActivityLocked(st)

  withLock st.writeLock:
    withLock st.lock:
      closeAllFdsLocked(st)
      releaseDirLock(st.dirLock)

  unregisterSegStore(st.id)
  withLock st.lock:
    st.closeState = csClosed
    broadcast(st.closeCond)

  if closeErr.isSome:
    return err(closeErr.get())
  ok()

proc closeCheckedImpl(s: SegmentStore, syncFirst: bool): Result[void, CowError] {.gcsafe.} =
  if s.raw.isNil:
    return ok()
  let st = s.raw
  retainSegRef(st)
  defer:
    dropSegRef(st)
  var runOnClose = false
  if not ?claimSegCloseSlot(st, runOnClose):
    return ok()

  withLock st.lock:
    drainOtherHooksLocked(st)

  var closeErr = Opt.none(CowError)
  if syncFirst and not st.readOnly:
    let sr = syncAll(s)
    if sr.isErr:
      closeErr = Opt.some(sr.error)

  if runOnClose:
    let cr = st.hooks.onClose(st.hooks.ctx, s)
    if cr.isErr and closeErr.isNone:
      closeErr = Opt.some(cr.error)

  finalizeSegClose(st, closeErr)

proc closeChecked*(s: SegmentStore): Result[void, CowError] {.gcsafe.} =
  ## Closes `s`, waiting for in-flight hook callbacks to drain, syncing all
  ## dirty writable segments (`syncAll()` on writable stores), invoking
  ## `SegmentHooks.onClose` while `s` is still live (so hooks can seal / write
  ## zone maps cleanly), then closing all open file descriptors and releasing
  ## the directory lock. Propagates the first sync or `onClose` error while
  ## guaranteeing handles and lock are released. Safe to call concurrently or
  ## more than once.
  closeCheckedImpl(s, syncFirst = true)

proc close*(s: SegmentStore) =
  ## Closes `s` cleanly (syncing dirty segments and invoking
  ## `SegmentHooks.onClose` before closing FDs and releasing the directory
  ## lock). Use `closeChecked` to inspect any sync or `onClose` error.
  discard closeChecked(s)

proc closeSegRawFromDestroy(st: ptr SegmentStoreState) {.gcsafe.} =
  ## Destructor teardown skips blocking `fsync` (matching `Volume`), while still
  ## running `onClose` and releasing OS file descriptors and `.lock`.
  discard closeCheckedImpl(SegmentStore(raw: st), syncFirst = false)
