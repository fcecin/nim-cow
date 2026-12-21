# ==============================================================================
# SegmentStore Unlocked Concurrent `pread` & Sequential `iterRecords` Scan
# ==============================================================================
# Included by `cow/segments.nim` (module-private visibility).
#
# Invariants:
# - Random reads (`read`, `readString`, `readView`) pin a refcounted FD under
#   `st.lock` and execute `pread` + CRC32C verification completely unlocked.
# - `iterRecords` scans CRC32C-verified records sequentially off disk (never
#   mutating the file when `startOffset > 0`).
# ==============================================================================

# --- Bounded-FD concurrent unlocked random `pread` ---------------------------

proc acquireReadFdLocked(
    st: ptr SegmentStoreState, segId: uint64
): Result[ptr ReadFdBox, CowError] {.gcsafe.} =
  ## Returns a refcounted `ReadFdBox` (LRU-promoted to back of `st.readFds`)
  ## with caller's reader reference already added so `pread` can run unlocked.
  for i in 0 ..< st.readFds.len:
    if st.readFds[i].segId == segId:
      let box = st.readFds[i]
      if i != st.readFds.len - 1:
        st.readFds.delAt(i)
        st.readFds.add(box)
      inc box.refs
      return ok(box)
  if st.readFds.len >= st.maxOpenReadFds:
    let victim = st.readFds[0]
    st.readFds.delAt(0)
    victim.detached = true
    dropReadFdBoxRefLocked(victim)
  let path = datPath(st.dir.toString(), segId)
  let fRes = openOsFile(path, omRead)
  if fRes.isErr:
    return err(trackedDataErr(fRes.error, path))
  let box = cast[ptr ReadFdBox](cCalloc(1, sizeof(ReadFdBox)))
  box.segId = segId
  box.file = fRes.value
  box.refs = 2 # 1 for LRU cache + 1 for this in-flight reader
  box.detached = false
  st.readFds.add(box)
  ok(box)

proc dropReaderRefLocked(
    st: ptr SegmentStoreState, box: ptr ReadFdBox, invalidate = false
) {.gcsafe.} =
  ## Releases the caller's reference on `box` (and optionally evicts it from
  ## `st.readFds`) without modifying `st.activeReads`.
  if not box.isNil:
    if invalidate and not box.detached:
      for i in 0 ..< st.readFds.len:
        if st.readFds[i] == box:
          st.readFds.delAt(i)
          box.detached = true
          dropReadFdBoxRefLocked(box)
          break
    dropReadFdBoxRefLocked(box)

proc releaseReadFdLocked(
    st: ptr SegmentStoreState, box: ptr ReadFdBox, invalidate = false
) {.gcsafe.} =
  dropReaderRefLocked(st, box, invalidate)
  dec st.activeReads
  if st.activeReads == 0:
    broadcast(st.closeCond)

func staleRecordErr(loc: SegmentLoc): CowError =
  cowErr(
    cowStaleHandle,
    "segment " & $loc.segId & " record at byte " & $loc.offset &
      " is not the record of this locator (a tail repair cut it)",
  )

proc liveIdentityDiffers(st: ptr SegmentStoreState, loc: SegmentLoc): bool {.gcsafe.} =
  ## `true` if the tracked identity of the segment of `loc` is not the
  ## identity in `loc` now (checked even after `st.closed` since `datSizes`
  ## remains alive until `destroySegState`).
  withLock st.lock:
    let datIdx = findBySegId(st.datSizes, loc.segId)
    return datIdx < 0 or entryIdentity(st.datSizes[datIdx]) != locIdentity(loc)

const SmallRecordReadBytes = 8192
  ## `read` and `readString` read a disk record with a payload up to this
  ## size with one `pread` of its header and payload into a stack buffer, and
  ## copy the payload once. They read a larger payload straight into the
  ## result with a second `pread`, so it is never copied. (Near this size the
  ## copy and the second system call cost about the same.) `readView` reads
  ## each record with one `pread`, into stack room up to this size.

type
  PayloadBufKind = enum
    pbBytes  ## The payload goes into `bytes`, which gets the payload size.
    pbText   ## The payload goes into `text`, which gets the payload size.
    pbRecord ## The whole record goes into `room` (if it fits) or `bytes`,
             ## with one `pread`. `payload` then points into it.

  PayloadBuf = object
    ## The buffer that gets a record read. `readRecordInto` sizes it only
    ## after the bounds checks, so a bad locator never causes a large
    ## allocation.
    kind: PayloadBufKind
    bytes: seq[byte]
    text: string
    room: ptr UncheckedArray[byte] ## `pbRecord`: caller stack room of `roomLen` bytes.
    roomLen: int
    payload: ptr UncheckedArray[byte] ## The payload after a read (`nil` if empty).

func at(p: ptr UncheckedArray[byte], i: int): ptr UncheckedArray[byte] {.inline.} =
  cast[ptr UncheckedArray[byte]](addr p[i])

proc reserve(buf: var PayloadBuf, n: int): ptr UncheckedArray[byte] =
  ## `pbBytes` and `pbText`: returns room for the `n` payload bytes. `pbRecord`:
  ## returns room for the `n` bytes of the whole record.
  case buf.kind
  of pbBytes:
    buf.bytes = newSeqUninit[byte](n)
    if n > 0: cast[ptr UncheckedArray[byte]](addr buf.bytes[0]) else: nil
  of pbText:
    buf.text = newStringUninit(n)
    if n > 0: cast[ptr UncheckedArray[byte]](addr buf.text[0]) else: nil
  of pbRecord:
    if n <= buf.roomLen:
      buf.room
    else:
      buf.bytes = newSeqUninit[byte](n)
      cast[ptr UncheckedArray[byte]](addr buf.bytes[0])

proc preadRecordUnlocked(
    f: OsFile,
    offset: uint32,
    totalNeed: int,
    payloadLen: int,
    buf: var PayloadBuf,
    recHdrBytes: var array[SegRecordHeaderSize, byte],
    dst: var ptr UncheckedArray[byte],
): Result[void, CowError] {.gcsafe.} =
  ## Reads a record header + payload outside the store lock using 1 `pread`
  ## for small or record-backed reads and 2 `pread`s for large payload-only reads.
  if buf.kind == pbRecord:
    let rec = buf.reserve(totalNeed)
    ?osPreadExact(f, addr rec[0], totalNeed, int64(offset))
    copyMem(addr recHdrBytes[0], rec, SegRecordHeaderSize)
    dst = rec.at(SegRecordHeaderSize)
  elif payloadLen <= SmallRecordReadBytes:
    var small: array[SegRecordHeaderSize + SmallRecordReadBytes, byte]
    ?osPreadExact(f, addr small[0], totalNeed, int64(offset))
    copyMem(addr recHdrBytes[0], addr small[0], SegRecordHeaderSize)
    dst = buf.reserve(payloadLen)
    if payloadLen > 0:
      copyMem(dst, addr small[SegRecordHeaderSize], payloadLen)
  else:
    ?osPreadExact(f, addr recHdrBytes[0], SegRecordHeaderSize, int64(offset))
    # The record lies inside the tracked size, so `payloadLen` is already bounded.
    dst = buf.reserve(payloadLen)
    ?osPreadExact(f, cast[ptr byte](dst), payloadLen, int64(offset) + SegRecordHeaderSize)
  ok()

type
  ReadRemapKind = enum
    rrkKeep
    rrkClosed
    rrkNotFound
    rrkStaleHandle
    rrkRetryAfterRepair

  ReadRecordOut = object
    recHdrBytes: array[SegRecordHeaderSize, byte]
    dst: ptr UncheckedArray[byte]

  DiskReadPlan = object
    file: OsFile
    readPath: string
    tracked: SegSizeEntry
    loc: SegmentLoc
    totalNeed64: uint64
    endNeed64: uint64
    payloadLen: int
    isSealedSnap: bool
    verifyExternal: bool

  DiskReadOutcome = object
    grownSize: int64
    checkGrown: bool
    invalidateBox: bool
    diskErr: Opt[CowError]

func segSealedTruncBeforeRecErr(): CowError {.inline.} =
  cowErr(cowCorrupt, "sealed segment truncated before requested record")

func segRecordOutOfBoundsErr(): CowError {.inline.} =
  cowErr(cowInvalidArg, "record out of segment bounds")

proc readRecordRamLocked(
    st: ptr SegmentStoreState,
    loc: SegmentLoc,
    staleEpoch: bool,
    buf: var PayloadBuf,
    recOut: var ReadRecordOut,
): Result[void, CowError] {.gcsafe.} =
  let totalNeed64 = uint64(SegRecordHeaderSize) + uint64(loc.len)
  let endNeed64 = uint64(loc.offset) + totalNeed64
  let payloadLen = int(loc.len)
  let idx = findBySegId(st.ramData, loc.segId)
  if idx < 0:
    return err(segNotFoundErr(loc.segId))
  let segLen = uint64(st.ramData[idx].buf.len)
  if endNeed64 > segLen:
    if staleEpoch:
      return err(staleRecordErr(loc))
    let isSealed = findBySegId(st.ramIdx, loc.segId) >= 0
    if isSealed and uint64(loc.offset) + uint64(SegRecordHeaderSize) <= segLen:
      var recHdr: RecHeader
      if checkRecordHeader(
        st.ramData[idx].buf.data.toOpenArray(
          int(loc.offset), int(loc.offset) + SegRecordHeaderSize - 1
        ),
        recHdr,
      ) == rhcValid and recHdr.payloadLen == loc.len:
        return err(segSealedTruncBeforeRecErr())
    return err(segRecordOutOfBoundsErr())
  let src = addr st.ramData[idx].buf.data[int(loc.offset)]
  copyMem(addr recOut.recHdrBytes[0], src, SegRecordHeaderSize)
  if buf.kind == pbRecord:
    let rec = buf.reserve(int(totalNeed64))
    copyMem(rec, src, int(totalNeed64))
    recOut.dst = rec.at(SegRecordHeaderSize)
  else:
    recOut.dst = buf.reserve(payloadLen)
    if payloadLen > 0:
      copyMem(recOut.dst, addr st.ramData[idx].buf.data[int(loc.offset) + SegRecordHeaderSize], payloadLen)
  ok()

proc readRecordDiskUnlocked(
    plan: DiskReadPlan,
    buf: var PayloadBuf,
    recOut: var ReadRecordOut,
    outcome: var DiskReadOutcome,
): Result[void, CowError] {.gcsafe.} =
  if plan.verifyExternal:
    let verified = verifyDataFile(plan.file, plan.readPath, plan.tracked, allowExtraTail = true)
    if verified.isErr:
      outcome.invalidateBox = true
      return err(verified.error)
    let actualSize = verified.value
    if uint64(actualSize) != plan.tracked.size:
      outcome.grownSize = actualSize
      outcome.checkGrown = true
  if plan.endNeed64 > plan.tracked.size:
    if plan.isSealedSnap and uint64(plan.loc.offset) + uint64(SegRecordHeaderSize) <= plan.tracked.size:
      var recHdr: RecHeader
      if osPreadExact(plan.file, addr recOut.recHdrBytes[0], SegRecordHeaderSize, int64(plan.loc.offset)).isOk and
          checkRecordHeader(recOut.recHdrBytes, recHdr) == rhcValid and recHdr.payloadLen == plan.loc.len:
        return err(segSealedTruncBeforeRecErr())
    return err(segRecordOutOfBoundsErr())
  let pr = preadRecordUnlocked(
    plan.file, plan.loc.offset, int(plan.totalNeed64), plan.payloadLen, buf, recOut.recHdrBytes, recOut.dst
  )
  if pr.isErr:
    outcome.invalidateBox = true
    return err(pr.error)
  ok()

proc checkGrownDataFileLocked(
    st: ptr SegmentStoreState,
    plan: DiskReadPlan,
    box: ptr ReadFdBox,
    outcome: var DiskReadOutcome,
) {.gcsafe.} =
  ## Distinguishes a legitimate concurrent `append()` from external file tampering.
  let datIdx = findBySegId(st.datSizes, plan.loc.segId)
  if st.closed or datIdx < 0 or st.datSizes[datIdx].incarnation != plan.tracked.incarnation:
    return
  if st.inFlightAppendTargetSize > 0'u64 and
      st.inFlightAppendSegId == plan.loc.segId and
      uint64(outcome.grownSize) <= st.inFlightAppendTargetSize:
    # Legitimate unlocked disk append in flight on this segment.
    return
  if uint64(outcome.grownSize) > max(st.datSizes[datIdx].size, st.datSizes[datIdx].diskSize):
    # Re-check current size under lock so a concurrent `append()` that
    # failed and rolled back (or was immediately followed by a smaller live
    # append) is not misreported as external file tampering. A read-only
    # store keeps a torn tail on disk behind `size` (see `diskSize`).
    let minExpected = st.datSizes[datIdx].size
    let maxExpected =
      if st.inFlightAppendTargetSize > 0'u64 and st.inFlightAppendSegId == plan.loc.segId:
        st.inFlightAppendTargetSize
      else:
        max(minExpected, st.datSizes[datIdx].diskSize)
    let recheck = osFileSize(box.file, plan.readPath)
    if recheck.isErr:
      outcome.diskErr = Opt.some(trackedDataErr(recheck.error, plan.readPath))
      outcome.invalidateBox = true
    elif recheck.value < 0'i64 or
        uint64(recheck.value) < minExpected or
        uint64(recheck.value) > maxExpected:
      outcome.diskErr = Opt.some(segSizeChangedErr(plan.readPath))
      outcome.invalidateBox = true

proc classifyDiskReadErrLocked(
    st: ptr SegmentStoreState, segId: uint64, entry: SegSizeEntry
): ReadRemapKind {.gcsafe.} =
  ## Remaps concurrent drop/close/incarnation/repair errors cleanly instead of `cowCorrupt`.
  if st.closed:
    return rrkClosed
  let datIdx = findBySegId(st.datSizes, segId)
  if datIdx < 0:
    return rrkNotFound
  if st.datSizes[datIdx].incarnation != entry.incarnation:
    return rrkStaleHandle
  if st.datSizes[datIdx].datEpoch != entry.datEpoch:
    return rrkRetryAfterRepair
  rrkKeep

proc verifyReadRecordHeaderAndCrc(
    st: ptr SegmentStoreState,
    loc: SegmentLoc,
    liveTailTruncCount: uint32,
    payloadLen: int,
    verifyCrc: bool,
    recOut: ReadRecordOut,
): Result[void, CowError] {.gcsafe.} =
  let staleEpoch = loc.incarnation != 0'u64 and loc.tailTruncCount != liveTailTruncCount
  var recHdr: RecHeader
  case checkRecordHeader(recOut.recHdrBytes, recHdr)
  of rhcBad:
    if staleEpoch:
      return err(staleRecordErr(loc))
    return err(cowErr(cowCorrupt, "corrupted segment record header"))
  of rhcUnsupported:
    if staleEpoch:
      return err(staleRecordErr(loc))
    return err(unsupportedRecordErr(loc.segId, int64(loc.offset)))
  of rhcValid:
    discard
  # Only a tail repair frees an offset, and it adds 1 to `tailTruncCount`. So
  # a record that was written after the locator was made has a higher
  # `truncGen`, also if its payload has the same CRC32C. Check it before the
  # length. A repair and an append can both occur after `liveTailTruncCount` was
  # read, and the new record can have a different length. Such a repair
  # changes the live identity. Without a change, a higher `truncGen` comes
  # from before a repair at the `uint32` limit (a new incarnation with count
  # 0), and the record is valid.
  if loc.incarnation != 0'u64 and recHdr.truncGen > loc.tailTruncCount and
      (staleEpoch or liveIdentityDiffers(st, loc)):
    return err(staleRecordErr(loc))
  if recHdr.payloadLen != loc.len:
    if staleEpoch:
      return err(staleRecordErr(loc))
    return err(cowErr(cowCorrupt, "segment record length mismatch"))
  if loc.incarnation != 0'u64 and recHdr.payloadCrc != loc.payloadCrc:
    return err(staleRecordErr(loc))
  if verifyCrc:
    let actualCrc =
      if payloadLen > 0:
        computeRecordCrc(recHdr.payloadLen, recOut.dst.toOpenArray(0, payloadLen - 1))
      else:
        computeRecordCrc(recHdr.payloadLen, [])
    if actualCrc != recHdr.payloadCrc:
      return err(cowErr(cowBitRot, "segment checksum mismatch (bit-rot detected)"))
  ok()

proc prepareDiskReadLocked(
    st: ptr SegmentStoreState,
    dir: string,
    loc: SegmentLoc,
    datIdx: int,
    staleEpoch: bool,
    plan: var DiskReadPlan,
    box: var ptr ReadFdBox,
): Result[void, CowError] {.gcsafe.} =
  ## Caller holds `st.lock`. Pins a cached read FD, captures tracked metadata
  ## and seal status, and increments `st.activeReads` for unlocked `pread`.
  box = ?acquireReadFdLocked(st, loc.segId)
  plan.file = box.file
  plan.tracked = st.datSizes[datIdx]
  plan.verifyExternal = st.verifyExternalChanges
  if plan.verifyExternal:
    plan.readPath = datPath(dir, loc.segId)
  if plan.endNeed64 > plan.tracked.size and staleEpoch:
    dropReaderRefLocked(st, box)
    return err(staleRecordErr(loc))
  if plan.endNeed64 > plan.tracked.size:
    if plan.verifyExternal:
      let sealRes = sealedOnDiskLocked(st, dir, loc.segId)
      if sealRes.isErr:
        dropReaderRefLocked(st, box)
        return err(sealRes.error)
      plan.isSealedSnap = sealRes.value
    else:
      plan.isSealedSnap = findBySegId(st.idxSizes, loc.segId) >= 0
  inc st.activeReads
  ok()

proc finalizeDiskReadAttempt(
    st: ptr SegmentStoreState,
    plan: DiskReadPlan,
    readBox: ptr ReadFdBox,
    outcome: var DiskReadOutcome,
    canRetry: bool,
): Result[bool, CowError] {.gcsafe.} =
  ## Releases `readBox`, checks concurrent growth/repair under `st.lock`, and
  ## remaps concurrent drop/close/incarnation errors outside `withLock` (avoids
  ## Nim ORC `=sink` elision leaks and keeps error allocation off `st.lock`).
  ## Returns `ok(true)` to retry once after a concurrent tail repair.
  var remapErrKind = rrkKeep
  var repairedDuringRead = false
  withLock st.lock:
    if outcome.diskErr.isNone:
      # A tail repair can cut and rewrite the bytes of this record between
      # the reads above. Read again, so the checks below see one state.
      let datIdx = findBySegId(st.datSizes, plan.loc.segId)
      repairedDuringRead =
        not st.closed and datIdx >= 0 and
        st.datSizes[datIdx].incarnation == plan.tracked.incarnation and
        st.datSizes[datIdx].datEpoch != plan.tracked.datEpoch
    if outcome.diskErr.isNone and outcome.checkGrown:
      checkGrownDataFileLocked(st, plan, readBox, outcome)
    elif outcome.diskErr.isSome and outcome.invalidateBox:
      remapErrKind = classifyDiskReadErrLocked(st, plan.loc.segId, plan.tracked)
    releaseReadFdLocked(st, readBox, invalidate = outcome.invalidateBox)

  if outcome.diskErr.isNone:
    return ok(repairedDuringRead and canRetry)
  if remapErrKind == rrkRetryAfterRepair and canRetry:
    return ok(true)
  case remapErrKind
  of rrkClosed:
    err(segClosedErr())
  of rrkNotFound:
    err(segNotFoundErr(plan.loc.segId))
  of rrkStaleHandle:
    err(segIncarnationMismatchErr(plan.loc.segId))
  of rrkKeep, rrkRetryAfterRepair:
    err(outcome.diskErr.get())

proc readRecordInto(
    s: SegmentStore, loc: SegmentLoc, verifyCrc: bool, buf: var PayloadBuf
): Result[void, CowError] {.gcsafe.} =
  ## Reads the record at `loc` via checked `pread` (zero full-segment RAM
  ## load; validates bounds against actual segment size before allocating) and
  ## verifies its header and payload CRC32C checksums. The header goes into a
  ## stack buffer and the payload into `buf`. On an error, `buf` can hold
  ## any bytes.
  ##
  ## A locator with a non-zero `incarnation` must also match the stored record
  ## CRC, and the `truncGen` of the record must not be above the locator
  ## `tailTruncCount`. A mismatch, or a bad record at the offset of a locator
  ## made before the last tail repair, returns `cowStaleHandle`.
  ##
  ## Disk reads pin a refcounted descriptor under the store lock and execute
  ## `pread` and CRC32C (plus `verifyDataFile` when `verifyExternalChanges = true`)
  ## completely unlocked so concurrent readers scale across OS threads without
  ## serializing on the store mutex. If a tail repair of the segment runs
  ## during the unlocked read, the read runs once more.
  if s.raw.isNil:
    return err(segNilErr())
  if loc.offset < uint32(SegHeaderSize):
    return err(cowErr(cowInvalidArg, "invalid segment offset"))
  let totalNeed64 = uint64(SegRecordHeaderSize) + uint64(loc.len)
  if totalNeed64 > uint64(high(int)):
    return err(cowErr(cowFull, "segment record size exceeds addressable memory"))
  let endNeed64 = uint64(loc.offset) + totalNeed64
  let payloadLen = int(loc.len)
  let st = s.raw
  retainSegRef(st)
  defer:
    dropSegRef(st)

  var recOut: ReadRecordOut
  var liveTailTruncCount = 0'u32
  for readAttempt in 0 ..< 2:
    var readBox: ptr ReadFdBox = nil
    var plan = DiskReadPlan(
      loc: loc, totalNeed64: totalNeed64, endNeed64: endNeed64, payloadLen: payloadLen,
    )
    var isDisk = false

    withLock st.lock:
      when defined(windows):
        waitWinReadDrainLocked(st)
      if st.closed:
        return err(segClosedErr())
      let datIdx = findBySegId(st.datSizes, loc.segId)
      if datIdx < 0:
        return err(segNotFoundErr(loc.segId))
      if loc.incarnation != 0'u64:
        let liveInc = st.datSizes[datIdx].incarnation
        if liveInc == 0'u64:
          return err(segInvalidHeaderErr(loc.segId))
        if liveInc != loc.incarnation:
          return err(segIncarnationMismatchErr(loc.segId))
      liveTailTruncCount = st.datSizes[datIdx].tailTruncCount
      let staleEpoch = loc.incarnation != 0'u64 and loc.tailTruncCount != liveTailTruncCount
      let dir = st.dir.toString()
      if dir.len == 0:
        ?readRecordRamLocked(st, loc, staleEpoch, buf, recOut)
      else:
        ?prepareDiskReadLocked(st, dir, loc, datIdx, staleEpoch, plan, readBox)
        isDisk = true

    if not isDisk:
      break

    # Unlocked phase: multiple threads run pread (and optional verifyDataFile) concurrently.
    var outcome: DiskReadOutcome
    let dr = readRecordDiskUnlocked(plan, buf, recOut, outcome)
    if dr.isErr:
      outcome.diskErr = Opt.some(dr.error)

    if ?finalizeDiskReadAttempt(st, plan, readBox, outcome, canRetry = readAttempt == 0):
      continue
    break

  ?verifyReadRecordHeaderAndCrc(st, loc, liveTailTruncCount, payloadLen, verifyCrc, recOut)
  buf.payload = if payloadLen > 0: recOut.dst else: nil
  ok()

proc read*(
    s: SegmentStore, loc: SegmentLoc, verifyCrc = true
): Result[seq[byte], CowError] =
  ## Reads a single record at `loc` via checked `pread` and verifies its CRC32C.
  ## The payload is read straight into the returned `seq[byte]` (one
  ## allocation, made after the bounds checks). Only a payload of up to 8 KiB
  ## is copied once, from a stack buffer that one `pread` fills with the
  ## header and the payload.
  ## Disk reads pin a refcounted descriptor under the store lock and execute
  ## `pread` and CRC32C (plus `verifyDataFile` when `verifyExternalChanges = true`)
  ## completely unlocked so concurrent readers scale across OS threads without
  ## serializing on the store mutex.
  var buf = PayloadBuf(kind: pbBytes)
  ?s.readRecordInto(loc, verifyCrc, buf)
  ok(move(buf.bytes))

proc readString*(
    s: SegmentStore, loc: SegmentLoc, verifyCrc = true
): Result[string, CowError] =
  ## Reads a single record at `loc` via checked `pread` and returns it as a
  ## Nim `string` (one allocation, as `read`).
  var buf = PayloadBuf(kind: pbText)
  ?s.readRecordInto(loc, verifyCrc, buf)
  ok(move(buf.text))

proc readView*(
    s: SegmentStore,
    loc: SegmentLoc,
    visitor: proc(data: openArray[byte]) {.gcsafe, raises: [].},
): Result[void, CowError] =
  ## Reads the record at `loc` with one `pread` (header and payload), verifies
  ## the header CRC and the payload CRC32C, and calls `visitor` with a view of
  ## the payload, which is never copied. A record with a payload of up to
  ## 8 KiB stays on the stack (no allocation). A larger record goes into one
  ## buffer. `visitor` runs outside the store locks.
  var room: array[SegRecordHeaderSize + SmallRecordReadBytes, byte]
  var buf = PayloadBuf(
    kind: pbRecord, room: cast[ptr UncheckedArray[byte]](addr room[0]), roomLen: room.len
  )
  ?s.readRecordInto(loc, true, buf)
  if buf.payload.isNil:
    var empty: array[0, byte]
    visitor(empty)
  else:
    visitor(buf.payload.toOpenArray(0, int(loc.len) - 1))
  ok()

# --- Streaming recovery scan & tail repair -----------------------------------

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

proc truncateSegTailUnderWriteLock(
    st: ptr SegmentStoreState,
    targetFile: OsFile,
    entry: SegSizeEntry,
    origSize, validBytes: int64,
    trimsCommitted: bool,
): Result[void, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` (`st.lock` unlocked). Rotates `tailTruncCount`
  ## when dropping committed bytes and truncates `targetFile` to `validBytes`.
  let segId = entry.segId
  if st.writeFile.open and st.writeSegId == segId:
    closeWriteUnderWriteLock(st)
  # A repair that drops committed bytes (`trimsCommitted`) adds 1 to the
  # `tailTruncCount` in the header before it cuts the file. The incarnation
  # stays, so the locators of surviving records stay valid. Zone maps become
  # stale, and a locator of a cut record cannot match a later record at its
  # offset. Bytes after the committed size (from a failed append rollback)
  # never had a `SegmentLoc`. A header-less file has no identity to change.
  let bump =
    trimsCommitted and validBytes >= int64(SegHeaderSize) and entry.incarnation != 0'u64
  let newSegIdent = if bump: nextRepairIdentity(entryIdentity(entry)) else: entryIdentity(entry)
  when defined(windows):
    beginWinReadDrainUnderWriteLock(st)
    var drainHeld = true
    defer:
      if drainHeld:
        endWinReadDrainLocked(st)
    closeReadForSegLocked(st, segId)
    if bump:
      var hdrWritten = false
      let wh = writeSegHeaderIo(targetFile, newSegIdent, hdrWritten)
      if wh.isErr:
        if hdrWritten:
          # The header shows `newSegIdent` now, but it is possibly not durable.
          # Track the identity that the file shows, and keep the segment
          # poisoned, so that the next scan from offset 0 repeats the repair.
          setDatIdentityLocked(st, segId, uint64(origSize), newSegIdent)
          bumpDatEpochLocked(st, segId)
          markSegPoisonedLocked(st, segId)
        return err(wh.error)
      setDatIdentityLocked(st, segId, uint64(origSize), newSegIdent)
    let tr = osTruncate(targetFile, validBytes)
    if tr.isErr:
      # The bad tail is still in the file. Keep the segment poisoned, as
      # the POSIX path does, so no append goes after the bad bytes.
      markSegPoisonedLocked(st, segId)
      return err(tr.error)
    setDatIdentityLocked(st, segId, uint64(validBytes), newSegIdent)
    bumpDatEpochLocked(st, segId)
    endWinReadDrainLocked(st)
    drainHeld = false
  else:
    var prevDat = Opt.none(SegSizeEntry)
    withLock st.lock:
      let datIdx = findBySegId(st.datSizes, segId)
      if datIdx >= 0:
        prevDat = Opt.some(st.datSizes[datIdx])
      closeReadForSegLocked(st, segId)
      # Publish the reduced size and the new identity and keep the segment
      # poisoned before the unlocked header rewrite and `ftruncate`, so readers
      # never read past `validBytes`, unrelated readers experience 0 ms stall,
      # and `verifyExternalChanges` readers see the legitimate in-flight upper
      # size bound (`origSize`).
      setDatIdentityLocked(st, segId, uint64(validBytes), newSegIdent)
      bumpDatEpochLocked(st, segId)
      markSegPoisonedLocked(st, segId)
      st.inFlightAppendSegId = segId
      st.inFlightAppendTargetSize = uint64(origSize)
    var hdrWritten = not bump
    var tr: Result[void, CowError] = ok()
    if bump:
      # `hdrWritten` is `true` also if the write succeeded and its sync
      # failed. Then the file shows `newSegIdent`, and the restore below must
      # keep it. The segment stays poisoned.
      tr = writeSegHeaderIo(targetFile, newSegIdent, hdrWritten)
    if tr.isOk:
      tr = osTruncate(targetFile, validBytes)
    withLock st.lock:
      st.inFlightAppendSegId = 0'u64
      st.inFlightAppendTargetSize = 0'u64
      if tr.isErr and prevDat.isSome:
        let prev = prevDat.get()
        # Physical file was not truncated: restore the exact pre-existing
        # `datSizes` entry without fabricating a phantom entry for a failed
        # first append or promoting an uncommitted failed-rollback tail. Keep
        # the new identity if the header on disk already has it.
        let restoreSegIdent = if hdrWritten: newSegIdent else: entryIdentity(prev)
        setDatIdentityLocked(st, segId, prev.size, restoreSegIdent, synced = prev.synced)
        let datIdx = findBySegId(st.datSizes, segId)
        if datIdx >= 0:
          st.datSizes[datIdx].syncedBytes = prev.syncedBytes
        bumpDatEpochLocked(st, segId)
    if tr.isErr:
      return err(tr.error)
  ok()

proc finishSegRecoveryUnderWriteLock(
    st: ptr SegmentStoreState, path: string, scanned: OsFile,
    entry: SegSizeEntry, validBytes: int64, trimsCommitted = false
): Result[void, CowError] {.gcsafe.} =
  ## Caller must hold `st.writeLock` with `st.lock` unlocked.
  ## A callback can replace a path even with a copy of the original header.
  ## Keep the scan handle alive and verify the file before touching its tail.
  ##
  ## * Poisoned segments re-dirty `[syncedBytes ..< validBytes)` via `osPwriteAll`
  ##   before `osSync` (true Linux fsyncgate immunity).
  ## * On POSIX, `osPwriteAll`, `osTruncate`, and `osSync` all execute outside
  ##   `st.lock` so unrelated `read()` calls experience 0 ms stall.
  ## * On Windows, only the fast `osTruncate` uses `beginWinReadDrainUnderWriteLock`.
  let segId = entry.segId
  var wasPoisoned = false
  var syncedWatermark = 0'u64
  withLock st.lock:
    wasPoisoned = isSegPoisonedLocked(st, segId)
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx >= 0:
      syncedWatermark = st.datSizes[datIdx].syncedBytes
  let targetRes = openOsFile(path, omReadWrite)
  if targetRes.isErr:
    return err(trackedDataErr(targetRes.error, path))
  var targetFile = targetRes.value
  defer: closeOsFile(targetFile)
  let size = osFileSize(scanned, path)
  if size.isErr:
    return err(trackedDataErr(size.error, path))
  if size.value != int64(entry.size) or size.value < validBytes:
    return err(cowErr(cowCorrupt, "segment size changed during recovery in " & path))
  if size.value >= SegHeaderSize and not (validBytes == 0 and entry.incarnation == 0'u64):
    discard ?verifyDataFile(targetFile, path, entry)
  if wasPoisoned and validBytes > int64(syncedWatermark):
    ?reDirtySegmentRange(scanned, targetFile, int64(syncedWatermark), validBytes)
  if size.value > validBytes:
    ?truncateSegTailUnderWriteLock(st, targetFile, entry, size.value, validBytes, trimsCommitted)
  let sr = osSync(targetFile)
  if sr.isErr:
    withLock st.lock:
      markSegPoisonedLocked(st, segId)
    return err(sr.error)
  withLock st.lock:
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx >= 0 and uint64(validBytes) > st.datSizes[datIdx].syncedBytes:
      st.datSizes[datIdx].syncedBytes = uint64(validBytes)
    clearSegPoisonedLocked(st, segId)
  ok()

func partialScanBadRecordErr(segId: uint64, validBytes: int64, startOffset: uint32): CowError =
  cowErr(
    cowCorrupt,
    "bad record in segment " & $segId & " at byte " & $validBytes & " after startOffset " &
    $startOffset & " (a scan from offset 0 repairs a torn tail)",
  )

func shortSegmentStartOffsetErr(segId: uint64, startOffset: uint32): CowError =
  cowErr(
    cowInvalidArg,
    "startOffset " & $startOffset & " is outside segment " & $segId & ", which has no header",
  )

type
  IterTailOutcome = object
    validBytes: int64
    truncated: bool
    corruptMiddle: bool
    stoppedEarly: bool

  RamIterCtx = object
    segId: uint64
    isSealed: bool
    startDatEpoch: uint64
    startOffset: uint32
    allowTruncateCorruptMid: bool

  DiskIterCtx = object
    dir: string
    path: string
    file: OsFile
    isSealed: bool
    scanned: SegSizeEntry
    fileLen: int64
    startOffset: uint32
    allowTruncateCorruptMid: bool

proc wasSegConcurrentlyRecovered(
    st: ptr SegmentStoreState, segId, startDatEpoch: uint64, origLen: int64, origInc: uint64
): bool {.gcsafe.} =
  ## Strictly scoped to `segId` (checked even after `st.closed` since
  ## `datSizes` remains intact while `iterRecords` retains a handle ref).
  withLock st.lock:
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx < 0 or st.datSizes[datIdx].incarnation != origInc or
        st.datSizes[datIdx].datEpoch != startDatEpoch or
        st.datSizes[datIdx].size < uint64(origLen):
      return true
  false

proc ramSegUnchangedLocked(
    st: ptr SegmentStoreState,
    segId: uint64,
    origLen: int,
    segIdent: SegIdentity,
    startDatEpoch: uint64,
    matchTailTrunc: bool,
    outRamIdx: var int,
): bool {.inline, gcsafe.} =
  ## Caller holds `st.lock`. Returns `true` (and sets `outRamIdx`) iff the RAM
  ## segment still has length `origLen`, epoch `startDatEpoch`, and matching identity.
  let idx = findBySegId(st.ramData, segId)
  let datIdx = findBySegId(st.datSizes, segId)
  if idx < 0 or st.ramData[idx].buf.len != origLen or datIdx < 0:
    return false
  let e = st.datSizes[datIdx]
  if e.datEpoch != startDatEpoch:
    return false
  if matchTailTrunc:
    if entryIdentity(e) != segIdent:
      return false
  elif e.incarnation != segIdent.incarnation:
    return false
  outRamIdx = idx
  true

proc finishRamIterTail(
    st: ptr SegmentStoreState,
    ctx: RamIterCtx,
    segIdent: SegIdentity,
    origLen: int,
    tail: IterTailOutcome,
): Result[void, CowError] {.gcsafe.} =
  if tail.truncated:
    if ctx.isSealed:
      return err(segCorruptSealedErr(ctx.segId, tail.validBytes))
    if ctx.startOffset > 0'u32:
      return err(partialScanBadRecordErr(ctx.segId, tail.validBytes, ctx.startOffset))
    if tail.corruptMiddle and not ctx.allowTruncateCorruptMid:
      return err(segCorruptMiddleErr(ctx.segId, tail.validBytes))
    withLock st.lock:
      var idx = -1
      if not isClosedForCallerLocked(st) and findBySegId(st.ramIdx, ctx.segId) < 0 and
          ramSegUnchangedLocked(
            st, ctx.segId, origLen, segIdent, ctx.startDatEpoch, matchTailTrunc = true, idx
          ):
        st.ramData[idx].buf.setLen(int(tail.validBytes))
        # Same identity rule as the disk repair: a repair that drops
        # records adds 1 to `tailTruncCount` and keeps the incarnation.
        var newSegIdent = segIdent
        if tail.validBytes < int64(origLen):
          newSegIdent = nextRepairIdentity(segIdent)
          let slot = makeHeaderSlot(newSegIdent)
          copyMem(
            addr st.ramData[idx].buf.data[repairSlotIndex(newSegIdent) * SegHeaderSlotSize],
            unsafeAddr slot[0], SegHeaderSlotSize,
          )
        setDatIdentityLocked(st, ctx.segId, uint64(tail.validBytes), newSegIdent)
        bumpDatEpochLocked(st, ctx.segId)
        clearSegPoisonedLocked(st, ctx.segId)
  elif not tail.stoppedEarly and not ctx.isSealed and ctx.startOffset == 0'u32:
    withLock st.lock:
      var idx = -1
      if not isClosedForCallerLocked(st) and isSegPoisonedLocked(st, ctx.segId) and
          ramSegUnchangedLocked(
            st, ctx.segId, origLen, segIdent, ctx.startDatEpoch, matchTailTrunc = false, idx
          ):
        clearSegPoisonedLocked(st, ctx.segId)
  ok()

proc iterRecordsRam(
    st: ptr SegmentStoreState,
    ctx: RamIterCtx,
    ramSnap: seq[byte],
    hasRamSeg: bool,
    onRecord: proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].},
): Result[tuple[count: int, validBytes: int64, truncatedTail: bool], CowError] {.gcsafe.} =
  if not hasRamSeg:
    return ok((0, 0'i64, false))
  var count = 0
  var tail: IterTailOutcome
  let origLen = ramSnap.len
  if ramSnap.len < SegHeaderSize:
    if ctx.startOffset > 0'u32:
      return err(shortSegmentStartOffsetErr(ctx.segId, ctx.startOffset))
    if ctx.isSealed:
      return err(cowErr(cowCorrupt, "sealed segment " & $ctx.segId & " header is truncated"))
    if ramSnap.len > 0:
      tail.truncated = true
      withLock st.lock:
        var idx = -1
        if not isClosedForCallerLocked(st) and findBySegId(st.ramIdx, ctx.segId) < 0 and
            ramSegUnchangedLocked(
              st, ctx.segId, origLen, SegIdentity(), ctx.startDatEpoch, matchTailTrunc = false, idx
            ):
          st.ramData[idx].buf.clear()
          setDatSizeLocked(st, ctx.segId, 0'u64)
          clearSegPoisonedLocked(st, ctx.segId)
    return ok((0, 0'i64, tail.truncated))
  let segIdent = ?parseDataHeader(ramSnap, "segment " & $ctx.segId)
  let ramInc = segIdent.incarnation
  var pos = SegHeaderSize
  if ctx.startOffset > 0'u32:
    let startPos = int(ctx.startOffset)
    if startPos < SegHeaderSize or startPos > ramSnap.len:
      return err(startOffsetOutsideErr(ctx.segId, ctx.startOffset))
    if startPos < ramSnap.len:
      var startEnd = 0
      if not isValidRecordAtBuf(ramSnap, startPos, startEnd):
        return err(startOffsetNotRecordErr(ctx.segId, ctx.startOffset))
    pos = startPos
  tail.validBytes = int64(pos)
  while pos < ramSnap.len:
    var recHdr: RecHeader
    var endPos = 0
    let stProbe = probeRecordAtBuf(ramSnap, pos, ramSnap.len, recHdr, endPos)
    case stProbe
    of rpsTruncHeader, rpsTruncPayload:
      tail.truncated = true
      break
    of rpsUnsupported:
      # A newer writer made this record. Change nothing.
      return err(unsupportedRecordErr(ctx.segId, int64(pos)))
    of rpsBadHeader, rpsBadCrc:
      tail.truncated = true
      tail.corruptMiddle = classifyBadRecordTailBuf(ramSnap, pos, endPos, stProbe)
      break
    of rpsPlatformLimit, rpsEof:
      break
    of rpsValid:
      let loc = SegmentLoc(
        fSegId: ctx.segId, fOffset: uint32(pos), fLen: recHdr.payloadLen, fIncarnation: ramInc,
        fPayloadCrc: recHdr.payloadCrc, fTailTruncCount: segIdent.tailTruncCount,
      )
      let bodyStart = pos + SegRecordHeaderSize
      inc count
      pos = endPos
      tail.validBytes = int64(pos)
      let keepGoing =
        if recHdr.payloadLen > 0'u32:
          onRecord(loc, ramSnap.toOpenArray(bodyStart, endPos - 1))
        else:
          onRecord(loc, [])
      if not keepGoing:
        tail.stoppedEarly = true
        break
  ?finishRamIterTail(st, ctx, segIdent, origLen, tail)
  ok((count, tail.validBytes, tail.truncated))

proc finishDiskIterTail(
    st: ptr SegmentStoreState,
    ctx: DiskIterCtx,
    tail: IterTailOutcome,
): Result[bool, CowError] {.gcsafe.} =
  let segId = ctx.scanned.segId
  let diskInc = ctx.scanned.incarnation
  let startDatEpoch = ctx.scanned.datEpoch
  var truncated = tail.truncated
  if truncated:
    if ctx.isSealed:
      return err(segCorruptSealedErr(segId, tail.validBytes))
    if ctx.startOffset > 0'u32:
      if wasSegConcurrentlyRecovered(st, segId, startDatEpoch, ctx.fileLen, diskInc):
        return ok(true)
      return err(partialScanBadRecordErr(segId, tail.validBytes, ctx.startOffset))
    if tail.corruptMiddle and not ctx.allowTruncateCorruptMid:
      if wasSegConcurrentlyRecovered(st, segId, startDatEpoch, ctx.fileLen, diskInc):
        return ok(true)
      return err(segCorruptMiddleErr(segId, tail.validBytes))

  # Only a scan from the first record proves where each record starts, so only
  # such a scan repairs a tail or clears the poison of a segment.
  if not tail.stoppedEarly and not ctx.isSealed and not st.readOnly and ctx.startOffset == 0'u32:
    withLock st.writeLock:
      var needRepair = false
      var knownSealed = false
      withLock st.lock:
        if not isClosedForCallerLocked(st) and (truncated or isSegPoisonedLocked(st, segId)):
          # Skip recovery if another operation already dropped, sealed, repaired
          # or appended to this segment, even if it grew back to the same size.
          let datIdx = findBySegId(st.datSizes, segId)
          if datIdx >= 0 and st.datSizes[datIdx].size == uint64(ctx.fileLen) and
              st.datSizes[datIdx].incarnation == diskInc and
              st.datSizes[datIdx].datEpoch == startDatEpoch:
            needRepair = true
            knownSealed = findBySegId(st.idxSizes, segId) >= 0
      if needRepair and not knownSealed:
        let sealed = ?fileExistsStrict(idxPath(ctx.dir, segId))
        if not sealed:
          # `fileLen` is the committed size. Rotate the identity only if the
          # repair drops records that `append` acknowledged.
          ?finishSegRecoveryUnderWriteLock(
            st, ctx.path, ctx.file, ctx.scanned, tail.validBytes,
            trimsCommitted = tail.validBytes < ctx.fileLen,
          )
          truncated = ctx.scanned.size > uint64(tail.validBytes)
  ok(truncated)

proc iterRecordsDisk(
    st: ptr SegmentStoreState,
    ctx: DiskIterCtx,
    onRecord: proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].},
): Result[tuple[count: int, validBytes: int64, truncatedTail: bool], CowError] {.gcsafe.} =
  # Stream through the private descriptor captured under the store lock.
  let segId = ctx.scanned.segId
  let diskInc = ctx.scanned.incarnation
  let startDatEpoch = ctx.scanned.datEpoch
  var pos = int64(SegHeaderSize)
  if ctx.startOffset > 0'u32:
    let startPos = int64(ctx.startOffset)
    if startPos < int64(SegHeaderSize) or startPos > ctx.fileLen:
      return err(startOffsetOutsideErr(segId, ctx.startOffset))
    if startPos < ctx.fileLen:
      var startEnd = 0'i64
      let rv = scanValidRecordAtDisk(ctx.file, ctx.fileLen, startPos, startEnd)
      if rv == tsIoErr:
        return err(cowErr(cowIo, "I/O error reading segment " & $segId & " at startOffset"))
      if rv != tsFoundValid:
        return err(startOffsetNotRecordErr(segId, ctx.startOffset))
    pos = startPos

  var count = 0
  var tail = IterTailOutcome(validBytes: pos)
  var concurrentlyRecovered = false
  var payloadBuf, unusedChunk: seq[byte]
  while pos < ctx.fileLen:
    var recHdr: RecHeader
    var endPos = 0'i64
    var stProbe = ?probeRecordHeaderAtDisk(
      ctx.file, pos, ctx.fileLen, exactRead = false, checkPlatformLimit = true, recHdr, endPos
    )
    if stProbe in {rpsValid, rpsTruncPayload, rpsPlatformLimit} and
        recHdr.truncGen > ctx.scanned.tailTruncCount and
        wasSegConcurrentlyRecovered(st, segId, startDatEpoch, ctx.fileLen, diskInc):
      # A concurrent tail repair, and then an append, put this record here.
      # Its locator would carry the old `tailTruncCount`, so stop and touch
      # nothing. The repair changes the tracked state before the record
      # exists, so the check above sees it. Without such a change, a higher
      # `truncGen` comes from before a repair at the `uint32` limit, which
      # takes a new incarnation with count 0. That record is valid.
      concurrentlyRecovered = true
      break
    if stProbe == rpsValid:
      stProbe = ?probeRecordPayloadAtDisk(
        ctx.file, pos, recHdr, exactRead = false, unusedChunk, addr payloadBuf
      )
    case stProbe
    of rpsTruncHeader, rpsTruncPayload:
      tail.truncated = true
      break
    of rpsEof:
      # Genuine EOF: only treat as concurrent recovery if this segment changed.
      if wasSegConcurrentlyRecovered(st, segId, startDatEpoch, ctx.fileLen, diskInc):
        concurrentlyRecovered = true
        break
      return err(cowErr(cowIo, "unexpected EOF during pread"))
    of rpsUnsupported:
      # A newer writer made this record. Change nothing on disk.
      return err(unsupportedRecordErr(segId, pos))
    of rpsBadHeader, rpsBadCrc:
      tail.truncated = true
      tail.corruptMiddle = ?classifyBadRecordTailDisk(ctx.file, ctx.fileLen, segId, pos, endPos, stProbe)
      break
    of rpsPlatformLimit:
      # The record is complete on disk, but this build cannot hold it.
      return err(recordPlatformLimitErr(segId, pos))
    of rpsValid:
      let loc = SegmentLoc(
        fSegId: segId, fOffset: uint32(pos), fLen: recHdr.payloadLen, fIncarnation: diskInc,
        fPayloadCrc: recHdr.payloadCrc, fTailTruncCount: ctx.scanned.tailTruncCount,
      )
      inc count
      pos = endPos
      tail.validBytes = pos
      if not onRecord(loc, payloadBuf):
        tail.stoppedEarly = true
        break

  if concurrentlyRecovered:
    # Another iterRecords/dropSegment already recovered or replaced this segment;
    # never touch disk.
    return ok((count, tail.validBytes, true))
  let finalTruncated = ?finishDiskIterTail(st, ctx, tail)
  ok((count, tail.validBytes, finalTruncated))

type
  IterSetupKind = enum
    iskEarlyEmpty
    iskRam
    iskDisk

  IterSetup = object
    kind: IterSetupKind
    earlyTruncated: bool
    ramCtx: RamIterCtx
    ramSnap: seq[byte]
    hasRamSeg: bool
    diskCtx: DiskIterCtx
    hasIterRef: bool

proc recoverHeaderlessSegmentUnderWriteLock(
    st: ptr SegmentStoreState,
    path: string,
    file: OsFile,
    scanned: var SegSizeEntry,
    datIdx: int,
    isSealed, poisoned: bool,
    fileLen: int64,
    startOffset: uint32,
    earlyTruncated: var bool,
): Result[void, CowError] {.gcsafe.} =
  ## Handles an uncommitted or truncated header-less `.dat` file during
  ## `prepareIterRecords` under `st.writeLock`.
  if startOffset > 0'u32:
    # No record starts in a segment without a header. A scan from an
    # offset never changes the disk, so refuse it before the repair below.
    return err(shortSegmentStartOffsetErr(scanned.segId, startOffset))
  # A crash or a failed first append (including an atomic header+record
  # write whose rollback truncate failed) can leave uncommitted bytes
  # without a committed `datSizes` entry. No records can be delivered, so
  # finish recovery under `writeLock`.
  let sz = ?osFileSize(file)
  if st.readOnly:
    # A read-only store tracks no header-less file and never repairs one.
    earlyTruncated = sz > 0
    return ok()
  let poisonedNewFirstAppend = datIdx < 0 and poisoned and not isSealed
  if isSealed or (not poisonedNewFirstAppend and sz >= SegHeaderSize) or
      (datIdx >= 0 and sz != fileLen):
    return err(cowErr(cowCorrupt, "unexpected segment header size in " & path))
  scanned.size = uint64(sz)
  ?finishSegRecoveryUnderWriteLock(st, path, file, scanned, 0)
  earlyTruncated = sz > 0
  ok()

proc prepareIterRecords(
    st: ptr SegmentStoreState,
    segId: uint64,
    startOffset: uint32,
    allowTruncateCorruptMid: bool,
    setup: var IterSetup,
): Result[void, CowError] {.gcsafe.} =
  ## Runs `iterRecords` setup under `st.writeLock` (brief `st.lock` reads only;
  ## disk open, header-less recovery, and `verifyDataFile` run outside `st.lock`).
  ## Caller always closes `setup.diskCtx.file` and decrements `activeIters` if
  ## `setup.hasIterRef` was set.
  acquire(st.writeLock)
  defer:
    release(st.writeLock)
  var dir = ""
  var datIdx = -1
  var poisoned = false
  var knownSealed = false
  var scanned = SegSizeEntry(segId: segId)
  var fileLen = 0'i64
  withLock st.lock:
    if isClosedForCallerLocked(st):
      return err(segClosedErr())
    dir = st.dir.toString()
    if dir.len == 0:
      var startDatEpoch = 0'u64
      datIdx = findBySegId(st.datSizes, segId)
      if datIdx >= 0:
        startDatEpoch = st.datSizes[datIdx].datEpoch
      setup.kind = iskRam
      setup.ramCtx = RamIterCtx(
        segId: segId,
        isSealed: findBySegId(st.ramIdx, segId) >= 0,
        startDatEpoch: startDatEpoch,
        startOffset: startOffset,
        allowTruncateCorruptMid: allowTruncateCorruptMid,
      )
      let idx = findBySegId(st.ramData, segId)
      if idx >= 0:
        setup.hasRamSeg = true
        setup.ramSnap = st.ramData[idx].buf.toSeq()
      return ok()
    if st.writeFile.open and st.writeSegId == segId:
      closeWriteUnderWriteLock(st)
    discard closeReadForSegLocked(st, segId)
    datIdx = findBySegId(st.datSizes, segId)
    if datIdx >= 0:
      scanned = st.datSizes[datIdx]
      fileLen = int64(scanned.size)
    poisoned = isSegPoisonedLocked(st, segId)
    if datIdx < 0 and not poisoned:
      setup.kind = iskEarlyEmpty
      return ok()
    knownSealed = findBySegId(st.idxSizes, segId) >= 0
  let isSealed =
    if knownSealed: true
    else: ?fileExistsStrict(idxPath(dir, segId))
  let path = datPath(dir, segId)
  let fRes = openOsFile(path, omRead)
  if fRes.isErr:
    if datIdx < 0 and fRes.error.kind == cowNotFound:
      setup.kind = iskEarlyEmpty
      return ok()
    return err(trackedDataErr(fRes.error, path))
  setup.diskCtx.file = fRes.value
  if fileLen < SegHeaderSize:
    ?recoverHeaderlessSegmentUnderWriteLock(
      st, path, setup.diskCtx.file, scanned, datIdx, isSealed, poisoned,
      fileLen, startOffset, setup.earlyTruncated,
    )
    setup.kind = iskEarlyEmpty
    return ok()
  # Scan only the committed prefix. A failed rollback can leave bytes
  # beyond it, and a callback can append while the scan is in progress.
  let vr = ?verifyDataFile(
    setup.diskCtx.file, path, scanned,
    allowExtraTail = (poisoned or st.readOnly) and not isSealed,
  )
  scanned.size = uint64(vr)
  withLock st.lock:
    if isClosedForCallerLocked(st):
      return err(segClosedErr())
    enterActiveIterLocked(st)
    setup.hasIterRef = true
  setup.kind = iskDisk
  setup.diskCtx.dir = dir
  setup.diskCtx.path = path
  setup.diskCtx.isSealed = isSealed
  setup.diskCtx.scanned = scanned
  setup.diskCtx.fileLen = fileLen
  setup.diskCtx.startOffset = startOffset
  setup.diskCtx.allowTruncateCorruptMid = allowTruncateCorruptMid
  ok()

proc iterRecords*(
    s: SegmentStore,
    segId: uint64,
    onRecord: proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].},
    allowTruncateCorruptMid = false,
    startOffset = 0'u32,
): Result[tuple[count: int, validBytes: int64, truncatedTail: bool], CowError] =
  ## Sequentially scans segment `segId`, verifying header and payload CRC32C on
  ## every record and invoking `onRecord` OUTSIDE the store lock (safe for
  ## re-entrant calls).
  ## * `startOffset > 0` starts at that byte offset. It must be `0` or the
  ##   `offset` of a `SegmentLoc` that `append`, `iterRecords` or a
  ##   `SegmentCursor` gave (or the end of the data), else the scan can return
  ##   `cowInvalidArg`. `0` starts at the first record. Only a scan from `0`
  ##   proves where each record starts, so a scan with `startOffset > 0` never
  ##   changes the disk. It never cuts a torn tail and never clears the poison
  ##   of a segment. It returns `cowCorrupt` at a bad record or a torn tail.
  ## * A read-only store never repairs: it stops at a torn tail.
  ## * A repair that cuts records adds 1 to the segment `tailTruncCount`. Thus
  ##   a zone map built from the locators of this scan is stale. Call `stamp`
  ##   on it after the scan, or build it again.
  ## * An unknown or dropped ID has no records. A missing, shortened or
  ##   replaced file for a tracked ID returns `cowCorrupt` before callbacks.
  ## * Sealed segments (those with an `.idx`) are never truncated: any corrupt
  ##   or truncated record returns `cowCorrupt`.
  ## * Unsealed segments shrink genuine torn tails in place via `ftruncate` +
  ##   `fsync` only if the segment was not appended to, truncated, sealed, or
  ##   dropped concurrently during iteration, and refuse mid-segment corruption
  ##   (`cowCorrupt`) unless `allowTruncateCorruptMid = true`.
  ## * A record header with a correct header CRC and non-zero `flags` comes
  ##   from a newer writer. The scan stops there with `cowUnsupportedFormat`
  ##   and changes nothing. A bad record before such a header is never a
  ##   torn tail.
  if s.raw.isNil:
    return err(segNilErr())

  let st = s.raw
  retainSegRef(st)
  var setup: IterSetup
  defer:
    closeOsFile(setup.diskCtx.file)
    if setup.hasIterRef:
      leaveActiveIter(st)
    dropSegRef(st)

  ?prepareIterRecords(st, segId, startOffset, allowTruncateCorruptMid, setup)
  case setup.kind
  of iskEarlyEmpty:
    ok((0, 0'i64, setup.earlyTruncated))
  of iskRam:
    iterRecordsRam(st, setup.ramCtx, setup.ramSnap, setup.hasRamSeg, onRecord)
  of iskDisk:
    iterRecordsDisk(st, setup.diskCtx, onRecord)
