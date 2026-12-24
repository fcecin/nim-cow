# ==============================================================================
# SegmentStore Query Getters, Statistics & Streaming `SegmentCursor`
# ==============================================================================
# Included by `cow/segments.nim` (module-private visibility).
#
# Invariants:
# - Store metadata getters (`listSegments`, `segmentBytes`, `segmentDataBytes`,
#   `stats`, etc.) take only brief `st.lock` snapshots.
# - `SegmentCursor` streams CRC32C-verified records concurrently with appends.
# ==============================================================================

proc listSegments*(s: SegmentStore): seq[uint64] =
  ## Lists all present segment IDs sorted ascending (O(S) from in-memory metadata,
  ## zero directory walk syscalls).
  if s.raw.isNil:
    return
  withLock s.raw.lock:
    if s.raw.closed:
      return
    result.setLen(s.raw.datSizes.len)
    for i in 0 ..< s.raw.datSizes.len:
      result[i] = s.raw.datSizes[i].segId

proc segmentDataInfo*(
    s: SegmentStore, segId: uint64
): tuple[size, fingerprint: uint64] {.gcsafe.} =
  ## Internal single-lock lookup returning `(size, fingerprint)` atomically for
  ## `cow/zonemap` stamping and staleness checks.
  if s.raw.isNil:
    return (0'u64, 0'u64)
  withLock s.raw.lock:
    if s.raw.closed:
      return (0'u64, 0'u64)
    let datIdx = findBySegId(s.raw.datSizes, segId)
    if datIdx < 0:
      return (0'u64, 0'u64)
    let entry = s.raw.datSizes[datIdx]
    return (entry.size, entryFingerprint(entry))

proc segmentDataSnapshot*(s: SegmentStore): seq[tuple[segId, size, fingerprint: uint64]] =
  ## Internal snapshot for zone map pruning. Capture membership, sizes and
  ## fingerprints under one lock without scanning the directory.
  if s.raw.isNil:
    return
  withLock s.raw.lock:
    if s.raw.closed:
      return
    result.setLen(s.raw.datSizes.len)
    for i in 0 ..< s.raw.datSizes.len:
      let entry = s.raw.datSizes[i]
      result[i] = (entry.segId, entry.size, entryFingerprint(entry))

proc segmentDataBytes*(s: SegmentStore, segId: uint64): uint64 =
  ## O(log S) in-memory byte length of `seg_<id>.dat` (0 if absent, zero syscalls).
  ## Used by `cow/zonemap` to detect stale zone maps after additional records are appended.
  if s.raw.isNil:
    return 0'u64
  withLock s.raw.lock:
    if s.raw.closed:
      return 0'u64
    return getSize(s.raw.datSizes, segId)

proc segmentFingerprint*(s: SegmentStore, segId: uint64): uint64 =
  ## O(log S) in-memory segment fingerprint combining the `.dat` header's unique
  ## 64-bit `incarnation` nonce, its `tailTruncCount`, and the current `.dat`
  ## byte length (`0` if absent or empty, zero syscalls). Used by `cow/zonemap`
  ## alongside `segmentDataBytes` so that a drop and rewrite, or a tail repair
  ## followed by regrowth to the same byte length, is detected as stale.
  if s.raw.isNil:
    return 0'u64
  withLock s.raw.lock:
    if s.raw.closed:
      return 0'u64
    let datIdx = findBySegId(s.raw.datSizes, segId)
    if datIdx < 0:
      return 0'u64
    return entryFingerprint(s.raw.datSizes[datIdx])

proc segmentBytes*(s: SegmentStore, segId: uint64): uint64 =
  ## O(log S) in-memory total bytes (`.dat` + `.idx`) currently occupied by `segId` (zero syscalls).
  if s.raw.isNil:
    return 0'u64
  withLock s.raw.lock:
    if s.raw.closed:
      return 0'u64
    return getSize(s.raw.datSizes, segId) + getSize(s.raw.idxSizes, segId)

proc totalBytes*(s: SegmentStore): uint64 =
  ## O(1) total bytes across all `.dat` and `.idx` files in the store (zero syscalls).
  if s.raw.isNil:
    return 0'u64
  withLock s.raw.lock:
    if s.raw.closed:
      return 0'u64
    return s.raw.trackedBytes

# --- Point-in-time statistics & presence checks ------------------------------

proc hasSegment*(s: SegmentStore, segId: uint64): bool =
  ## Returns `true` if segment `segId` has a `.dat` file (zero syscalls).
  if s.raw.isNil:
    return false
  withLock s.raw.lock:
    if s.raw.closed:
      return false
    return findBySegId(s.raw.datSizes, segId) >= 0

proc stats*(s: SegmentStore): SegmentStoreStats =
  ## Returns point-in-time counters read under one lock (zero syscalls).
  if s.raw.isNil:
    return SegmentStoreStats(closed: true)
  withLock s.raw.lock:
    result.readOnly = s.raw.readOnly
    if s.raw.closed:
      result.closed = true
      return
    result.totalSegments = s.raw.datSizes.len
    result.sealedSegments = s.raw.idxSizes.len
    for i in 0 ..< s.raw.datSizes.len:
      let e = s.raw.datSizes[i]
      result.datBytes += e.size
      if findBySegId(s.raw.idxSizes, e.segId) < 0:
        inc result.unsealedSegments
      if not e.synced:
        inc result.unsyncedSegments
    for i in 0 ..< s.raw.idxSizes.len:
      result.idxBytes += s.raw.idxSizes[i].size
    result.poisonedSegments = s.raw.poisonedSegs.len
    if s.raw.dir.len == 0:
      for i in 0 ..< s.raw.ramMeta.len:
        result.metaBytes += uint64(s.raw.ramMeta[i].buf.len)
    else:
      for i in 0 ..< s.raw.metaSizes.len:
        result.metaBytes += s.raw.metaSizes[i].size
    result.openReadFds = s.raw.readFds.len

# --- Streaming SegmentCursor -------------------------------------------------

const
  CursorReadAheadBytes = 65536
  CursorReadAheadDirectThreshold = 32768

type
  SegmentCursorObj = object
    store: SegmentStore
    segId: uint64
    segIdent: SegIdentity
    isRam: bool
    isSealed: bool
    file: OsFile
    pos: int64     ## Offset of the next record to read.
    endPos: int64  ## Tracked segment size when last checked.
    seenChangeEpoch: uint64 ## Snapshot of `st.segChangeEpoch` at last refresh.
    raBuf: seq[byte] ## Disk read-ahead buffer (`[raStart, raEnd)`).
    raStart: int64
    raEnd: int64
    cur: SegmentLoc
    buf: seq[byte]
    isValid: bool
    closed: bool
    lastErr: Opt[CowError]
    hadTruncatedTail: bool

  SegmentCursor* = ref SegmentCursorObj
    ## Streaming forward cursor over the records of one segment (sealed or
    ## unsealed). It holds its own read descriptor and a store handle, and no
    ## lock between calls, so a loop body can run any Nim code (including code
    ## that raises). It never repairs a segment. `next` follows records that
    ## `append` adds after the cursor opened, also after it reached the end. If
    ## the segment is dropped, recreated or tail-repaired, the next step stops
    ## with `cowStaleHandle` (see `status`). A closed store gives `cowClosed`.
    ## Close it with `close()` (destruction also closes it). It is a
    ## thread-local Nim `ref`.

proc `=copy`(dest: var SegmentCursorObj, src: SegmentCursorObj) {.error.}
proc `=dup`(src: SegmentCursorObj): SegmentCursorObj {.error.}

proc `=destroy`(obj: SegmentCursorObj) =
  if obj.file.open:
    var f = obj.file
    closeOsFile(f)
  `=destroy`(obj.raBuf)
  `=destroy`(obj.buf)
  `=destroy`(cast[ptr Opt[CowError]](unsafeAddr obj.lastErr)[])
  `=destroy`(obj.store)

proc setCursorErr(c: SegmentCursor, e: CowError) =
  c.isValid = false
  c.lastErr = Opt.some(e)

proc close*(c: SegmentCursor) =
  ## Closes the cursor's read descriptor and drops its store handle, so a
  ## closed cursor keeps no store alive. Idempotent.
  if c.isNil or c.closed:
    return
  c.closed = true
  c.isValid = false
  closeOsFile(c.file)
  c.raBuf.setLen(0)
  c.raStart = 0
  c.raEnd = 0
  c.buf.setLen(0)
  c.store = SegmentStore()

func valid*(c: SegmentCursor): bool {.inline.} =
  ## Returns `true` if `c` is open and positioned at a verified record.
  not c.isNil and not c.closed and c.isValid

func loc*(c: SegmentCursor): SegmentLoc {.inline.} =
  ## Locator of the current record (requires `c.valid()`).
  if not c.valid():
    raise newException(IndexDefect, "SegmentCursor is closed or not positioned at a valid record")
  c.cur

func data*(c: SegmentCursor): lent seq[byte] {.inline.} =
  ## Payload of the current record (requires `c.valid()`). The cursor reuses
  ## the buffer on `next`.
  if not c.valid():
    raise newException(IndexDefect, "SegmentCursor is closed or not positioned at a valid record")
  c.buf

func dataString*(c: SegmentCursor): string =
  ## Payload of the current record as a Nim `string` (requires `c.valid()`).
  if not c.valid():
    raise newException(IndexDefect, "SegmentCursor is closed or not positioned at a valid record")
  cowString(c.buf)

func truncatedTail*(c: SegmentCursor): bool {.inline.} =
  ## `true` if the cursor stopped at a torn tail of an unsealed segment that
  ## `recoverSegment` or a writable reopen has not repaired yet.
  not c.isNil and c.hadTruncatedTail

func status*(c: SegmentCursor): Result[void, CowError] =
  ## Returns `ok()` while the cursor has no error. Otherwise it returns the
  ## error that stopped the cursor.
  if c.isNil:
    return err(cowErr(cowInvalidArg, "segment cursor is nil"))
  if c.lastErr.isSome:
    return err(c.lastErr.get())
  ok()

proc refreshCursorEnd(c: SegmentCursor): Result[bool, CowError] {.gcsafe.} =
  ## Reads the live size of the segment under the store lock. Returns `false`
  ## if the cursor must stop cleanly, or an error if the segment changed.
  let st = c.store.raw
  withLock st.lock:
    if st.closed:
      return err(segClosedErr())
    let datIdx = findBySegId(st.datSizes, c.segId)
    if datIdx < 0 or entryIdentity(st.datSizes[datIdx]) != c.segIdent:
      return err(
        cowErr(cowStaleHandle, "segment " & $c.segId & " was dropped, recreated or repaired under the cursor")
      )
    c.endPos = int64(st.datSizes[datIdx].size)
    c.isSealed = c.isSealed or findBySegId(st.idxSizes, c.segId) >= 0
    c.seenChangeEpoch = st.segChangeEpoch.load(moAcquire)
  c.raStart = 0
  c.raEnd = 0
  ok(c.pos < c.endPos)

proc cursorIdentityLocked(c: SegmentCursor, st: ptr SegmentStoreState): bool {.inline, gcsafe.} =
  ## `true` if the segment still has the identity that the cursor opened.
  ## Caller holds `st.lock`.
  let datIdx = findBySegId(st.datSizes, c.segId)
  datIdx >= 0 and entryIdentity(st.datSizes[datIdx]) == c.segIdent

func cursorChangedErr(segId: uint64): CowError {.inline.} =
  cowErr(cowStaleHandle, "segment " & $segId & " changed under the cursor")

proc readCursorBytes(
    c: SegmentCursor, dst: ptr byte, n: int, off: int64, bypassReadAhead = false
): Result[void, CowError] {.gcsafe.} =
  if n <= 0:
    return ok()
  if c.isRam:
    let st = c.store.raw
    withLock st.lock:
      if st.closed:
        return err(segClosedErr())
      # Check the identity in the same critical section as the copy, so a
      # drop and recreate cannot give the bytes of a new segment.
      let idx = findBySegId(st.ramData, c.segId)
      if not c.cursorIdentityLocked(st) or idx < 0 or off < 0 or
          off + int64(n) > int64(st.ramData[idx].buf.len):
        return err(cursorChangedErr(c.segId))
      copyMem(dst, addr st.ramData[idx].buf.data[int(off)], n)
    return ok()
  if bypassReadAhead or n > CursorReadAheadDirectThreshold:
    return osPreadExact(c.file, dst, n, off)
  if off >= c.raStart and off + int64(n) <= c.raEnd:
    copyMem(dst, addr c.raBuf[int(off - c.raStart)], n)
    return ok()
  let avail = c.endPos - off
  if avail < int64(n):
    return osPreadExact(c.file, dst, n, off)
  let fillLen = int(min(int64(CursorReadAheadBytes), avail))
  if c.raBuf.len < fillLen:
    c.raBuf.setLen(fillLen)
  ?osPreadExact(c.file, addr c.raBuf[0], fillLen, off)
  c.raStart = off
  c.raEnd = off + int64(fillLen)
  copyMem(dst, addr c.raBuf[0], n)
  ok()

proc cursorHasValidAfter(c: SegmentCursor, startPos: int64): Result[bool, CowError] {.gcsafe.} =
  ## Returns `true` if an intact record follows `startPos` before `endPos`.
  if c.isRam:
    var snap: seq[byte]
    let st = c.store.raw
    withLock st.lock:
      if st.closed:
        return err(segClosedErr())
      if not c.cursorIdentityLocked(st):
        return err(cursorChangedErr(c.segId))
      let idx = findBySegId(st.ramData, c.segId)
      if idx < 0:
        return ok(false)
      let n = min(int64(st.ramData[idx].buf.len), c.endPos)
      snap = newSeq[byte](int(n))
      if n > 0:
        copyMem(addr snap[0], addr st.ramData[idx].buf.data[0], int(n))
    return ok(hasValidRecordAfterBuf(snap, int(startPos)))
  case scanValidRecordAfterDisk(c.file, c.endPos, startPos)
  of tsIoErr: err(cowErr(cowIo, "I/O error scanning segment " & $c.segId))
  of tsFoundValid: ok(true)
  of tsClean: ok(false)

func cursorRepairedErr(segId: uint64): CowError =
  cowErr(cowStaleHandle, "segment " & $segId & " was repaired under the cursor")

proc cursorIdentityChanged(c: SegmentCursor): bool {.gcsafe.} =
  ## `true` if the segment lost the identity that the cursor opened (a drop,
  ## a recreate or a tail repair), checked even after `st.closed`.
  let st = c.store.raw
  withLock st.lock:
    result = not c.cursorIdentityLocked(st)

proc remapCursorErr(c: SegmentCursor, e: CowError): CowError {.gcsafe.} =
  ## Remaps read/open errors caused by a concurrent drop, recreate, or tail
  ## repair to `cowStaleHandle` so healthy stores are not reported as corrupt.
  if c.cursorIdentityChanged(): cursorChangedErr(c.segId) else: e

type CursorProbeStatus = enum
  cpsValid
  cpsRepaired
  cpsUnsupported
  cpsPlatformLimit
  cpsBadRecord
  cpsBadCrc

proc probeCursorRecord(
    c: SegmentCursor, pos: int64, outHdr: var RecHeader, outPayload: var seq[byte],
    bypassReadAhead = false,
): Result[CursorProbeStatus, CowError] {.gcsafe.} =
  ## Reads and validates one `CREC` record at `pos` through `c.readCursorBytes`
  ## (RAM or disk), checking header CRC, concurrent tail-repair epoch, bounds,
  ## and payload CRC32C.
  if pos + int64(SegRecordHeaderSize) > c.endPos:
    return ok(cpsBadRecord)
  var recHdrBytes: array[SegRecordHeaderSize, byte]
  ?c.readCursorBytes(addr recHdrBytes[0], SegRecordHeaderSize, pos, bypassReadAhead)
  case checkRecordHeader(recHdrBytes, outHdr)
  of rhcUnsupported:
    return ok(cpsUnsupported)
  of rhcBad:
    return ok(cpsBadRecord)
  of rhcValid:
    discard
  if outHdr.truncGen > c.segIdent.tailTruncCount and c.cursorIdentityChanged():
    # A tail repair and a new append happened after the identity check. The
    # locator of this record would carry the old `tailTruncCount`. Without a
    # change of identity, the record comes from before a repair at the `uint32`
    # limit, and it is valid.
    return ok(cpsRepaired)
  if pos + int64(SegRecordHeaderSize) + int64(outHdr.payloadLen) > c.endPos:
    return ok(cpsBadRecord)
  if uint64(outHdr.payloadLen) > uint64(high(int)):
    return ok(cpsPlatformLimit)
  outPayload.setLen(int(outHdr.payloadLen))
  if outHdr.payloadLen > 0'u32:
    ?c.readCursorBytes(
      addr outPayload[0], int(outHdr.payloadLen), pos + int64(SegRecordHeaderSize),
      bypassReadAhead,
    )
  if computeRecordCrc(outHdr.payloadLen, outPayload) != outHdr.payloadCrc:
    return ok(cpsBadCrc)
  ok(cpsValid)

proc loadCursorRecord(c: SegmentCursor): bool {.gcsafe.} =
  ## Reads and verifies the record at `c.pos`. On success the cursor is valid
  ## and `c.pos` moves past the record.
  c.isValid = false
  # Fast path on disk: when bytes remain before `c.endPos` and `segChangeEpoch`
  # has not bumped (no drop, shrink, repair, refresh, or close anywhere on the
  # store), read straight from the 64 KiB read-ahead buffer with zero lock
  # acquisition. Otherwise refresh under `st.lock`.
  if c.isRam or c.pos >= c.endPos or
      c.store.raw.segChangeEpoch.load(moAcquire) != c.seenChangeEpoch:
    let more = c.refreshCursorEnd()
    if more.isErr:
      c.setCursorErr(more.error)
      return false
    if not more.value:
      return false
  var recHdr: RecHeader
  let usedReadAhead = (not c.isRam) and c.pos >= c.raStart and c.pos < c.raEnd
  var pr = c.probeCursorRecord(c.pos, recHdr, c.buf)
  if pr.isErr:
    c.setCursorErr(c.remapCursorErr(pr.error))
    return false
  if pr.value in {cpsBadRecord, cpsBadCrc} and usedReadAhead:
    # A bad record or CRC failure observed in the read-ahead cache may reflect
    # bytes captured before a concurrent tail repair or overwrite; drop the
    # buffer and re-read this record directly from disk before classifying it.
    c.raStart = 0
    c.raEnd = 0
    pr = c.probeCursorRecord(c.pos, recHdr, c.buf, bypassReadAhead = true)
    if pr.isErr:
      c.setCursorErr(c.remapCursorErr(pr.error))
      return false
  var badRecord = false
  var badKind = cowCorrupt
  case pr.value
  of cpsUnsupported:
    c.setCursorErr(unsupportedRecordErr(c.segId, c.pos))
    return false
  of cpsRepaired:
    c.setCursorErr(cursorRepairedErr(c.segId))
    return false
  of cpsPlatformLimit:
    c.setCursorErr(
      cowErr(cowUnsupportedFormat, "segment " & $c.segId & " record exceeds this platform's size limit")
    )
    return false
  of cpsBadRecord:
    badRecord = true
  of cpsBadCrc:
    badRecord = true
    badKind = cowBitRot
  of cpsValid:
    discard
  if badRecord:
    # A bad record with no intact record after it on an unsealed segment is a
    # torn tail: stop without an error and leave the repair to `recoverSegment`.
    if not c.isSealed:
      let later = c.cursorHasValidAfter(c.pos + 1'i64)
      if c.cursorIdentityChanged():
        # A tail repair overlapped the reads above, so the bytes can come from
        # two states of the file. Report stale handle instead of false bit-rot.
        c.setCursorErr(cursorChangedErr(c.segId))
        return false
      if later.isErr:
        c.setCursorErr(later.error)
        return false
      if not later.value:
        c.hadTruncatedTail = true
        return false
    c.setCursorErr(
      cowErr(badKind, "bad record in segment " & $c.segId & " at byte " & $c.pos)
    )
    return false
  c.cur = SegmentLoc(
    fSegId: c.segId, fOffset: uint32(c.pos), fLen: recHdr.payloadLen, fIncarnation: c.segIdent.incarnation,
    fPayloadCrc: recHdr.payloadCrc, fTailTruncCount: c.segIdent.tailTruncCount,
  )
  c.pos += int64(SegRecordHeaderSize) + int64(recHdr.payloadLen)
  c.isValid = true
  true

proc next*(c: SegmentCursor): bool =
  ## Moves to the next record. Returns `false` at the end, at a torn tail, or
  ## on an error (see `status`).
  if c.isNil or c.closed or c.lastErr.isSome:
    return false
  c.loadCursorRecord()

proc validateCursorStartOffset(c: SegmentCursor, startOffset: uint32): Result[void, CowError] =
  ## Verifies that `startOffset` lands on the end of the segment or on a
  ## complete CRC32C-verified record, then positions `c.pos` there.
  let startPos = int64(startOffset)
  if startPos < int64(SegHeaderSize) or startPos > c.endPos:
    return err(startOffsetOutsideErr(c.segId, startOffset))
  if startPos < c.endPos:
    var recHdr: RecHeader
    var payloadBuf: seq[byte]
    let pr = c.probeCursorRecord(startPos, recHdr, payloadBuf)
    if pr.isErr:
      return err(c.remapCursorErr(pr.error))
    case pr.value
    of cpsUnsupported:
      return err(unsupportedRecordErr(c.segId, startPos))
    of cpsRepaired:
      return err(cursorRepairedErr(c.segId))
    of cpsValid:
      discard
    of cpsBadRecord, cpsPlatformLimit, cpsBadCrc:
      return err(startOffsetNotRecordErr(c.segId, startOffset))
  c.pos = startPos
  ok()

proc openSegmentCursor*(
    s: SegmentStore, segId: uint64, startOffset = 0'u32
): Result[SegmentCursor, CowError] =
  ## Opens a streaming cursor over segment `segId` positioned at its first
  ## record, or at `startOffset`. `startOffset` must be `0`, the `offset` of a
  ## `SegmentLoc` that `append`, `iterRecords` or a `SegmentCursor` gave, or
  ## the end of the data. A cursor never changes the disk, at any offset.
  ## Returns `cowNotFound` for an unknown segment and `cowInvalidArg` if
  ## `startOffset` is outside the data or no complete record starts there.
  if s.raw.isNil:
    return err(segNilErr())
  let st = s.raw
  var dir = ""
  var entry: SegSizeEntry
  var isSealed = false
  var seenChangeEpoch = 0'u64
  withLock st.lock:
    if st.closed:
      return err(segClosedErr())
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx < 0:
      return err(segNotFoundErr(segId))
    entry = st.datSizes[datIdx]
    if entry.incarnation == 0'u64 or entry.size < uint64(SegHeaderSize):
      return err(segInvalidHeaderErr(segId))
    dir = st.dir.toString()
    isSealed = findBySegId(st.idxSizes, segId) >= 0
    seenChangeEpoch = st.segChangeEpoch.load(moAcquire)
  let c = SegmentCursor(
    store: s,
    segId: segId,
    segIdent: entryIdentity(entry),
    isRam: dir.len == 0,
    isSealed: isSealed,
    pos: int64(SegHeaderSize),
    endPos: int64(entry.size),
    seenChangeEpoch: seenChangeEpoch,
  )
  var ready = false
  defer:
    if not ready:
      c.close()
  if not c.isRam:
    let path = datPath(dir, segId)
    let fRes = openOsFile(path, omRead)
    if fRes.isErr:
      return err(c.remapCursorErr(trackedDataErr(fRes.error, path)))
    c.file = fRes.value
    var hdrBytes: array[SegHeaderSize, byte]
    let hr = osPreadExact(c.file, addr hdrBytes[0], SegHeaderSize, 0'i64)
    if hr.isErr:
      return err(c.remapCursorErr(hr.error))
    let parsed = parseDataHeader(hdrBytes, path)
    if parsed.isErr:
      return err(c.remapCursorErr(parsed.error))
    let segIdent = parsed.value
    if segIdent != c.segIdent:
      return err(cowErr(cowStaleHandle, "segment " & $segId & " changed while the cursor opened"))
  if startOffset > 0'u32:
    ?validateCursorStartOffset(c, startOffset)
  discard c.loadCursorRecord()
  if c.lastErr.isSome:
    return err(c.lastErr.get())
  ready = true
  ok(c)
