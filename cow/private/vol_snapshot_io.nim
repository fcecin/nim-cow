# ==============================================================================
# Volume Streaming Snapshot Codec (`CSNP`) & Disk WAL Recovery
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility).
#
# Invariants:
# - `SnapStreamWriter` / `SnapStreamReader` stream through fixed 64 KiB buffers
#   without holding whole snapshots in RAM.
# - `recoverFromDiskLocked` runs at open time (pre-publish under `st.lock`) and
#   in `Volume.crashImpl` (under `writeLock -> st.lock`), reconciles any pending
#   `rollback.cow`, loads `snapshot.cow`, replays intact `wal.cow` frames, and
#   trims only true torn crash tails (never mid-file corruption).
# ==============================================================================

# --- Streaming Disk Snapshot Writer, Reader & Streaming WAL Recovery ---------

type
  SnapStreamWriter = object
    file: OsFile
    toMem: bool    ## Collect the image in `mem` in place of `file`.
    mem: seq[byte] ## The image so far, when `toMem`.
    buf: seq[byte]
    crc: uint32
    written: int64

  SnapStreamReader = object
    file: OsFile
    fileOff: int64
    limit: int64
    buf: seq[byte]
    bufPos: int
    bufLen: int
    trackCrc: bool ## Accumulate `crc` over every byte that `readExact` delivers.
    crc: uint32

proc initSnapStreamWriter(f: OsFile): SnapStreamWriter {.gcsafe.} =
  SnapStreamWriter(
    file: f,
    buf: newSeqOfCap[byte](StreamBufCap),
    crc: Crc32Init,
    written: 0'i64,
  )

proc initSnapMemWriter(capHint = 0): SnapStreamWriter {.gcsafe.} =
  ## A writer that collects the image in `w.mem` (no file), optionally
  ## pre-reserving `capHint` bytes to avoid repeated growth reallocations.
  SnapStreamWriter(
    toMem: true,
    mem: if capHint > 0: newSeqOfCap[byte](capHint) else: @[],
    buf: newSeqOfCap[byte](StreamBufCap),
    crc: Crc32Init,
    written: 0'i64,
  )

proc flushStreamBuf(w: var SnapStreamWriter): Result[void, CowError] {.gcsafe.} =
  if w.buf.len == 0:
    return ok()
  if w.toMem:
    w.mem.add(w.buf)
    w.buf.setLen(0)
    return ok()
  let wr = osWriteAll(w.file, w.buf)
  w.buf.setLen(0)
  wr

proc writeRaw(
    w: var SnapStreamWriter, src: ptr UncheckedArray[byte], n: int
): Result[void, CowError] {.gcsafe.} =
  if n <= 0:
    return ok()
  w.crc = crc32cUpdate(w.crc, src, n)
  w.written += int64(n)
  if w.buf.len + n <= StreamBufCap:
    let oldLen = w.buf.len
    w.buf.setLen(oldLen + n)
    copyMem(addr w.buf[oldLen], src, n)
    return ok()
  ?w.flushStreamBuf()
  if n >= StreamBufCap:
    if w.toMem:
      w.mem.add(toOpenArray(src, 0, n - 1))
      return ok()
    return osWriteAll(w.file, toOpenArray(src, 0, n - 1))
  w.buf.setLen(n)
  copyMem(addr w.buf[0], src, n)
  ok()

proc writeBytes(w: var SnapStreamWriter, data: openArray[byte]): Result[void, CowError] {.inline, gcsafe.} =
  if data.len == 0:
    return ok()
  w.writeRaw(cast[ptr UncheckedArray[byte]](unsafeAddr data[0]), data.len)

proc writeStr(w: var SnapStreamWriter, s: string): Result[void, CowError] {.inline, gcsafe.} =
  if s.len == 0:
    return ok()
  w.writeRaw(cast[ptr UncheckedArray[byte]](unsafeAddr s[0]), s.len)

proc writeU32(w: var SnapStreamWriter, v: uint32): Result[void, CowError] {.inline, gcsafe.} =
  var tmp: array[4, byte]
  storeU32LE(tmp, 0, v)
  w.writeBytes(tmp)

proc writeU64(w: var SnapStreamWriter, v: uint64): Result[void, CowError] {.inline, gcsafe.} =
  var tmp: array[8, byte]
  storeU64LE(tmp, 0, v)
  w.writeBytes(tmp)

proc writeSnapHeader(
    w: var SnapStreamWriter, hdrBytes: array[SnapHeaderSize, byte]
): Result[void, CowError] {.gcsafe.} =
  ## Writes the snapshot header. It must be the first write of the image. The
  ## footer CRC covers the header fields and not the header CRC.
  let r = w.writeBytes(hdrBytes)
  w.crc = snapCrcSeed(hdrBytes)
  r

proc finishAndGetCrc(w: var SnapStreamWriter): Result[uint32, CowError] {.gcsafe.} =
  let finalCrc = not w.crc
  if w.buf.len + 4 > StreamBufCap:
    ?w.flushStreamBuf()
  let oldLen = w.buf.len
  w.buf.setLen(oldLen + 4)
  storeU32LE(w.buf, oldLen, finalCrc)
  w.written += 4'i64
  ?w.flushStreamBuf()
  ok(finalCrc)

proc initSnapStreamReader(f: OsFile, limit: int64, trackCrc = false): SnapStreamReader {.gcsafe.} =
  SnapStreamReader(
    file: f,
    fileOff: 0'i64,
    limit: limit,
    buf: newSeq[byte](StreamBufCap),
    bufPos: 0,
    bufLen: 0,
    trackCrc: trackCrc,
    crc: Crc32Init,
  )

func remaining(r: SnapStreamReader): int64 {.inline.} =
  (r.limit - r.fileOff) + int64(r.bufLen - r.bufPos)

proc skip(r: var SnapStreamReader, n: int64): Result[void, CowError] {.inline, gcsafe.} =
  ## Advances `r` by `n` bytes. When `r.trackCrc` is set, hashes the skipped
  ## bytes in 64 KiB chunks into `r.crc` so layout + CRC run in a single pass.
  if n < 0'i64 or n > r.remaining():
    return err(snapBodyTruncatedErr())
  if not r.trackCrc:
    let avail = int64(r.bufLen - r.bufPos)
    if n <= avail:
      r.bufPos += int(n)
    else:
      r.fileOff += n - avail
      r.bufPos = 0
      r.bufLen = 0
    return ok()
  var rem = n
  let avail = r.bufLen - r.bufPos
  if avail > 0:
    let take = int(min(int64(avail), rem))
    r.crc = crc32cUpdate(r.crc, r.buf.toOpenArray(r.bufPos, r.bufPos + take - 1))
    r.bufPos += take
    rem -= int64(take)
  while rem > 0'i64:
    let want = int(min(int64(StreamBufCap), r.limit - r.fileOff))
    if want <= 0:
      return err(snapBodyTruncatedErr())
    ?osPreadExact(r.file, addr r.buf[0], want, r.fileOff)
    r.fileOff += int64(want)
    let take = int(min(int64(want), rem))
    r.crc = crc32cUpdate(r.crc, r.buf.toOpenArray(0, take - 1))
    r.bufPos = take
    r.bufLen = want
    rem -= int64(take)
  ok()

proc readExact(r: var SnapStreamReader, dst: ptr byte, n: int): Result[void, CowError] {.gcsafe.} =
  if n < 0 or int64(n) > r.remaining():
    return err(snapBodyTruncatedErr())
  if n == 0:
    return ok()
  let dstArr = cast[ptr UncheckedArray[byte]](dst)
  var got = 0
  let avail = r.bufLen - r.bufPos
  if avail > 0:
    let take = min(avail, n)
    copyMem(addr dstArr[0], addr r.buf[r.bufPos], take)
    r.bufPos += take
    got += take
  while got < n:
    let need = n - got
    if need >= StreamBufCap:
      ?osPreadExact(r.file, addr dstArr[got], need, r.fileOff)
      r.fileOff += int64(need)
      got += need
    else:
      let want = int(min(int64(StreamBufCap), r.limit - r.fileOff))
      if want <= 0:
        return err(snapBodyTruncatedErr())
      ?osPreadExact(r.file, addr r.buf[0], want, r.fileOff)
      r.fileOff += int64(want)
      r.bufPos = 0
      r.bufLen = want
      let take = min(want, need)
      copyMem(addr dstArr[got], addr r.buf[0], take)
      r.bufPos = take
      got += take
  if r.trackCrc:
    r.crc = crc32cUpdate(r.crc, dstArr, n)
  ok()

proc readU32(r: var SnapStreamReader): Result[uint32, CowError] {.inline, gcsafe.} =
  var tmp: array[4, byte]
  ?r.readExact(addr tmp[0], 4)
  ok(loadU32LE(tmp, 0))

proc readU64(r: var SnapStreamReader): Result[uint64, CowError] {.inline, gcsafe.} =
  var tmp: array[8, byte]
  ?r.readExact(addr tmp[0], 8)
  ok(loadU64LE(tmp, 0))

proc streamReadSnapshotHeader(
    f: OsFile,
    fileLen: int64,
    outHdr: var SnapshotHeader,
    outBytes: var array[SnapHeaderSize, byte],
): Result[void, CowError] {.gcsafe.} =
  ## Reads and checks the snapshot header before the footer CRC, so that a
  ## snapshot from a newer format gives `cowUnsupportedFormat`, not bit-rot.
  if fileLen < int64(SnapHeaderSize):
    if fileLen >= int64(SnapV1HeaderSize):
      let n = int(fileLen)
      ?osPreadExact(f, addr outBytes[0], n, 0'i64)
      return checkSnapshotHeader(outBytes.toOpenArray(0, n - 1), outHdr)
    return err(snapTooShortErr())
  ?osPreadExact(f, addr outBytes[0], SnapHeaderSize, 0'i64)
  checkSnapshotHeader(outBytes, outHdr)

proc streamVerifySnapshotBody(
    f: OsFile, fileLen: int64, hdrBytes: array[SnapHeaderSize, byte],
    outCrc: var uint32, gate: ptr ScrubGate = nil,
): Result[void, CowError] {.gcsafe.} =
  ## Verifies the body and footer CRC32C of `snapshot.cow` using a single 64 KiB
  ## buffer, continuing from the already-verified `hdrBytes` so the header is
  ## never read twice. With a `gate`, stops with `scrubStoppedErr` when asked.
  if fileLen < int64(SnapMinSize):
    return err(snapTooShortErr())
  var buf = newSeq[byte](StreamBufCap)
  let bodyLen = fileLen - 4'i64
  var pos = int64(SnapHeaderSize)
  var crc = snapCrcSeed(hdrBytes)
  while pos < bodyLen:
    if scrubMustStop(gate):
      return err(scrubStoppedErr())
    let n = int(min(bodyLen - pos, int64(buf.len)))
    ?osPreadExact(f, addr buf[0], n, pos)
    crc = crc32cUpdate(crc, buf.toOpenArray(0, n - 1))
    pos += int64(n)
  var footer: array[4, byte]
  ?osPreadExact(f, addr footer[0], 4, bodyLen)
  let storedCrc = storedSnapshotCrc(footer)
  if (not crc) != storedCrc:
    return err(snapChecksumErr())
  outCrc = storedCrc
  ok()

proc streamVerifySnapshotFile(
    f: OsFile, fileLen: int64, outCrc: var uint32, outHdr: var SnapshotHeader,
    gate: ptr ScrubGate = nil,
): Result[void, CowError] {.gcsafe.} =
  ## Verifies the header and the footer CRC32C of `snapshot.cow` using a
  ## single 64 KiB buffer (zero whole-file allocation). The CRC continues from
  ## the header bytes that this proc checked, so the two reads cannot see two
  ## different headers. With a `gate`, it stops with `scrubStoppedErr` when
  ## `scrubMustStop` asks it to.
  var hdrBytes: array[SnapHeaderSize, byte]
  ?streamReadSnapshotHeader(f, fileLen, outHdr, hdrBytes)
  streamVerifySnapshotBody(f, fileLen, hdrBytes, outCrc, gate)

type RecoveryTarget = object
  ## Zero-copy target handles for streaming snapshot load and WAL recovery.
  arena: ptr BlockArena
  entries: ptr BTree[string, LiveEntry]
  volId: uint32
  modRev: ptr uint64
  maxKeys: uint64
  maxBytes: uint64

template loadSnapshotBodyFromReader(
    rd: untyped,
    hdr: SnapshotHeader,
    target: RecoveryTarget,
    builtSeq: var uint64,
) =
  ## Shared `CSNP` body loader over `SnapStreamReader` or `SnapMemReader`:
  ## allocates blocks directly into `target.arena` and inserts sorted entries
  ## into `target.entries` with a single B-tree descent per key (skipping
  ## redundant `contains` checks on ascending order).
  if hdr.modRev > target.modRev[]:
    target.modRev[] = hdr.modRev
  readSnapshotBlockCount(rd, SnapLoadPrefix, blockCount)
  if uint64(blockCount) > uint64(high(int)):
    return err(snapPlatformLimitErr("snapshot block count"))
  if int64(blockCount) * 4'i64 > rd.remaining():
    return err(snapBodyTruncatedErr())
  var blockRefs = newSeqOfCap[BlockRef](int(blockCount))
  var blockUsed = newSeq[bool](int(blockCount))
  var blkBuf: seq[byte]
  walkSnapshotBlocks(rd, SnapLoadPrefix, blockCount, valLenU):
    if uint64(valLenU) > uint64(high(int)):
      return err(snapPlatformLimitErr("snapshot block"))
    if int64(valLenU) > rd.remaining():
      return err(snapBodyTruncatedErr())
    let vLen = int(valLenU)
    if target.maxBytes > 0'u64:
      let need = uint64(vLen)
      var extra = 0'u64
      if need > 0'u64 or not target.arena[].hasReusableEmptySlot():
        extra = addSatRam(need, BlockMetaRamBytes)
        extra = addSatRam(extra, target.arena[].nextSlotCapGrowth())
      let qr = checkOfflineRamQuota(target.arena[], target.entries[], target.maxBytes, extra)
      if qr.isErr:
        return err(snapLoadBlockErr(qr.error))
    blkBuf.setLen(vLen)
    if vLen > 0:
      ?rd.readExact(addr blkBuf[0], vLen)
    let hRes = target.arena[].allocBlock(blkBuf)
    if hRes.isErr:
      return err(snapLoadBlockErr(hRes.error))
    blockRefs.add(hRes.value)
  blkBuf.setLen(0)

  readSnapshotEntryCount(rd, SnapLoadPrefix, entryCount)
  if uint64(entryCount) > uint64(high(int)):
    return err(snapPlatformLimitErr("snapshot entry count"))
  if target.maxKeys > 0'u64 and uint64(entryCount) > target.maxKeys:
    return err(cowErr(cowFull, "snapshot exceeds volume maxKeys quota (ENOSPC)"))

  var hasPrevKey = false
  var prevKey = ""
  var unsorted = false
  walkSnapshotEntries(rd, SnapLoadPrefix, blockCount, entryCount, entIdx, entKey, entVer, entBlkIdx):
    discard entIdx
    if hasPrevKey:
      if unsorted:
        if target.entries[].contains(entKey):
          return err(snapDupKeyErr(SnapLoadPrefix))
      elif entKey == prevKey:
        return err(snapDupKeyErr(SnapLoadPrefix))
      elif entKey < prevKey:
        unsorted = true
        if target.entries[].contains(entKey):
          return err(snapDupKeyErr(SnapLoadPrefix))
    if target.maxBytes > 0'u64:
      let extra = addSatRam(
        keyHeapRamBytes(entKey, AllocOverheadBytes),
        target.entries[].estimateInsertNodeRam(entKey, AllocOverheadBytes),
      )
      let qr = checkOfflineRamQuota(target.arena[], target.entries[], target.maxBytes, extra)
      if qr.isErr:
        return err(snapLoadBlockErr(qr.error))
    if entVer > target.modRev[]:
      target.modRev[] = entVer
    installSnapshotEntry(
      target.arena[], target.entries[], blockRefs, blockUsed,
      entKey, entVer, int(entBlkIdx),
    )
    prevKey = entKey
    hasPrevKey = true

  releaseUnusedSnapshotBlocks(target.arena[], blockRefs, blockUsed)
  checkSnapshotNoTrailing(rd, SnapLoadPrefix)
  builtSeq = hdr.lastFrameSeq

proc streamLoadSnapshotMemInto(
    raw: openArray[byte],
    hdr: SnapshotHeader,
    target: RecoveryTarget,
    builtSeq: var uint64,
): Result[void, CowError] {.gcsafe.} =
  ## Streams a verified in-memory `CSNP` image directly into `target` without
  ## building intermediate `blocks`/`entries`/`seenKeys` copies.
  var rd = initSnapMemReader(raw, SnapHeaderSize, raw.len - 4)
  loadSnapshotBodyFromReader(rd, hdr, target, builtSeq)
  ok()

proc streamLoadSnapshotInto(
    f: OsFile,
    fileLen: int64,
    target: RecoveryTarget,
    builtSeq: var uint64,
    outBodyCrc: ptr uint32 = nil,
    outHdr: ptr SnapshotHeader = nil,
): Result[void, CowError] {.gcsafe.} =
  ## Streams a `snapshot.cow` directly into `target` using a 64 KiB read buffer
  ## + single reusable block buffer (zero whole-file `seq[byte]` or
  ## `DecodedSnapshot` duplication). With `outBodyCrc`, returns the CRC32C of
  ## the loaded bytes so callers can verify the footer in a single disk pass or
  ## detect a file that changed after a separate verification pass.
  if fileLen < int64(SnapMinSize):
    var shortHdr: SnapshotHeader
    var shortBytes: array[SnapHeaderSize, byte]
    let hr = streamReadSnapshotHeader(f, fileLen, shortHdr, shortBytes)
    if hr.isErr:
      return err(wrapErr(hr.error, SnapLoadCtx))
    return err(wrapErr(snapTooShortErr(), SnapLoadCtx))
  let bodyLen = fileLen - 4'i64
  var rd = initSnapStreamReader(f, bodyLen, trackCrc = not outBodyCrc.isNil)
  var hdrBytes: array[SnapHeaderSize, byte]
  let hr = rd.readExact(addr hdrBytes[0], SnapHeaderSize)
  if hr.isErr:
    return err(wrapErr(hr.error, SnapLoadCtx))
  var hdr: SnapshotHeader
  let hc = checkSnapshotHeader(hdrBytes, hdr)
  if hc.isErr:
    return err(wrapErr(hc.error, SnapLoadCtx))
  if not outHdr.isNil:
    outHdr[] = hdr
  # The footer CRC covers the header fields and not the header CRC.
  rd.crc = snapCrcSeed(hdrBytes)

  loadSnapshotBodyFromReader(rd, hdr, target, builtSeq)
  if not outBodyCrc.isNil:
    outBodyCrc[] = not rd.crc
  ok()

proc probeWalFrameHeaderAtDisk(
    f: OsFile,
    pos, fileLen: int64,
    exactRead, checkPlatformLimit: bool,
    outHdrBytes: var array[WalHeaderSize, byte],
    outHdr: var WalHeader,
    outFrameEnd: var int64,
    ra: ptr ReadAheadReader = nil,
): Result[WalProbeStatus, CowError] {.gcsafe.} =
  ## Reads and validates one `CWAL` header at `pos` within `[0, fileLen)`.
  ## Populates `outHdrBytes`, `outHdr`, and `outFrameEnd` whenever
  ## `checkWalHeader` returns `whcValid` (including before returning
  ## `wpsTruncPayload` or `wpsPlatformLimit`).
  if pos < 0'i64 or pos > fileLen - int64(WalHeaderSize):
    return ok(wpsTruncHeader)
  if exactRead:
    if not ra.isNil:
      ?ra[].readExactAt(addr outHdrBytes[0], WalHeaderSize, pos)
    else:
      ?osPreadExact(f, addr outHdrBytes[0], WalHeaderSize, pos)
  else:
    let nRead =
      if not ra.isNil: ?ra[].readUpToAt(addr outHdrBytes[0], WalHeaderSize, pos)
      else: ?osPreadUpTo(f, addr outHdrBytes[0], WalHeaderSize, pos)
    if nRead < WalHeaderSize:
      return ok(wpsEof)
  case checkWalHeader(outHdrBytes, outHdr)
  of whcBad:
    return ok(wpsBadHeader)
  of whcUnsupported:
    return ok(wpsUnsupported)
  of whcValid:
    discard
  let payloadStart = pos + int64(WalHeaderSize)
  let frameEnd = payloadStart + int64(outHdr.payloadLen)
  outFrameEnd = frameEnd
  if frameEnd < payloadStart or frameEnd > fileLen:
    return ok(wpsTruncPayload)
  if checkPlatformLimit and uint64(outHdr.payloadLen) > WalMaxPayloadBytes:
    return ok(wpsPlatformLimit)
  ok(wpsValid)

proc probeWalFramePayloadAtDisk(
    f: OsFile,
    pos: int64,
    hdrBytes: array[WalHeaderSize, byte],
    hdr: WalHeader,
    exactRead: bool,
    payloadBuf: var seq[byte],
    ra: ptr ReadAheadReader = nil,
): Result[WalProbeStatus, CowError] {.gcsafe.} =
  ## Reads the payload of a header-verified `CWAL` frame into `payloadBuf` and
  ## verifies its CRC32C against `hdr.frameCrc`.
  let payloadLen = int(hdr.payloadLen)
  payloadBuf.setLen(payloadLen)
  if payloadLen > 0:
    let payloadStart = pos + int64(WalHeaderSize)
    if exactRead:
      if not ra.isNil:
        ?ra[].readExactAt(addr payloadBuf[0], payloadLen, payloadStart)
      else:
        ?osPreadExact(f, addr payloadBuf[0], payloadLen, payloadStart)
    else:
      let nRead =
        if not ra.isNil: ?ra[].readUpToAt(addr payloadBuf[0], payloadLen, payloadStart)
        else: ?osPreadUpTo(f, addr payloadBuf[0], payloadLen, payloadStart)
      if nRead < payloadLen:
        return ok(wpsEof)
  if not frameCrcMatches(hdrBytes, payloadBuf, hdr.frameCrc):
    return ok(wpsBadCrc)
  ok(wpsValid)

proc scanValidWalFrameAtDisk(
    f: OsFile, fileLen, pos: int64, minSeq: uint64
): TailScan {.gcsafe.} =
  ## Returns `tsFoundValid` for an intact frame at `pos` with `seqNo >= minSeq`,
  ## or for a frame from a newer format whose header CRC is correct.
  var hdrBytes: array[WalHeaderSize, byte]
  var hdr: WalHeader
  var frameEnd = 0'i64
  let hr = probeWalFrameHeaderAtDisk(
    f, pos, fileLen, exactRead = false, checkPlatformLimit = true, hdrBytes, hdr, frameEnd
  )
  if hr.isErr:
    return tsIoErr
  case hr.value
  of wpsUnsupported:
    return tsFoundValid
  of wpsValid, wpsPlatformLimit:
    if hdr.seqNo < minSeq:
      return tsClean
    if hr.value == wpsPlatformLimit:
      # A complete frame that this build cannot hold in memory still proves
      # that later data exists.
      return tsFoundValid
  else:
    return tsClean
  var payloadBuf: seq[byte]
  let pr = probeWalFramePayloadAtDisk(f, pos, hdrBytes, hdr, exactRead = false, payloadBuf)
  if pr.isErr:
    return tsIoErr
  if pr.value == wpsValid and validateOpsPayload(payloadBuf, 0, payloadBuf.len) != wocMalformed:
    return tsFoundValid
  tsClean

proc findValidWalFrameDisk(
    f: OsFile, fileLen, startPos: int64, minSeq: uint64, outPos: var int64
): TailScan {.gcsafe.} =
  ## Streaming bounded-O(N) disk scan for the first intact WAL frame after
  ## `startPos` with `seqNo >= minSeq`, or for the first frame from a newer
  ## format with a correct header CRC. Sets `outPos` to its offset.
  ## Conservatively returns `tsFoundValid` with `outPos = -1` if the CRC
  ## scan budget is exhausted.
  outPos = -1'i64
  var budget = max(ScanBudgetMinBytes, fileLen * 2'i64)
  walkDiskMagicChunks(f, fileLen, startPos, WalHeaderSize, WalMagic, chunk, i, candOff, effLen):
    discard effLen
    # Header checks are bounded by the input size (the magic cannot
    # overlap itself). The budget bounds the payload CRC work only.
    var hdr: WalHeader
    case checkWalHeader(chunk.toOpenArray(i, i + WalHeaderSize - 1), hdr)
    of whcUnsupported:
      outPos = candOff
      return tsFoundValid
    of whcBad:
      continue
    of whcValid:
      discard
    let frameEnd = candOff + int64(WalHeaderSize) + int64(hdr.payloadLen)
    if hdr.seqNo >= minSeq and frameEnd <= fileLen:
      let work = int64(WalHdrCrcSpan) + int64(hdr.payloadLen)
      if work > budget:
        return tsFoundValid
      budget -= work
      let rv = scanValidWalFrameAtDisk(f, fileLen, candOff, minSeq)
      if rv == tsFoundValid:
        outPos = candOff
      if rv != tsClean:
        return rv
  tsClean

proc scanValidWalFrameAfterDisk(
    f: OsFile, fileLen, startPos: int64, lastValidSeq, sinceSeq: uint64
): TailScan {.gcsafe.} =
  ## Streaming bounded-O(N) disk scan for any intact WAL frame after `startPos`
  ## with `seqNo >= minNextWalSeq(lastValidSeq, sinceSeq)`, or for any frame
  ## from a newer format with a valid header CRC. Conservatively returns
  ## `tsFoundValid` if the CRC scan budget is exhausted.
  var pos = 0'i64
  findValidWalFrameDisk(f, fileLen, startPos, minNextWalSeq(lastValidSeq, sinceSeq), pos)

proc scanCorruptMiddleWalFrameDisk(
    f: OsFile, fileLen, frameEnd: int64, lastValidSeq, snapSeq: uint64
): TailScan {.gcsafe.} =
  ## Probes `frameEnd` first (the common case where the next frame starts
  ## immediately), then scans forward from `frameEnd + 1` for any intact later WAL frame.
  if frameEnd >= fileLen:
    return tsClean
  let rv = scanValidWalFrameAtDisk(f, fileLen, frameEnd, minNextWalSeq(lastValidSeq, snapSeq))
  if rv != tsClean:
    return rv
  scanValidWalFrameAfterDisk(f, fileLen, frameEnd + 1'i64, lastValidSeq, snapSeq)

proc probeRollbackIo(dir: string): Result[bool, CowError] {.gcsafe.} =
  ## Read-only check for a committed two-phase install. Returns `true` if a
  ## valid `rollback.cow` exists. Changes nothing on disk.
  let fOpt = ?openOsFileIfExists(rollbackPath(dir), omRead)
  if fOpt.isNone:
    return ok(false)
  var rf = fOpt.get()
  defer: closeOsFile(rf)
  let fileLen = ?osFileSize(rf)
  var crc = 0'u32
  var hdr: SnapshotHeader
  let vr = streamVerifySnapshotFile(rf, fileLen, crc, hdr)
  if vr.isErr:
    return err(wrapErr(vr.error, "pending rollback snapshot is not valid"))
  ok(true)

proc finishPendingRollbackIo(
    dir: string, nameDurable = false
): Result[bool, CowError] {.gcsafe.} =
  ## Completes an `applySnapshot` install that passed its commit point (a
  ## `rollback.cow`) before a crash or an error. Returns `true` if it
  ## installed a snapshot. Removes a `rollback.cow.tmp`, which never passed the
  ## commit point.
  ##
  ## Set `nameDurable = true` only if a `fsyncDir` after the rename to
  ## `rollback.cow` succeeded. Otherwise this proc syncs the directory before
  ## it empties `wal.cow`, because a power loss must not keep the empty WAL
  ## and lose the `rollback.cow` name. A failed rename keeps `rollback.cow`,
  ## because it holds the committed state.
  ?unlinkFileSafe(rollbackTmpPath(dir), syncDir = false)
  if not ?probeRollbackIo(dir):
    return ok(false)
  if not nameDurable:
    ?fsyncDir(dir)
  # The WAL belongs to the history that the install replaces. Empty it first,
  # then rename. A crash between the two steps repeats both steps on reopen.
  let wt = truncateFileInPlace(walPath(dir), 0'i64, sync = true)
  if wt.isErr and wt.error.kind != cowNotFound:
    return err(wt.error)
  ?renameFileAtomic(rollbackPath(dir), snapPath(dir), unlinkSrcOnErr = false)
  ?fsyncDir(dir)
  ok(true)

type
  RecoveredWalMeta = object
    builtSeq: uint64
    validWalLen: int64
    walFileLen: int64
    truncated: bool
    corruptMiddle: bool
    walLineage: uint64
    frameIndex: seq[WalFrameIndexEntry]

proc loadRecoverySnapshotIo(
    snapFilePath: string,
    target: RecoveryTarget,
    snapBase: var SnapBase,
): Result[void, CowError] {.gcsafe.} =
  let fOpt = ?openOsFileIfExists(snapFilePath, omRead)
  if fOpt.isNone:
    return ok()
  var sf = fOpt.get()
  defer: closeOsFile(sf)
  let sz = ?osFileSize(sf)
  if sz == 0'i64:
    return err(snapEmptyErr())
  # Single-pass load + rolling CRC32C verification on the healthy path (halves
  # cold-open disk I/O and CRC CPU). Because lengths/counts are read before the
  # footer check, bit-rot can also trip quota or size limits; verify the footer
  # CRC on every non-I/O error so bit-rot is always classified as `cowBitRot`.
  var snapHdr: SnapshotHeader
  var bodyCrc = 0'u32
  let lr = streamLoadSnapshotInto(
    sf, sz, target, snapBase.lastFrameSeq,
    outBodyCrc = addr bodyCrc, outHdr = addr snapHdr,
  )
  if lr.isErr:
    if lr.error.kind == cowIo:
      return lr
    var verifyCrc = 0'u32
    var verifyHdr: SnapshotHeader
    let vr = streamVerifySnapshotFile(sf, sz, verifyCrc, verifyHdr)
    if vr.isErr:
      return err(wrapErr(vr.error, SnapLoadCtx))
    return lr
  var footer: array[4, byte]
  ?osPreadExact(sf, addr footer[0], 4, sz - 4'i64)
  let storedCrc = storedSnapshotCrc(footer)
  if bodyCrc != storedCrc:
    return err(wrapErr(snapChecksumErr(), SnapLoadCtx))
  snapBase.crc = storedCrc
  snapBase.size = sz
  snapBase.lineageId = snapHdr.lineageId
  ok()

type
  WalReplayCursor = object
    walFile: OsFile
    walFileLen: int64
    ra: ReadAheadReader
    pos: int64
    lastSeenSeq: uint64
    prevAppliedSeq: uint64
    payloadBuf: seq[byte]

  DecodedRecoveryWalFrame = object
    hdr: WalHeader
    ops: seq[WalOp]
    frameStart: int64
    frameEnd: int64

proc classifyBadWalTailDisk(
    f: OsFile,
    fileLen, scanStart: int64,
    lastSeenSeq, snapSeq: uint64,
    probeBoundaryFirst: bool,
    walMeta: var RecoveredWalMeta,
): Result[void, CowError] {.gcsafe.} =
  ## Scans forward from `scanStart` to distinguish a recoverable torn WAL tail
  ## from mid-WAL corruption, setting `walMeta.truncated` and `corruptMiddle`.
  walMeta.truncated = true
  let scan =
    if probeBoundaryFirst:
      scanCorruptMiddleWalFrameDisk(f, fileLen, scanStart, lastSeenSeq, snapSeq)
    else:
      scanValidWalFrameAfterDisk(f, fileLen, scanStart, lastSeenSeq, snapSeq)
  if scan == tsIoErr:
    return err(cowErr(cowIo, "I/O error scanning WAL tail"))
  walMeta.corruptMiddle = scan == tsFoundValid
  ok()

proc decodeRecoveryWalFrameIo(
    cur: var WalReplayCursor,
    snapSeq: uint64,
    walMeta: var RecoveredWalMeta,
    outFrame: var DecodedRecoveryWalFrame,
): Result[bool, CowError] {.gcsafe.} =
  ## Reads, CRC32C-verifies, and decodes one WAL frame at `cur.pos`.
  ## Returns `ok(true)` with `outFrame` populated, or `ok(false)` when a torn
  ## tail or corrupt middle stopped replay.
  let frameStart = cur.pos
  var hdrBytes: array[WalHeaderSize, byte]
  var hdr: WalHeader
  var frameEnd = 0'i64
  var stProbe = ?probeWalFrameHeaderAtDisk(
    cur.walFile, frameStart, cur.walFileLen, exactRead = true, checkPlatformLimit = true,
    hdrBytes, hdr, frameEnd, ra = addr cur.ra,
  )
  if stProbe == wpsValid:
    stProbe = ?probeWalFramePayloadAtDisk(
      cur.walFile, frameStart, hdrBytes, hdr, exactRead = true, cur.payloadBuf, ra = addr cur.ra,
    )
  case stProbe
  of wpsTruncHeader, wpsEof:
    walMeta.truncated = true
    return ok(false)
  of wpsUnsupported:
    return err(
      cowErr(
        cowUnsupportedFormat,
        "WAL frame at byte " & $frameStart & " has unsupported format (version " &
        $hdr.version & ", flags " & $hdr.flags & ")",
      )
    )
  of wpsBadHeader:
    ?classifyBadWalTailDisk(
      cur.walFile, cur.walFileLen, frameStart + 1'i64, cur.lastSeenSeq, snapSeq,
      probeBoundaryFirst = false, walMeta,
    )
    return ok(false)
  of wpsTruncPayload:
    # Header CRC passed -> proven torn tail.
    walMeta.truncated = true
    walMeta.corruptMiddle = false
    return ok(false)
  of wpsPlatformLimit:
    # The frame is complete on disk, but this build cannot hold it.
    return err(
      cowErr(
        cowUnsupportedFormat,
        "WAL frame #" & $hdr.seqNo & " payload of " & $hdr.payloadLen &
        " bytes exceeds this platform's limit",
      )
    )
  of wpsBadCrc:
    ?classifyBadWalTailDisk(
      cur.walFile, cur.walFileLen, frameEnd, cur.lastSeenSeq, snapSeq,
      probeBoundaryFirst = true, walMeta,
    )
    return ok(false)
  of wpsValid:
    discard
  outFrame.ops.setLen(0)
  case decodeWalFrameOps(cur.payloadBuf, 0, cur.payloadBuf.len, outFrame.ops)
  of wocUnsupported:
    return err(
      cowErr(cowUnsupportedFormat, "WAL frame #" & $hdr.seqNo & " has an unsupported op kind")
    )
  of wocMalformed:
    walMeta.truncated = true
    if frameEnd < cur.walFileLen:
      ?classifyBadWalTailDisk(
        cur.walFile, cur.walFileLen, frameEnd, cur.lastSeenSeq, snapSeq,
        probeBoundaryFirst = false, walMeta,
      )
    return ok(false)
  of wocValid:
    discard
  outFrame.hdr = hdr
  outFrame.frameStart = frameStart
  outFrame.frameEnd = frameEnd
  ok(true)

proc replayRecoveryWalFrameIo(
    cur: var WalReplayCursor,
    snapBase: SnapBase,
    target: RecoveryTarget,
    walMeta: var RecoveredWalMeta,
): Result[bool, CowError] {.gcsafe.} =
  ## Decodes, verifies, and replays one WAL frame at `cur.pos`.
  ## Returns `ok(true)` to continue scanning, or `ok(false)` when a torn tail
  ## or corrupt middle stopped replay.
  var decoded: DecodedRecoveryWalFrame
  if not ?decodeRecoveryWalFrameIo(cur, snapBase.lastFrameSeq, walMeta, decoded):
    return ok(false)
  let hdr = decoded.hdr
  let snapSeq = snapBase.lastFrameSeq
  let snapLineage = snapBase.lineageId
  if hdr.lineageId != 0'u64:
    if (walMeta.walLineage != 0'u64 and hdr.lineageId != walMeta.walLineage) or
        (snapLineage != 0'u64 and hdr.lineageId != snapLineage):
      return err(
        cowErr(
          cowCorrupt,
          "WAL frame #" & $hdr.seqNo & " belongs to another database history (lineage " &
          $hdr.lineageId & ", expected " & $(if snapLineage != 0'u64: snapLineage else: walMeta.walLineage) & ")",
        )
      )
    walMeta.walLineage = hdr.lineageId
  cur.pos = decoded.frameEnd
  walMeta.validWalLen = cur.pos
  if hdr.seqNo > cur.lastSeenSeq:
    cur.lastSeenSeq = hdr.seqNo
  if hdr.seqNo > snapSeq:
    let expectedNext = cur.prevAppliedSeq + 1'u64
    if hdr.seqNo != expectedNext:
      return err(
        cowErr(
          cowCorrupt,
          "WAL continuity gap: expected seq #" & $expectedNext &
          " after seq #" & $cur.prevAppliedSeq & ", got #" & $hdr.seqNo,
        )
      )
    for op in decoded.ops:
      let ar = applyOpTo(
        target.arena[], target.entries[], target.volId, op, target.modRev,
        target.maxKeys, target.maxBytes,
      )
      if ar.isErr:
        return err(walReplayFrameErr(ar.error, hdr.seqNo))
    cur.prevAppliedSeq = hdr.seqNo
    walMeta.builtSeq = hdr.seqNo
    walMeta.frameIndex.add(
      WalFrameIndexEntry(
        seqNo: hdr.seqNo,
        fileOff: decoded.frameStart,
        payloadLen: hdr.payloadLen,
        frameCrc: hdr.frameCrc,
        lineageId: hdr.lineageId,
        timestampNs: hdr.timestampNs,
      )
    )
  ok(true)

proc replayRecoveryWalIo(
    walFilePath: string,
    fromRollback: bool,
    snapBase: SnapBase,
    target: RecoveryTarget,
    walMeta: var RecoveredWalMeta,
): Result[void, CowError] {.gcsafe.} =
  walMeta.builtSeq = snapBase.lastFrameSeq
  if fromRollback:
    # A committed install replaces the history of the WAL, so its frames do not apply.
    return ok()
  let fOpt = ?openOsFileIfExists(walFilePath, omRead)
  if fOpt.isNone:
    return ok()
  var walFile = fOpt.get()
  defer: closeOsFile(walFile)
  let walFileLen = ?osFileSize(walFile)
  walMeta.walFileLen = walFileLen
  walMeta.validWalLen = walFileLen
  if walFileLen == 0'i64:
    return ok()

  var cur = WalReplayCursor(
    walFile: walFile,
    walFileLen: walFileLen,
    ra: initReadAheadReader(walFile, walFileLen),
    prevAppliedSeq: snapBase.lastFrameSeq,
  )
  walMeta.validWalLen = 0'i64
  while cur.pos < walFileLen:
    if not ?replayRecoveryWalFrameIo(cur, snapBase, target, walMeta):
      break
  ok()

proc rewriteAndSyncWalPrefixIo(
    path: string, validLen: int64
): Result[void, CowError] {.gcsafe.} =
  ## Truncates `wal.cow` to `validLen` (if longer), re-dirties the kept prefix
  ## in place, and calls `osSync`. After a failed `fsync` on Linux, dirty pages
  ## can be marked clean while staying in page cache (`fsyncgate`); re-writing
  ## forces `osSync` to flush every recovered frame to media or report an error.
  var f = ?openOsFile(path, omReadWrite)
  defer: closeOsFile(f)
  if ?osFileSize(f) > validLen:
    ?osTruncate(f, validLen)
  if validLen > 0'i64:
    var buf = newSeq[byte](int(min(int64(StreamBufCap), validLen)))
    var off = 0'i64
    while off < validLen:
      let n = int(min(int64(buf.len), validLen - off))
      ?osPreadExact(f, addr buf[0], n, off)
      ?osPwriteAll(f, buf.toOpenArray(0, n - 1), off)
      off += int64(n)
  osSync(f)

proc syncWalOnlyIo(path: string): Result[void, CowError] {.gcsafe.} =
  ## Syncs an already clean-closed `wal.cow` without rewriting its bytes.
  var f = ?openOsFile(path, omReadWrite)
  defer: closeOsFile(f)
  osSync(f)

proc syncRecoveredWalDiskLocked(
    st: ptr VolumeState,
    dir: string,
    snapBase: SnapBase,
    walMeta: var RecoveredWalMeta,
    dirSynced: var bool,
): Result[void, CowError] {.gcsafe.} =
  let cleanMatch =
    st.dirLock.prevCleanValid and
    st.dirLock.prevCleanWalSize == walMeta.validWalLen and
    st.dirLock.prevCleanLastSeq == walMeta.builtSeq
  st.dirLock.prevCleanValid = false # Consume once per open; never reuse after crash().
  if st.readOnly:
    # Keep every byte on disk. The in-memory WAL length stops at the last
    # valid frame, so a torn tail is never exported or scrubbed.
    return ok()
  let walFilePath = walPath(dir)
  if walMeta.truncated:
    # Cut the torn tail on disk only. `swapInStateLocked` below sets the WAL
    # size and the durable sequence after the directory sync. If that sync
    # fails, `st` must not show the recovered frames as durable.
    closeOsFile(st.walFile)
    let w = rewriteAndSyncWalPrefixIo(walFilePath, walMeta.validWalLen)
    if w.isErr:
      # The length of `wal.cow` is not known now. A failed `fsync` can also
      # drop dirty pages of earlier frames (fsyncgate). Block WAL writes until
      # `compact()` or a reopen writes a new log.
      st.walPoisoned = true
      return err(w.error)
  elif snapBase.lastFrameSeq > 0'u64 and walMeta.frameIndex.len == 0 and walMeta.walFileLen > 0'i64:
    # Every WAL frame is older than the snapshot. Make the snapshot name
    # durable before the WAL that also holds those frames goes away.
    ?fsyncDir(dir)
    dirSynced = true
    let w = truncateWalZeroLocked(st, walFilePath)
    if w.isErr:
      if walMeta.builtSeq != st.writtenFrameSeq:
        st.walPoisoned = true
      return err(w.error)
    walMeta.validWalLen = 0'i64
  elif walMeta.walFileLen > 0'i64:
    # After a proven clean close whose `.lock` marker matches the recovered
    # `(validWalLen, builtSeq)`, every frame was already synced cleanly, so
    # `osSync` alone suffices without rewriting the full WAL. Otherwise re-dirty
    # and sync every frame to guard against same-boot `fsyncgate` page drops.
    closeOsFile(st.walFile)
    let w =
      if cleanMatch: syncWalOnlyIo(walFilePath)
      else: rewriteAndSyncWalPrefixIo(walFilePath, walMeta.validWalLen)
    if w.isErr:
      return err(wrapErr(w.error, "WAL sync failed during recovery"))
  if not dirSynced and (snapBase.size > 0'i64 or walMeta.walFileLen > 0'i64):
    # A crash can leave the name of `wal.cow` or `snapshot.cow` not durable.
    # The state below marks each recovered frame durable, so sync the
    # directory first.
    let dr = fsyncDir(dir)
    if dr.isErr:
      if walMeta.truncated and (walMeta.builtSeq != st.writtenFrameSeq or walMeta.validWalLen != st.walSize):
        # `wal.cow` is shorter now, and the live state does not agree with
        # it. An append at the old offset would leave a gap in the log.
        st.walPoisoned = true
      return err(dr.error)
    dirSynced = true
  ok()

proc recoverFromDiskLocked(
    st: ptr VolumeState, dir: string, allowMidWalTruncate = false
): Result[tuple[recoveredSeq: uint64, truncatedTail: bool], CowError] {.gcsafe.} =
  ## Streaming disk recovery: finishes a pending `rollback.cow` install, loads
  ## `snapshot.cow` and replays `wal.cow` frame-by-frame into fresh temporary
  ## `(nextArena, nextEntries)` without buffering entire files in RAM, then
  ## atomically swaps into `st`.
  ##
  ## A damaged frame with an intact frame after it gives `cowCorrupt`, unless
  ## `allowMidWalTruncate` is `true` (only `recoverCorruptWal` sets it). Then
  ## the WAL is cut at the damaged frame.
  ##
  ## A file or frame from a newer format, or a WAL frame from another database
  ## history, stops recovery with an error before any file changes.
  ##
  ## A read-only volume changes nothing on disk: it loads a committed
  ## `rollback.cow` (and ignores the WAL of the replaced history), stops at a
  ## torn WAL tail in memory, and syncs nothing.
  let readOnly = st.readOnly
  var snapFilePath = snapPath(dir)
  let walFilePath = walPath(dir)

  var fromRollback = false
  if readOnly:
    fromRollback = ?probeRollbackIo(dir)
    if fromRollback:
      snapFilePath = rollbackPath(dir)
  else:
    discard ?finishPendingRollbackIo(dir)
  st.rollbackPending = false

  var nextArena = initArena(
    st.id,
    maxBytes = st.arena.maxBytes,
    genBase = nextGenBase(st.arena.maxGen),
  )
  var nextEntries = initBTree[string, LiveEntry]()
  var installed = false
  defer:
    if not installed:
      nextEntries.clear()
      nextArena.destroyArena()

  var builtModRev = 0'u64
  let target = RecoveryTarget(
    arena: addr nextArena,
    entries: addr nextEntries,
    volId: st.id,
    modRev: addr builtModRev,
    maxKeys: st.maxKeys,
    maxBytes: st.arena.maxBytes,
  )
  var snapBase: SnapBase
  ?loadRecoverySnapshotIo(snapFilePath, target, snapBase)

  var walMeta: RecoveredWalMeta
  ?replayRecoveryWalIo(walFilePath, fromRollback, snapBase, target, walMeta)

  if walMeta.corruptMiddle and not allowMidWalTruncate:
    return err(walCorruptMiddleErr(walMeta.validWalLen))

  var dirSynced = false
  ?syncRecoveredWalDiskLocked(st, dir, snapBase, walMeta, dirSynced)

  swapInStateLocked(
    st,
    nextArena,
    nextEntries,
    SwapStateMeta(
      builtSeq: walMeta.builtSeq,
      builtModRev: builtModRev,
      snapBase: snapBase,
      walSize: walMeta.validWalLen,
    ),
  )
  installed = true
  st.snapFromRollback = fromRollback
  if readOnly:
    st.walDirSynced = true
    # A read-only open syncs nothing, so a recovered WAL frame is possibly
    # not durable. Only the snapshot is the durable baseline.
    # `exportFrames(includeUnsynced = true)` still gives every frame.
    st.durableFrameSeq = snapBase.lastFrameSeq
    st.walSynced = walMeta.builtSeq == snapBase.lastFrameSeq
  elif dirSynced:
    st.walDirSynced = true
  adoptLineageLocked(st, snapBase.lineageId, walMeta.walLineage)
  for entry in walMeta.frameIndex:
    if entry.fileOff + int64(entry.frameLen) <= walMeta.validWalLen:
      st.walFrameIndex.addUnzeroed(entry)
  ok((st.writtenFrameSeq, walMeta.truncated))

