# ==============================================================================
# SegmentStore Wire Format (`CSEG` Dual-Slot Header & `CREC` Record Codec)
# ==============================================================================
# Included by `cow/segments.nim` (module-private visibility; zero extra exports).
#
# Invariants:
# - `.dat` files open with a 56-byte dual-slot `CSEG` header (two 28-byte slots);
#   readers verify magic -> CRC32C -> version/flags so newer formats always fail
#   with `cowUnsupportedFormat` before touching disk.
# - Each record carries a 24-byte `CREC` header (`flags`, `payloadLen`,
#   `truncGen`, `headerCrc`, `payloadCrc`). Buffer and disk record probes
#   (outside `SegmentCursor`'s byte-source-agnostic `probeCursorRecord`)
#   route through `probeRecordAtBuf` and `probeRecord*AtDisk`.
# ==============================================================================

# --- Dual-slot `CSEG` header codec & slot I/O --------------------------------

type SlotCheck = enum
  scValid       ## Magic, CRC, version, flags and incarnation are correct.
  scBadMagic    ## The magic is not `"CSEG"`.
  scBad         ## Bad CRC or a zero incarnation.
  scUnsupported ## Magic and CRC are correct. The version or the flags are unknown.

proc checkHeaderSlot(
    slot: openArray[byte], outSegIdent: var SegIdentity, outVer, outFlags: var uint32
): SlotCheck =
  ## Checks one `.dat` header slot. It checks the magic first, then the CRC,
  ## then the version and the flags.
  if not hasMagicAt(slot, 0, SegDataMagic):
    return scBadMagic
  if crc32c(slot.toOpenArray(0, SegSlotCrcPos - 1)) != loadU32LE(slot, SegSlotCrcPos):
    return scBad
  outVer = loadU32LE(slot, SegSlotVersionPos)
  outFlags = loadU32LE(slot, SegSlotFlagsPos)
  if outVer != SegFormatVersion or outFlags != 0'u32:
    return scUnsupported
  outSegIdent = SegIdentity(
    incarnation: loadU64LE(slot, SegSlotIncarnationPos),
    tailTruncCount: loadU32LE(slot, SegSlotTruncCountPos),
  )
  if outSegIdent.incarnation == 0'u64:
    return scBad
  scValid

proc parseDataHeaderSlots(
    hdrBytes: openArray[byte], label: string
): Result[SegHeaderParse, CowError] =
  ## Checks both header slots. A slot with a correct CRC and an unknown
  ## version or non-zero flags gives `cowUnsupportedFormat`. If one slot is bad (a torn header
  ## write), the other slot gives the identity and `tornSlot` names the bad
  ## one. Two valid slots must have the same incarnation, and the higher
  ## `tailTruncCount` wins. The one exception is a repair at the `uint32`
  ## limit, which takes a new incarnation with count `0`: then the slot with
  ## count `0` wins over the slot with count `high(uint32)`.
  if hdrBytes.len < SegHeaderSize:
    return err(cowErr(cowCorrupt, "truncated segment data header in " & label))
  var slotA, slotB: SegIdentity
  var verA, verB, flagsA, flagsB: uint32
  let checkA = checkHeaderSlot(hdrBytes.toOpenArray(0, SegHeaderSlotSize - 1), slotA, verA, flagsA)
  let checkB = checkHeaderSlot(hdrBytes.toOpenArray(SegHeaderSlotSize, SegHeaderSize - 1), slotB, verB, flagsB)
  if checkA == scUnsupported or checkB == scUnsupported:
    let (ver, flags) = if checkA == scUnsupported: (verA, flagsA) else: (verB, flagsB)
    return err(
      cowErr(
        cowUnsupportedFormat,
        "unsupported segment data format (version " & $ver & ", flags " & $flags & ") in " & label,
      )
    )
  if checkA != scValid and checkB != scValid:
    if checkA == scBadMagic and checkB == scBadMagic:
      return err(cowErr(cowCorrupt, "bad segment data magic in " & label))
    return err(cowErr(cowCorrupt, "corrupted segment data header checksum in " & label))
  if checkA != scValid:
    return ok(SegHeaderParse(segIdent: slotB, tornSlot: 0))
  if checkB != scValid:
    return ok(SegHeaderParse(segIdent: slotA, tornSlot: 1))
  if slotA.incarnation == slotB.incarnation:
    let pick = if slotA.tailTruncCount >= slotB.tailTruncCount: slotA else: slotB
    return ok(SegHeaderParse(segIdent: pick, tornSlot: -1))
  if slotA.tailTruncCount == 0'u32 and slotB.tailTruncCount == high(uint32):
    return ok(SegHeaderParse(segIdent: slotA, tornSlot: -1))
  if slotB.tailTruncCount == 0'u32 and slotA.tailTruncCount == high(uint32):
    return ok(SegHeaderParse(segIdent: slotB, tornSlot: -1))
  err(cowErr(cowCorrupt, "segment data header slots disagree on the incarnation in " & label))

proc parseDataHeader(hdrBytes: openArray[byte], label: string): Result[SegIdentity, CowError] {.inline.} =
  ## Returns the identity of a `.dat` header (see `parseDataHeaderSlots`).
  ok((?parseDataHeaderSlots(hdrBytes, label)).segIdent)

proc makeHeaderSlot(segIdent: SegIdentity): array[SegHeaderSlotSize, byte] {.inline.} =
  storeMagic(result, 0, SegDataMagic)
  storeU32LE(result, SegSlotVersionPos, SegFormatVersion)
  storeU32LE(result, SegSlotFlagsPos, 0'u32)
  storeU64LE(result, SegSlotIncarnationPos, segIdent.incarnation)
  storeU32LE(result, SegSlotTruncCountPos, segIdent.tailTruncCount)
  storeU32LE(result, SegSlotCrcPos, crc32c(result.toOpenArray(0, SegSlotCrcPos - 1)))

proc makeDataHeader(segIdent: SegIdentity): array[SegHeaderSize, byte] {.inline.} =
  ## Returns the header of a new file. Both slots hold `segIdent`.
  let slot = makeHeaderSlot(segIdent)
  for i in 0 ..< SegHeaderSlotSize:
    result[i] = slot[i]
    result[SegHeaderSlotSize + i] = slot[i]

func repairSlotIndex(segIdent: SegIdentity): int {.inline.} =
  ## The slot that a tail repair to identity `segIdent` writes. The other slot keeps
  ## the identity before the repair.
  int(segIdent.tailTruncCount and 1'u32)

proc writeHeaderSlotIo(
    f: OsFile, slotIdx: int, segIdent: SegIdentity, outWritten: var bool
): Result[void, CowError] {.gcsafe.} =
  ## Writes `segIdent` into header slot `slotIdx` of `f` and syncs it. Sets
  ## `outWritten = true` when the write of the slot succeeds, also if the sync
  ## after it fails. Then reads of the file show `segIdent`, because the higher
  ## `tailTruncCount` wins (see `parseDataHeaderSlots`).
  outWritten = false
  let slot = makeHeaderSlot(segIdent)
  ?osPwriteAll(f, slot, int64(slotIdx * SegHeaderSlotSize))
  outWritten = true
  osSync(f)

proc writeHeaderSlotIo(
    f: OsFile, slotIdx: int, segIdent: SegIdentity
): Result[void, CowError] {.gcsafe.} =
  ## Writes `segIdent` into header slot `slotIdx` of `f` and syncs it.
  var written = false
  writeHeaderSlotIo(f, slotIdx, segIdent, written)

proc writeSegHeaderIo(
    f: OsFile, segIdent: SegIdentity, outWritten: var bool
): Result[void, CowError] {.gcsafe.} =
  ## Writes `segIdent` into the repair slot of the `.dat` header of `f` (see
  ## `repairSlotIndex`) and syncs it. The other slot keeps the old identity,
  ## so a torn write cannot destroy both. A tail repair calls it with the next
  ## `tailTruncCount` before it truncates, so a crash between the two steps
  ## only repeats the repair. After the change, zone map fingerprints of the
  ## segment are stale, and a locator of a cut record cannot match a later
  ## record at the same offset (the `truncGen` of that record is higher).
  ## `outWritten` is as in `writeHeaderSlotIo`.
  writeHeaderSlotIo(f, repairSlotIndex(segIdent), segIdent, outWritten)

proc writeSegHeaderIo(f: OsFile, segIdent: SegIdentity): Result[void, CowError] {.gcsafe.} =
  ## Like the form with `outWritten`, for a caller that does not need it.
  var written = false
  writeSegHeaderIo(f, segIdent, written)

# --- `CREC` record header codec & unified buffer/disk probing ----------------

func recordCrcSeed(payloadLen: uint32): uint32 {.inline.} =
  var lenBuf: array[4, byte]
  storeU32LE(lenBuf, 0, payloadLen)
  crc32cUpdate(Crc32Init, lenBuf)

proc computeRecordCrc(payloadLen: uint32, data: openArray[byte]): uint32 {.inline.} =
  var c = recordCrcSeed(payloadLen)
  if data.len > 0:
    c = crc32cUpdate(c, data)
  not c

proc recordPayloadCrcAtBuf(
    buf: openArray[byte], bodyStart: int, payloadLen: uint32
): uint32 {.inline.} =
  if payloadLen > 0'u32:
    computeRecordCrc(payloadLen, buf.toOpenArray(bodyStart, bodyStart + int(payloadLen) - 1))
  else:
    computeRecordCrc(0'u32, [])

proc buildRecordHeader(
    payloadLen, recTruncGen, payloadCrc: uint32
): array[SegRecordHeaderSize, byte] {.inline.} =
  storeMagic(result, 0, SegRecMagic)
  storeU32LE(result, RecFlagsPos, 0'u32)
  storeU32LE(result, RecPayloadLenPos, payloadLen)
  storeU32LE(result, RecTruncGenPos, recTruncGen)
  let headerCrc = crc32c(result.toOpenArray(0, RecHeaderCrcPos - 1))
  storeU32LE(result, RecHeaderCrcPos, headerCrc)
  storeU32LE(result, RecPayloadCrcPos, payloadCrc)

type
  RecHeader = object
    ## Decoded fields of a `CREC` segment record header.
    payloadLen: uint32
    truncGen: uint32
    payloadCrc: uint32

  RecHeaderCheck = enum
    rhcValid       ## Magic and header CRC are correct, and the flags are `0`.
    rhcBad         ## Bad magic or bad header CRC. This is not a record header.
    rhcUnsupported ## Magic and header CRC are correct. The flags are unknown.

  RecProbeStatus = enum
    rpsValid         ## Header, bounds, and payload CRC32C all verified.
    rpsTruncHeader   ## Fewer than `SegRecordHeaderSize` bytes remain before `endLimit`.
    rpsBadHeader     ## Bad `CREC` magic or header CRC32C.
    rpsUnsupported   ## Valid header CRC32C with unknown flags (newer writer).
    rpsTruncPayload  ## Valid header CRC32C, but payload extends past `endLimit`.
    rpsPlatformLimit ## Complete record on disk exceeds `high(int)` on this platform.
    rpsBadCrc        ## Valid header and bounds, but payload CRC32C mismatched.
    rpsEof           ## Short `pread` (`exactRead = false`) before header/payload end.

proc checkRecordHeader(
    recHdrBytes: openArray[byte], outHdr: var RecHeader
): RecHeaderCheck {.inline.} =
  ## Checks a `CREC` header. It checks the magic first, then the header CRC,
  ## then the flags. It reads the fields only after the header CRC is correct.
  if recHdrBytes.len < SegRecordHeaderSize:
    return rhcBad
  if not hasMagicAt(recHdrBytes, 0, SegRecMagic):
    return rhcBad
  if crc32c(recHdrBytes.toOpenArray(0, RecHeaderCrcPos - 1)) != loadU32LE(recHdrBytes, RecHeaderCrcPos):
    return rhcBad
  if loadU32LE(recHdrBytes, RecFlagsPos) != 0'u32:
    return rhcUnsupported
  outHdr = RecHeader(
    payloadLen: loadU32LE(recHdrBytes, RecPayloadLenPos),
    truncGen: loadU32LE(recHdrBytes, RecTruncGenPos),
    payloadCrc: loadU32LE(recHdrBytes, RecPayloadCrcPos),
  )
  rhcValid

proc probeRecordAtBuf(
    buf: openArray[byte], pos, endLimit: int, outHdr: var RecHeader, outEnd: var int
): RecProbeStatus =
  ## Validates one `CREC` record starting at `pos` within `buf[0 ..< endLimit]`.
  ## Sets `outHdr` for any `rhcValid` header and `outEnd` whenever bounds pass
  ## (including `rpsBadCrc`, so callers can probe the next record boundary).
  if pos < 0 or endLimit > buf.len or pos > endLimit - SegRecordHeaderSize:
    return rpsTruncHeader
  case checkRecordHeader(buf.toOpenArray(pos, pos + SegRecordHeaderSize - 1), outHdr)
  of rhcBad:
    return rpsBadHeader
  of rhcUnsupported:
    return rpsUnsupported
  of rhcValid:
    discard
  let bodyStart = pos + SegRecordHeaderSize
  if uint64(outHdr.payloadLen) > uint64(endLimit - bodyStart):
    return rpsTruncPayload
  outEnd = bodyStart + int(outHdr.payloadLen)
  if recordPayloadCrcAtBuf(buf, bodyStart, outHdr.payloadLen) != outHdr.payloadCrc:
    return rpsBadCrc
  rpsValid

proc probeRecordHeaderAtDisk(
    f: OsFile,
    pos, endLimit: int64,
    exactRead, checkPlatformLimit: bool,
    outHdr: var RecHeader,
    outEnd: var int64,
    ra: ptr ReadAheadReader = nil,
): Result[RecProbeStatus, CowError] {.gcsafe.} =
  ## Reads and checks the `CREC` header at `pos` within `[0, endLimit)`. Sets
  ## `outHdr` and `outEnd` whenever `checkRecordHeader` returns `rhcValid`
  ## (including before returning `rpsTruncPayload` or `rpsPlatformLimit`).
  if pos < 0'i64 or pos > endLimit - int64(SegRecordHeaderSize):
    return ok(rpsTruncHeader)
  var recHdrBytes: array[SegRecordHeaderSize, byte]
  if exactRead:
    if not ra.isNil:
      ?ra[].readExactAt(addr recHdrBytes[0], SegRecordHeaderSize, pos)
    else:
      ?osPreadExact(f, addr recHdrBytes[0], SegRecordHeaderSize, pos)
  else:
    let nRead =
      if not ra.isNil: ?ra[].readUpToAt(addr recHdrBytes[0], SegRecordHeaderSize, pos)
      else: ?osPreadUpTo(f, addr recHdrBytes[0], SegRecordHeaderSize, pos)
    if nRead < SegRecordHeaderSize:
      return ok(rpsEof)
  case checkRecordHeader(recHdrBytes, outHdr)
  of rhcBad:
    return ok(rpsBadHeader)
  of rhcUnsupported:
    return ok(rpsUnsupported)
  of rhcValid:
    discard
  let bodyStart = pos + int64(SegRecordHeaderSize)
  let bodyEnd = bodyStart + int64(outHdr.payloadLen)
  outEnd = bodyEnd
  if bodyEnd < bodyStart or bodyEnd > endLimit:
    return ok(rpsTruncPayload)
  if checkPlatformLimit and uint64(outHdr.payloadLen) > uint64(high(int)):
    return ok(rpsPlatformLimit)
  ok(rpsValid)

proc probeRecordPayloadAtDisk(
    f: OsFile,
    pos: int64,
    recHdr: RecHeader,
    exactRead: bool,
    chunk: var seq[byte],
    outPayload: ptr seq[byte] = nil,
    ra: ptr ReadAheadReader = nil,
): Result[RecProbeStatus, CowError] {.gcsafe.} =
  ## Reads and CRC32C-verifies the payload of a record whose header was already
  ## validated by `probeRecordHeaderAtDisk`. Populates `outPayload[]` when
  ## non-nil; otherwise streams the payload CRC through `chunk` (allocating it
  ## lazily up to `StreamBufCap` if empty).
  let bodyStart = pos + int64(SegRecordHeaderSize)
  if not outPayload.isNil:
    let payloadLen = int(recHdr.payloadLen)
    outPayload[].setLen(payloadLen)
    if payloadLen > 0:
      if exactRead:
        if not ra.isNil:
          ?ra[].readExactAt(addr outPayload[][0], payloadLen, bodyStart)
        else:
          ?osPreadExact(f, addr outPayload[][0], payloadLen, bodyStart)
      else:
        let nRead =
          if not ra.isNil: ?ra[].readUpToAt(addr outPayload[][0], payloadLen, bodyStart)
          else: ?osPreadUpTo(f, addr outPayload[][0], payloadLen, bodyStart)
        if nRead < payloadLen:
          return ok(rpsEof)
    if computeRecordCrc(recHdr.payloadLen, outPayload[]) != recHdr.payloadCrc:
      return ok(rpsBadCrc)
    return ok(rpsValid)
  var crc = recordCrcSeed(recHdr.payloadLen)
  if recHdr.payloadLen > 0'u32:
    if chunk.len == 0:
      chunk.setLen(int(min(uint64(recHdr.payloadLen), uint64(StreamBufCap))))
    var off = bodyStart
    let bodyEnd = bodyStart + int64(recHdr.payloadLen)
    while off < bodyEnd:
      let n = int(min(int64(chunk.len), bodyEnd - off))
      if exactRead:
        if not ra.isNil:
          ?ra[].readExactAt(addr chunk[0], n, off)
        else:
          ?osPreadExact(f, addr chunk[0], n, off)
      else:
        let nRead =
          if not ra.isNil: ?ra[].readUpToAt(addr chunk[0], n, off)
          else: ?osPreadUpTo(f, addr chunk[0], n, off)
        if nRead < n:
          return ok(rpsEof)
      crc = crc32cUpdate(crc, chunk.toOpenArray(0, n - 1))
      off += int64(n)
  if (not crc) != recHdr.payloadCrc:
    return ok(rpsBadCrc)
  ok(rpsValid)

proc probeRecordAtDisk(
    f: OsFile,
    pos, endLimit: int64,
    exactRead, checkPlatformLimit: bool,
    outHdr: var RecHeader,
    outEnd: var int64,
    chunk: var seq[byte],
    outPayload: ptr seq[byte] = nil,
    ra: ptr ReadAheadReader = nil,
): Result[RecProbeStatus, CowError] {.inline, gcsafe.} =
  let hdrSt = ?probeRecordHeaderAtDisk(
    f, pos, endLimit, exactRead, checkPlatformLimit, outHdr, outEnd, ra = ra
  )
  if hdrSt != rpsValid:
    return ok(hdrSt)
  probeRecordPayloadAtDisk(f, pos, outHdr, exactRead, chunk, outPayload, ra = ra)

func unsupportedRecordErr(segId: uint64, pos: int64): CowError =
  cowErr(
    cowUnsupportedFormat,
    "segment " & $segId & " record at byte " & $pos & " has unknown flags",
  )

func recordPlatformLimitErr(segId: uint64, pos: int64): CowError =
  cowErr(
    cowUnsupportedFormat,
    "segment " & $segId & " record at byte " & $pos & " exceeds this platform's size limit",
  )
