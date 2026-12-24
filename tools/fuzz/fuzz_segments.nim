## LLVM libFuzzer target: SegmentStore `.dat`, `.idx`, `.meta`, and `.drop`
## parsing and recovery (raw, CRC32C-punched, split, and byte-mutated inputs).
##
## Each run checks that a read-only open and a scrub change no byte, that a
## scan from a later offset changes no segment, and that a writable open never
## cuts a record with non-zero `flags` (a record of a newer writer).

import std/[os, strutils]
import cow
import cow/crc32

proc NimMain() {.importc.}
proc cAbort() {.importc: "abort", header: "<stdlib.h>".}
var inited = false
var fuzzDir = ""

func putU32LE(b: var seq[byte], off: int, v: uint32) {.inline.} =
  b[off] = byte(v and 0xFF'u32)
  b[off + 1] = byte((v shr 8) and 0xFF'u32)
  b[off + 2] = byte((v shr 16) and 0xFF'u32)
  b[off + 3] = byte((v shr 24) and 0xFF'u32)

func putU64LE(b: var seq[byte], off: int, v: uint64) {.inline.} =
  for i in 0 ..< 8:
    b[off + i] = byte((v shr (i * 8)) and 0xFF'u64)

proc writeRawBytes(path: string, data: openArray[byte]) =
  var s = newString(data.len)
  if data.len > 0:
    copyMem(addr s[0], unsafeAddr data[0], data.len)
  writeFile(path, s)

const
  SlotSize = 28   ## `SegHeaderSlotSize`
  DatHdrSize = 56 ## `SegHeaderSize`
  RecHdrSize = 24 ## `SegRecordHeaderSize`
  MetaHdrSize = 12 ## `SegTaggedHeaderSize`
  IdxHdrSize = 32 ## `SegIdxHeaderSize`

proc buildHeaderSlot(inc: uint64, tailTruncCount: uint32): seq[byte] =
  ## One `CSEG` header slot
  ## [magic][version 1][flags 0][incarnation][tailTruncCount][CRC of 0..23].
  result = newSeq[byte](SlotSize)
  result[0] = byte('C'); result[1] = byte('S'); result[2] = byte('E'); result[3] = byte('G')
  putU32LE(result, 4, 1'u32)
  putU32LE(result, 8, 0'u32)
  putU64LE(result, 12, inc)
  putU32LE(result, 20, tailTruncCount)
  putU32LE(result, 24, crc32c(result.toOpenArray(0, 23)))

proc buildValidDatEx(
    raw: openArray[byte], tailTruncCount = 0'u32, tornSlot = -1, futureFlags = 0'u32
): tuple[dat: seq[byte], flaggedRecord: bool] =
  ## A `.dat` file with two header slots and `CREC` records
  ## ([magic][flags][len][truncGen][CRC of 0..15][CRC of len and payload]) from `raw`.
  ## The repair slot of `tailTruncCount` holds it, and the other slot holds the
  ## count before it (both hold `0` for a new file). `tornSlot` damages a slot.
  ## `futureFlags` goes into the `flags` of the last record, under a correct
  ## header CRC. `flaggedRecord` tells if the file has such a record.
  let cur = buildHeaderSlot(777'u64, tailTruncCount)
  let prev = buildHeaderSlot(777'u64, if tailTruncCount > 0'u32: tailTruncCount - 1'u32 else: 0'u32)
  let curIdx = int(tailTruncCount and 1'u32)
  var dat = if curIdx == 0: cur & prev else: prev & cur
  if tornSlot in 0 .. 1:
    dat[tornSlot * SlotSize + 13] = dat[tornSlot * SlotSize + 13] xor 0x21'u8
  var lastRecOff = -1
  var pos = 0
  while pos < raw.len:
    let tag = raw[pos]
    inc pos
    if (tag and 0x80'u8) != 0'u8:
      if pos < raw.len:
        dat.add(raw.toOpenArray(pos, raw.len - 1))
      break
    let wantLen = int(tag and 0x3F'u8)
    let take = min(wantLen, raw.len - pos)
    let recOff = dat.len
    lastRecOff = recOff
    dat.setLen(recOff + RecHdrSize + take)
    dat[recOff] = byte('C'); dat[recOff + 1] = byte('R')
    dat[recOff + 2] = byte('E'); dat[recOff + 3] = byte('C')
    putU32LE(dat, recOff + 4, 0'u32)
    putU32LE(dat, recOff + 8, uint32(take))
    # Bit 6 of the tag writes a record of an older tail repair.
    let truncGen = if (tag and 0x40'u8) != 0'u8 and tailTruncCount > 0'u32: tailTruncCount - 1'u32 else: tailTruncCount
    putU32LE(dat, recOff + 12, truncGen)
    putU32LE(dat, recOff + 16, crc32c(dat.toOpenArray(recOff, recOff + 15)))
    if take > 0:
      copyMem(addr dat[recOff + RecHdrSize], unsafeAddr raw[pos], take)
    # The payload CRC covers the 4-byte length and the payload.
    putU32LE(dat, recOff + 20,
      crc32c(dat[recOff + 8 .. recOff + 11] & dat[recOff + RecHdrSize ..< recOff + RecHdrSize + take]))
    pos += take
  let flagged = futureFlags != 0'u32 and lastRecOff >= 0
  if flagged:
    putU32LE(dat, lastRecOff + 4, futureFlags)
    putU32LE(dat, lastRecOff + 16, crc32c(dat.toOpenArray(lastRecOff, lastRecOff + 15)))
  (dat, flagged)

proc buildValidDat(raw: openArray[byte], tailTruncCount = 0'u32, tornSlot = -1): seq[byte] =
  buildValidDatEx(raw, tailTruncCount, tornSlot).dat

proc buildTagged(magic: array[4, byte], body: openArray[byte]): seq[byte] =
  ## A `CMET` frame [magic][version 1][flags 0][body][CRC].
  result = newSeq[byte](MetaHdrSize + body.len + 4)
  for i in 0 ..< 4: result[i] = magic[i]
  putU32LE(result, 4, 1'u32)
  putU32LE(result, 8, 0'u32)
  if body.len > 0:
    copyMem(addr result[MetaHdrSize], unsafeAddr body[0], body.len)
  let c = crc32c(result.toOpenArray(0, result.len - 5))
  putU32LE(result, result.len - 4, c)

proc buildIdx(body: openArray[byte], datSize: int, tailTruncCount = 0'u32): seq[byte] =
  ## A `CIDX` frame bound to the `.dat` that `buildValidDat` makes, [magic]
  ## [version 1][flags 0][datIncarnation][datSize][datTailTruncCount][body][CRC].
  result = newSeq[byte](IdxHdrSize + body.len + 4)
  result[0] = byte('C'); result[1] = byte('I'); result[2] = byte('D'); result[3] = byte('X')
  putU32LE(result, 4, 1'u32)
  putU32LE(result, 8, 0'u32)
  putU64LE(result, 12, 777'u64)
  putU64LE(result, 20, uint64(datSize))
  putU32LE(result, 28, tailTruncCount)
  if body.len > 0:
    copyMem(addr result[IdxHdrSize], unsafeAddr body[0], body.len)
  let c = crc32c(result.toOpenArray(0, result.len - 5))
  putU32LE(result, result.len - 4, c)

proc cleanDir(d: string) =
  for kind, p in walkDir(d):
    if kind == pcFile and extractFilename(p) != ".lock":
      removeFile(p)

proc runOne(raw: openArray[byte]) =
  if raw.len == 0:
    return
  cleanDir(fuzzDir)
  let mode = raw[0] and 3'u8
  let flags = raw[0] shr 2
  let body = if raw.len > 1: @(raw.toOpenArray(1, raw.len - 1)) else: newSeq[byte]()
  let datPath = fuzzDir / "seg_0000000000000001.dat"
  let idxPath = fuzzDir / "seg_0000000000000001.idx"
  let metaPath = fuzzDir / "meta_m.meta"
  let dropPath = fuzzDir / "seg_0000000000000001.drop"
  var futureDat: seq[byte] # a `.dat` with a record of a newer writer

  case mode
  of 0'u8:
    writeRawBytes(datPath, body)
    if (flags and 1'u8) != 0'u8:
      writeRawBytes(idxPath, body)
    if (flags and 2'u8) != 0'u8:
      writeRawBytes(metaPath, body)
    if (flags and 4'u8) != 0'u8:
      writeFile(dropPath, "")
  of 1'u8:
    let ttc = uint32(flags and 3'u8)
    let torn = if (flags and 16'u8) != 0'u8: int((flags shr 5) and 1'u8) else: -1
    let future = if (flags and 4'u8) != 0'u8: 1'u32 shl (ttc * 8'u32) else: 0'u32
    let (dat, flagged) = buildValidDatEx(body, tailTruncCount = ttc, tornSlot = torn, futureFlags = future)
    writeRawBytes(datPath, dat)
    if flagged:
      futureDat = dat
    if (flags and 1'u8) != 0'u8:
      writeRawBytes(idxPath, buildIdx(body, dat.len, ttc))
    if (flags and 2'u8) != 0'u8:
      writeRawBytes(metaPath, buildTagged([byte('C'), byte('M'), byte('E'), byte('T')], body))
  of 2'u8:
    if body.len < 2:
      return
    let cut = min(int(uint16(body[0]) or (uint16(body[1]) shl 8)), body.len - 2)
    let p1 = if cut > 0: @(body.toOpenArray(2, 2 + cut - 1)) else: newSeq[byte]()
    let p2 = if 2 + cut < body.len: @(body.toOpenArray(2 + cut, body.len - 1)) else: newSeq[byte]()
    let dat = if (flags and 1'u8) != 0'u8: buildValidDat(p1) else: p1
    writeRawBytes(datPath, dat)
    writeRawBytes(idxPath, if (flags and 2'u8) != 0'u8: buildIdx(p2, dat.len) else: p2)
  else:
    var dat = buildValidDat(body)
    if body.len >= 3 and dat.len > 0:
      let pos = int(uint16(body[0]) or (uint16(body[1]) shl 8)) mod dat.len
      dat[pos] = dat[pos] xor (if body[2] == 0'u8: 1'u8 else: body[2])
    writeRawBytes(datPath, dat)

  # A read-only open and a scrub must never change a byte on disk.
  block readOnlyPass:
    var before: seq[(string, string)]
    for kind, p in walkDir(fuzzDir):
      if kind == pcFile:
        before.add((extractFilename(p), readFile(p)))
    let roRes = openSegmentStoreReadOnly(fuzzDir)
    if roRes.isOk:
      let ro = roRes.value
      discard ro.verify()
      for segId in ro.listSegments():
        let cRes = ro.openSegmentCursor(segId)
        if cRes.isOk:
          let c = cRes.value
          var steps = 0
          while c.valid() and steps < 32:
            discard ro.read(c.loc())
            discard c.next()
            inc steps
          c.close()
      discard ro.listMeta()
      discard ro.stats()
      ro.close()
    var after: seq[(string, string)]
    for kind, p in walkDir(fuzzDir):
      if kind == pcFile:
        after.add((extractFilename(p), readFile(p)))
    if before.len != after.len:
      stderr.writeLine("read-only open changed the directory listing")
      cAbort()
    for item in before:
      if item notin after:
        stderr.writeLine("read-only open changed file " & item[0])
        cAbort()

  let sRes = openSegmentStore(fuzzDir)
  if sRes.isOk:
    let s = sRes.value
    defer: s.close()
    for segId in s.listSegments():
      var locs: seq[SegmentLoc]
      let ir = s.recoverSegment(
        segId,
        allowTruncateCorruptMid = (flags and 8'u8) != 0'u8,
      )
      if ir.isOk:
        discard s.iterRecords(
          segId,
          proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
            if locs.len < 32:
              locs.add(loc)
            true,
        )
        for loc in locs:
          discard s.read(loc, verifyCrc = true)
          discard s.read(loc, verifyCrc = false)
        # iterRecords (including from a later offset) never changes the file.
        if locs.len > 1:
          let p = fuzzDir / ("seg_" & toHex(segId, 16).toLowerAscii() & ".dat")
          let before = readFile(p)
          discard s.iterRecords(
            segId,
            proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} = true,
            startOffset = locs[^1].offset,
          )
          if readFile(p) != before:
            stderr.writeLine("iterRecords with startOffset > 0 changed a segment")
            cAbort()
      discard s.readIndex(segId)
      discard s.preadIndexBody(segId, 0'i64, 16)
      discard s.preadIndexBody(segId, 4'i64, 0)
    discard s.readMeta("m")
  # A writable open may repair a damaged header slot, but it never cuts a
  # record of a newer writer.
  if futureDat.len > DatHdrSize:
    let now = readFile(datPath)
    var same = now.len == futureDat.len
    if same:
      for i in DatHdrSize ..< now.len:
        if byte(now[i]) != futureDat[i]:
          same = false
          break
    if not same:
      stderr.writeLine("a writable open changed records after a record with unknown flags")
      cAbort()

proc LLVMFuzzerTestOneInput(data: ptr UncheckedArray[byte], size: csize_t): cint {.exportc, cdecl.} =
  if not inited:
    inited = true
    NimMain()
    let base = getEnv("COW_FUZZ_WORKDIR", getTempDir() / "nimcow_fuzz")
    fuzzDir = base / "work_seg" / ("run_" & $getCurrentProcessId())
    createDir(fuzzDir)
  try:
    if size > 0:
      runOne(toOpenArray(data, 0, int(size) - 1))
  except CatchableError as e:
    stderr.writeLine("UNHANDLED CatchableError: " & e.msg)
    cAbort()
  except Defect as d:
    stderr.writeLine("UNHANDLED Defect: " & d.msg)
    cAbort()
  0
