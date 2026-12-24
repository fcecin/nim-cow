## Binary CRC32C-framed WAL & deduplicated snapshot codec (`cow/private/wal.nim`).
##
## Uses the exact same binary framing for both RAM-only volumes (simulation
## crash/torn-tail testing & replication streaming) and disk-backed directories.
##
## WAL frame wire layout (format version 1, little-endian):
##
## .. code-block::
##
##   [4B magic "CWAL"] [4B version=1] [4B flags=0] [8B lineageId]
##   [8B frameSeq] [8B timestampNs] [4B payloadLen]
##   [4B headerCrc32c(bytes 0..39)] [4B frameCrc32c(bytes 0..39 + payload)]
##   [payloadLen bytes]:
##     [4B opCount]
##     repeat opCount:
##       [1B opKind: 1=Put, 2=Del, 3=Patch, 4=DelRange, 5=Clone]
##       [4B keyLen] [keyLen bytes]
##       if Put:      [4B dataLen] [dataLen bytes]
##       if Patch:    [4B offset]  [4B dataLen] [dataLen bytes]
##       if DelRange: [4B hasStop] [4B stopLen] [stopLen bytes]
##       if Clone:    [4B dstLen]  [dstLen bytes]
##
## Deduplicated snapshot wire layout (format version 1, little-endian):
##
## .. code-block::
##
##   [4B magic "CSNP"] [4B version=1] [4B flags=0] [8B lineageId]
##   [8B lastFrameSeq] [8B modRev] [4B headerCrc32c(bytes 0..35)]
##   [4B blockCount]
##   repeat blockCount:
##     [4B valLen] [valLen bytes]
##   [4B entryCount]
##   repeat entryCount:
##     [4B keyLen] [keyLen bytes] [8B version] [4B blockIdx]
##   [4B crc32c(bytes 0..35 + bytes 40..end-5)]
##
## Every checksum is CRC32C (Castagnoli; see `cow/crc32`). The frame CRC and
## snapshot footer CRC intentionally exclude the header CRC: because the CRC of
## any block followed by its own CRC reduces to a fixed residue, an outer CRC
## covering the header CRC would fail to detect swapping one valid header for
## another.
##
## `timestampNs` is the UTC wall-clock time (nanoseconds since the Unix epoch)
## recorded when the frame was built, or `0` if unknown. Readers ignore it for
## ordering and validity; frame sequence numbers define total order.
##
## Cross-version format invariants:
## * All format versions keep header fields up to and including the header CRC
##   at the offsets above so readers can always verify the magic and header CRC
##   of frames or snapshots written by newer versions.
## * Readers verify magic and header CRC first; if both pass but the version or
##   flags are unrecognized, they return `cowUnsupportedFormat` without modifying
##   disk files.
## * `lineageId` identifies a database history (`0` means unknown; volumes never
##   write `0`).

{.push raises: [].}

import std/sets
import ../[crc32, types]
import ./[cmem, endian, errors]

export endian

const
  WalMagic* = [byte('C'), byte('W'), byte('A'), byte('L')]
  SnapMagic* = [byte('C'), byte('S'), byte('N'), byte('P')]
  FormatVersion* = 1'u32
    ## Format version of `CWAL` frames.
  SnapFormatVersion* = 2'u32
    ## Format version of 40-byte `CSNP` snapshots (v1 in 0.1.0 was 32 bytes without `modRev`).
  SnapV1HeaderSize* = 32
  SnapV1HdrCrcSpan = 28
  WalHeaderSize* = 48
    ## Size of the WAL frame header, including both checksums.
  WalHdrCrcSpan* = 40
    ## Number of WAL header bytes that the header CRC covers.
  WalFrameCrcPos* = 44
    ## Byte offset of the frame CRC inside the WAL header.
  WalVersionPos = 4
  WalFlagsPos = 8
  WalLineagePos = 12
  WalSeqPos = 20
  WalTimestampPos = 28
  WalPayloadLenPos = 36
  SnapVersionPos = 4
  SnapFlagsPos = 8
  SnapLineagePos = 12
  SnapSeqPos = 20
  SnapModRevPos = 28
  SnapHeaderSize* = 40
    ## Size of the snapshot header, including `modRev` and the header CRC.
  SnapHdrCrcSpan* = 36
    ## Number of snapshot header bytes that the header CRC covers.
  SnapMinSize* = SnapHeaderSize + 4 + 4 + 4
    ## Smallest valid snapshot: header, block count, entry count, file CRC.
  WalMaxPayloadBytes* =
    when sizeof(int) > 4:
      uint64(high(uint32)) - uint64(WalHeaderSize)
    else:
      uint64(high(int)) - uint64(WalHeaderSize)

type
  WalFrame* = object
    seqNo*: uint64
    lineageId*: uint64
    timestampNs*: int64 ## Wall-clock time of the frame (`0` if not known).
    ops*: seq[WalOp]
    fileOff*: int64
    frameLen*: int

  WalFrameIndexEntry* = object
    seqNo*: uint64
    fileOff*: int64
    payloadLen*: uint32
    frameCrc*: uint32
    lineageId*: uint64 ## Lineage ID in the frame header.
    timestampNs*: int64 ## Wall-clock time in the frame header (`0` if not known).

  WalHeader* = object
    ## Decoded fields of a WAL frame header.
    version*: uint32
    flags*: uint32
    lineageId*: uint64
    seqNo*: uint64
    timestampNs*: int64
    payloadLen*: uint32
    frameCrc*: uint32

  WalHeaderCheck* = enum
    whcValid       ## Magic, header CRC, version, flags and sequence are correct.
    whcBad         ## Bad magic, bad header CRC or bad sequence. This is not a frame.
    whcUnsupported ## Magic and header CRC are correct. The version or flags are unknown.

  WalOpsCheck* = enum
    wocValid       ## All ops decode and fill the payload exactly.
    wocMalformed   ## The op structure is not correct.
    wocUnsupported ## The payload has an op kind that this reader does not know.

  WalProbeStatus* = enum
    wpsValid         ## Header, bounds, and frame CRC32C all verified.
    wpsTruncHeader   ## Fewer than `WalHeaderSize` bytes remain before end.
    wpsBadHeader     ## Bad `CWAL` magic, header CRC32C, or invalid `seqNo`.
    wpsUnsupported   ## Valid header CRC32C with unknown version or flags.
    wpsTruncPayload  ## Valid header CRC32C, but payload extends past end.
    wpsPlatformLimit ## Complete frame on disk exceeds `WalMaxPayloadBytes`.
    wpsBadCrc        ## Valid header and bounds, but frame CRC32C mismatched.
    wpsEof           ## Short `pread` (`exactRead = false`) before header/payload end.

  WalDecodeResult* = object
    frames*: seq[WalFrame]
    validBytes*: int
    truncatedTail*: bool
    corruptMiddle*: bool ## True if a valid intact frame exists AFTER the corrupted frame.
    unsupported*: bool   ## True if a frame from a newer format stopped the decode.
    mixedLineage*: bool  ## True if two frames have different non-zero lineage IDs.
    lineageId*: uint64   ## Lineage ID of the first intact frame (0 if none).
    firstSeq*: uint64    ## Sequence number of first intact frame in the WAL (0 if none).
    lastSeq*: uint64     ## Sequence number of last intact frame in the WAL (0 if none).

  SnapEntry* = object
    key*: string
    version*: uint64
    blockIdx*: uint32

  SnapshotHeader* = object
    ## Decoded fields of a snapshot header.
    lineageId*: uint64
    lastFrameSeq*: uint64
    modRev*: uint64

  DecodedSnapshot* = object
    lineageId*: uint64
    lastFrameSeq*: uint64
    modRev*: uint64
    blocks*: seq[seq[byte]]
    entries*: seq[SnapEntry]

proc appendU32LE(dst: var seq[byte], v: uint32) {.inline.} =
  dst.add(byte(v and 0xFF'u32))
  dst.add(byte((v shr 8) and 0xFF'u32))
  dst.add(byte((v shr 16) and 0xFF'u32))
  dst.add(byte((v shr 24) and 0xFF'u32))

proc appendU64LE(dst: var seq[byte], v: uint64) {.inline.} =
  for i in 0 ..< 8:
    dst.add(byte((v shr (i * 8)) and 0xFF'u64))

proc appendRaw(dst: var seq[byte], s: string) {.inline.} =
  if s.len > 0:
    let oldLen = dst.len
    dst.setLen(oldLen + s.len)
    copyMem(addr dst[oldLen], unsafeAddr s[0], s.len)

proc appendRaw(dst: var seq[byte], bytes: openArray[byte]) {.inline.} =
  if bytes.len > 0:
    let oldLen = dst.len
    dst.setLen(oldLen + bytes.len)
    copyMem(addr dst[oldLen], unsafeAddr bytes[0], bytes.len)

proc readU32LE(src: openArray[byte], pos: var int, val: var uint32): bool {.inline.} =
  if pos < 0 or pos > src.len - 4:
    return false
  val = loadU32LE(src, pos)
  pos += 4
  true

# --- Wire-size constants & error constructors --------------------------------

const
  WalOpCountPrefixBytes* = 4'u64   ## 4-byte `opCount` prefix of a WAL frame payload
  PutOpWireOverhead* = 9'u64       ## `tag(1) + keyLen(4) + dataLen(4)`
  DelOpWireOverhead* = 5'u64       ## `tag(1) + keyLen(4)`
  PatchOpWireOverhead* = 13'u64    ## `tag(1) + keyLen(4) + offset(4) + dataLen(4)`
  CloneOpWireOverhead* = 9'u64     ## `tag(1) + keyLen(4) + dstLen(4)`
  DelRangeOpWireOverhead* = 13'u64 ## `tag(1) + keyLen(4) + hasStop(4) + stopLen(4)`
  SnapEntryWireOverhead* = 16'u64  ## `keyLen(4) + version(8) + blockIdx(4)`
  SnapLoadCtx* = "failed to load snapshot"
  SnapLoadPrefix* = SnapLoadCtx & ": "

func walSeqRangeErr*(): CowError {.inline.} =
  cowErr(cowInvalidArg, "WAL frame sequence number out of valid range")

func walOpCountLimitErr*(): CowError {.inline.} =
  cowErr(cowFull, "WAL frame op count exceeds uint32 limit")

func walPayloadLimitErr*(): CowError {.inline.} =
  cowErr(cowFull, "WAL frame payload exceeds maximum 4 GiB limit")

func snapCountLimitErr*(): CowError {.inline.} =
  cowErr(cowFull, "snapshot exceeds uint32 count limit")

func snapSeqRangeErr*(): CowError {.inline.} =
  cowErr(cowInvalidArg, "snapshot sequence number out of valid range")

func snapKeyTooLongErr*(): CowError {.inline.} =
  cowErr(cowFull, "snapshot key exceeds 4 GiB limit")

func snapChecksumErr*(): CowError {.inline.} =
  cowErr(cowBitRot, "snapshot checksum mismatch")

func snapDupKeyErr*(prefix = ""): CowError {.inline.} =
  cowErr(cowCorrupt, prefix & "duplicate key in snapshot")

# --- WAL & snapshot CRC seeds and header checks ------------------------------

func isValidFrameSeq(seqNo: uint64): bool {.inline.} =
  seqNo != 0'u64 and seqNo != high(uint64)

func walFrameCrcSeed*(hdrBytes: openArray[byte]): uint32 {.inline.} =
  ## Returns the CRC32C state after the WAL header fields (bytes
  ## `0 ..< WalHdrCrcSpan`). The frame CRC continues from it over the payload.
  ## It does not cover the header CRC or the frame CRC.
  crc32cUpdate(Crc32Init, hdrBytes.toOpenArray(0, WalHdrCrcSpan - 1))

func snapCrcSeed*(hdrBytes: openArray[byte]): uint32 {.inline.} =
  ## Returns the CRC32C state after the snapshot header fields (bytes
  ## `0 ..< SnapHdrCrcSpan`). The footer CRC continues from it over the bytes
  ## from `SnapHeaderSize` to the footer. It does not cover the header CRC.
  crc32cUpdate(Crc32Init, hdrBytes.toOpenArray(0, SnapHdrCrcSpan - 1))

func snapshotBodyCrc*(raw: openArray[byte]): uint32 =
  ## Returns the footer CRC that a complete image `raw` must have. The caller
  ## makes sure that `raw.len >= SnapHeaderSize + 4`.
  var c = snapCrcSeed(raw)
  if raw.len - 4 > SnapHeaderSize:
    c = crc32cUpdate(c, raw.toOpenArray(SnapHeaderSize, raw.len - 5))
  not c

proc checkWalHeader*(hdrBytes: openArray[byte], outHdr: var WalHeader): WalHeaderCheck =
  ## Checks a WAL frame header in this order: magic, header CRC, version and
  ## flags, sequence number. The version and the flags are read only after the
  ## header CRC is correct.
  if hdrBytes.len < WalHeaderSize or not hasMagicAt(hdrBytes, 0, WalMagic):
    return whcBad
  if crc32c(hdrBytes.toOpenArray(0, WalHdrCrcSpan - 1)) != loadU32LE(hdrBytes, WalHdrCrcSpan):
    return whcBad
  outHdr = WalHeader(
    version: loadU32LE(hdrBytes, WalVersionPos),
    flags: loadU32LE(hdrBytes, WalFlagsPos),
    lineageId: loadU64LE(hdrBytes, WalLineagePos),
    seqNo: loadU64LE(hdrBytes, WalSeqPos),
    timestampNs: cast[int64](loadU64LE(hdrBytes, WalTimestampPos)),
    payloadLen: loadU32LE(hdrBytes, WalPayloadLenPos),
    frameCrc: loadU32LE(hdrBytes, WalFrameCrcPos),
  )
  if outHdr.version != FormatVersion or outHdr.flags != 0'u32:
    return whcUnsupported
  if not isValidFrameSeq(outHdr.seqNo):
    return whcBad
  whcValid

func minNextWalSeq*(lastValidSeq, sinceSeq: uint64): uint64 {.inline.} =
  ## Lowest sequence number that an intact frame after a damaged frame at
  ## `lastValidSeq` (above snapshot `sinceSeq`) can carry.
  let seqAfterLast =
    if lastValidSeq <= high(uint64) - 2'u64: lastValidSeq + 2'u64
    else: high(uint64)
  let seqAfterSnap =
    if sinceSeq < high(uint64): sinceSeq + 1'u64
    else: high(uint64)
  max(seqAfterLast, seqAfterSnap)

proc walFrameChecksum*(frame: openArray[byte]): uint32 {.inline.} =
  ## Read the checksum from an encoded or already verified frame.
  if frame.len >= WalHeaderSize:
    result = loadU32LE(frame, WalFrameCrcPos)

proc walFrameLineage*(frame: openArray[byte]): uint64 {.inline.} =
  ## Read the lineage ID from an encoded or already verified frame.
  if frame.len >= WalHeaderSize:
    result = loadU64LE(frame, WalLineagePos)

proc walFrameTimestampNs*(frame: openArray[byte]): int64 {.inline.} =
  ## Read the wall-clock time from an encoded or already verified frame.
  if frame.len >= WalHeaderSize:
    result = cast[int64](loadU64LE(frame, WalTimestampPos))

func frameLen*(entry: WalFrameIndexEntry): int {.inline.} =
  WalHeaderSize + int(entry.payloadLen)

proc matchesWalHeader*(hdrBytes: openArray[byte], entry: WalFrameIndexEntry): bool =
  ## Verify the previous frame's identity without rescanning its payload.
  var hdr: WalHeader
  checkWalHeader(hdrBytes, hdr) == whcValid and hdr.seqNo == entry.seqNo and
    hdr.lineageId == entry.lineageId and hdr.timestampNs == entry.timestampNs and
    hdr.payloadLen == entry.payloadLen and hdr.frameCrc == entry.frameCrc

func u32Fits(v: uint32, avail: int, outLen: var int): bool {.inline.} =
  ## 32-bit-safe bounds check converting `uint32` to `int` only when `<= avail`.
  if avail < 0 or uint64(v) > uint64(avail):
    return false
  outLen = int(v)
  true

proc sliceBytes(src: openArray[byte], start, n: int): seq[byte] {.inline.} =
  result = newSeq[byte](n)
  if n > 0:
    copyMem(addr result[0], unsafeAddr src[start], n)

proc sliceString(src: openArray[byte], start, n: int): string {.inline.} =
  result = newString(n)
  if n > 0:
    copyMem(addr result[0], unsafeAddr src[start], n)

# --- `WalOp` packed-field accessors ------------------------------------------

func initDelRangeOp*(startKey: string, hasStop: bool, stopKey = ""): WalOp {.inline.} =
  ## Builds a `DelRange` `WalOp`, encoding `(hasStop, stopKey)` in `(offset, data)`.
  WalOp(
    kind: CowOpKind.DelRange,
    key: startKey,
    offset: if hasStop: 1'i64 else: 0'i64,
    data: if hasStop: cowBytes(stopKey) else: @[],
  )

func delRangeHasStop*(op: WalOp): bool {.inline.} =
  ## Returns true when a `DelRange` `WalOp` carries an upper stop bound.
  op.offset != 0'i64

func delRangeStopKey*(op: WalOp): string {.inline.} =
  ## Decodes the upper stop key of a `DelRange` `WalOp` (`""` when unbounded).
  if op.delRangeHasStop: cowString(op.data) else: ""

func cloneDstKey*(op: WalOp): string {.inline.} =
  ## Decodes the destination key of a `Clone` `WalOp`.
  cowString(op.data)

# --- Single-source WAL op wire encoder (`CBuf` and `seq[byte]`) --------------

proc putOpByte(dst: var seq[byte], b: byte) {.inline, gcsafe.} =
  dst.add(b)

proc putOpByte(dst: var CBuf, b: byte) {.inline, gcsafe.} =
  dst.addByte(b)

proc putOpU32(dst: var seq[byte], v: uint32) {.inline, gcsafe.} =
  dst.appendU32LE(v)

proc putOpU32(dst: var CBuf, v: uint32) {.inline, gcsafe.} =
  var tmp: array[4, byte]
  storeU32LE(tmp, 0, v)
  dst.addRaw(addr tmp[0], 4)

proc putOpStr(dst: var seq[byte], s: string) {.inline, gcsafe.} =
  dst.appendRaw(s)

proc putOpStr(dst: var CBuf, s: string) {.inline, gcsafe.} =
  dst.addStr(s)

proc putOpBytes(dst: var seq[byte], data: openArray[byte]) {.inline, gcsafe.} =
  dst.appendRaw(data)

proc putOpBytes(dst: var CBuf, data: openArray[byte]) {.inline, gcsafe.} =
  dst.addBytes(data)

proc appendRawPutOp*[B: CBuf | seq[byte]](dst: var B, key: string, data: openArray[byte]) {.gcsafe.} =
  dst.putOpByte(byte(ord(CowOpKind.Put)))
  dst.putOpU32(uint32(key.len))
  dst.putOpStr(key)
  dst.putOpU32(uint32(data.len))
  dst.putOpBytes(data)

proc appendRawPatchOp*[B: CBuf | seq[byte]](
    dst: var B, key: string, offset: uint32, delta: openArray[byte]
) {.gcsafe.} =
  dst.putOpByte(byte(ord(CowOpKind.Patch)))
  dst.putOpU32(uint32(key.len))
  dst.putOpStr(key)
  dst.putOpU32(offset)
  dst.putOpU32(uint32(delta.len))
  dst.putOpBytes(delta)

proc appendRawDelOp*[B: CBuf | seq[byte]](dst: var B, key: string) {.gcsafe.} =
  dst.putOpByte(byte(ord(CowOpKind.Del)))
  dst.putOpU32(uint32(key.len))
  dst.putOpStr(key)

proc appendRawCloneOp*[B: CBuf | seq[byte]](
    dst: var B, srcKey: string, dstKey: openArray[byte]
) {.gcsafe.} =
  dst.putOpByte(byte(ord(CowOpKind.Clone)))
  dst.putOpU32(uint32(srcKey.len))
  dst.putOpStr(srcKey)
  dst.putOpU32(uint32(dstKey.len))
  dst.putOpBytes(dstKey)

proc appendRawCloneOp*[B: CBuf | seq[byte]](dst: var B, srcKey, dstKey: string) {.inline, gcsafe.} =
  dst.appendRawCloneOp(srcKey, dstKey.toOpenArrayByte(0, dstKey.len - 1))

proc appendRawDelRangeOp*[B: CBuf | seq[byte]](
    dst: var B, startKey: string, hasStop: bool, stopKey: openArray[byte]
) {.gcsafe.} =
  dst.putOpByte(byte(ord(CowOpKind.DelRange)))
  dst.putOpU32(uint32(startKey.len))
  dst.putOpStr(startKey)
  dst.putOpU32(if hasStop: 1'u32 else: 0'u32)
  dst.putOpU32(uint32(stopKey.len))
  dst.putOpBytes(stopKey)

proc appendRawDelRangeOp*[B: CBuf | seq[byte]](
    dst: var B, startKey: string, hasStop: bool, stopKey: string
) {.inline, gcsafe.} =
  dst.appendRawDelRangeOp(startKey, hasStop, stopKey.toOpenArrayByte(0, stopKey.len - 1))

proc appendEncodedOp*[B: CBuf | seq[byte]](dst: var B, op: WalOp) {.gcsafe.} =
  case op.kind
  of CowOpKind.Put:
    dst.appendRawPutOp(op.key, op.data)
  of CowOpKind.Clone:
    dst.appendRawCloneOp(op.key, op.data)
  of CowOpKind.Patch:
    dst.appendRawPatchOp(op.key, uint32(op.offset), op.data)
  of CowOpKind.Del:
    dst.appendRawDelOp(op.key)
  of CowOpKind.DelRange:
    dst.appendRawDelRangeOp(op.key, op.delRangeHasStop, op.data)

func opEncodedSize*(op: WalOp): Result[uint64, CowError] =
  if uint64(op.key.len) > uint64(high(uint32)):
    return err(cowErr(cowFull, "WAL op key exceeds 4 GiB limit"))
  if uint64(op.data.len) > uint64(high(uint32)):
    return err(cowErr(cowFull, "WAL op data exceeds 4 GiB limit"))
  case op.kind
  of CowOpKind.Put:
    ok(PutOpWireOverhead + uint64(op.key.len) + uint64(op.data.len))
  of CowOpKind.Clone:
    ok(CloneOpWireOverhead + uint64(op.key.len) + uint64(op.data.len))
  of CowOpKind.Patch:
    if op.offset < 0'i64:
      return err(negativePatchOffsetErr())
    if op.offset > int64(high(uint32)):
      return err(patchOffsetLimitErr())
    ok(PatchOpWireOverhead + uint64(op.key.len) + uint64(op.data.len))
  of CowOpKind.Del:
    ok(DelOpWireOverhead + uint64(op.key.len))
  of CowOpKind.DelRange:
    ok(DelRangeOpWireOverhead + uint64(op.key.len) + uint64(op.data.len))

proc writeWalHeader(
    frame: var openArray[byte],
    seqNo, lineageId: uint64,
    timestampNs: int64,
    payloadLen: uint32,
) {.inline.} =
  storeMagic(frame, 0, WalMagic)
  storeU32LE(frame, WalVersionPos, FormatVersion)
  storeU32LE(frame, WalFlagsPos, 0'u32)
  storeU64LE(frame, WalLineagePos, lineageId)
  storeU64LE(frame, WalSeqPos, seqNo)
  storeU64LE(frame, WalTimestampPos, cast[uint64](timestampNs))
  storeU32LE(frame, WalPayloadLenPos, payloadLen)
  storeU32LE(frame, WalHdrCrcSpan, crc32c(frame.toOpenArray(0, WalHdrCrcSpan - 1)))

proc sealWalFrameCrc(frame: var openArray[byte], totalLen: int) {.inline.} =
  var crc = walFrameCrcSeed(frame)
  if totalLen > WalHeaderSize:
    crc = crc32cUpdate(crc, frame.toOpenArray(WalHeaderSize, totalLen - 1))
  storeU32LE(frame, WalFrameCrcPos, not crc)

proc buildWalFrameFromRawOps*(
    seqNo: uint64,
    lineageId: uint64,
    opCount: int,
    prefixOps: ptr UncheckedArray[byte],
    prefixLen: int,
    tailOps: openArray[byte] = [],
    timestampNs = 0'i64,
): Result[seq[byte], CowError] {.gcsafe.} =
  ## Builds a header+frame CRC32C-protected WAL frame directly from pre-encoded
  ## op bytes (used by `volume.nim` to avoid an intermediate `seq[WalOp]` copy).
  ## `timestampNs` goes into the header as is (`0` means not known).
  if not isValidFrameSeq(seqNo):
    return err(walSeqRangeErr())
  if opCount < 0 or uint64(opCount) > uint64(high(uint32)):
    return err(walOpCountLimitErr())
  let payloadLen64 = WalOpCountPrefixBytes + uint64(prefixLen) + uint64(tailOps.len)
  if payloadLen64 > WalMaxPayloadBytes:
    return err(walPayloadLimitErr())
  let payloadLen = int(payloadLen64)
  let totalLen = WalHeaderSize + payloadLen
  var frame = newSeqUninit[byte](totalLen)
  writeWalHeader(frame, seqNo, lineageId, timestampNs, uint32(payloadLen64))
  storeU32LE(frame, WalHeaderSize, uint32(opCount))
  if prefixLen > 0:
    copyMem(addr frame[WalHeaderSize + int(WalOpCountPrefixBytes)], prefixOps, prefixLen)
  if tailOps.len > 0:
    copyMem(
      addr frame[WalHeaderSize + int(WalOpCountPrefixBytes) + prefixLen],
      unsafeAddr tailOps[0],
      tailOps.len,
    )
  sealWalFrameCrc(frame, totalLen)
  ok(frame)

proc encodeWalFrame*(
    seqNo: uint64, ops: openArray[WalOp], lineageId = 0'u64, timestampNs = 0'i64
): Result[seq[byte], CowError] =
  ## Encodes an atomic batch of `ops` into a CRC32C-protected binary WAL frame.
  ## Returns `cowFull` if the frame payload would exceed the 4 GiB wire limit.
  ## `timestampNs` goes into the header as is (`0` means not known).
  if not isValidFrameSeq(seqNo):
    return err(walSeqRangeErr())
  if uint64(ops.len) > uint64(high(uint32)):
    return err(walOpCountLimitErr())
  var totalPayload = WalOpCountPrefixBytes
  for op in ops:
    let opSize = ?opEncodedSize(op)
    if opSize > WalMaxPayloadBytes or totalPayload > WalMaxPayloadBytes - opSize:
      return err(walPayloadLimitErr())
    totalPayload += opSize
  var rawOps = newSeqOfCap[byte](int(totalPayload - WalOpCountPrefixBytes))
  for op in ops:
    rawOps.appendEncodedOp(op)
  buildWalFrameFromRawOps(seqNo, lineageId, ops.len, nil, 0, rawOps, timestampNs)

# --- WAL frame payload --------------------------------------------------------

template walkWalOps(
    raw: openArray[byte],
    payloadStart, frameEnd: int,
    opCountSym, kindSym, keyStartSym, keyLenSym,
    offSym, dataStartSym, dataLenSym: untyped,
    onCountBody, onOpBody: untyped,
) =
  ## Single-source WAL op-payload walker shared by `validateOpsPayload` and
  ## `decodeWalFrameOps`. Checks op kind before key length so unknown ops from
  ## newer writers always report `wocUnsupported`.
  ## Always returns a `WalOpsCheck` directly from the enclosing proc.
  if payloadStart < 0 or frameEnd < payloadStart or frameEnd > raw.len:
    return wocMalformed
  var pPos = payloadStart
  var opCountU: uint32
  if not readU32LE(raw, pPos, opCountU):
    return wocMalformed
  let maxPossibleOps = (frameEnd - pPos) div int(DelOpWireOverhead)
  var opCountSym: int
  if not u32Fits(opCountU, maxPossibleOps, opCountSym):
    return wocMalformed
  onCountBody
  for _ in 0 ..< opCountSym:
    if pPos >= frameEnd:
      return wocMalformed
    let tag = raw[pPos]
    inc pPos
    if tag < byte(ord(low(CowOpKind))) or tag > byte(ord(high(CowOpKind))):
      # The frame CRC is correct, so a newer writer made this op.
      return wocUnsupported
    let kindSym = CowOpKind(tag)
    var keyLenU: uint32
    var keyLenSym: int
    if not readU32LE(raw, pPos, keyLenU) or not u32Fits(keyLenU, frameEnd - pPos, keyLenSym):
      return wocMalformed
    let keyStartSym = pPos
    pPos += keyLenSym
    var offSym = 0'i64
    var dataStartSym = 0
    var dataLenSym = 0
    case kindSym
    of CowOpKind.Put, CowOpKind.Clone:
      var dataLenU: uint32
      if not readU32LE(raw, pPos, dataLenU) or not u32Fits(dataLenU, frameEnd - pPos, dataLenSym):
        return wocMalformed
      dataStartSym = pPos
      pPos += dataLenSym
    of CowOpKind.Del:
      discard
    of CowOpKind.Patch:
      var offU, dataLenU: uint32
      if not readU32LE(raw, pPos, offU) or not readU32LE(raw, pPos, dataLenU) or
          not u32Fits(dataLenU, frameEnd - pPos, dataLenSym):
        return wocMalformed
      offSym = int64(offU)
      dataStartSym = pPos
      pPos += dataLenSym
    of CowOpKind.DelRange:
      var hasStopFlag, stopLenU: uint32
      if not readU32LE(raw, pPos, hasStopFlag) or hasStopFlag > 1'u32 or
          not readU32LE(raw, pPos, stopLenU) or not u32Fits(stopLenU, frameEnd - pPos, dataLenSym):
        return wocMalformed
      offSym = int64(hasStopFlag)
      dataStartSym = pPos
      pPos += dataLenSym
    onOpBody
  return if pPos == frameEnd: wocValid else: wocMalformed

proc validateOpsPayload*(raw: openArray[byte], payloadStart, frameEnd: int): WalOpsCheck =
  ## Validates structural syntax of ops inside a CRC-verified WAL payload
  ## without allocating (used during O(N) mid-WAL corruption detection).
  walkWalOps(
    raw, payloadStart, frameEnd, opCount, kind, keyStart, keyLen, opOff, dataStart, dataLen,
    onCountBody = (discard opCount),
    onOpBody = (
      discard (kind, keyStart, keyLen, opOff, dataStart, dataLen)
    ),
  )

proc decodeWalFrameOps*(
    raw: openArray[byte],
    payloadStart, frameEnd: int,
    outOps: var seq[WalOp],
): WalOpsCheck =
  ## Decodes all operations from a CRC32C-verified WAL frame payload slice
  ## `raw[payloadStart ..< frameEnd]`, bounding `opCount` before allocating.
  walkWalOps(
    raw, payloadStart, frameEnd, opCount, kind, keyStart, keyLen, opOff, dataStart, dataLen,
    onCountBody = (outOps = newSeqOfCap[WalOp](opCount)),
    onOpBody = (
      let key = sliceString(raw, keyStart, keyLen)
      case kind
      of CowOpKind.Del:
        outOps.add(WalOp(kind: CowOpKind.Del, key: key))
      of CowOpKind.Put, CowOpKind.Clone:
        outOps.add(WalOp(kind: kind, key: key, data: sliceBytes(raw, dataStart, dataLen)))
      of CowOpKind.Patch, CowOpKind.DelRange:
        outOps.add(WalOp(kind: kind, key: key, offset: opOff, data: sliceBytes(raw, dataStart, dataLen)))
    ),
  )

proc frameCrcMatches*(
    hdrBytes: openArray[byte], payload: openArray[byte], expected: uint32
): bool {.inline.} =
  ## Verifies a WAL frame's CRC32C over its header fields and payload slice.
  var c = walFrameCrcSeed(hdrBytes)
  if payload.len > 0:
    c = crc32cUpdate(c, payload)
  (not c) == expected

proc frameCrcMatches*(
    raw: openArray[byte], pos, payloadStart, frameEnd: int, expected: uint32
): bool {.inline.} =
  if frameEnd > payloadStart:
    frameCrcMatches(
      raw.toOpenArray(pos, pos + WalHeaderSize - 1),
      raw.toOpenArray(payloadStart, frameEnd - 1),
      expected,
    )
  else:
    frameCrcMatches(raw.toOpenArray(pos, pos + WalHeaderSize - 1), [], expected)

proc probeWalFrameHeaderAtBuf*(
    raw: openArray[byte], pos: int, outHdr: var WalHeader, outFrameEnd: var int
): WalProbeStatus =
  ## Validates the `CWAL` header and payload bounds starting at `pos` in `raw`.
  if pos < 0 or pos > raw.len - WalHeaderSize:
    return wpsTruncHeader
  case checkWalHeader(raw.toOpenArray(pos, pos + WalHeaderSize - 1), outHdr)
  of whcBad:
    return wpsBadHeader
  of whcUnsupported:
    return wpsUnsupported
  of whcValid:
    discard
  let payloadStart = pos + WalHeaderSize
  var payloadLen: int
  if not u32Fits(outHdr.payloadLen, raw.len - payloadStart, payloadLen):
    return wpsTruncPayload
  outFrameEnd = payloadStart + payloadLen
  wpsValid

proc probeWalFrameAtBuf*(
    raw: openArray[byte], pos: int, outHdr: var WalHeader, outFrameEnd: var int
): WalProbeStatus =
  ## Validates header, bounds, and frame CRC32C of one `CWAL` frame at `pos` in `raw`.
  let hdrSt = probeWalFrameHeaderAtBuf(raw, pos, outHdr, outFrameEnd)
  if hdrSt != wpsValid:
    return hdrSt
  if not frameCrcMatches(raw, pos, pos + WalHeaderSize, outFrameEnd, outHdr.frameCrc):
    return wpsBadCrc
  wpsValid

proc hasValidWalFrameAfterBuf(
    raw: openArray[byte], startPos: int, lastValidSeq: uint64, sinceSeq: uint64 = 0'u64
): bool =
  ## Scans `raw[startPos ..< raw.len]` in bounded linear O(N) CRC work for any
  ## subsequent intact, header-CRC & frame-CRC verified WAL frame whose sequence
  ## strictly follows a skipped/corrupted frame (`seqNo >= lastValidSeq + 2`) AND
  ## exceeds `sinceSeq` (frames `<= sinceSeq` are already superseded by an intact
  ## snapshot and cannot mask live data loss). A frame from a newer format with
  ## a correct header CRC also counts.
  ## Conservatively returns `true` if the CRC scan budget is exhausted so
  ## crafted payloads can never mask mid-WAL corruption as a torn tail.
  var crcBudget = max(ScanBudgetMinBytes, int64(raw.len) * 2'i64)
  let minNextSeq = minNextWalSeq(lastValidSeq, sinceSeq)
  for i in startPos .. (raw.len - WalHeaderSize):
    if not hasMagicAt(raw, i, WalMagic):
      continue
    # A header check costs at most 40 CRC bytes, and the magic cannot overlap
    # itself, so all header checks together cost at most 10 bytes of CRC work
    # for each input byte. The budget bounds the payload CRC work only.
    var hdr: WalHeader
    var frameEnd = 0
    case probeWalFrameHeaderAtBuf(raw, i, hdr, frameEnd)
    of wpsUnsupported:
      return true
    of wpsValid:
      if hdr.seqNo < minNextSeq:
        continue
    else:
      continue
    let payloadStart = i + WalHeaderSize
    let work = int64(WalHdrCrcSpan + (frameEnd - payloadStart))
    if work > crcBudget:
      return true # Budget exhausted -> conservatively refuse silent truncation!
    crcBudget -= work
    if frameCrcMatches(raw, i, payloadStart, frameEnd, hdr.frameCrc) and
        validateOpsPayload(raw, payloadStart, frameEnd) != wocMalformed:
      return true
  false

proc decodeWalFrames*(
    raw: openArray[byte],
    sinceSeq: uint64 = 0'u64,
    stopAtSeq: uint64 = high(uint64),
): WalDecodeResult =
  ## Sequentially decodes WAL frames from `raw`. Stops cleanly on EOF or on any
  ## truncated/corrupted frame, using the per-frame `headerCrc` to distinguish
  ## a genuine torn tail (`truncatedTail = true`, `corruptMiddle = false`) from
  ## mid-WAL corruption (`corruptMiddle = true`) without scanning payload bytes
  ## of genuinely truncated tail frames. A frame from a newer format, or a frame
  ## of a different lineage, stops the decode with `unsupported = true` or
  ## `mixedLineage = true`. These flags never set `truncatedTail`.
  var pos = 0
  var lastSeenSeq = 0'u64
  while pos < raw.len:
    let frameStart = pos
    var hdr: WalHeader
    var frameEnd = 0
    case probeWalFrameAtBuf(raw, frameStart, hdr, frameEnd)
    of wpsTruncHeader, wpsTruncPayload, wpsPlatformLimit, wpsEof:
      # Truncated header, or header CRC passed -> proven torn tail.
      result.truncatedTail = true
      result.corruptMiddle = false
      break
    of wpsUnsupported:
      result.unsupported = true
      break
    of wpsBadHeader:
      result.truncatedTail = true
      result.corruptMiddle = hasValidWalFrameAfterBuf(raw, frameStart + 1, lastSeenSeq, sinceSeq)
      break
    of wpsBadCrc:
      result.truncatedTail = true
      if frameEnd < raw.len:
        result.corruptMiddle = hasValidWalFrameAfterBuf(raw, frameEnd, lastSeenSeq, sinceSeq)
      break
    of wpsValid:
      discard

    # Decode ops inside the verified payload (bound opCount before allocating).
    let payloadStart = frameStart + WalHeaderSize
    var ops: seq[WalOp]
    case decodeWalFrameOps(raw, payloadStart, frameEnd, ops)
    of wocUnsupported:
      result.unsupported = true
      break
    of wocMalformed:
      result.truncatedTail = true
      if frameEnd < raw.len:
        result.corruptMiddle = hasValidWalFrameAfterBuf(raw, frameEnd, lastSeenSeq, sinceSeq)
      break
    of wocValid:
      discard

    if hdr.lineageId != 0'u64:
      if result.lineageId == 0'u64:
        result.lineageId = hdr.lineageId
      elif hdr.lineageId != result.lineageId:
        result.mixedLineage = true
        break
    pos = frameEnd
    result.validBytes = pos
    if result.firstSeq == 0'u64:
      result.firstSeq = hdr.seqNo
    result.lastSeq = hdr.seqNo
    if hdr.seqNo > lastSeenSeq:
      lastSeenSeq = hdr.seqNo
    if hdr.seqNo > sinceSeq and hdr.seqNo <= stopAtSeq:
      result.frames.add(
        WalFrame(
          seqNo: hdr.seqNo,
          lineageId: hdr.lineageId,
          timestampNs: hdr.timestampNs,
          ops: ops,
          fileOff: int64(frameStart),
          frameLen: frameEnd - frameStart,
        )
      )

proc sliceWalFramesAfter*(
    raw: openArray[byte],
    sinceSeq: uint64,
    index: openArray[WalFrameIndexEntry] = [],
    stopAtSeq = high(uint64),
    maxBytes = 0'i64,
    checkOnly = false,
): tuple[
    bytes: seq[byte], bytesLen: int, firstSeq: uint64, lastSeq: uint64,
    slicedFirstSeq: uint64, budgetCut: bool,
] =
  ## Extracts raw encoded WAL bytes for all intact frames with
  ## `sinceSeq < seqNo <= stopAtSeq` (for replication streaming with zero
  ## re-encoding), also reporting the total matched byte length `bytesLen`, the
  ## first and last intact sequence numbers read from `raw`, and the first
  ## exported seq. With `maxBytes > 0`, stops before a frame that would make the
  ## output larger than `maxBytes`, always exporting at least one frame
  ## (`budgetCut = true` when it stops so). With `checkOnly = true`, validates
  ## in place without copying into `bytes` so callers can move `raw` zero-copy.
  var pos = 0
  while pos + WalHeaderSize <= raw.len:
    let frameStart = pos
    var hdr: WalHeader
    var frameEnd = 0
    if probeWalFrameAtBuf(raw, frameStart, hdr, frameEnd) != wpsValid:
      break
    let seqNo = hdr.seqNo
    # A stale prefix may precede the requested range after compaction. Once
    # the range starts, every frame must be the immediate successor.
    if result.slicedFirstSeq != 0'u64 and seqNo != result.lastSeq + 1'u64:
      break
    # A valid frame from another log can have the expected sequence number.
    # The index covers consecutive frames starting after the snapshot.
    if seqNo > sinceSeq and index.len > 0:
      if seqNo < index[0].seqNo or seqNo - index[0].seqNo >= uint64(index.len):
        break
      let entry = index[int(seqNo - index[0].seqNo)]
      if entry.seqNo != seqNo or entry.frameLen != frameEnd - frameStart or
          entry.frameCrc != hdr.frameCrc or entry.lineageId != hdr.lineageId:
        break
    if seqNo > sinceSeq:
      if seqNo > stopAtSeq:
        break
      if maxBytes > 0'i64 and result.bytesLen > 0 and
          int64(result.bytesLen) + int64(frameEnd - frameStart) > maxBytes:
        result.budgetCut = true
        break
    if result.firstSeq == 0'u64:
      result.firstSeq = seqNo
    result.lastSeq = seqNo
    if seqNo > sinceSeq:
      if result.slicedFirstSeq == 0'u64:
        result.slicedFirstSeq = seqNo
      result.bytesLen += frameEnd - frameStart
      if not checkOnly:
        result.bytes.appendRaw(raw.toOpenArray(frameStart, frameEnd - 1))
    pos = frameEnd

# --- Snapshot ----------------------------------------------------------------

proc encodeSnapshotHeader*(
    lineageId, lastFrameSeq: uint64, modRev = 0'u64
): array[SnapHeaderSize, byte] =
  ## Encodes the 40-byte v2 snapshot header, including `modRev` and its header CRC.
  storeMagic(result, 0, SnapMagic)
  storeU32LE(result, SnapVersionPos, SnapFormatVersion)
  storeU32LE(result, SnapFlagsPos, 0'u32)
  storeU64LE(result, SnapLineagePos, lineageId)
  storeU64LE(result, SnapSeqPos, lastFrameSeq)
  storeU64LE(result, SnapModRevPos, modRev)
  storeU32LE(result, SnapHdrCrcSpan, crc32c(result.toOpenArray(0, SnapHdrCrcSpan - 1)))

proc isValidV1SnapshotHeader(hdrBytes: openArray[byte]): bool {.inline.} =
  ## Recognizes a 0.1.0 32-byte `CSNP` v1 header (`magic`, `ver=1`, `flags=0`,
  ## `lineageId`, `lastFrameSeq`, 28-byte CRC at offset 28) so 0.2.0 reports
  ## `cowUnsupportedFormat` cleanly instead of `cowBitRot` or truncation.
  hdrBytes.len >= SnapV1HeaderSize and
    hasMagicAt(hdrBytes, 0, SnapMagic) and
    loadU32LE(hdrBytes, SnapVersionPos) == 1'u32 and
    loadU32LE(hdrBytes, SnapFlagsPos) == 0'u32 and
    crc32c(hdrBytes.toOpenArray(0, SnapV1HdrCrcSpan - 1)) == loadU32LE(hdrBytes, SnapV1HdrCrcSpan)

proc checkSnapshotHeader*(
    hdrBytes: openArray[byte], outHdr: var SnapshotHeader
): Result[void, CowError] =
  ## Checks a snapshot header in this order: magic, header CRC, version and
  ## flags, sequence number. Returns `cowUnsupportedFormat` for an unknown
  ## version (including 0.1.0 v1 32-byte snapshots) or unknown flags behind a
  ## correct header CRC.
  if hdrBytes.len < SnapV1HeaderSize:
    return err(snapTooShortErr())
  if not hasMagicAt(hdrBytes, 0, SnapMagic):
    return err(cowErr(cowCorrupt, "invalid snapshot magic"))
  if hdrBytes.len < SnapHeaderSize:
    if isValidV1SnapshotHeader(hdrBytes):
      return err(cowErr(cowUnsupportedFormat, "unsupported snapshot format (version 1, flags 0)"))
    return err(snapTooShortErr())
  if crc32c(hdrBytes.toOpenArray(0, SnapHdrCrcSpan - 1)) != loadU32LE(hdrBytes, SnapHdrCrcSpan):
    if isValidV1SnapshotHeader(hdrBytes):
      return err(cowErr(cowUnsupportedFormat, "unsupported snapshot format (version 1, flags 0)"))
    return err(cowErr(cowBitRot, "snapshot header checksum mismatch"))
  let ver = loadU32LE(hdrBytes, SnapVersionPos)
  let flags = loadU32LE(hdrBytes, SnapFlagsPos)
  if ver != SnapFormatVersion or flags != 0'u32:
    return err(
      cowErr(
        cowUnsupportedFormat,
        "unsupported snapshot format (version " & $ver & ", flags " & $flags & ")",
      )
    )
  let lastSeq = loadU64LE(hdrBytes, SnapSeqPos)
  if lastSeq == high(uint64):
    return err(cowErr(cowCorrupt, "corrupted snapshot header"))
  outHdr = SnapshotHeader(
    lineageId: loadU64LE(hdrBytes, SnapLineagePos),
    lastFrameSeq: lastSeq,
    modRev: loadU64LE(hdrBytes, SnapModRevPos),
  )
  ok()

proc encodeSnapshot*(
    lastFrameSeq: uint64,
    blocks: openArray[seq[byte]],
    entries: openArray[SnapEntry],
    lineageId = 0'u64,
    modRev = 0'u64,
): Result[seq[byte], CowError] =
  ## Encodes a deduplicated point-in-time snapshot with a trailing CRC32C
  ## of the header fields and the body (see `snapshotBodyCrc`). Cloned keys
  ## share one physical block index on disk.
  if lastFrameSeq == high(uint64):
    return err(snapSeqRangeErr())
  if uint64(blocks.len) > uint64(high(uint32)) or uint64(entries.len) > uint64(high(uint32)):
    return err(snapCountLimitErr())
  var estBytes = uint64(SnapMinSize)
  for b in blocks:
    if uint64(b.len) > uint64(high(uint32)):
      return err(cowErr(cowFull, "snapshot block exceeds 4 GiB limit"))
    estBytes += 4'u64 + uint64(b.len)
  var effModRev = modRev
  for e in entries:
    if uint64(e.key.len) > uint64(high(uint32)):
      return err(snapKeyTooLongErr())
    if uint64(e.blockIdx) >= uint64(blocks.len):
      return err(cowErr(cowInvalidArg, "snapshot block index out of range"))
    if e.version > effModRev:
      effModRev = e.version
    estBytes += SnapEntryWireOverhead + uint64(e.key.len)
  if estBytes > uint64(high(int)):
    return err(cowErr(cowFull, "snapshot exceeds addressable memory"))

  var res = newSeqOfCap[byte](int(estBytes))
  res.appendRaw(encodeSnapshotHeader(lineageId, lastFrameSeq, effModRev))
  res.appendU32LE(uint32(blocks.len))
  for b in blocks:
    res.appendU32LE(uint32(b.len))
    res.appendRaw(b)
  res.appendU32LE(uint32(entries.len))
  for e in entries:
    res.appendU32LE(uint32(e.key.len))
    res.appendRaw(e.key)
    res.appendU64LE(e.version)
    res.appendU32LE(e.blockIdx)
  res.appendU32LE(0'u32)
  storeU32LE(res, res.len - 4, snapshotBodyCrc(res))
  ok(res)

proc storedSnapshotCrc*(raw: openArray[byte]): uint32 {.inline.} =
  ## Read the checksum of an encoded or already verified snapshot.
  if raw.len >= 4:
    result = loadU32LE(raw, raw.len - 4)

proc verifySnapshotCrc*(
    raw: openArray[byte], outHdr: var SnapshotHeader
): Result[uint32, CowError] =
  ## Check the header (decoding it into `outHdr`) and the whole image without
  ## allocating a decoded copy of its blocks.
  ?checkSnapshotHeader(raw, outHdr)
  if raw.len < SnapMinSize:
    return err(snapTooShortErr())
  let actualCrc = snapshotBodyCrc(raw)
  if actualCrc != storedSnapshotCrc(raw):
    return err(snapChecksumErr())
  ok(actualCrc)

func snapPlatformLimitErr*(what: string): CowError =
  ## A valid image that this build cannot hold in memory (a 32-bit `int`) is
  ## not damage, so it is `cowUnsupportedFormat` and never `cowCorrupt`.
  cowErr(cowUnsupportedFormat, SnapLoadPrefix & what & " exceeds this platform's size limit")

type
  SnapMemReader* = object
    data: ptr UncheckedArray[byte]
    pos: int
    limit: int

func initSnapMemReader*(raw: openArray[byte], startPos, limitPos: int): SnapMemReader {.inline.} =
  SnapMemReader(
    data: if raw.len > 0: cast[ptr UncheckedArray[byte]](unsafeAddr raw[0]) else: nil,
    pos: startPos,
    limit: limitPos,
  )

func remaining*(r: SnapMemReader): int64 {.inline.} =
  int64(r.limit - r.pos)

proc readExact*(r: var SnapMemReader, dst: ptr byte, n: int): Result[void, CowError] {.inline, gcsafe.} =
  if n < 0 or int64(n) > r.remaining():
    return err(snapBodyTruncatedErr())
  if n > 0:
    copyMem(dst, addr r.data[r.pos], n)
    r.pos += n
  ok()

proc readU32*(r: var SnapMemReader): Result[uint32, CowError] {.inline, gcsafe.} =
  if r.pos + 4 > r.limit:
    return err(snapBodyTruncatedErr())
  let v = loadU32LE(toOpenArray(r.data, 0, r.limit - 1), r.pos)
  r.pos += 4
  ok(v)

proc readU64*(r: var SnapMemReader): Result[uint64, CowError] {.inline, gcsafe.} =
  if r.pos + 8 > r.limit:
    return err(snapBodyTruncatedErr())
  let v = loadU64LE(toOpenArray(r.data, 0, r.limit - 1), r.pos)
  r.pos += 8
  ok(v)

template returnIfReadIoErr*(res: untyped, errPrefix: static[string]) =
  ## Propagates OS read errors with their original kind and `osCode`, keeping
  ## only framing/truncation errors as `cowCorrupt`.
  if res.isErr and res.error.kind != cowCorrupt:
    return err(cowErr(res.error.kind, errPrefix & res.error.msg, res.error.osCode))

template readSnapshotBlockCount*(
    rd: untyped,
    errPrefix: static[string],
    blockCountOut: untyped,
) =
  ## Reads and bounds-checks the `CSNP` block count header.
  ## Returns `err(cowCorrupt)` from the enclosing proc on failure.
  let bcRes = rd.readU32()
  returnIfReadIoErr(bcRes, errPrefix)
  if bcRes.isErr:
    return err(cowErr(cowCorrupt, errPrefix & "corrupted snapshot header"))
  if int64(bcRes.value) > rd.remaining() div 4'i64:
    return err(cowErr(cowCorrupt, errPrefix & "snapshot block count exceeds payload size"))
  let blockCountOut = bcRes.value

template walkSnapshotBlocks*(
    rd: untyped,
    errPrefix: static[string],
    blockCount: uint32,
    valLenSym: untyped,
    onBlock: untyped,
) =
  ## Shared `CSNP` block-section walker over any reader providing `remaining()`,
  ## `readU32()`, `readExact(dst, n)`, and (optionally) `skip(n)`.
  ## Returns `err(cowCorrupt)` from the enclosing proc on a truncated or invalid length.
  for _ in 0'u32 ..< blockCount:
    let vlRes = rd.readU32()
    returnIfReadIoErr(vlRes, errPrefix)
    if vlRes.isErr or int64(vlRes.value) > rd.remaining():
      return err(cowErr(cowCorrupt, errPrefix & "corrupted snapshot block"))
    let valLenSym = vlRes.value
    onBlock

template readSnapshotEntryCount*(
    rd: untyped,
    errPrefix: static[string],
    entryCountOut: untyped,
) =
  ## Reads and bounds-checks the `CSNP` entry count header.
  ## Returns `err(cowCorrupt)` from the enclosing proc on failure.
  let ecRes = rd.readU32()
  returnIfReadIoErr(ecRes, errPrefix)
  if ecRes.isErr:
    return err(cowErr(cowCorrupt, errPrefix & "corrupted snapshot entry count"))
  if int64(ecRes.value) > rd.remaining() div int64(SnapEntryWireOverhead):
    return err(cowErr(cowCorrupt, errPrefix & "snapshot entry count exceeds payload size"))
  let entryCountOut = ecRes.value

template walkSnapshotEntries*(
    rd: untyped,
    errPrefix: static[string],
    blockCount: uint32,
    entryCount: uint32,
    idxSym, keySym, verSym, blkIdxSym: untyped,
    onEntry: untyped,
) =
  ## Shared `CSNP` entry-section walker checking key length, platform limit,
  ## version, and `blockIdx < blockCount` before invoking `onEntry`.
  ## Returns `err(...)` from the enclosing proc on read, format, or platform-limit failure.
  for idxSym in 0'u32 ..< entryCount:
    let klRes = rd.readU32()
    returnIfReadIoErr(klRes, errPrefix)
    if klRes.isErr or int64(klRes.value) > rd.remaining():
      return err(cowErr(cowCorrupt, errPrefix & "corrupted snapshot entry"))
    if uint64(klRes.value) > uint64(high(int)):
      return err(snapPlatformLimitErr("snapshot key"))
    let kLen = int(klRes.value)
    var keySym = newString(kLen)
    if kLen > 0:
      ?rd.readExact(cast[ptr byte](addr keySym[0]), kLen)
    let verRes = rd.readU64()
    returnIfReadIoErr(verRes, errPrefix)
    if verRes.isErr:
      return err(cowErr(cowCorrupt, errPrefix & "corrupted snapshot entry"))
    let biRes = rd.readU32()
    returnIfReadIoErr(biRes, errPrefix)
    if biRes.isErr or biRes.value >= blockCount:
      return err(cowErr(cowCorrupt, errPrefix & "corrupted snapshot entry"))
    let verSym = verRes.value
    let blkIdxSym = biRes.value
    onEntry

template checkSnapshotNoTrailing*(rd: untyped, errPrefix: static[string]) =
  ## Verifies no unread bytes remain before the 4-byte snapshot CRC footer.
  ## Returns `err(cowCorrupt)` from the enclosing proc if trailing bytes exist.
  if rd.remaining() != 0'i64:
    return err(cowErr(cowCorrupt, errPrefix & "snapshot trailing bytes"))

proc decodeSnapshot*(raw: openArray[byte]): Result[DecodedSnapshot, CowError] =
  ## Verifies the header, the whole-file CRC32C, and decodes a deduplicated
  ## binary snapshot image. Bounds all counts against remaining bytes before
  ## allocating.
  var hdr: SnapshotHeader
  discard ?verifySnapshotCrc(raw, hdr)
  var rd = initSnapMemReader(raw, SnapHeaderSize, raw.len - 4)

  readSnapshotBlockCount(rd, "", blockCount)
  var blocks = newSeqOfCap[seq[byte]](int(blockCount))
  walkSnapshotBlocks(rd, "", blockCount, valLenU):
    let valLen = int(valLenU)
    var data = newSeq[byte](valLen)
    if valLen > 0:
      ?rd.readExact(addr data[0], valLen)
    blocks.add(move(data))

  readSnapshotEntryCount(rd, "", entryCount)
  var entries = newSeqOfCap[SnapEntry](int(entryCount))
  var seenKeys = initHashSet[string]()
  var maxVer = hdr.modRev
  walkSnapshotEntries(rd, "", blockCount, entryCount, i, key, kVer, blkIdx):
    discard i
    if key in seenKeys:
      return err(snapDupKeyErr())
    seenKeys.incl(key)
    if kVer > maxVer:
      maxVer = kVer
    entries.add(SnapEntry(key: key, version: kVer, blockIdx: blkIdx))

  checkSnapshotNoTrailing(rd, "")
  ok(
    DecodedSnapshot(
      lineageId: hdr.lineageId,
      lastFrameSeq: hdr.lastFrameSeq,
      modRev: maxVer,
      blocks: blocks,
      entries: entries,
    )
  )
