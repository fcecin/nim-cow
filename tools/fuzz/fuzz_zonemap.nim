## LLVM libFuzzer target: `cow/zonemap` RFC 8949 CBOR manifest decoder, Parquet
## split-block Bloom filter, and encode/decode round trip.
##
## Byte 0 mod 3 selects the mode:
## * 0: the other bytes are a whole manifest for `decodeZoneMaps`.
## * 1: the other bytes are the `maps` item after a valid version 1 head.
## * 2: the other bytes give values for two Bloom filters. A word-level
##   reference of the Parquet specification checks each bit, and `merge` keeps
##   each value.

import cow
import cow/zonemap

proc NimMain() {.importc.}
proc cAbort() {.importc: "abort", header: "<stdlib.h>".}
var inited = false

const ReferenceSalts = [
  0x47b6137b'u32, 0x44974d91'u32, 0x8824ad5b'u32, 0xa2b7289d'u32,
  0x705495c7'u32, 0x2df1424b'u32, 0x9efc4947'u32, 0x5c6bfb31'u32,
]

proc manifestHead(): seq[byte] =
  ## `{"format": "cow-zonemap", "version": 1, "maps": ` with no `maps` item.
  result = encodeZoneMaps([])
  doAssert result[^1] == 0x80'u8
  result.setLen(result.len - 1)

proc checkManifest(buf: openArray[byte]) =
  let dec = decodeZoneMaps(buf)
  if dec.isErr:
    doAssert dec.error.kind in {cowCorrupt, cowUnsupportedFormat}, $dec.error
    return
  let maps = dec.value
  var q = ZoneQuery(
    hasMinInt: true, minInt: -50'i64,
    hasMaxInt: true, maxInt: 100'i64,
    hasMinKey: true, minKey: "a",
    hasMaxKey: true, maxKey: "z",
  )
  q.addFieldEq("tag", "urgent")
  q.addFieldIn("acct", ["alice", "bob"])
  q.addFieldEq("missing", "x")
  for zm in maps:
    discard zm.matches(q)
  discard pruneSegments(maps, q)
  # A decoded manifest encodes to canonical bytes that decode to the same maps.
  let reEnc = encodeZoneMaps(maps)
  let reDec = decodeZoneMaps(reEnc)
  doAssert reDec.isOk, $reDec.error
  doAssert reDec.value == maps
  doAssert encodeZoneMaps(reDec.value) == reEnc
  doAssert cowCborToJson(reEnc).isOk
  doAssert cowCborToDiag(reEnc).isOk

proc referenceInsert(words: var seq[uint32], numBlocks: int, value: openArray[byte]) =
  ## The insert of the Parquet specification, with `uint32` words.
  let h = xxHash64(value)
  let blk = int(((h shr 32) * uint64(numBlocks)) shr 32)
  let key = uint32(h and 0xFFFF_FFFF'u64)
  for i in 0 ..< 8:
    let w = blk * 8 + i
    words[w] = words[w] or (1'u32 shl ((key * ReferenceSalts[i]) shr 27))

proc checkBloom(body: openArray[byte]) =
  if body.len == 0:
    return
  let blocks = 1 + int(body[0] and 0x0F'u8)
  var values: seq[seq[byte]]
  var cur: seq[byte]
  for i in 1 ..< body.len:
    if body[i] == 0'u8:
      values.add(cur)
      cur.setLen(0)
    else:
      cur.add(body[i])
  values.add(cur)

  var a = initBloom(blocks * BloomBlockBits)
  var b = initBloom(blocks * BloomBlockBits)
  doAssert a.numBlocks == blocks and a.bits.len == blocks * BloomBlockBytes
  var refA = newSeq[uint32](blocks * 8)
  var refAll = newSeq[uint32](blocks * 8)
  for i, v in values:
    if i mod 2 == 0:
      a.add(v)
      refA.referenceInsert(blocks, v)
    else:
      b.add(v)
    refAll.referenceInsert(blocks, v)
  for w in 0 ..< refA.len:
    var got = 0'u32
    for j in 0 ..< 4:
      got = got or (uint32(a.bits[w * 4 + j]) shl (8 * j))
    doAssert got == refA[w]
  for i, v in values:
    doAssert (if i mod 2 == 0: a else: b).mightContain(v)
    doAssert (if i mod 2 == 0: a else: b).mightContain(cowString(v))

  let before = a
  var wider = initBloom((blocks + 1) * BloomBlockBits)
  doAssert a.merge(wider).isErr and a == before
  doAssert a.merge(b).isOk
  doAssert a.setBits <= 8 * values.len
  for w in 0 ..< refAll.len:
    var got = 0'u32
    for j in 0 ..< 4:
      got = got or (uint32(a.bits[w * 4 + j]) shl (8 * j))
    doAssert got == refAll[w]
  for v in values:
    doAssert a.mightContain(v)

proc runMode(mode: byte, body: openArray[byte]) =
  case mode mod 3
  of 0:
    checkManifest(body)
  of 1:
    checkManifest(manifestHead() & @body)
  else:
    checkBloom(body)

proc runOne(raw: openArray[byte]) =
  if raw.len == 0:
    checkManifest(raw)
  else:
    runMode(raw[0], raw.toOpenArray(1, raw.len - 1))

proc LLVMFuzzerTestOneInput(data: ptr UncheckedArray[byte], size: csize_t): cint {.exportc, cdecl.} =
  if not inited:
    inited = true
    NimMain()
  try:
    if size > 0:
      runOne(toOpenArray(data, 0, int(size) - 1))
    else:
      var empty: array[0, byte]
      runOne(empty)
  except CatchableError as e:
    stderr.writeLine("UNHANDLED CatchableError: " & e.msg)
    cAbort()
  except Defect as d:
    stderr.writeLine("UNHANDLED Defect: " & d.msg)
    cAbort()
  0
