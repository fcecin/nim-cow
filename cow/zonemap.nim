## Per-segment zone maps and Bloom filters (`cow/zonemap.nim`).
##
## A `SegmentZoneMap` stores compact per-segment statistics for `cow/segments`
## cold archives so queries can prune segments in RAM before touching disk:
##
## * Record count (`recordCount`), integer range `[minInt, maxInt]` (e.g.,
##   timestamps or block heights), bytewise key range `[minKey, maxKey]`, and
##   named field Bloom filters (e.g., `topic`, `sender`, `hash`).
## * `matches` and `pruneSegments` evaluate a `ZoneQuery` (range overlap plus
##   ANDed `IN` Bloom probes) with zero false negatives: a segment is skipped
##   only when its zone map proves no record can match.
## * `BloomFilter` implements the Apache Parquet Split-Block Bloom Filter (SBBF)
##   using `xxHash64` (seed `0`), setting 8 bits inside a single 256-bit block
##   with no integer division. `BloomFilter.bits` matches the Parquet SBBF byte
##   layout directly.
## * Each zone map records its segment's `.dat` byte length (`segByteLen`) and
##   content fingerprint (`segFingerprint`). If the segment grows or is replaced,
##   `loadZoneMaps` and `pruneSegments` mark the map `stale = true`, forcing a
##   conservative scan.
## * `encodeZoneMaps` writes an RFC 8949 CBOR manifest (`cow/codec`) readable
##   schema-free via `cowCborToJson` and `cowCborToDiag`. `saveZoneMaps` and
##   `loadZoneMaps` store it in a CRC32C-framed `meta_<name>.meta` file with
##   crash-atomic rename + `fsyncDir`.
##
## Manifest schema: `{"format": "cow-zonemap", "version": 1, "maps": [...]}`
## where each entry mirrors `SegmentZoneMap`:
##
## ```
## {"format": "cow-zonemap", "version": 1, "maps": [{"segId": 7,
##   "segByteLen": 4120, "segFingerprint": 9284730185520961641,
##   "recordCount": 50, "hasIntRange": true, "minInt": 0, "maxInt": 490,
##   "hasKeyRange": false, "minKey": "", "maxKey": "",
##   "blooms": [{"field": "topic", "filter": {"bits": h'0000...'}}],
##   "stale": false}]}
## ```
##
## Unknown fields are skipped on decode. Additive fields that older readers can
## safely ignore keep `version = 1`; changes that could cause an older reader to
## wrongly skip a segment increment `version`.

{.push raises: [].}

import std/[bitops, math, sets, tables]
import results
import ./[codec, segments, types]
import ./private/endian

export results

const
  BloomBlockBytes* = 32
    ## The size of one split-block Bloom filter block: 8 words of 32 bits.
  BloomBlockBits* = BloomBlockBytes * 8
    ## The number of bits in one block (256).
  MaxBloomBlocks* = 1 shl 20
    ## The maximum number of blocks in one `BloomFilter` (32 MiB). `initBloom`
    ## clamps to this limit, and the zone map codec refuses a larger filter.
  MaxBloomBits* = MaxBloomBlocks * BloomBlockBits
    ## The maximum number of bits in one `BloomFilter` (`1 shl 28`).
  MaxSizedBloomBlocks = 1 shl 16
    ## Maximum number of blocks `initBloomFor` allocates (2 MiB).
  ParquetBloomSalts = [
    0x47b6137b'u32, 0x44974d91'u32, 0x8824ad5b'u32, 0xa2b7289d'u32,
    0x705495c7'u32, 0x2df1424b'u32, 0x9efc4947'u32, 0x5c6bfb31'u32,
  ]
    ## The 8 odd salts of the Parquet split-block Bloom filter. Salt `i` sets
    ## the bit of word `i` in a block.
  XxhPrime1 = 0x9E3779B185EBCA87'u64
  XxhPrime2 = 0xC2B2AE3D27D4EB4F'u64
  XxhPrime3 = 0x165667B19E3779F9'u64
  XxhPrime4 = 0x85EBCA77C2B2AE63'u64
  XxhPrime5 = 0x27D4EB2F165667C5'u64
  ZoneMapFormat = "cow-zonemap"
  ZoneMapVersion = 1'u64

type
  BloomFilter* = object
    ## The split-block Bloom filter (SBBF) of the Apache Parquet specification.
    ##
    ## `bits` holds `numBlocks` blocks of `BloomBlockBytes` bytes. Each block
    ## is 8 little-endian `uint32` words. To add or find a value, the filter
    ## computes `h = xxHash64(value)`. The high 32 bits of `h` select the block
    ## `((h shr 32) * numBlocks) shr 32`. The low 32 bits `k` select one bit
    ## in each word `i`, the bit `(k * salt[i]) shr 27`. Thus a value sets
    ## 8 bits in one block.
    ##
    ## A filter is valid when `bits.len` is a multiple of `BloomBlockBytes`,
    ## from `BloomBlockBytes` to `MaxBloomBlocks * BloomBlockBytes`.
    ## `mightContain` returns `true` for a filter that is not valid.
    bits*: seq[byte]

  FieldBloom* = object
    ## Named per-field Bloom filter attached to a `SegmentZoneMap`.
    field*: string
    filter*: BloomFilter

  SegmentZoneMap* = object
    ## Compact per-segment min/max statistics and Bloom filters for segment pruning.
    ##
    ## The field names are the keys of the CBOR manifest of `encodeZoneMaps`.
    ## A decoder gives the zero value to a field that it does not find. Thus a
    ## field rename changes the saved format and needs a new manifest
    ## `version`. For example, a saved stale map that loses its `stale` field
    ## loads as a map that is not stale.
    segId*: uint64
    segByteLen*: uint64     ## `.dat` byte size when this zone map was built/saved (`0` = untracked).
    segFingerprint*: uint64 ## Content fingerprint from `SegmentStore.segmentFingerprint` (`0` = untracked).
    recordCount*: uint32
    hasIntRange*: bool
    minInt*: int64
    maxInt*: int64
    hasKeyRange*: bool
    minKey*: string
    maxKey*: string
    blooms*: seq[FieldBloom]
    stale*: bool ## Incomplete or outdated statistics force a scan until the map is rebuilt.

  ZoneFieldClause* = object
    ## Single `field IN values` Bloom predicate (matches if ANY value may exist).
    field*: string
    values*: seq[string]

  ZoneQuery* = object
    ## Query predicate evaluated against `SegmentZoneMap`s (ranges + ANDed field clauses).
    hasMinInt*: bool
    minInt*: int64
    hasMaxInt*: bool
    maxInt*: int64
    maxIntExclusive*: bool
    hasMinKey*: bool
    minKey*: string
    hasMaxKey*: bool
    maxKey*: string
    maxKeyExclusive*: bool
    clauses*: seq[ZoneFieldClause] ## All clauses are ANDed together.

# --- xxHash64 ----------------------------------------------------------------

func rotl64(x: uint64, r: static int): uint64 {.inline.} =
  (x shl r) or (x shr (64 - r))

func xxhRound(acc, input: uint64): uint64 {.inline.} =
  rotl64(acc + input * XxhPrime2, 31) * XxhPrime1

func xxhMergeRound(acc, v: uint64): uint64 {.inline.} =
  (acc xor xxhRound(0'u64, v)) * XxhPrime1 + XxhPrime4

func xxHash64*(data: openArray[byte], seed = 0'u64): uint64 =
  ## Computes the XXH64 hash of `data` with `seed` (platform-independent).
  ## `BloomFilter` uses `seed = 0`, matching Apache Parquet.
  let n = data.len
  var i = 0
  var h: uint64
  if n >= 32:
    var
      v1 = seed + XxhPrime1 + XxhPrime2
      v2 = seed + XxhPrime2
      v3 = seed
      v4 = seed - XxhPrime1
    while i + 32 <= n:
      v1 = xxhRound(v1, loadU64LE(data, i))
      v2 = xxhRound(v2, loadU64LE(data, i + 8))
      v3 = xxhRound(v3, loadU64LE(data, i + 16))
      v4 = xxhRound(v4, loadU64LE(data, i + 24))
      i += 32
    h = rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18)
    h = xxhMergeRound(h, v1)
    h = xxhMergeRound(h, v2)
    h = xxhMergeRound(h, v3)
    h = xxhMergeRound(h, v4)
  else:
    h = seed + XxhPrime5
  h += uint64(n)
  while i + 8 <= n:
    h = rotl64(h xor xxhRound(0'u64, loadU64LE(data, i)), 27) * XxhPrime1 + XxhPrime4
    i += 8
  if i + 4 <= n:
    h = rotl64(h xor (uint64(loadU32LE(data, i)) * XxhPrime1), 23) * XxhPrime2 + XxhPrime3
    i += 4
  while i < n:
    h = rotl64(h xor (uint64(data[i]) * XxhPrime5), 11) * XxhPrime1
    inc i
  h = (h xor (h shr 33)) * XxhPrime2
  h = (h xor (h shr 29)) * XxhPrime3
  h xor (h shr 32)

# --- Parquet split-block Bloom filter ----------------------------------------

func isValidBloomLen(byteLen: int): bool {.inline.} =
  byteLen >= BloomBlockBytes and byteLen <= MaxBloomBlocks * BloomBlockBytes and
    byteLen mod BloomBlockBytes == 0

func numBlocks*(bf: BloomFilter): int {.inline.} =
  ## Returns the number of whole 256-bit blocks in `bf`.
  bf.bits.len div BloomBlockBytes

func numBits*(bf: BloomFilter): int {.inline.} =
  ## Returns the number of bits in the whole blocks of `bf`.
  bf.numBlocks * BloomBlockBits

iterator maskBytes(h: uint64, numBlocks: int): tuple[index: int, mask: byte] =
  ## Yields the index in `bits` and the bit mask of the 8 bits of hash `h`.
  ## Bit `p` of the little-endian word `i` is bit `p and 7` of the byte
  ## `i * 4 + p shr 3` of the block.
  # Lemire fast range: `(h shr 32) < 2^32`, so the block is below `numBlocks`.
  let base = int(((h shr 32) * uint64(numBlocks)) shr 32) * BloomBlockBytes
  let k = uint32(h and 0xFFFF_FFFF'u64)
  for i in 0 ..< ParquetBloomSalts.len:
    let bit = (k * ParquetBloomSalts[i]) shr 27
    yield (base + i * 4 + int(bit shr 3), byte(1'u8 shl (bit and 7'u32)))

func initBloom*(numBits = 1024): BloomFilter =
  ## Returns an empty filter with at least `numBits` bits. `numBits` is
  ## clamped to `BloomBlockBits .. MaxBloomBits` and rounded up to whole
  ## 256-bit blocks.
  let wanted = max(BloomBlockBits, min(MaxBloomBits, numBits))
  let blocks = (wanted + BloomBlockBits - 1) div BloomBlockBits
  BloomFilter(bits: newSeq[byte](blocks * BloomBlockBytes))

func sbbfFalsePositiveRate(load: float64): float64 =
  ## Returns the false-positive probability of a split-block filter that holds
  ## `load` values for each block on average. The number of values in a block
  ## has a Poisson distribution. In a block with `j` values, a probe finds a
  ## set bit in one word with the probability `1 - (31/32)^j`, and it tests
  ## 8 words.
  let last = int(load + 12.0 * sqrt(load) + 20.0)
  var poisson = exp(-load) # The probability of 0 values in a block.
  var clear = 1.0 # (31/32)^j
  for j in 1 .. last:
    poisson *= load / float64(j)
    clear *= 31.0 / 32.0
    let word = 1.0 - clear
    let word2 = word * word
    let word4 = word2 * word2
    result += poisson * word4 * word4

func sbbfMaxLoad(fpRate: float64): float64 =
  ## Returns the largest mean items-per-block keeping the false-positive rate at
  ## or below `fpRate` via bisection (~24.3 items/block = 10.5 bits/item at 1%).
  var lo = 0.0
  var hi = float64(BloomBlockBits)
  for _ in 0 ..< 64:
    let mid = (lo + hi) * 0.5
    if sbbfFalsePositiveRate(mid) <= fpRate:
      lo = mid
    else:
      hi = mid
  lo

func initBloomFor*(expectedItems: int, fpRate = 0.01): BloomFilter =
  ## Returns an empty filter sized for `expectedItems` distinct values at or
  ## below false-positive rate `fpRate` (default 1%, ~10.5 bits/value per the
  ## Parquet SBBF spec). `fpRate` clamps to `1e-6 .. 0.5` (`NaN`/`Inf` default
  ## to `0.01`), and the result spans `1 .. MaxSizedBloomBlocks` blocks (2 MiB max).
  let n = float64(max(1, expectedItems))
  let safeFp = if classify(fpRate) in {fcNan, fcInf, fcNegInf}: 0.01 else: fpRate
  let p = max(1e-6, min(0.5, safeFp))
  let blocks = ceil(n / sbbfMaxLoad(p))
  let clamped = int(max(1.0, min(float64(MaxSizedBloomBlocks), blocks)))
  BloomFilter(bits: newSeq[byte](clamped * BloomBlockBytes))

proc add*(bf: var BloomFilter, data: openArray[byte]) =
  ## Inserts raw byte slice `data` into Bloom filter `bf`. It does nothing
  ## when `bf` is not valid.
  if not isValidBloomLen(bf.bits.len):
    return
  for (index, mask) in maskBytes(xxHash64(data), bf.numBlocks):
    bf.bits[index] = bf.bits[index] or mask

proc add*(bf: var BloomFilter, s: string) {.inline.} =
  ## Inserts raw string bytes `s` into Bloom filter `bf`.
  if s.len == 0:
    var empty: array[0, byte]
    bf.add(empty)
  else:
    bf.add(s.toOpenArrayByte(0, s.len - 1))

func mightContain*(bf: BloomFilter, data: openArray[byte]): bool =
  ## Returns `false` if `data` is guaranteed absent, or `true` if it may be present.
  ## Conservatively returns `true` for uninitialized or malformed filters.
  if not isValidBloomLen(bf.bits.len):
    return true
  for (index, mask) in maskBytes(xxHash64(data), bf.numBlocks):
    if (bf.bits[index] and mask) == 0'u8:
      return false
  true

func mightContain*(bf: BloomFilter, s: string): bool {.inline.} =
  ## Returns `false` if `s` is guaranteed absent, or `true` if it may be present.
  if s.len == 0:
    var empty: array[0, byte]
    return bf.mightContain(empty)
  bf.mightContain(s.toOpenArrayByte(0, s.len - 1))

proc merge*(dst: var BloomFilter, other: BloomFilter): Result[void, CowError] =
  ## Bitwise-OR merges `other` into `dst`. Then `dst` contains the values of
  ## the two filters. The two filters must be valid and have the same number
  ## of blocks. If not, `merge` returns `cowInvalidArg` and does not change
  ## `dst`.
  if not isValidBloomLen(dst.bits.len) or dst.bits.len != other.bits.len:
    return err(cowErr(cowInvalidArg, "cannot merge Bloom filters with different dimensions"))
  for i in 0 ..< dst.bits.len:
    dst.bits[i] = dst.bits[i] or other.bits[i]
  ok()

func setBits*(bf: BloomFilter): int =
  ## Counts populated bits in `bf`.
  for b in bf.bits:
    result += countSetBits(b)

# --- SegmentZoneMap construction & pruning -----------------------------------

func findBloomIdx(zm: SegmentZoneMap, field: string): int {.inline.} =
  for i in 0 ..< zm.blooms.len:
    if zm.blooms[i].field == field:
      return i
  -1

proc addBloomField*(zm: var SegmentZoneMap, field: string, filter: BloomFilter) =
  ## Attaches or replaces the Bloom filter for `field` on `zm`.
  let idx = zm.findBloomIdx(field)
  if idx >= 0:
    zm.blooms[idx].filter = filter
  else:
    zm.blooms.add(FieldBloom(field: field, filter: filter))

proc initZoneMap*(
    segId: uint64,
    bloomSpecs: openArray[tuple[field: string, expectedItems: int, fpRate: float64]] = [],
): SegmentZoneMap =
  ## Initializes an empty `SegmentZoneMap` for `segId` with optional named Bloom filters.
  ## Duplicate field names in `bloomSpecs` replace the earlier spec.
  result = SegmentZoneMap(segId: segId)
  for spec in bloomSpecs:
    result.addBloomField(spec.field, initBloomFor(spec.expectedItems, spec.fpRate))

proc observeRecord*(zm: var SegmentZoneMap) {.inline.} =
  ## Increments `zm.recordCount` by 1. Use it only for records that are not
  ## passed to `observeLoc`, which counts them itself.
  inc zm.recordCount

proc observeLoc*(zm: var SegmentZoneMap, loc: SegmentLoc) {.inline.} =
  ## Observe each record in append order, starting at the segment header.
  ## Counts the record in `recordCount` (do not also call `observeRecord`).
  ## A gap or a change of segment makes the map stale until it is rebuilt.
  inc zm.recordCount
  let next = if zm.segByteLen == 0: uint64(SegHeaderSize) else: zm.segByteLen
  if loc.segId != zm.segId or loc.incarnation == 0 or uint64(loc.offset) != next or
      zm.segFingerprint != mixSegmentFingerprint(loc.incarnation, zm.segByteLen, loc.tailTruncCount):
    zm.stale = true
    return
  zm.segByteLen = next + uint64(SegRecordHeaderSize) + uint64(loc.len)
  zm.segFingerprint = mixSegmentFingerprint(loc.incarnation, zm.segByteLen, loc.tailTruncCount)

proc stamp*(zm: var SegmentZoneMap, s: SegmentStore) {.inline.} =
  ## Records the current `.dat` byte size AND content fingerprint of `zm.segId`
  ## atomically from `s`.
  let info = s.segmentDataInfo(zm.segId)
  zm.segByteLen = info.size
  zm.segFingerprint = info.fingerprint

proc observeInt*(zm: var SegmentZoneMap, v: int64) {.inline.} =
  ## Updates `zm`'s `[minInt, maxInt]` range to include `v`.
  if not zm.hasIntRange:
    zm.hasIntRange = true
    zm.minInt = v
    zm.maxInt = v
  else:
    if v < zm.minInt: zm.minInt = v
    if v > zm.maxInt: zm.maxInt = v

proc observeKey*(zm: var SegmentZoneMap, k: string) =
  ## Updates `zm`'s lexicographic `[minKey, maxKey]` range to include `k`.
  if not zm.hasKeyRange:
    zm.hasKeyRange = true
    zm.minKey = k
    zm.maxKey = k
  else:
    if k < zm.minKey: zm.minKey = k
    if k > zm.maxKey: zm.maxKey = k

proc observeField*(zm: var SegmentZoneMap, field: string, value: string) =
  ## Adds string `value` to the Bloom filter registered under `field` (no-op if unregistered).
  let idx = zm.findBloomIdx(field)
  if idx >= 0:
    zm.blooms[idx].filter.add(value)

proc observeField*(zm: var SegmentZoneMap, field: string, value: openArray[byte]) =
  ## Adds binary `value` to the Bloom filter registered under `field` (no-op if unregistered).
  let idx = zm.findBloomIdx(field)
  if idx >= 0:
    zm.blooms[idx].filter.add(value)

func addFieldEq*(q: var ZoneQuery, field, value: string) =
  ## Adds an `AND field == value` Bloom probe to `q`.
  q.clauses.add(ZoneFieldClause(field: field, values: @[value]))

func addFieldIn*(q: var ZoneQuery, field: string, values: openArray[string]) =
  ## Adds an `AND field IN values` Bloom probe to `q`.
  q.clauses.add(ZoneFieldClause(field: field, values: @values))

func addFieldEq*(q: var ZoneQuery, field: string, value: openArray[byte]) =
  ## Adds an `AND field == value` Bloom probe for a binary `value` (the same
  ## bytes that `observeField(zm, field, value)` added).
  q.clauses.add(ZoneFieldClause(field: field, values: @[cowString(value)]))

func addFieldIn*(q: var ZoneQuery, field: string, values: openArray[seq[byte]]) =
  ## Adds an `AND field IN values` Bloom probe for binary `values`.
  var vs = newSeqOfCap[string](values.len)
  for v in values:
    vs.add(cowString(v))
  q.clauses.add(ZoneFieldClause(field: field, values: vs))

func overlapsIntRange*(
    zm: SegmentZoneMap,
    minInt: int64,
    maxInt: int64,
    hasMin = true,
    hasMax = true,
    maxExclusive = false,
): bool =
  ## Returns `true` if `zm`'s observed integer range overlaps `[minInt, maxInt]`
  ## (or `[minInt, maxInt)` when `maxExclusive = true`), or if `zm` has no int range.
  if not zm.hasIntRange:
    return true
  if hasMin and zm.maxInt < minInt:
    return false
  if hasMax:
    if maxExclusive:
      if zm.minInt >= maxInt:
        return false
    else:
      if zm.minInt > maxInt:
        return false
  true

func overlapsKeyRange*(
    zm: SegmentZoneMap,
    minKey: string,
    maxKey: string,
    hasMin = true,
    hasMax = true,
    maxExclusive = false,
): bool =
  ## Returns `true` if `zm`'s observed key range overlaps `[minKey, maxKey]`
  ## (or `[minKey, maxKey)` when `maxExclusive = true`), or if `zm` has no key range.
  if not zm.hasKeyRange:
    return true
  if hasMin and zm.maxKey < minKey:
    return false
  if hasMax:
    if maxExclusive:
      if not (zm.minKey < maxKey):
        return false
    else:
      if zm.minKey > maxKey:
        return false
  true

func mightHaveField*(zm: SegmentZoneMap, field, value: string): bool =
  ## Returns `false` if `field`'s Bloom filter proves `value` is absent, or `true`
  ## if it may exist (or if `field` has no Bloom filter registered).
  let idx = zm.findBloomIdx(field)
  if idx >= 0: zm.blooms[idx].filter.mightContain(value) else: true

func mightHaveField*(zm: SegmentZoneMap, field: string, value: openArray[byte]): bool =
  ## Binary overload of `mightHaveField`: `false` only if `field`'s Bloom filter
  ## proves `value` is absent.
  let idx = zm.findBloomIdx(field)
  if idx >= 0: zm.blooms[idx].filter.mightContain(value) else: true

func matches*(zm: SegmentZoneMap, q: ZoneQuery): bool =
  ## Returns `false` if segment `zm` is guaranteed to contain zero matching
  ## records (safe to skip without reading disk), or `true` if it must be scanned.
  ## Stale zone maps (`zm.stale == true`) always return `true`.
  if zm.stale:
    return true
  if q.hasMinInt or q.hasMaxInt:
    if not zm.overlapsIntRange(
      q.minInt, q.maxInt, q.hasMinInt, q.hasMaxInt, q.maxIntExclusive
    ):
      return false
  if q.hasMinKey or q.hasMaxKey:
    if not zm.overlapsKeyRange(
      q.minKey, q.maxKey, q.hasMinKey, q.hasMaxKey, q.maxKeyExclusive
    ):
      return false
  for clause in q.clauses:
    if clause.values.len == 0:
      return false
    let idx = zm.findBloomIdx(clause.field)
    if idx >= 0:
      var anyMatch = false
      for v in clause.values:
        if zm.blooms[idx].filter.mightContain(v):
          anyMatch = true
          break
      if not anyMatch:
        return false
  true

func pruneSegments*(maps: openArray[SegmentZoneMap], q: ZoneQuery): seq[uint64] =
  ## Returns the `segId`s of segments that cannot be ruled out by `q`.
  for zm in maps:
    if zm.matches(q):
      result.add(zm.segId)

func isMapStale(zm: SegmentZoneMap, liveSize, liveFp: uint64): bool {.inline.} =
  zm.stale or zm.segByteLen != liveSize or
    (liveFp != 0'u64 and zm.segFingerprint != liveFp)

proc pruneSegments*(
    s: SegmentStore, maps: openArray[SegmentZoneMap], q: ZoneQuery
): seq[uint64] =
  ## Skips dropped segments and includes stale or missing maps conservatively.
  ## Mapped candidates retain input order. Unmapped segments follow in ID order.
  let live = s.segmentDataSnapshot()
  var remaining = initTable[uint64, int](live.len)
  for i, entry in live:
    remaining[entry.segId] = i
  for zm in maps:
    var i: int
    if not remaining.pop(zm.segId, i):
      continue
    if zm.isMapStale(live[i].size, live[i].fingerprint) or zm.matches(q):
      result.add(zm.segId)
  for entry in live:
    if entry.segId in remaining:
      result.add(entry.segId)

func pruneZoneMaps*(maps: openArray[SegmentZoneMap], q: ZoneQuery): seq[SegmentZoneMap] =
  ## Returns the subset of `maps` that cannot be ruled out by `q`.
  for zm in maps:
    if zm.matches(q):
      result.add(zm)

# --- RFC 8949 CBOR manifest & SegmentStore persistence -----------------------

type
  ZoneMapManifestHead = object
    ## Manifest envelope decoded before `maps` so newer versions return
    ## `cowUnsupportedFormat` even if the map schema changes.
    format: string
    version: uint64

  ZoneMapManifest = object
    ## CBOR manifest written by `encodeZoneMaps`.
    format: string
    version: uint64
    maps: seq[SegmentZoneMap]

func zoneMapDecodeBudget(payloadLen: int): int =
  ## Decode memory budget for a manifest of `payloadLen` bytes
  ## (`DefaultMaxCodecBytes + 2 * payloadLen`, saturating at `high(int)`).
  if payloadLen > (high(int) - DefaultMaxCodecBytes) div 2:
    high(int)
  else:
    DefaultMaxCodecBytes + 2 * payloadLen

proc validateZoneMaps(
    maps: openArray[SegmentZoneMap], kind: CowErrorKind
): Result[void, CowError] =
  ## Returns `kind` for a duplicate `segId`, an inverted range, a duplicate
  ## Bloom field name, or a Bloom filter that is not valid.
  var seenSegIds = initHashSet[uint64]()
  for zm in maps:
    if seenSegIds.containsOrIncl(zm.segId):
      return err(cowErr(kind, "duplicate segment ID in zone maps: " & $zm.segId))
    if zm.hasIntRange and zm.minInt > zm.maxInt:
      return err(cowErr(kind, "zone map int range has min > max for segment " & $zm.segId))
    if zm.hasKeyRange and zm.minKey > zm.maxKey:
      return err(cowErr(kind, "zone map key range has min > max for segment " & $zm.segId))
    var seenFields = initHashSet[string]()
    for fb in zm.blooms:
      if seenFields.containsOrIncl(fb.field):
        return err(cowErr(kind, "duplicate bloom field name `" & fb.field & "` in zone map"))
      if not isValidBloomLen(fb.filter.bits.len):
        return err(cowErr(kind,
          "bloom filter of field `" & fb.field & "` has " & $fb.filter.bits.len &
          " bytes, not a multiple of " & $BloomBlockBytes & " from " & $BloomBlockBytes &
          " to " & $(MaxBloomBlocks * BloomBlockBytes)))
  ok()

proc encodeManifest(maps: sink seq[SegmentZoneMap]): seq[byte] =
  cowEncode(ZoneMapManifest(format: ZoneMapFormat, version: ZoneMapVersion, maps: maps))

proc encodeZoneMaps*(maps: openArray[SegmentZoneMap]): seq[byte] =
  ## Returns the RFC 8949 CBOR manifest of `maps`:
  ## `{"format": "cow-zonemap", "version": 1, "maps": [...]}`. The bytes are
  ## deterministic. `encodeZoneMaps` does not validate `maps`, but
  ## `saveZoneMaps` does.
  encodeManifest(@maps)

proc decodeZoneMaps*(data: openArray[byte]): Result[seq[SegmentZoneMap], CowError] =
  ## Decodes and validates a CBOR manifest produced by `encodeZoneMaps` in a
  ## single CBOR pass on valid manifests.
  ##
  ## Checks `format` and `version`: non-manifest payloads return `cowCorrupt`,
  ## and any `version != 1` returns `cowUnsupportedFormat` (falling back to a
  ## header-only probe if a future version changes the `maps` schema).
  ## Rejects malformed CBOR, wrong field types, trailing bytes, duplicate
  ## `segId`s, inverted ranges, duplicate Bloom field names, and invalid Bloom
  ## sizes (`cowCorrupt`). `loadZoneMaps` reads from a CRC32C-checked `CMET`
  ## frame, so disk bit flips surface as `cowBitRot`.
  let budget = zoneMapDecodeBudget(data.len)
  let manRes = cowDecode[ZoneMapManifest](data, budget)
  if manRes.isErr:
    # Probe header only on decode failure so a future manifest version whose
    # `maps` schema changed still surfaces `cowUnsupportedFormat`.
    let head = cowDecode[ZoneMapManifestHead](data, budget).valueOr:
      return err(cowErr(cowCorrupt, "corrupt zone map manifest: " & manRes.error.msg))
    if head.format != ZoneMapFormat:
      return err(cowErr(cowCorrupt, "not a zone map manifest: wrong `format` field"))
    if head.version != ZoneMapVersion:
      return err(cowErr(cowUnsupportedFormat,
        "unsupported zone map manifest version: " & $head.version))
    return err(cowErr(cowCorrupt, "corrupt zone map manifest: " & manRes.error.msg))
  var manifest = manRes.value
  if manifest.format != ZoneMapFormat:
    return err(cowErr(cowCorrupt, "not a zone map manifest: wrong `format` field"))
  if manifest.version != ZoneMapVersion:
    return err(cowErr(cowUnsupportedFormat,
      "unsupported zone map manifest version: " & $manifest.version))
  ?validateZoneMaps(manifest.maps, cowCorrupt)
  ok(move(manifest.maps))

proc encodeZoneMap*(zm: SegmentZoneMap): seq[byte] =
  ## Encodes a single `SegmentZoneMap` as a 1-element RFC 8949 CBOR zone-map
  ## manifest, suitable for storing per-segment inside `seg_<id>.idx` in O(1)
  ## without rewriting a monolithic all-segments manifest.
  encodeZoneMaps([zm])

proc decodeZoneMap*(data: openArray[byte]): Result[SegmentZoneMap, CowError] =
  ## Decodes a single-segment zone map produced by `encodeZoneMap`.
  let maps = ?decodeZoneMaps(data)
  if maps.len != 1:
    return err(cowErr(cowCorrupt, "expected single-segment zone map, found " & $maps.len))
  ok(maps[0])

proc sealZoneMapIndex*(
    s: SegmentStore, zm: SegmentZoneMap, sync = true
): Result[void, CowError] =
  ## Validates, stamps, and atomically seals `zm` into `seg_<zm.segId>.idx` on
  ## `s` in O(1) per segment (avoiding O(S^2) monolithic manifest rewrites).
  ?validateZoneMaps([zm], cowInvalidArg)
  var copyZm = zm
  if not copyZm.stale:
    let info = s.segmentDataInfo(copyZm.segId)
    if copyZm.segByteLen == 0'u64 and copyZm.segFingerprint == 0'u64:
      copyZm.segByteLen = info.size
      copyZm.segFingerprint = info.fingerprint
    elif copyZm.segFingerprint == 0'u64 and copyZm.segByteLen == info.size:
      copyZm.segFingerprint = info.fingerprint
  s.sealIndex(copyZm.segId, encodeZoneMap(copyZm), sync = sync)

proc readZoneMapIndex*(s: SegmentStore, segId: uint64): Result[SegmentZoneMap, CowError] =
  ## Reads and CRC32C-verifies a single segment's zone map sealed via
  ## `sealZoneMapIndex`, marking it stale if the segment's live identity differs.
  var zm = ?decodeZoneMap(?s.readIndex(segId))
  if zm.segId != segId:
    return err(cowErr(cowCorrupt, "zone map segId mismatch for segment " & $segId))
  let info = s.segmentDataInfo(segId)
  if zm.isMapStale(info.size, info.fingerprint):
    zm.stale = true
  ok(zm)

proc loadZoneMapIndexes*(s: SegmentStore): Result[seq[SegmentZoneMap], CowError] =
  ## Loads per-segment zone maps sealed via `sealZoneMapIndex` across all
  ## sealed segments in `s` (O(S) per-segment reads, avoiding monolithic
  ## `meta_zonemaps.meta` manifests). Sealed segments without a valid zone-map
  ## `.idx` body (e.g. empty `sealSegment` markers) are returned with
  ## `stale = true` so `pruneSegments` conservatively scans them.
  var maps: seq[SegmentZoneMap]
  for segId in s.listSegments():
    if s.segmentBytes(segId) <= s.segmentDataBytes(segId):
      continue
    let r = s.readZoneMapIndex(segId)
    if r.isOk:
      maps.add(r.value)
    elif r.error.kind in {cowNotFound, cowCorrupt, cowBitRot}:
      # A zone map is only a pruning hint; mark missing or damaged maps stale so
      # `pruneSegments` conservatively scans that segment without failing the whole archive.
      var zm = initZoneMap(segId)
      zm.stale = true
      maps.add(zm)
    else:
      return err(r.error)
  ok(maps)

proc rebuildZoneMap*(
    s: SegmentStore,
    segId: uint64,
    bloomSpecs: openArray[tuple[field: string, expectedItems: int, fpRate: float64]] = [],
    observe: proc(loc: SegmentLoc, data: openArray[byte], zm: var SegmentZoneMap) {.gcsafe, raises: [].},
): Result[SegmentZoneMap, CowError] =
  ## Rebuilds a `SegmentZoneMap` for `segId` by scanning its records read-only
  ## via `openSegmentCursor` (never modifies disk) and stamping the observed
  ## segment identity. Useful for recovering the active segment's zone map on
  ## restart without losing pruning coverage.
  var zm = initZoneMap(segId, bloomSpecs)
  let cur = ?s.openSegmentCursor(segId)
  defer:
    cur.close()
  while cur.valid():
    let loc = cur.loc()
    zm.observeLoc(loc)
    observe(loc, cur.data(), zm)
    discard cur.next()
  ?cur.status()
  if zm.recordCount == 0:
    zm.segByteLen = uint64(SegHeaderSize)
    zm.segFingerprint = 0'u64
  ok(zm)

proc saveZoneMaps*(
    s: SegmentStore,
    maps: openArray[SegmentZoneMap],
    name = "zonemaps",
    sync = true,
): Result[void, CowError] =
  ## Atomically persists segment zone maps into one monolithic `meta_<name>.meta`
  ## file on `s`. Suitable for small archives or one-shot snapshots; for
  ## continuously rotating archives with hundreds or thousands of segments,
  ## prefer `sealZoneMapIndex` + `loadZoneMapIndexes` to avoid O(S^2) manifest
  ## rewrites (~26 KiB x S per rotation).
  ##
  ## Validates all maps upfront (duplicate `segId`s, duplicate Bloom field
  ## names, Bloom dimensions, and `min <= max` invariants) before writing so a
  ## bad call never overwrites an existing valid manifest (`cowInvalidArg`).
  ## For any map whose `segByteLen` and `segFingerprint` were not yet stamped,
  ## stamps the segment's current `.dat` byte length and content fingerprint;
  ## for maps that called `observeLoc`, preserves their observed `segByteLen`
  ## and stamps `segFingerprint` only when `segByteLen` matches the live size.
  ?validateZoneMaps(maps, cowInvalidArg)
  var stamped = newSeqOfCap[SegmentZoneMap](maps.len)
  for zm in maps:
    var copyZm = zm
    if copyZm.stale:
      stamped.add(copyZm)
      continue
    let info = s.segmentDataInfo(copyZm.segId)
    if copyZm.segByteLen == 0'u64 and copyZm.segFingerprint == 0'u64:
      copyZm.segByteLen = info.size
      copyZm.segFingerprint = info.fingerprint
    elif copyZm.segFingerprint == 0'u64 and copyZm.segByteLen == info.size:
      copyZm.segFingerprint = info.fingerprint
    stamped.add(copyZm)
  s.writeMeta(name, encodeManifest(move(stamped)), sync = sync)

proc loadZoneMaps*(
    s: SegmentStore, name = "zonemaps"
): Result[seq[SegmentZoneMap], CowError] =
  ## Loads and CRC32C-verifies segment zone maps from `meta_<name>.meta` on `s`,
  ## marking any map whose segment `.dat` byte length or content fingerprint
  ## has changed as `stale = true` (forcing `matches` / `pruneSegments` to
  ## conservatively scan it).
  var maps = ?decodeZoneMaps(?s.readMeta(name))
  for i in 0 ..< maps.len:
    let info = s.segmentDataInfo(maps[i].segId)
    if maps[i].isMapStale(info.size, info.fingerprint):
      maps[i].stale = true
  ok(maps)
