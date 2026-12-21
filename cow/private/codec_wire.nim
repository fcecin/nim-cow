# ==============================================================================
# CBOR Wire Primitives, Decode Memory Budgets & Nim Identifier Equivalence
# ==============================================================================
# Included by `cow/codec.nim` (module-private visibility; zero extra exports).
#
# Invariants:
# - Memory budget checks charge container/string allocations before reserving
#   heap memory, preventing OOM on hostile CBOR lengths.
# - Definite-length RFC 8949 heads only; indefinite lengths and reserved
#   additional-info values fail with `cowCodec`.
# ==============================================================================

# --- Memory budget -----------------------------------------------------------

proc nextPow2U64(n: uint64): uint64 {.inline.} =
  var p = 8'u64
  while p < n and p <= (high(uint64) shr 1):
    p = p shl 1
  p

proc hashTableBudgetBytes(n: uint64, slotBytes: uint64): uint64 {.inline.} =
  ## The memory of an open-addressed Nim `Table` or `HashSet` with `n`
  ## entries (Nim stdlib `slotsNeeded(n) = nextPowerOfTwo(n + n div 2 + 4)`).
  if n == 0'u64:
    return 0'u64
  if n > high(uint64) div 4'u64:
    return high(uint64)
  let cap = nextPow2U64(n + (n shr 1) + 4'u64)
  if cap > high(uint64) div slotBytes:
    return high(uint64)
  cap * slotBytes

proc seqBudgetCharge(n: uint64, elemSize: int, elemMinWire: int): uint64 {.inline.} =
  let perElem =
    if elemSize == 0 or elemMinWire == 0:
      64'u64
    else:
      uint64(max(1, elemSize))
  if n > high(uint64) div perElem:
    return high(uint64)
  n * perElem

func codecErr(msg: string): CowError {.inline.} =
  cowErr(cowCodec, "codec: " & msg)

proc chargeBudget(
    budget: var int,
    bytes: uint64,
    msg = "decoded size exceeds memory budget",
): Result[void, CowError] {.inline.} =
  if bytes > uint64(budget):
    return err(codecErr(msg))
  budget -= int(bytes)
  ok()

proc mapSlotBytes[K, V](): uint64 {.inline.} =
  uint64(max(16, sizeof(K) + sizeof(V) + 16))

proc setSlotBytes[A](): uint64 {.inline.} =
  uint64(max(16, sizeof(A) + 16))

type
  CborEntry = object
    ## The key and value bytes of one map entry.
    keyStart: int
    keyLen: int
    valStart: int
    valEnd: int

proc objectEntriesCharge(n: int): uint64 {.inline.} =
  ## The budget charge of the key bookkeeping of a map with more than
  ## `maxSmallKeys` keys. The encoder charges the same amount, so each value
  ## that `cowEncodeResult` accepts also decodes under the same budget.
  hashTableBudgetBytes(uint64(n), cborKeySetSlotBytes) + uint64(n) * uint64(sizeof(CborEntry) + 1)

# --- CBOR heads --------------------------------------------------------------

type
  CborHead = object
    major: uint8
    ai: uint8   ## The additional information (the low 5 bits).
    arg: uint64 ## The argument, or the bits of a float.

proc putHead(dst: var seq[byte], major: uint8, arg: uint64) {.inline.} =
  ## Appends the shortest CBOR head of `major` with argument `arg`.
  let m = major shl 5
  if arg < uint64(cborAiU8):
    dst.add(m or uint8(arg))
  elif arg <= 0xFF'u64:
    dst.add(m or cborAiU8)
    dst.add(uint8(arg))
  elif arg <= 0xFFFF'u64:
    dst.add(m or cborAiU16)
    dst.add(uint8(arg shr 8))
    dst.add(uint8(arg and 0xFF'u64))
  elif arg <= 0xFFFF_FFFF'u64:
    dst.add(m or cborAiU32)
    for shift in [24, 16, 8, 0]:
      dst.add(uint8((arg shr shift) and 0xFF'u64))
  else:
    dst.add(m or cborAiU64)
    for shift in [56, 48, 40, 32, 24, 16, 8, 0]:
      dst.add(uint8((arg shr shift) and 0xFF'u64))

proc putSigned(dst: var seq[byte], v: int64) {.inline.} =
  if v >= 0:
    putHead(dst, cborUint, uint64(v))
  else:
    # `-1 - v` is `not v` in two's complement, also for `low(int64)`.
    putHead(dst, cborNegInt, uint64(not v))

proc putFloat32(dst: var seq[byte], f: float32) {.inline.} =
  let bits = cast[uint32](f)
  dst.add(cborFloat32)
  for shift in [24, 16, 8, 0]:
    dst.add(uint8((bits shr shift) and 0xFF'u32))

proc putFloat64(dst: var seq[byte], f: float64) {.inline.} =
  let bits = cast[uint64](f)
  dst.add(cborFloat64)
  for shift in [56, 48, 40, 32, 24, 16, 8, 0]:
    dst.add(uint8((bits shr shift) and 0xFF'u64))

proc putStringItem(dst: var seq[byte], major: uint8, s: openArray[byte]) {.inline.} =
  putHead(dst, major, uint64(s.len))
  if s.len > 0:
    let oldLen = dst.len
    dst.setLen(oldLen + s.len)
    copyMem(addr dst[oldLen], unsafeAddr s[0], s.len)

proc putText(dst: var seq[byte], s: string) {.inline.} =
  if s.len == 0:
    putHead(dst, cborText, 0'u64)
  else:
    putStringItem(dst, cborText, s.toOpenArrayByte(0, s.len - 1))

func cborTextItem(s: string): seq[byte] =
  ## Returns the CBOR text item of `s`. The compiler runs it for constant
  ## object keys.
  putHead(result, cborText, uint64(s.len))
  for c in s:
    result.add(byte(c))

proc readHead(src: openArray[byte], pos: var int): Result[CborHead, CowError] {.inline.} =
  ## Reads one CBOR head at `pos`. It refuses an indefinite length, a `break`,
  ## a reserved additional information (28 to 30), and a two-byte simple
  ## value below 32.
  if pos < 0 or pos >= src.len:
    return err(codecErr("truncated CBOR item"))
  let ib = src[pos]
  let major = ib shr 5
  let ai = ib and 0x1F'u8
  var p = pos + 1
  var arg = 0'u64
  if ai < cborAiU8:
    arg = uint64(ai)
  elif ai <= cborAiU64:
    let n = 1 shl int(ai - cborAiU8)
    if n > src.len - p:
      return err(codecErr("truncated CBOR head"))
    for i in 0 ..< n:
      arg = (arg shl 8) or uint64(src[p + i])
    p += n
  elif ai == cborAiIndef:
    return err(codecErr("indefinite-length CBOR item or break"))
  else:
    return err(codecErr("reserved CBOR additional information"))
  if major == cborSimple and ai == cborAiU8 and arg < 32'u64:
    return err(codecErr("invalid two-byte CBOR simple value"))
  pos = p
  ok(CborHead(major: major, ai: ai, arg: arg))

proc lenFits(arg: uint64, remaining: int): bool {.inline.} =
  remaining >= 0 and arg <= uint64(remaining)

proc checkDepth(
    depth: int, msg = "maximum nesting depth exceeded"
): Result[void, CowError] {.inline.} =
  if depth > MaxCodecDepth:
    return err(codecErr(msg))
  ok()

proc checkStringLen(
    src: openArray[byte],
    pos: int,
    arg: uint64,
    isText: bool,
    truncMsg = "truncated CBOR string",
): Result[int, CowError] {.inline.} =
  if not lenFits(arg, src.len - pos):
    return err(codecErr(truncMsg))
  let n = int(arg)
  if isText and not validUtf8(src, pos, n):
    return err(codecErr("CBOR text string is not valid UTF-8"))
  ok(n)

proc checkArrayCount(
    arg: uint64, rem: int, msg = "truncated CBOR array"
): Result[int, CowError] {.inline.} =
  if not lenFits(arg, rem):
    return err(codecErr(msg))
  ok(int(arg))

proc checkMapCount(
    arg: uint64, rem: int, msg = "truncated CBOR map"
): Result[int, CowError] {.inline.} =
  if not lenFits(arg, rem div 2):
    return err(codecErr(msg))
  ok(int(arg))

proc checkEncodeDepth(depth: int): Result[void, CowError] {.inline.} =
  checkDepth(depth, "maximum encoding nesting depth exceeded")

func trailingBytesErr(remaining: int): CowError {.inline.} =
  codecErr("trailing unread bytes (" & $remaining & ")")

func valueOutOfRangeErr(typeName: string): CowError {.inline.} =
  codecErr("value out of range for `" & typeName & "`")

func expectedFloatErr(typeName: string): CowError {.inline.} =
  codecErr("expected a CBOR float for `" & typeName & "`")

func truncByteStringErr(): CowError {.inline.} =
  codecErr("truncated byte string")

func missingRequiredFieldErr(fname: string): CowError {.inline.} =
  codecErr("missing required field `" & fname & "` (no valid default)")

func halfToFloat64(h: uint16): float64 =
  ## Converts the bits of an IEEE 754 half float to `float64` exactly.
  let neg = (h and 0x8000'u16) != 0
  let e = int((h shr 10) and 0x1F'u16)
  let m = int(h and 0x3FF'u16)
  var v: float64
  if e == 0:
    v = float64(m) / 16777216.0
  elif e == 31:
    v = if m == 0: Inf else: NaN
  else:
    v = float64(m + 1024)
    let sh = e - 25
    if sh >= 0:
      v = v * float64(1 shl sh)
    else:
      v = v / float64(1 shl (-sh))
  if neg: -v else: v

proc floatOfHead(h: CborHead): float64 {.inline.} =
  case h.ai
  of cborAiU16: halfToFloat64(uint16(h.arg))
  of cborAiU32: float64(cast[float32](uint32(h.arg)))
  else: cast[float64](h.arg)

proc isCborFloat(h: CborHead): bool {.inline.} =
  h.major == cborSimple and h.ai >= cborAiU16 and h.ai <= cborAiU64

proc skipCborValue(src: openArray[byte], pos: var int, depth: int): Result[void, CowError] {.gcsafe.} =
  ## Moves `pos` past one complete CBOR item. It refuses an item that is not
  ## well-formed, an indefinite length, a text string that is not UTF-8, and
  ## a nesting deeper than `MaxCodecDepth`. A count that the remaining bytes
  ## cannot hold fails before the loop.
  ?checkDepth(depth)
  let h = ?readHead(src, pos)
  case h.major
  of cborBytes, cborText:
    let n = ?checkStringLen(src, pos, h.arg, h.major == cborText)
    pos += n
  of cborArray:
    let n = ?checkArrayCount(h.arg, src.len - pos)
    for _ in 0 ..< n:
      ?skipCborValue(src, pos, depth + 1)
  of cborMap:
    let n = ?checkMapCount(h.arg, src.len - pos)
    for _ in 0 ..< n:
      ?skipCborValue(src, pos, depth + 1)
      ?skipCborValue(src, pos, depth + 1)
  of cborTag:
    ?skipCborValue(src, pos, depth + 1)
  else:
    discard
  ok()

proc readTextKey(src: openArray[byte], pos: var int): Result[(int, int), CowError] {.inline.} =
  ## Reads a text string map key. Returns its start and its length.
  let h = ?readHead(src, pos)
  if h.major != cborText:
    return err(codecErr("map key is not a text string"))
  if not lenFits(h.arg, src.len - pos):
    return err(codecErr("truncated map key"))
  let n = int(h.arg)
  if not validUtf8(src, pos, n):
    return err(codecErr("map key is not valid UTF-8"))
  let start = pos
  pos += n
  ok((start, n))

# --- Nim identifier equivalence ---------------------------------------------

func identCharAt(src: openArray[byte], start, len: int, i: var int): int {.inline.} =
  ## Returns the next significant lower-case character at or after `i`
  ## (skipping `_`), or `-1` at the end.
  while i < len and src[start + i] == byte('_'):
    inc i
  if i >= len:
    return -1
  result = int(toLowerAscii(char(src[start + i])))
  inc i

func nimIdentEq(src: openArray[byte], aStart, aLen: int, b: openArray[byte], bStart, bLen: int): bool =
  ## Nim identifier equivalence. The first byte must be the same. The other
  ## bytes compare without ASCII case and without `_`.
  if aLen == 0 or bLen == 0:
    return aLen == bLen
  if src[aStart] != b[bStart]:
    return false
  var i = 1
  var j = 1
  while true:
    let ca = identCharAt(src, aStart, aLen, i)
    let cb = identCharAt(b, bStart, bLen, j)
    if ca != cb:
      return false
    if ca < 0:
      return true

func nimIdentEqName(src: openArray[byte], start, len: int, name: string): bool {.inline.} =
  if name.len == 0:
    return len == 0
  nimIdentEq(src, start, len, name.toOpenArrayByte(0, name.len - 1), 0, name.len)

func bytesEqName(src: openArray[byte], start, len: int, name: string): bool {.inline.} =
  if len != name.len:
    return false
  for i in 0 ..< len:
    if src[start + i] != byte(name[i]):
      return false
  true

func normIdentBytes(src: openArray[byte], start, len: int): string =
  ## Normalized key for Nim identifier equivalence (see `nimIdentEq`).
  if len == 0:
    return ""
  result = newStringOfCap(len)
  result.add(char(src[start]))
  for i in 1 ..< len:
    let c = char(src[start + i])
    if c != '_':
      result.add(toLowerAscii(c))

type
  KeySeen = object
    ## Finds two keys of one map that are the same Nim identifier.
    small: array[maxSmallKeys, (int, int)]
    smallLen: int
    large: HashSet[string]
    useLarge: bool

proc addKey(seen: var KeySeen, src: openArray[byte], start, len: int, budget: var int): Result[void, CowError] =
  if seen.useLarge:
    ?chargeBudget(budget, uint64(len) + cborKeyOverheadBytes)
    let nm = normIdentBytes(src, start, len)
    if nm in seen.large:
      return err(codecErr("duplicate map key `" & nm & "`"))
    seen.large.incl(nm)
  else:
    for i in 0 ..< seen.smallLen:
      let prev = seen.small[i]
      if nimIdentEq(src, prev[0], prev[1], src, start, len):
        return err(codecErr("duplicate map key"))
    seen.small[seen.smallLen] = (start, len)
    inc seen.smallLen
  ok()

