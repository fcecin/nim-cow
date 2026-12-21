# ==============================================================================
# Codec Schema-Free Offline Inspection (`cowInspectObject`, JSON, Diagnostic)
# ==============================================================================
# Included by `cow/codec.nim` (module-private visibility).
#
# Invariants:
# - Operates purely on raw RFC 8949 CBOR bytes without needing the Nim type
#   definition; enforces identical depth and memory budgets as typed decoding.
# ==============================================================================

# --- Schema-free inspection ------------------------------------------------------

const
  cborSimpleFalse = 20'u64
  cborSimpleTrue = 21'u64
  cborSimpleNull = 22'u64
  cborSimpleUndef = 23'u64
  hexDigits = "0123456789abcdef"

func cborKindOf(ib: byte): CowCborKind =
  case ib shr 5
  of cborUint: cckUint
  of cborNegInt: cckNegInt
  of cborBytes: cckBytes
  of cborText: cckText
  of cborArray: cckArray
  of cborMap: cckMap
  of cborTag: cckTag
  else:
    case ib
    of cborFalse, cborTrue: cckBool
    of cborNull: cckNull
    of cborFloat16, cborFloat32, cborFloat64: cckFloat
    else: cckSimple

proc cowInspectObject*(
    data: openArray[byte], maxBytes = DefaultMaxCodecBytes
): Result[seq[CowFieldRaw], CowError] {.gcsafe, raises: [].} =
  ## Inspects a CBOR text-keyed map (such as a `cowEncode`-encoded `object`)
  ## without the Nim type definition. Returns each field's name, CBOR kind,
  ## and raw encoded value bytes in map order. Fails with `cowCodec` on
  ## non-text keys, duplicate keys (under Nim identifier equivalence),
  ## malformed or over-deep values, or trailing bytes.
  var pos = 0
  var budget = max(0, maxBytes)
  let h = ?readHead(data, pos)
  if h.major != cborMap:
    return err(codecErr("top-level CBOR item is not a map"))
  let n = ?checkMapCount(h.arg, data.len - pos)
  if n > 0:
    var baseCharge = uint64(n) * uint64(sizeof(CowFieldRaw))
    if n > maxSmallKeys:
      baseCharge += hashTableBudgetBytes(uint64(n), cborKeySetSlotBytes)
    ?chargeBudget(budget, baseCharge)
  var seen = KeySeen(useLarge: n > maxSmallKeys)
  var fieldsOut = newSeqOfCap[CowFieldRaw](n)
  for _ in 0 ..< n:
    let (kStart, kLen) = ?readTextKey(data, pos)
    ?chargeBudget(budget, uint64(kLen) + cborKeyOverheadBytes)
    ?seen.addKey(data, kStart, kLen, budget)
    var nm = newString(kLen)
    if kLen > 0:
      copyMem(addr nm[0], unsafeAddr data[kStart], kLen)
    let vStart = pos
    ?skipCborValue(data, pos, 1)
    let vLen = pos - vStart
    ?chargeBudget(budget, uint64(vLen))
    var rawVal = newSeq[byte](vLen)
    copyMem(addr rawVal[0], unsafeAddr data[vStart], vLen)
    fieldsOut.add(CowFieldRaw(name: nm, kind: cborKindOf(data[vStart]), raw: rawVal))
  if pos != data.len:
    return err(trailingBytesErr(data.len - pos))
  ok(fieldsOut)

proc negIntText(n: uint64): string =
  ## The decimal text of the CBOR negative integer `-1 - n`.
  if n == high(uint64): "-18446744073709551616" else: "-" & $(n + 1'u64)

proc floatText(f: float64): string =
  if f != f: "NaN"
  elif f == Inf: "Infinity"
  elif f == -Inf: "-Infinity"
  else: $f

proc addHex(s: var string, src: openArray[byte], start, n: int) =
  for i in start ..< start + n:
    s.add(hexDigits[int(src[i] shr 4)])
    s.add(hexDigits[int(src[i] and 0x0F'u8)])

proc readTimeParts(src: openArray[byte], pos: var int): Opt[(int64, int64)] =
  ## Reads `[seconds, nanoseconds]` of a `Time` or `Duration` tag. On a
  ## different shape, it returns `none` and does not move `pos`.
  var p = pos
  let a = readHead(src, p)
  if a.isErr or a.value.major != cborArray or a.value.arg != 2'u64:
    return Opt.none((int64, int64))
  let s = readHead(src, p)
  if s.isErr or s.value.arg > uint64(high(int64)) or s.value.major notin {cborUint, cborNegInt}:
    return Opt.none((int64, int64))
  let secs = if s.value.major == cborUint: int64(s.value.arg) else: -1'i64 - int64(s.value.arg)
  let ns = readHead(src, p)
  if ns.isErr or ns.value.major != cborUint or ns.value.arg >= nsPerSecond:
    return Opt.none((int64, int64))
  pos = p
  Opt.some((secs, int64(ns.value.arg)))

proc diagImpl(
    src: openArray[byte], pos: var int, depth: int, budget: var int, outStr: var string
): Result[void, CowError] {.gcsafe, raises: [].}

proc diagAdd(outStr: var string, budget: var int, s: string): Result[void, CowError] {.inline.} =
  ?chargeBudget(budget, uint64(s.len))
  outStr.add(s)
  ok()

proc diagAddText(
    outStr: var string, budget: var int, src: openArray[byte], start, n: int
): Result[void, CowError] =
  ## Appends the UTF-8 text `src[start ..< start + n]` as a JSON string. It
  ## charges the escaped length before it appends, so a text of control
  ## characters cannot allocate more than the budget.
  var need = 2'u64
  for i in start ..< start + n:
    let c = char(src[i])
    need += (
      if c in {'"', '\\', '\b', '\f', '\n', '\r', '\t'}: 2'u64
      elif c < ' ': 6'u64
      else: 1'u64
    )
  ?chargeBudget(budget, need)
  outStr.add('"')
  for i in start ..< start + n:
    let c = char(src[i])
    case c
    of '"': outStr.add("\\\"")
    of '\\': outStr.add("\\\\")
    of '\b': outStr.add("\\b")
    of '\f': outStr.add("\\f")
    of '\n': outStr.add("\\n")
    of '\r': outStr.add("\\r")
    of '\t': outStr.add("\\t")
    elif c < ' ':
      outStr.add("\\u00")
      outStr.add(hexDigits[ord(c) shr 4])
      outStr.add(hexDigits[ord(c) and 0x0F])
    else:
      outStr.add(c)
  outStr.add('"')
  ok()

proc diagImpl(
    src: openArray[byte], pos: var int, depth: int, budget: var int, outStr: var string
): Result[void, CowError] {.gcsafe, raises: [].} =
  ?checkDepth(depth)
  let h = ?readHead(src, pos)
  case h.major
  of cborUint:
    ?diagAdd(outStr, budget, $h.arg)
  of cborNegInt:
    ?diagAdd(outStr, budget, negIntText(h.arg))
  of cborBytes:
    let n = ?checkStringLen(src, pos, h.arg, isText = false)
    ?chargeBudget(budget, uint64(n) * 2'u64 + 3'u64)
    outStr.add("h'")
    outStr.addHex(src, pos, n)
    outStr.add('\'')
    pos += n
  of cborText:
    let n = ?checkStringLen(src, pos, h.arg, isText = true)
    ?diagAddText(outStr, budget, src, pos, n)
    pos += n
  of cborArray:
    let n = ?checkArrayCount(h.arg, src.len - pos)
    ?diagAdd(outStr, budget, "[")
    for i in 0 ..< n:
      if i > 0:
        ?diagAdd(outStr, budget, ", ")
      ?diagImpl(src, pos, depth + 1, budget, outStr)
    ?diagAdd(outStr, budget, "]")
  of cborMap:
    let n = ?checkMapCount(h.arg, src.len - pos)
    ?chargeBudget(budget, hashTableBudgetBytes(uint64(n), cborKeySetSlotBytes))
    var keys = initHashSet[string]()
    ?diagAdd(outStr, budget, "{")
    for i in 0 ..< n:
      if i > 0:
        ?diagAdd(outStr, budget, ", ")
      let keyStart = outStr.len
      ?diagImpl(src, pos, depth + 1, budget, outStr)
      let keyText = outStr[keyStart .. ^1]
      ?chargeBudget(budget, uint64(keyText.len) + cborKeyOverheadBytes)
      if keyText in keys:
        return err(codecErr("duplicate CBOR map key " & keyText))
      keys.incl(keyText)
      ?diagAdd(outStr, budget, ": ")
      ?diagImpl(src, pos, depth + 1, budget, outStr)
    ?diagAdd(outStr, budget, "}")
  of cborTag:
    ?diagAdd(outStr, budget, $h.arg & "(")
    ?diagImpl(src, pos, depth + 1, budget, outStr)
    ?diagAdd(outStr, budget, ")")
  else:
    if isCborFloat(h):
      ?diagAdd(outStr, budget, floatText(floatOfHead(h)))
    else:
      case h.arg
      of cborSimpleFalse: ?diagAdd(outStr, budget, "false")
      of cborSimpleTrue: ?diagAdd(outStr, budget, "true")
      of cborSimpleNull: ?diagAdd(outStr, budget, "null")
      of cborSimpleUndef: ?diagAdd(outStr, budget, "undefined")
      else: ?diagAdd(outStr, budget, "simple(" & $h.arg & ")")
  ok()

proc jsonImpl(
    src: openArray[byte], pos: var int, depth: int, budget: var int
): Result[JsonNode, CowError] {.gcsafe, raises: [].}

proc jsonTagImpl(
    src: openArray[byte], pos: var int, tag: uint64, depth: int, budget: var int
): Result[JsonNode, CowError] {.gcsafe, raises: [].} =
  if tag == cborTagTime or tag == cborTagDuration:
    let parts = readTimeParts(src, pos)
    if parts.isSome:
      ?checkDepth(depth + 2)
      ?chargeBudget(budget, 3'u64 * jsonNodeCharge)
      let inner = newJObject()
      inner.add("sec", newJInt(BiggestInt(parts.get()[0])))
      inner.add("nsec", newJInt(BiggestInt(parts.get()[1])))
      let node = newJObject()
      node.add(if tag == cborTagTime: "$time" else: "$duration", inner)
      return ok(node)
  let node = newJObject()
  if tag == cborTagSome:
    node.add("$some", ?jsonImpl(src, pos, depth + 1, budget))
  else:
    node.add("$tag", if tag <= uint64(high(int64)): newJInt(BiggestInt(tag)) else: newJString($tag))
    node.add("value", ?jsonImpl(src, pos, depth + 1, budget))
  ok(node)

proc jsonImpl(
    src: openArray[byte], pos: var int, depth: int, budget: var int
): Result[JsonNode, CowError] {.gcsafe, raises: [].} =
  ?checkDepth(depth)
  ?chargeBudget(budget, jsonNodeCharge)
  let h = ?readHead(src, pos)
  case h.major
  of cborUint:
    if h.arg <= uint64(high(int64)):
      return ok(newJInt(BiggestInt(h.arg)))
    let big = newJObject()
    big.add("$bigint", newJString($h.arg))
    ok(big)
  of cborNegInt:
    if h.arg <= uint64(high(int64)):
      return ok(newJInt(BiggestInt(-1'i64 - int64(h.arg))))
    let big = newJObject()
    big.add("$bigint", newJString(negIntText(h.arg)))
    ok(big)
  of cborBytes:
    let n = ?checkStringLen(src, pos, h.arg, isText = false)
    ?chargeBudget(budget, uint64(n) * 2'u64 + jsonNodeCharge)
    var hex = newStringOfCap(n * 2)
    hex.addHex(src, pos, n)
    pos += n
    let node = newJObject()
    node.add("$bytes", newJString(hex))
    ok(node)
  of cborText:
    let n = ?checkStringLen(src, pos, h.arg, isText = true)
    ?chargeBudget(budget, uint64(n))
    var s = newString(n)
    if n > 0:
      copyMem(addr s[0], unsafeAddr src[pos], n)
    pos += n
    ok(newJString(s))
  of cborArray:
    let n = ?checkArrayCount(h.arg, src.len - pos)
    let arr = newJArray()
    for _ in 0 ..< n:
      arr.add(?jsonImpl(src, pos, depth + 1, budget))
    ok(arr)
  of cborMap:
    let n = ?checkMapCount(h.arg, src.len - pos)
    let obj = newJObject()
    for _ in 0 ..< n:
      var key: string
      if pos < src.len and (src[pos] shr 5) == cborText:
        let (kStart, kLen) = ?readTextKey(src, pos)
        ?chargeBudget(budget, uint64(kLen) + jsonNodeCharge)
        key = newString(kLen)
        if kLen > 0:
          copyMem(addr key[0], unsafeAddr src[kStart], kLen)
      else:
        # A key that is not a text string becomes its diagnostic notation.
        # `diagImpl` already charges `budget` for the key text it emits.
        ?diagImpl(src, pos, depth + 1, budget, key)
        ?chargeBudget(budget, jsonNodeCharge)
      if obj.hasKey(key):
        return err(codecErr("duplicate CBOR map key `" & key & "`"))
      obj.add(key, ?jsonImpl(src, pos, depth + 1, budget))
    ok(obj)
  of cborTag:
    jsonTagImpl(src, pos, h.arg, depth, budget)
  else:
    if isCborFloat(h):
      let f = floatOfHead(h)
      if f != f or f == Inf or f == -Inf:
        return ok(newJString(floatText(f)))
      return ok(newJFloat(f))
    case h.arg
    of cborSimpleFalse: ok(newJBool(false))
    of cborSimpleTrue: ok(newJBool(true))
    of cborSimpleNull: ok(newJNull())
    else:
      let node = newJObject()
      node.add("$simple", newJInt(BiggestInt(h.arg)))
      ok(node)

proc cowCborToJson*(
    data: openArray[byte], maxBytes = DefaultMaxCodecBytes
): Result[JsonNode, CowError] {.gcsafe, raises: [].} =
  ## Converts a single CBOR item spanning all of `data` into a `std/json`
  ## node without the Nim type definition. Import `std/json` to inspect it.
  ##
  ## * Integers become JSON integers, or `{"$bigint": "<decimal>"}` outside `int64`.
  ## * Finite floats become JSON floats; `NaN`, `Infinity`, and `-Infinity`
  ##   become strings with those names.
  ## * Byte strings become `{"$bytes": "<lowercase hex>"}`.
  ## * Maps become JSON objects; non-text keys use their RFC 8949 diagnostic
  ##   notation (see `cowCborToDiag`).
  ## * `cborTagTime` becomes `{"$time": {"sec": s, "nsec": ns}}`,
  ##   `cborTagDuration` becomes `{"$duration": {"sec": s, "nsec": ns}}`,
  ##   `cborTagSome` becomes `{"$some": v}`, and any other tag becomes
  ##   `{"$tag": t, "value": v}`.
  ## * `undefined` and other simple values become `{"$simple": n}`.
  ##
  ## Fails with `cowCodec` on malformed CBOR, colliding map keys, nesting
  ## beyond `MaxCodecDepth`, memory beyond `maxBytes`, or trailing bytes.
  var pos = 0
  var budget = max(0, maxBytes)
  let node = ?jsonImpl(data, pos, 0, budget)
  if pos != data.len:
    return err(trailingBytesErr(data.len - pos))
  ok(node)

proc cowCborToDiag*(
    data: openArray[byte], maxBytes = DefaultMaxCodecBytes
): Result[string, CowError] {.gcsafe, raises: [].} =
  ## Formats a single CBOR item spanning all of `data` in RFC 8949 Section 8
  ## diagnostic notation (for example,
  ## `{"name": "alice", "raw": h'deadbeef', "score": 42, "opt": null}`).
  ##
  ## Fails with `cowCodec` on malformed CBOR, duplicate map keys, nesting
  ## beyond `MaxCodecDepth`, output exceeding `maxBytes`, or trailing bytes.
  var pos = 0
  var budget = max(0, maxBytes)
  var outStr = ""
  ?diagImpl(data, pos, 0, budget, outStr)
  if pos != data.len:
    return err(trailingBytesErr(data.len - pos))
  ok(outStr)
