# ==============================================================================
# Codec Deterministic RFC 8949 CBOR Typed Encoder, Decoder & Public API
# ==============================================================================
# Included by `cow/codec.nim` (module-private visibility).
#
# Invariants:
# - Objects encode as CBOR maps keyed by field name for forward/backward schema
#   evolution; unknown fields skip safely, missing defaultable fields use defaults.
# - All decoders enforce `MaxCodecDepth` and caller byte budgets without raising.
# ==============================================================================

# --- Typed encoder -------------------------------------------------------------

proc encodeEnum[E: enum](dst: var seq[byte], v: E): Result[void, CowError] {.inline.} =
  const members = codecEnumMembers(E)
  const namesUnique = codecEnumNamesUnique(members)
  when not namesUnique:
    {.error: dupEnumNameErr($E).}
  else:
    # Nim requires ascending ordinal values in an enum declaration, so a
    # binary search finds the member.
    let o = int64(ord(v))
    var lo = 0
    var hi = members.len - 1
    while lo <= hi:
      let mid = (lo + hi) shr 1
      let mo = int64(ord(members[mid][1]))
      if mo == o:
        putText(dst, members[mid][0])
        return ok()
      elif mo < o:
        lo = mid + 1
      else:
        hi = mid - 1
    err(codecErr("enum value " & $o & " is not a member of `" & $E & "`"))

proc encodeSeq[T](
    dst: var seq[byte], val: T, depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].}

proc encodeTable[K, V](
    dst: var seq[byte], val: Table[K, V], depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].}

proc encodeOrderedTable[K, V](
    dst: var seq[byte], val: OrderedTable[K, V], depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].}

proc encodeHashSet[A](
    dst: var seq[byte], val: HashSet[A], depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].}

proc encodeOrderedSet[A](
    dst: var seq[byte], val: OrderedSet[A], depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].}

proc encodeObject[T](
    dst: var seq[byte], val: T, depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].}

proc encodeTimeOrDuration[T](
    dst: var seq[byte], val: T, depth: int
): Result[void, CowError] {.inline, gcsafe, raises: [].} =
  # Tag + array + integers add 2 nesting levels as seen by a schema-free reader.
  ?checkEncodeDepth(depth + 2)
  let (secs, nanos) = codecTimeParts(val)
  putHead(dst, cborTag, when T is Time: cborTagTime else: cborTagDuration)
  putHead(dst, cborArray, 2'u64)
  putSigned(dst, secs)
  putHead(dst, cborUint, uint64(nanos))
  ok()

proc encodeIntoResultImpl[T](
    dst: var seq[byte], val: T, depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].} =
  ?checkEncodeDepth(depth)
  when T is distinct:
    encodeIntoResultImpl(dst, codecDistinctBaseType(T)(val), depth, budget, enforceBudget)
  elif T is bool:
    dst.add(if bool(val): cborTrue else: cborFalse)
    ok()
  elif T is char:
    putHead(dst, cborUint, uint64(ord(val)))
    ok()
  elif T is SomeUnsignedInt:
    putHead(dst, cborUint, uint64(val))
    ok()
  elif T is SomeSignedInt:
    putSigned(dst, int64(val))
    ok()
  elif T is float32:
    putFloat32(dst, float32(val))
    ok()
  elif T is float64:
    putFloat64(dst, float64(val))
    ok()
  elif T is enum:
    when T is range:
      type BaseE = rangeBase(T)
      encodeEnum(dst, BaseE(val))
    else:
      encodeEnum(dst, val)
  elif T is string:
    if enforceBudget:
      ?chargeBudget(budget, uint64(max(1, val.len)))
    if val.len == 0:
      putHead(dst, cborText, 0'u64)
    else:
      let major =
        if validUtf8(val.toOpenArrayByte(0, val.len - 1), 0, val.len): cborText else: cborBytes
      putStringItem(dst, major, val.toOpenArrayByte(0, val.len - 1))
    ok()
  elif T is seq:
    encodeSeq(dst, val, depth, budget, enforceBudget)
  elif T is array:
    type ElemT = elementType(val)
    when ElemT is byte and ElemT isnot range:
      putStringItem(dst, cborBytes, val)
      ok()
    else:
      putHead(dst, cborArray, uint64(len(val)))
      for item in val:
        ?encodeIntoResultImpl(dst, item, depth + 1, budget, enforceBudget)
      ok()
  elif T is set:
    if enforceBudget:
      ?chargeBudget(budget, uint64(max(1, sizeof(T))))
    putHead(dst, cborArray, uint64(card(val)))
    for item in val:
      ?encodeIntoResultImpl(dst, item, depth + 1, budget, enforceBudget)
    ok()
  elif T is Option or T is Opt:
    if val.isSome:
      when codecNullable[typeof(val.get())]():
        putHead(dst, cborTag, cborTagSome)
      encodeIntoResultImpl(dst, val.get(), depth + 1, budget, enforceBudget)
    else:
      dst.add(cborNull)
      ok()
  elif T is Table:
    encodeTable(dst, val, depth, budget, enforceBudget)
  elif T is OrderedTable:
    encodeOrderedTable(dst, val, depth, budget, enforceBudget)
  elif T is HashSet:
    encodeHashSet(dst, val, depth, budget, enforceBudget)
  elif T is OrderedSet:
    encodeOrderedSet(dst, val, depth, budget, enforceBudget)
  elif isUnsupportedStatefulType(T):
    {.error: statefulTypeErr($T).}
  elif T is Time or T is Duration:
    encodeTimeOrDuration(dst, val, depth)
  elif T is object:
    encodeObject(dst, val, depth, budget, enforceBudget)
  elif T is tuple:
    var fCount = 0
    for _ in fields(val):
      inc fCount
    putHead(dst, cborArray, uint64(fCount))
    for f in fields(val):
      ?encodeIntoResultImpl(dst, f, depth + 1, budget, enforceBudget)
    ok()
  else:
    {.error: unsupportedTypeErr($T).}

proc encodeSeq[T](
    dst: var seq[byte], val: T, depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].} =
  type ElemT = typeof(val[0])
  when isZeroLenArray(ElemT):
    {.error: zeroLenArraySeqErr($T).}
  elif ElemT is byte and ElemT isnot range:
    if enforceBudget:
      ?chargeBudget(budget, uint64(max(1, val.len)))
    putStringItem(dst, cborBytes, val)
    ok()
  else:
    if enforceBudget and val.len > 0:
      const minW = minWireBytes[ElemT]()
      ?chargeBudget(budget, seqBudgetCharge(uint64(val.len), sizeof(ElemT), minW))
    putHead(dst, cborArray, uint64(val.len))
    for item in val:
      ?encodeIntoResultImpl(dst, item, depth + 1, budget, enforceBudget)
    ok()

proc encodeMapImpl[M, K, V](
    dst: var seq[byte], val: M, depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].} =
  if enforceBudget and val.len > 0:
    const slotSz = mapSlotBytes[K, V]()
    ?chargeBudget(budget, hashTableBudgetBytes(uint64(val.len), slotSz))
  putHead(dst, cborMap, uint64(val.len))
  for k, v in val.pairs:
    if containsNan(k) or not (k == k):
      return err(codecErr("NaN key not allowed in table"))
    ?encodeIntoResultImpl(dst, k, depth + 1, budget, enforceBudget)
    ?encodeIntoResultImpl(dst, v, depth + 1, budget, enforceBudget)
  ok()

proc encodeTable[K, V](
    dst: var seq[byte], val: Table[K, V], depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].} =
  encodeMapImpl[Table[K, V], K, V](dst, val, depth, budget, enforceBudget)

proc encodeOrderedTable[K, V](
    dst: var seq[byte], val: OrderedTable[K, V], depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].} =
  encodeMapImpl[OrderedTable[K, V], K, V](dst, val, depth, budget, enforceBudget)

proc encodeSetImpl[S, A](
    dst: var seq[byte], val: S, depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].} =
  if enforceBudget and val.len > 0:
    const slotSz = setSlotBytes[A]()
    ?chargeBudget(budget, hashTableBudgetBytes(uint64(val.len), slotSz))
  putHead(dst, cborArray, uint64(val.len))
  for item in val.items:
    if containsNan(item) or not (item == item):
      return err(codecErr("NaN element not allowed in hashset"))
    ?encodeIntoResultImpl(dst, item, depth + 1, budget, enforceBudget)
  ok()

proc encodeHashSet[A](
    dst: var seq[byte], val: HashSet[A], depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].} =
  encodeSetImpl[HashSet[A], A](dst, val, depth, budget, enforceBudget)

proc encodeOrderedSet[A](
    dst: var seq[byte], val: OrderedSet[A], depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].} =
  encodeSetImpl[OrderedSet[A], A](dst, val, depth, budget, enforceBudget)

proc encodeObject[T](
    dst: var seq[byte], val: T, depth: int, budget: var int, enforceBudget: bool
): Result[void, CowError] {.gcsafe, raises: [].} =
  const objErr = codecObjectError(T)
  when objErr.len > 0:
    {.error: objErr.}
  else:
    # A `case` object encodes only its active fields, so count them first.
    var fCount = 0
    for _, _ in fieldPairs(val):
      inc fCount
    let largeMap = fCount > maxSmallKeys
    if enforceBudget and largeMap:
      ?chargeBudget(budget, objectEntriesCharge(fCount))
    putHead(dst, cborMap, uint64(fCount))
    for fname, f in fieldPairs(val):
      const keyItem = cborTextItem(fname)
      if enforceBudget and largeMap:
        ?chargeBudget(budget, uint64(fname.len) + cborKeyOverheadBytes)
      dst.add(keyItem)
      ?encodeIntoResultImpl(dst, f, depth + 1, budget, enforceBudget)
    ok()

# --- Typed decoder -------------------------------------------------------------

proc decodeSeq[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].}

proc decodeArray[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].}

proc decodeSet[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].}

proc decodeOptional[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].}

proc decodeTable[K, V](
    src: openArray[byte], pos: var int, val: var Table[K, V], depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].}

proc decodeOrderedTable[K, V](
    src: openArray[byte], pos: var int, val: var OrderedTable[K, V], depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].}

proc decodeHashSet[A](
    src: openArray[byte], pos: var int, val: var HashSet[A], depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].}

proc decodeOrderedSet[A](
    src: openArray[byte], pos: var int, val: var OrderedSet[A], depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].}

proc decodePlainObject[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].}

proc decodeCaseObject[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].}

proc decodeEnum[E: enum](src: openArray[byte], pos: var int, outVal: var E): Result[void, CowError] =
  const members = codecEnumMembers(E)
  const namesUnique = codecEnumNamesUnique(members)
  when not namesUnique:
    {.error: dupEnumNameErr($E).}
  else:
    let h = ?readHead(src, pos)
    if h.major != cborText:
      return err(codecErr("expected a text string for enum `" & $E & "`"))
    if not lenFits(h.arg, src.len - pos):
      return err(codecErr("truncated enum name"))
    let n = int(h.arg)
    if not validUtf8(src, pos, n):
      return err(codecErr("enum name is not valid UTF-8"))
    let start = pos
    pos += n
    # An exact name wins. Else exactly one member must be the same Nim
    # identifier.
    for m in members:
      if bytesEqName(src, start, n, m[0]):
        outVal = m[1]
        return ok()
    var found = -1
    var count = 0
    for i, m in members:
      if nimIdentEqName(src, start, n, m[0]):
        found = i
        inc count
    if count != 1:
      return err(codecErr("unknown member name for enum `" & $E & "`"))
    outVal = members[found][1]
    ok()

proc decodeUnsignedOrChar[T](
    src: openArray[byte], pos: var int, val: var T
): Result[void, CowError] {.inline, gcsafe, raises: [].} =
  let h = ?readHead(src, pos)
  if h.major == cborNegInt:
    return err(codecErr("negative value out of range for `" & $T & "`"))
  if h.major != cborUint:
    return err(codecErr("expected an unsigned integer for `" & $T & "`"))
  when T is char:
    if h.arg > 255'u64 or char(h.arg) < low(T) or char(h.arg) > high(T):
      return err(codecErr("char value out of range"))
    val = T(char(h.arg))
  else:
    if h.arg < uint64(low(T)) or h.arg > uint64(high(T)):
      return err(codecErr("value " & $h.arg & " out of range for `" & $T & "`"))
    val = T(h.arg)
  ok()

proc decodeSignedInt[T](
    src: openArray[byte], pos: var int, val: var T
): Result[void, CowError] {.inline, gcsafe, raises: [].} =
  let h = ?readHead(src, pos)
  var i: int64
  if h.major == cborUint:
    if h.arg > uint64(high(int64)):
      return err(valueOutOfRangeErr($T))
    i = int64(h.arg)
  elif h.major == cborNegInt:
    if h.arg > uint64(high(int64)):
      return err(valueOutOfRangeErr($T))
    # `-1 - n` stays in `int64` for each `n <= high(int64)`.
    i = -1'i64 - int64(h.arg)
  else:
    return err(codecErr("expected an integer for `" & $T & "`"))
  if i < int64(low(T)) or i > int64(high(T)):
    return err(codecErr("value " & $i & " out of range for `" & $T & "`"))
  val = T(i)
  ok()

proc decodeFloat32[T](
    src: openArray[byte], pos: var int, val: var T
): Result[void, CowError] {.inline, gcsafe, raises: [].} =
  let h = ?readHead(src, pos)
  if not isCborFloat(h):
    return err(expectedFloatErr($T))
  let f = floatOfHead(h)
  let f32 = float32(f)
  if h.ai == cborAiU64 and f == f and f != Inf and f != -Inf and (f32 == Inf or f32 == -Inf):
    return err(codecErr("float64 value overflows float32"))
  when T is range:
    if not (f32 >= float32(low(T)) and f32 <= float32(high(T))):
      return err(codecErr("float32 value out of range"))
    val = T(f32)
  else:
    val = f32
  ok()

proc decodeFloat64[T](
    src: openArray[byte], pos: var int, val: var T
): Result[void, CowError] {.inline, gcsafe, raises: [].} =
  let h = ?readHead(src, pos)
  if not isCborFloat(h):
    return err(expectedFloatErr($T))
  let f = floatOfHead(h)
  when T is range:
    if not (f >= float64(low(T)) and f <= float64(high(T))):
      return err(codecErr("float64 value out of range"))
    val = T(f)
  else:
    val = f
  ok()

proc decodeString(
    src: openArray[byte], pos: var int, val: var string, budget: var int
): Result[void, CowError] {.inline, gcsafe, raises: [].} =
  let h = ?readHead(src, pos)
  if h.major != cborText and h.major != cborBytes:
    return err(codecErr("expected a text or byte string"))
  let n = ?checkStringLen(src, pos, h.arg, h.major == cborText, "truncated string")
  ?chargeBudget(budget, uint64(max(1, n)))
  val = newString(n)
  if n > 0:
    copyMem(addr val[0], unsafeAddr src[pos], n)
  pos += n
  ok()

proc decodeTimeOrDuration[T](
    src: openArray[byte], pos: var int, val: var T, depth: int
): Result[void, CowError] {.inline, gcsafe, raises: [].} =
  ?checkDepth(depth + 2)
  const wantTag = when T is Time: cborTagTime else: cborTagDuration
  let th = ?readHead(src, pos)
  if th.major != cborTag or th.arg != wantTag:
    return err(codecErr("expected tag " & $wantTag & " for `" & $T & "`"))
  let ah = ?readHead(src, pos)
  if ah.major != cborArray or ah.arg != 2'u64:
    return err(codecErr("expected [seconds, nanoseconds] for `" & $T & "`"))
  var secs = 0'i64
  ?decodeSignedInt(src, pos, secs)
  let nh = ?readHead(src, pos)
  if nh.major != cborUint or nh.arg >= nsPerSecond:
    return err(codecErr("nanoseconds out of range for `" & $T & "`"))
  when T is Time:
    val = initTime(secs, NanosecondRange(nh.arg))
  else:
    val = initDuration(seconds = secs, nanoseconds = int64(nh.arg))
  ok()

proc decodeFromImpl[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].} =
  ?checkDepth(depth)
  when T is distinct:
    var baseVal = initCodecVal[codecDistinctBaseType(T)]()
    ?decodeFromImpl(src, pos, baseVal, depth, budget)
    val = T(baseVal)
    ok()
  elif T is bool:
    if pos < 0 or pos >= src.len:
      return err(codecErr("truncated bool"))
    let b = src[pos]
    if b != cborFalse and b != cborTrue:
      return err(codecErr("expected a CBOR bool"))
    inc pos
    let v = (b == cborTrue)
    if v < bool(low(T)) or v > bool(high(T)):
      return err(codecErr("bool value out of range"))
    val = T(v)
    ok()
  elif T is char or T is SomeUnsignedInt:
    decodeUnsignedOrChar(src, pos, val)
  elif T is SomeSignedInt:
    decodeSignedInt(src, pos, val)
  elif T is float32:
    decodeFloat32(src, pos, val)
  elif T is float64:
    decodeFloat64(src, pos, val)
  elif T is enum:
    when T is range:
      type BaseE = rangeBase(T)
      var e = initCodecVal[BaseE]()
      ?decodeEnum(src, pos, e)
      if ord(e) < ord(low(T)) or ord(e) > ord(high(T)):
        return err(codecErr("enum member out of range for `" & $T & "`"))
      val = T(e)
      ok()
    else:
      decodeEnum(src, pos, val)
  elif T is string:
    decodeString(src, pos, val, budget)
  elif T is seq:
    decodeSeq(src, pos, val, depth, budget)
  elif T is array:
    decodeArray(src, pos, val, depth, budget)
  elif T is set:
    decodeSet(src, pos, val, depth, budget)
  elif T is Option or T is Opt:
    decodeOptional(src, pos, val, depth, budget)
  elif T is Table:
    decodeTable(src, pos, val, depth, budget)
  elif T is OrderedTable:
    decodeOrderedTable(src, pos, val, depth, budget)
  elif T is HashSet:
    decodeHashSet(src, pos, val, depth, budget)
  elif T is OrderedSet:
    decodeOrderedSet(src, pos, val, depth, budget)
  elif isUnsupportedStatefulType(T):
    {.error: statefulTypeErr($T).}
  elif T is Time or T is Duration:
    decodeTimeOrDuration(src, pos, val, depth)
  elif T is object:
    const objErr = codecObjectError(T)
    when objErr.len > 0:
      {.error: objErr.}
    elif codecHasCase(T):
      decodeCaseObject(src, pos, val, depth, budget)
    else:
      decodePlainObject(src, pos, val, depth, budget)
  elif T is tuple:
    var fCount = 0
    for _ in fields(val):
      inc fCount
    let h = ?readHead(src, pos)
    if h.major != cborArray or h.arg != uint64(fCount):
      return err(codecErr("expected a CBOR array of " & $fCount & " items for a tuple"))
    for f in fields(val):
      ?decodeFromImpl(src, pos, f, depth + 1, budget)
    ok()
  else:
    {.error: unsupportedTypeErr($T).}

proc decodeSeq[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].} =
  type ElemT = typeof(val[0])
  when isZeroLenArray(ElemT):
    {.error: zeroLenArraySeqErr($T).}
  elif ElemT is byte and ElemT isnot range:
    let h = ?readHead(src, pos)
    if h.major != cborBytes:
      return err(codecErr("expected a byte string"))
    if not lenFits(h.arg, src.len - pos):
      return err(truncByteStringErr())
    let n = int(h.arg)
    ?chargeBudget(budget, uint64(max(1, n)))
    val = newSeq[byte](n)
    if n > 0:
      copyMem(addr val[0], unsafeAddr src[pos], n)
    pos += n
    ok()
  else:
    let h = ?readHead(src, pos)
    if h.major != cborArray:
      return err(codecErr("expected a CBOR array"))
    const minW = minWireBytes[ElemT]()
    if not lenFits(h.arg, (src.len - pos) div minW):
      return err(codecErr("truncated array payload"))
    let charge = seqBudgetCharge(h.arg, sizeof(ElemT), minW)
    let n = int(h.arg)
    if n > 0:
      ?chargeBudget(budget, charge, "array length exceeds memory budget")
    val = newSeqOfCap[ElemT](n)
    for _ in 0 ..< n:
      var elem = initCodecVal[ElemT]()
      ?decodeFromImpl(src, pos, elem, depth + 1, budget)
      val.add(move(elem))
    ok()

proc decodeArray[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].} =
  type ElemT = elementType(val)
  when ElemT is byte and ElemT isnot range:
    let h = ?readHead(src, pos)
    if h.major != cborBytes or h.arg != uint64(len(val)):
      return err(codecErr("expected a byte string of " & $len(val) & " bytes"))
    if not lenFits(h.arg, src.len - pos):
      return err(truncByteStringErr())
    when len(T) > 0:
      # `addr val` is the first byte. Nim 2.2.0 fails on `val[low(val)]` here.
      copyMem(addr val, unsafeAddr src[pos], len(val))
    pos += len(val)
    ok()
  else:
    let h = ?readHead(src, pos)
    if h.major != cborArray or h.arg != uint64(len(val)):
      return err(codecErr("expected a CBOR array of " & $len(val) & " items"))
    for i in low(val) .. high(val):
      ?decodeFromImpl(src, pos, val[i], depth + 1, budget)
    ok()

proc decodeSet[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].} =
  let h = ?readHead(src, pos)
  if h.major != cborArray:
    return err(codecErr("expected a CBOR array for a set"))
  if not lenFits(h.arg, src.len - pos):
    return err(codecErr("truncated set"))
  ?chargeBudget(budget, uint64(max(1, sizeof(T))))
  val = {}
  type ElemT = elementType(val)
  var hasPrev = false
  var prevElem = initCodecVal[ElemT]()
  for _ in 0 ..< int(h.arg):
    var elem = initCodecVal[ElemT]()
    ?decodeFromImpl(src, pos, elem, depth + 1, budget)
    # Strict ascending order refuses duplicates and other permutations.
    if hasPrev and ord(elem) <= ord(prevElem):
      return err(codecErr("non-canonical or duplicate set element"))
    hasPrev = true
    prevElem = elem
    val.incl(elem)
  ok()

proc decodeOptional[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].} =
  if pos < 0 or pos >= src.len:
    return err(codecErr("truncated optional value"))
  if src[pos] == cborNull:
    inc pos
    when T is Opt:
      val = optNoneOf(T)
    else:
      val = optionNoneOf(T)
    return ok()
  type InnerT = typeof(val.get())
  when codecNullable[InnerT]():
    let h = ?readHead(src, pos)
    if h.major != cborTag or h.arg != cborTagSome:
      return err(codecErr("expected tag " & $cborTagSome & " around a nested optional value"))
  var inner = initCodecVal[InnerT]()
  ?decodeFromImpl(src, pos, inner, depth + 1, budget)
  when T is Opt:
    val = Opt.some(inner)
  else:
    val = some(inner)
  ok()

proc readMapHead(src: openArray[byte], pos: var int, budget: var int): Result[int, CowError] {.inline.} =
  ## Reads the head of an object map. Each entry has at least 2 bytes, so a
  ## count that the remaining bytes cannot hold fails here.
  let h = ?readHead(src, pos)
  if h.major != cborMap:
    return err(codecErr("expected a CBOR map for an object"))
  let n = ?checkMapCount(h.arg, src.len - pos, "truncated object map")
  if n > maxSmallKeys:
    ?chargeBudget(budget, objectEntriesCharge(n))
  ok(n)

proc decodePlainObject[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].} =
  ## Decodes an object with no `case` section in one pass, in the order of
  ## the map entries.
  let n = ?readMapHead(src, pos, budget)
  var seen = KeySeen(useLarge: n > maxSmallKeys)
  const numFields = countObjectFields(T)
  var res = zeroCodecObj[T]()
  when numFields > 0:
    var got: array[numFields, bool]
  for _ in 0 ..< n:
    let (kStart, kLen) = ?readTextKey(src, pos)
    ?seen.addKey(src, kStart, kLen, budget)
    var matched = false
    when numFields > 0:
      var fIdx = 0
      for fname, f in fieldPairs(res):
        if not matched and nimIdentEqName(src, kStart, kLen, fname):
          matched = true
          got[fIdx] = true
          ?decodeFromImpl(src, pos, f, depth + 1, budget)
        inc fIdx
    if not matched:
      ?skipCborValue(src, pos, depth + 1)
  when numFields > 0:
    var fIdx = 0
    for fname, f in fieldPairs(res):
      if not got[fIdx]:
        when hasValidZeroDefault[typeof(f)]():
          f = initCodecVal[typeof(f)]()
        else:
          return err(missingRequiredFieldErr(fname))
      inc fIdx
  val = move(res)
  ok()

type
  CborEntries = object
    ## The entries of one map. A small map uses no heap memory.
    small: array[maxSmallKeys, CborEntry]
    smallUsed: array[maxSmallKeys, bool]
    large: seq[CborEntry]
    largeUsed: seq[bool]
    useLarge: bool

proc entry(es: var CborEntries, i: int): var CborEntry {.inline.} =
  if es.useLarge:
    return es.large[i]
  es.small[i]

proc used(es: var CborEntries, i: int): var bool {.inline.} =
  if es.useLarge:
    return es.largeUsed[i]
  es.smallUsed[i]

proc decodeCaseObject[T](
    src: openArray[byte], pos: var int, val: var T, depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].} =
  ## Decodes an object with `case` sections. It reads the entries of the map
  ## first, because a branch field can come before its discriminator. Then it
  ## sets each discriminator, decodes the fields of the active branches, and
  ## refuses each field of an inactive branch.
  let n = ?readMapHead(src, pos, budget)
  var seen = KeySeen(useLarge: n > maxSmallKeys)
  var es = CborEntries(useLarge: n > maxSmallKeys)
  if es.useLarge:
    es.large = newSeq[CborEntry](n)
    es.largeUsed = newSeq[bool](n)
  for i in 0 ..< n:
    let (kStart, kLen) = ?readTextKey(src, pos)
    ?seen.addKey(src, kStart, kLen, budget)
    let vStart = pos
    ?skipCborValue(src, pos, depth + 1)
    es.entry(i) = CborEntry(keyStart: kStart, keyLen: kLen, valStart: vStart, valEnd: pos)
  let endPos = pos
  var res = zeroCodecObj[T]()
  # Each `case` statement that `fieldPairs` makes reads its discriminator
  # after the loop body has set it, so the next fields are of the active
  # branch.
  for fname, f in fieldPairs(res):
    var ei = -1
    for i in 0 ..< n:
      let e = es.entry(i)
      if nimIdentEqName(src, e.keyStart, e.keyLen, fname):
        ei = i
        break
    if ei >= 0:
      es.used(ei) = true
      var p = es.entry(ei).valStart
      when isCodecDiscName(T, fname):
        var disc = initCodecVal[typeof(f)]()
        ?decodeFromImpl(src, p, disc, depth + 1, budget)
        codecSetDiscriminator(res, f, disc)
      else:
        ?decodeFromImpl(src, p, f, depth + 1, budget)
      if p != es.entry(ei).valEnd:
        return err(codecErr("trailing bytes in field `" & fname & "`"))
    else:
      when isCodecDiscName(T, fname):
        # A missing discriminator keeps the zero value. Nim requires
        # `low == 0` for a discriminator, so zero is always valid.
        static: doAssert hasValidZeroDefault[typeof(f)]()
      elif hasValidZeroDefault[typeof(f)]():
        f = initCodecVal[typeof(f)]()
      else:
        return err(missingRequiredFieldErr(fname))
  const allNames = codecAllFieldNames(T)
  for i in 0 ..< n:
    if not es.used(i):
      let e = es.entry(i)
      for nm in allNames:
        if nimIdentEqName(src, e.keyStart, e.keyLen, nm):
          return err(codecErr("field `" & nm & "` is in an inactive case branch"))
  pos = endPos
  val = move(res)
  ok()

proc decodeMapImpl[M, K, V](
    src: openArray[byte],
    pos: var int,
    val: var M,
    depth: int,
    budget: var int,
    article: static string,
    label: static string,
): Result[void, CowError] {.gcsafe, raises: [].} =
  let h = ?readHead(src, pos)
  if h.major != cborMap:
    return err(codecErr("expected a CBOR map for " & article & " " & label))
  const minW = minWireBytes[K]() + minWireBytes[V]()
  if not lenFits(h.arg, (src.len - pos) div minW):
    return err(codecErr("truncated " & label & " payload"))
  let n = int(h.arg)
  if n == 0:
    val = default(M)
    return ok()
  const slotSz = mapSlotBytes[K, V]()
  let charge = hashTableBudgetBytes(h.arg, slotSz)
  ?chargeBudget(budget, charge, label & " length exceeds memory budget")
  when M is Table:
    val = initTable[K, V](n)
  else:
    val = initOrderedTable[K, V](n)
  for _ in 0 ..< n:
    var k = initCodecVal[K]()
    ?decodeFromImpl(src, pos, k, depth + 1, budget)
    if containsNan(k) or not (k == k):
      return err(codecErr("NaN key not allowed in " & label))
    var v = initCodecVal[V]()
    ?decodeFromImpl(src, pos, v, depth + 1, budget)
    if k in val:
      return err(codecErr("duplicate key in " & label))
    val[k] = v
  ok()

proc decodeTable[K, V](
    src: openArray[byte], pos: var int, val: var Table[K, V], depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].} =
  decodeMapImpl[Table[K, V], K, V](src, pos, val, depth, budget, "a", "table")

proc decodeOrderedTable[K, V](
    src: openArray[byte], pos: var int, val: var OrderedTable[K, V], depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].} =
  decodeMapImpl[OrderedTable[K, V], K, V](src, pos, val, depth, budget, "an", "ordered table")

proc decodeSetImpl[S, A](
    src: openArray[byte],
    pos: var int,
    val: var S,
    depth: int,
    budget: var int,
    article: static string,
    label: static string,
): Result[void, CowError] {.gcsafe, raises: [].} =
  let h = ?readHead(src, pos)
  if h.major != cborArray:
    return err(codecErr("expected a CBOR array for " & article & " " & label))
  const minW = minWireBytes[A]()
  if not lenFits(h.arg, (src.len - pos) div minW):
    return err(codecErr("truncated " & label & " payload"))
  let n = int(h.arg)
  if n == 0:
    val = default(S)
    return ok()
  const slotSz = setSlotBytes[A]()
  let charge = hashTableBudgetBytes(h.arg, slotSz)
  ?chargeBudget(budget, charge, label & " length exceeds memory budget")
  when S is HashSet:
    val = initHashSet[A](n)
  else:
    val = initOrderedSet[A](n)
  for _ in 0 ..< n:
    var elem = initCodecVal[A]()
    ?decodeFromImpl(src, pos, elem, depth + 1, budget)
    if containsNan(elem) or not (elem == elem):
      return err(codecErr("NaN element not allowed in " & label))
    if elem in val:
      return err(codecErr("duplicate element in " & label))
    val.incl(elem)
  ok()

proc decodeHashSet[A](
    src: openArray[byte], pos: var int, val: var HashSet[A], depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].} =
  decodeSetImpl[HashSet[A], A](src, pos, val, depth, budget, "a", "hashset")

proc decodeOrderedSet[A](
    src: openArray[byte], pos: var int, val: var OrderedSet[A], depth: int, budget: var int
): Result[void, CowError] {.gcsafe, raises: [].} =
  decodeSetImpl[OrderedSet[A], A](src, pos, val, depth, budget, "an", "ordered set")

# --- Public typed API ------------------------------------------------------------

proc encodeIntoResult*[T](
    dst: var seq[byte], val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] {.gcsafe, raises: [].} =
  ## Appends the CBOR encoding of `val` to `dst`. Returns `err(cowCodec)`
  ## without aborting if `val` exceeds `MaxCodecDepth` or `maxBytes` (using
  ## the same budget accounting as `cowDecode`), contains a `NaN` key or
  ## element in a `Table` or `HashSet`, or contains an out-of-range `enum`
  ## value. Leaves `dst` unchanged on error.
  let startLen = dst.len
  var budget = max(0, maxBytes)
  let r = encodeIntoResultImpl(dst, val, 0, budget, enforceBudget = true)
  if r.isErr:
    dst.setLen(startLen)
    return err(r.error)
  ok()

proc cowEncodeResult*[T](
    val: T, maxBytes = DefaultMaxCodecBytes
): Result[seq[byte], CowError] {.gcsafe, raises: [].} =
  ## Encodes `val` as CBOR bytes, returning `err(cowCodec)` under the same
  ## rules as `encodeIntoResult`. Any value accepted here decodes back through
  ## `cowDecode` within the same `maxBytes` budget.
  var outBuf = newSeqOfCap[byte](64)
  ?encodeIntoResult(outBuf, val, maxBytes = maxBytes)
  ok(outBuf)

proc encodeInto*[T](dst: var seq[byte], val: T) {.gcsafe, raises: [].} =
  ## Appends the CBOR encoding of `val` to `dst`. Raises `AssertionDefect` if
  ## `val` exceeds `MaxCodecDepth` (64 levels; 32 recursive object-in-seq
  ## levels), contains a `NaN` key or element in a `Table` or `HashSet`, or
  ## contains an invalid `enum` value. Use `encodeIntoResult` or
  ## `cowEncodeResult` for untrusted or deeply nested values.
  var dummyBudget = high(int)
  let r = encodeIntoResultImpl(dst, val, 0, dummyBudget, enforceBudget = false)
  doAssert r.isOk, $r.error

proc decodeFrom*[T](
    src: openArray[byte],
    pos: var int,
    val: var T,
    maxBytes = DefaultMaxCodecBytes,
): Result[void, CowError] {.gcsafe, raises: [].} =
  ## Decodes one CBOR item of type `T` starting at `src[pos]` within `maxBytes`
  ## and advances `pos` past it. On error, `pos` is restored and `val` is left
  ## unspecified.
  let startPos = pos
  var budget = max(0, maxBytes)
  let r = decodeFromImpl(src, pos, val, 0, budget)
  if r.isErr:
    pos = startPos
    return err(r.error)
  ok()

proc cowEncode*[T](val: T): seq[byte] {.gcsafe, raises: [].} =
  ## Encodes the share-nothing Nim value `val` as RFC 8949 CBOR bytes. Raises
  ## `AssertionDefect` under the same conditions as `encodeInto`; use
  ## `cowEncodeResult` for untrusted, deeply nested, or budget-checked values.
  result = newSeqOfCap[byte](64)
  encodeInto(result, val)

proc cowDecode*[T](
    data: openArray[byte], maxBytes: int
): Result[T, CowError] {.gcsafe, raises: [].} =
  ## Decodes a share-nothing Nim value `T` from one CBOR item that fills all
  ## of `data`, under the memory budget `maxBytes`.
  var val = initCodecVal[T]()
  var pos = 0
  var budget = max(0, maxBytes)
  let r = decodeFromImpl(data, pos, val, 0, budget)
  if r.isErr:
    return cowErrResult[T](r.error)
  if pos != data.len:
    return cowErrResult[T](trailingBytesErr(data.len - pos))
  ok(val)

proc cowDecode*[T](data: openArray[byte]): Result[T, CowError] {.gcsafe, raises: [].} =
  ## Decodes a share-nothing Nim value `T` from one CBOR item that fills all
  ## of `data`, under `DefaultMaxCodecBytes`.
  cowDecode[T](data, DefaultMaxCodecBytes)

