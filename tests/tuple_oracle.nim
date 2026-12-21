## Test oracle for `cow/keyenc` tuples. `tests/test_cow_query.nim` and
## `tools/fuzz/fuzz_keyenc_btree.nim` use it.
##
## `genTuple` makes a tuple from a byte source, with many boundary values.
## `cmpTuples` compares two tuples by their values, not by their bytes. For
## each pair of tuples, the sign of `cmpTuples` must be the sign of the byte
## comparison of their keys.

import ../cow/keyenc

type AtomSource* = object
  ## Bytes that select the elements. After the last byte, each byte is `0`.
  data*: seq[byte]
  pos*: int

func next(s: var AtomSource): uint8 =
  if s.pos < s.data.len:
    result = s.data[s.pos]
    inc s.pos

func nextU64(s: var AtomSource): uint64 =
  for _ in 0 ..< 8:
    result = (result shl 8) or uint64(s.next())

const
  intEdges = [
    low(int64), low(int64) + 1, -65537'i64, -65536, -65535, -257, -256, -255, -2, -1,
    0, 1, 2, 254, 255, 256, 257, 65535, 65536, high(int64) - 1, high(int64),
  ]
  uintEdges = [
    uint64(high(int64)) + 1'u64, uint64(high(int64)) + 2'u64, high(uint64) - 1'u64, high(uint64),
  ]
  f64Edges = [-Inf, -1e300, -1.5, -5e-324, -0.0, 0.0, 5e-324, 1.5, 1e300, Inf, NaN]
  f32Edges = [
    float32(-Inf), -3.4e38'f32, -1.5'f32, -1e-45'f32, -0.0'f32, 0.0'f32, 1e-45'f32,
    1.5'f32, 3.4e38'f32, float32(Inf), float32(NaN),
  ]
  alphabet = ['\x00', '\x01', 'a', 'b', '\xFE', '\xFF']

func genText(s: var AtomSource): string =
  let n = int(s.next() mod 5)
  for _ in 0 ..< n:
    result.add(alphabet[int(s.next()) mod alphabet.len])

func genAtom*(s: var AtomSource): TupleAtom =
  ## Makes one element. Bit 7 of the first byte selects a descending element.
  let k = s.next()
  result = TupleAtom(descending: (k and 0x80'u8) != 0)
  let pick = s.next()
  case (k and 0x7F'u8) mod 8
  of 0:
    result.kind = tkNull
  of 1:
    result.kind = tkBytes
    for ch in s.genText():
      result.bytesVal.add(byte(ch))
  of 2:
    result.kind = tkString
    result.strVal = s.genText()
  of 3:
    result.kind = tkInt
    result.intVal =
      if pick < 200: intEdges[int(pick) mod intEdges.len]
      else: cast[int64](s.nextU64())
  of 4:
    result.kind = tkUint
    result.uintVal =
      if pick < 128: uintEdges[int(pick) mod uintEdges.len]
      else: s.nextU64() or 0x8000_0000_0000_0000'u64
  of 5:
    result.kind = tkFloat32
    var u = 0'u32
    for _ in 0 ..< 4:
      u = (u shl 8) or uint32(s.next())
    result.f32Val =
      if pick < 160: f32Edges[int(pick) mod f32Edges.len]
      else: cast[float32](u)
  of 6:
    result.kind = tkFloat64
    result.f64Val =
      if pick < 160: f64Edges[int(pick) mod f64Edges.len]
      else: cast[float64](s.nextU64())
  else:
    result.kind = tkBool
    result.boolVal = (pick and 1'u8) != 0

func genTuple*(s: var AtomSource, maxLen = 4): seq[TupleAtom] =
  ## Makes a tuple of `0 .. maxLen` elements.
  let n = int(s.next()) mod (maxLen + 1)
  for _ in 0 ..< n:
    result.add(s.genAtom())

func encodeAtoms*(atoms: openArray[TupleAtom]): string =
  ## Encodes the elements in order.
  var e = newKeyEncoder()
  for a in atoms:
    e.add(a)
  e.toKey()

func typeRank(a: TupleAtom): int =
  ## The order of the typecodes (all integers have one rank).
  case a.kind
  of tkNull: 0
  of tkBytes: 1
  of tkString: 2
  of tkInt, tkUint: 3
  of tkFloat32: 4
  of tkFloat64: 5
  of tkBool: 6

func signMag(a: TupleAtom): tuple[neg: bool, mag: uint64] =
  if a.kind == tkUint:
    (false, a.uintVal)
  elif a.intVal < 0:
    (true, uint64(-(a.intVal + 1)) + 1'u64)
  else:
    (false, uint64(a.intVal))

func cmpInt(a, b: TupleAtom): int =
  let x = signMag(a)
  let y = signMag(b)
  if x.neg != y.neg:
    return (if x.neg: -1 else: 1)
  if x.neg: cmp(y.mag, x.mag) else: cmp(x.mag, y.mag)

func cmpFloat[F: float32 | float64](x, y: F): int =
  ## Total order with one NaN after `+Inf`. `-0.0` and `0.0` are equal.
  let xn = x != x
  let yn = y != y
  if xn or yn:
    return cmp(xn, yn)
  if x < y: -1 elif x > y: 1 else: 0

func cmpBytes(a, b: openArray[byte]): int =
  for i in 0 ..< min(a.len, b.len):
    if a[i] != b[i]:
      return cmp(a[i], b[i])
  cmp(a.len, b.len)

func cmpAscending(a, b: TupleAtom): int =
  let ra = typeRank(a)
  let rb = typeRank(b)
  if ra != rb:
    return cmp(ra, rb)
  case a.kind
  of tkNull: 0
  of tkBytes: cmpBytes(a.bytesVal, b.bytesVal)
  of tkString: cmp(a.strVal, b.strVal)
  of tkInt, tkUint: cmpInt(a, b)
  of tkFloat32: cmpFloat(a.f32Val, b.f32Val)
  of tkFloat64: cmpFloat(a.f64Val, b.f64Val)
  of tkBool: cmp(a.boolVal, b.boolVal)

func cmpAtom*(a, b: TupleAtom): int =
  ## Compares two elements by value. A descending element sorts after each
  ## ascending element, and two descending elements compare in reverse.
  if a.descending != b.descending:
    return (if a.descending: 1 else: -1)
  let c = cmpAscending(a, b)
  if a.descending: -c else: c

func cmpTuples*(a, b: openArray[TupleAtom]): int =
  ## Compares two tuples element by element. A tuple sorts before each longer
  ## tuple that starts with it.
  for i in 0 ..< min(a.len, b.len):
    let c = cmpAtom(a[i], b[i])
    if c != 0:
      return c
  cmp(a.len, b.len)
