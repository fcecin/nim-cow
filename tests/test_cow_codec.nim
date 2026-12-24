## RFC 8949 CBOR codec, RTTI safety, schema evolution, budget, and inspection tests.

import std/[json, math, options, sets, strutils, tables, times, unittest]
import ../cow
import ../cow/[codec, keyenc, zonemap]
import ./priv_rtti_helper

type
  HoleyKind = enum
    hkA = 1
    hkB = 5
    hkC = 9

  EmptyObj = object

  BadBitfield = object
    flags {.bitsize: 3.}: uint8

  TagRec = object
    tag: string
    v: int

  PosItem = object
    sku: string
    qty: Positive

  DistOpt = distinct Opt[int]
  DistDigest32 = distinct array[32, byte]

# --- RFC 8949 CBOR codec -------------------------------------------------------

type
  CbShapeKind = enum
    skNone
    skCircle
    skRect
    skPoly

  CbShape = object
    id: int
    case kind: CbShapeKind
    of skNone: discard
    of skCircle:
      radius: float64
    of skRect, skPoly:
      w: range[1..1000]
      h: int
      case filled: bool
      of true: color: string
      of false: discard
    label: string

  CbSmall = object
    case n: range[0'u8..100'u8]
    of 0..10: lo: string
    of 11..20: mid: Positive
    else: hi: seq[string]

  CbCharCase = object
    case c: char
    of 'a'..'z': word: string
    else: code: int16

  CbHoleyDisc = enum
    hdZero = 0
    hdTen = 10
    hdTwenty = 20

  CbHoleyCase = object
    case hk: CbHoleyDisc
    of hdZero: discard
    of hdTen: ten: string
    of hdTwenty: twenty: Table[string, int]

  CbBaseCase = object of RootObj
    case flag: bool
    of true: x: int32
    of false: y: string

  CbChildCase = object of CbBaseCase
    extra: string

  CbNamed = enum
    cnOne = "one"
    cnTwo = "two-2"

  CbColor = enum
    ccRed
    ccGreen
    ccBlue

  CbDiag = object
    name: string
    raw: seq[byte]
    score: int
    opt: Opt[int]

  CbRich = object
    name: string
    raw: seq[byte]
    score: int64
    color: CbColor
    shapes: seq[CbShape]
    tags: OrderedTable[string, int]
    nested: Opt[Opt[int]]
    at: Time
    took: Duration
    ratio: float32
    bin: string

func `==`(a, b: CbShape): bool = $a == $b
func `==`(a, b: CbSmall): bool = $a == $b
func `==`(a, b: CbCharCase): bool = $a == $b
func `==`(a, b: CbHoleyCase): bool = $a == $b

proc isCbChild(b: var CbBaseCase): bool =
  b of CbChildCase

proc cbMap(entries: openArray[(string, seq[byte])]): seq[byte] =
  ## Builds a CBOR map with text keys from encoded values.
  doAssert entries.len < 256
  if entries.len < 24:
    result.add(byte(0xA0 + entries.len))
  else:
    result.add(0xB8'u8)
    result.add(byte(entries.len))
  for (k, v) in entries:
    result.add(cowEncode(k))
    result.add(v)

proc cbRichSample(): CbRich =
  result = CbRich(
    name: "alice",
    raw: @[0xDE'u8, 0xAD, 0xBE, 0xEF],
    score: low(int64),
    color: ccBlue,
    shapes: @[
      CbShape(id: 1, kind: skCircle, radius: 2.5, label: "c"),
      CbShape(id: 2, kind: skRect, w: 3, h: -4, filled: true, color: "red", label: "r"),
    ],
    nested: Opt.some(Opt.none(int)),
    at: initTime(1_700_000_000, 9),
    took: initDuration(nanoseconds = -1),
    ratio: 0.25'f32,
    bin: "\xFF\x00z",
  )
  result.tags["b"] = 2
  result.tags["a"] = 1

suite "RFC 8949 CBOR codec":
  test "golden vectors of RFC 8949 appendix A, integer boundaries, and refused heads":
    check cowEncode(0) == @[0x00'u8]
    check cowEncode(1) == @[0x01'u8]
    check cowEncode(23) == @[0x17'u8]
    check cowEncode(24) == @[0x18'u8, 0x18]
    check cowEncode(100) == @[0x18'u8, 0x64]
    check cowEncode(1000) == @[0x19'u8, 0x03, 0xE8]
    check cowEncode(1_000_000) == @[0x1A'u8, 0x00, 0x0F, 0x42, 0x40]
    check cowEncode(1_000_000_000_000'i64) == @[0x1B'u8, 0x00, 0x00, 0x00, 0xE8, 0xD4, 0xA5, 0x10, 0x00]
    check cowEncode(high(uint64)) == @[0x1B'u8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    check cowEncode(-1) == @[0x20'u8]
    check cowEncode(-10) == @[0x29'u8]
    check cowEncode(-100) == @[0x38'u8, 0x63]
    check cowEncode(-1000) == @[0x39'u8, 0x03, 0xE7]
    check cowEncode(low(int64)) == @[0x3B'u8, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    check cowEncode(1.5'f64) == @[0xFB'u8, 0x3F, 0xF8, 0, 0, 0, 0, 0, 0]
    check cowEncode(100000.0'f32) == @[0xFA'u8, 0x47, 0xC3, 0x50, 0x00]
    check cowEncode(false) == @[0xF4'u8]
    check cowEncode(true) == @[0xF5'u8]
    check cowEncode(Opt.none(int)) == @[0xF6'u8]
    check cowEncode(none(int)) == @[0xF6'u8]
    check cowEncode("") == @[0x60'u8]
    check cowEncode("a") == @[0x61'u8, 0x61]
    check cowEncode("IETF") == @[0x64'u8, 0x49, 0x45, 0x54, 0x46]
    check cowEncode("\u00fc") == @[0x62'u8, 0xC3, 0xBC]
    check cowEncode(@[1'u8, 2, 3, 4]) == @[0x44'u8, 0x01, 0x02, 0x03, 0x04]
    check cowEncode(newSeq[int]()) == @[0x80'u8]
    check cowEncode(@[1, 2, 3]) == @[0x83'u8, 0x01, 0x02, 0x03]
    check cowEncode(default(tuple[])) == @[0x80'u8]
    check cowEncode(EmptyObj()) == @[0xA0'u8]
    check cowEncode(initTable[string, int]()) == @[0xA0'u8]
    check cowEncode(TagRec(tag: "a", v: 1)) ==
      @[0xA2'u8, 0x63, byte('t'), byte('a'), byte('g'), 0x61, byte('a'), 0x61, byte('v'), 0x01]
    # Half floats of RFC 8949 appendix A decode exactly.
    check cowDecode[float64](@[0xF9'u8, 0x3C, 0x00]).get() == 1.0
    check cowDecode[float64](@[0xF9'u8, 0x7B, 0xFF]).get() == 65504.0
    check cowDecode[float64](@[0xF9'u8, 0x00, 0x01]).get() == 5.960464477539063e-8
    check cowDecode[float64](@[0xF9'u8, 0x04, 0x00]).get() == 0.00006103515625
    check cowDecode[float64](@[0xF9'u8, 0x7C, 0x00]).get() == Inf
    check cowDecode[float64](@[0xF9'u8, 0xFC, 0x00]).get() == -Inf
    let halfNan = cowDecode[float64](@[0xF9'u8, 0x7E, 0x00]).get()
    check halfNan != halfNan
    let negZero = cowDecode[float64](@[0xF9'u8, 0x80, 0x00]).get()
    check negZero == 0.0 and 1.0 / negZero == -Inf
    check cowDecode[float32](@[0xF9'u8, 0x3E, 0x00]).get() == 1.5'f32
    # Integer boundaries and widening.
    check cowDecode[int64](cowEncode(low(int64))).get() == low(int64)
    check cowDecode[int64](cowEncode(high(int64))).get() == high(int64)
    check cowDecode[uint64](cowEncode(high(uint64))).get() == high(uint64)
    check cowDecode[int64](cowEncode(high(uint64))).error.kind == cowCodec
    check cowDecode[uint64](cowEncode(low(int64))).error.kind == cowCodec
    check cowDecode[uint64](cowEncode(-1)).error.kind == cowCodec
    let minus2p64 = @[0x3B'u8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    check cowDecode[int64](minus2p64).error.kind == cowCodec
    check cowCborToDiag(minus2p64).get() == "-18446744073709551616"
    check cowDecode[uint8](cowEncode(255)).get() == 255'u8
    check cowDecode[uint8](cowEncode(256)).error.kind == cowCodec
    check cowDecode[uint16](cowEncode(100_000)).error.kind == cowCodec
    check cowDecode[int8](cowEncode(-128)).get() == -128'i8
    check cowDecode[int8](cowEncode(-129)).error.kind == cowCodec
    check cowDecode[int32](cowEncode(5'i8)).get() == 5'i32
    check cowDecode[uint16](cowEncode(5'i64)).get() == 5'u16
    check cowDecode[Natural](cowEncode(-1)).error.kind == cowCodec
    check cowDecode[Positive](cowEncode(0)).error.kind == cowCodec
    check cowDecode[range[-5..5]](cowEncode(-6)).error.kind == cowCodec
    check cowDecode[range[-5..5]](cowEncode(-5)).get() == -5
    check cowEncode('a') == @[0x18'u8, 0x61]
    check cowDecode[char](cowEncode(255)).get() == '\xFF'
    check cowDecode[char](cowEncode(256)).error.kind == cowCodec
    check cowDecode[range['a'..'z']](cowEncode('A')).error.kind == cowCodec
    # A head that is longer than needed is well-formed and decodes.
    check cowDecode[int](@[0x18'u8, 0x05]).get() == 5
    # Reserved additional information, indefinite lengths, a lone break and
    # a two-byte simple value below 32 are refused everywhere.
    for bad in [@[0x1C'u8], @[0x1D'u8], @[0x1E'u8], @[0x1F'u8], @[0x5F'u8, 0xFF], @[0x7F'u8, 0xFF],
                @[0x9F'u8, 0xFF], @[0xBF'u8, 0xFF], @[0xFF'u8], @[0xF8'u8, 0x10]]:
      check cowCborToJson(bad).error.kind == cowCodec
      check cowCborToDiag(bad).error.kind == cowCodec
    check cowDecode[seq[int]](@[0x9F'u8, 0x01, 0xFF]).error.kind == cowCodec
    check cowDecode[string](@[0x7F'u8, 0x61, 0x61, 0xFF]).error.kind == cowCodec
    check cowDecode[TagRec](@[0xBF'u8, 0xFF]).error.kind == cowCodec
    check cowDecode[int](@[0x1B'u8, 0x00]).error.kind == cowCodec

  test "floats keep their width, refuse integers, check subranges, and refuse float32 overflow":
    check cowDecode[float64](cowEncode(1.5'f32)).get() == 1.5
    check cowDecode[float32](cowEncode(1.5'f64)).get() == 1.5'f32
    check cowDecode[float32](cowEncode(1e300)).error.kind == cowCodec
    check cowDecode[float32](cowEncode(-1e300)).error.kind == cowCodec
    check cowDecode[float32](cowEncode(Inf)).get() == float32(Inf)
    let nan32 = cowDecode[float32](cowEncode(NaN)).get()
    check nan32 != nan32
    check cowDecode[float64](cowEncode(1)).error.kind == cowCodec
    check cowDecode[int](cowEncode(1.0)).error.kind == cowCodec
    check cowDecode[range[0.0..1.0]](cowEncode(NaN)).error.kind == cowCodec
    check cowDecode[range[0.0'f32..1.0'f32]](cowEncode(0.5'f32)).get() == 0.5'f32
    check cowDecode[range[0.0'f32..1.0'f32]](cowEncode(1.5'f64)).error.kind == cowCodec
    let payloadNan = cast[float64](0x7FF8_0000_0000_0123'u64)
    check cast[uint64](cowDecode[float64](cowEncode(payloadNan)).get()) == 0x7FF8_0000_0000_0123'u64

  test "strings are text when UTF-8 and byte strings otherwise, and byte types need byte strings":
    let bin = "\xFF\xFE\x00z"
    check cowEncode(bin) == @[0x44'u8, 0xFF, 0xFE, 0x00, byte('z')]
    check cowDecode[string](cowEncode(bin)).get() == bin
    check cowEncode("h\u00e9llo")[0] == 0x66'u8
    check cowDecode[string](@[0x42'u8, byte('h'), byte('i')]).get() == "hi"
    check cowDecode[seq[byte]](cowEncode("hi")).error.kind == cowCodec
    check cowDecode[seq[byte]](@[0x42'u8, 1, 2]).get() == @[1'u8, 2]
    check cowDecode[array[2, byte]](@[0x42'u8, 1, 2]).get() == [1'u8, 2]
    check cowDecode[array[3, byte]](@[0x42'u8, 1, 2]).error.kind == cowCodec
    check cowDecode[array[2, byte]](@[0x82'u8, 1, 2]).error.kind == cowCodec
    var digestBytes: array[32, byte]
    digestBytes[31] = 7
    let digest = DistDigest32(digestBytes)
    check cowEncode(digest)[0 .. 1] == @[0x58'u8, 0x20]
    check array[32, byte](cowDecode[DistDigest32](cowEncode(digest)).get()) == digestBytes
    for bad in [@[0x62'u8, 0xC3, 0x28], @[0x62'u8, 0xC0, 0x80], @[0x63'u8, 0xED, 0xA0, 0x80],
                @[0x64'u8, 0xF4, 0x90, 0x80, 0x80], @[0x61'u8, 0x80]]:
      check cowDecode[string](bad).error.kind == cowCodec
      check cowCborToJson(bad).error.kind == cowCodec
    check cowDecode[string](@[0x7A'u8, 0xFF, 0xFF, 0xFF, 0xFF]).error.kind == cowCodec
    check cowDecode[seq[byte]](@[0x5A'u8, 0xFF, 0xFF, 0xFF, 0xFF]).error.kind == cowCodec

  test "enums are member names, holey enums and enum subranges are exact, and integers are refused":
    check cowEncode(hkB) == cowEncode("hkB")
    check cowEncode(ccGreen) == cowEncode("ccGreen")
    check cowEncode(cnTwo) == cowEncode("two-2")
    check cowDecode[CbNamed](cowEncode("two-2")).get() == cnTwo
    check cowDecode[CbNamed](cowEncode("cnTwo")).error.kind == cowCodec
    check cowDecode[HoleyKind](cowEncode("hk_B")).get() == hkB
    check cowDecode[HoleyKind](cowEncode("hkb")).get() == hkB
    check cowDecode[HoleyKind](cowEncode("HkB")).error.kind == cowCodec
    check cowDecode[HoleyKind](cowEncode("hkD")).error.kind == cowCodec
    check cowDecode[HoleyKind](cowEncode(5)).error.kind == cowCodec
    check cowDecode[range[ccRed..ccGreen]](cowEncode(ccBlue)).error.kind == cowCodec
    check cowDecode[range[ccRed..ccGreen]](cowEncode(ccGreen)).get() == ccGreen
    check cowDecode[set[CbColor]](cowEncode({ccRed, ccBlue})).get() == {ccRed, ccBlue}
    check cowCborToDiag(cowEncode({ccRed, ccBlue})).get() == "[\"ccRed\", \"ccBlue\"]"
    check cowDecode[set[CbColor]](@[0xA0'u8]).error.kind == cowCodec
    check cowDecode[set[CbColor]](@[0x82'u8] & cowEncode(ccBlue) & cowEncode(ccRed)).error.kind == cowCodec
    # A value that is not a member of a holey enum does not encode.
    static: doAssert sizeof(HoleyKind) == 1
    var bad = hkA
    let three = 3'u8
    copyMem(addr bad, unsafeAddr three, 1)
    check cowEncodeResult(bad).error.kind == cowCodec

  test "objects skip well-formed unknown fields and refuse bad keys, duplicates, truncation and trailing bytes":
    let rich = cbRichSample()
    let enc = cowEncode(rich)
    check cowDecode[CbRich](enc).get() == rich
    for i in 0 ..< enc.len:
      check cowDecode[CbRich](enc[0 ..< i]).isErr
    # `$` of a `Time` has side effects, so `Result[CbRich].error` does not compile here.
    check cowDecode[CbRich](enc & @[0x00'u8]).isErr
    var future = initTable[string, seq[int]]()
    future["deep"] = @[1, 2]
    let withUnknown = cbMap([("tag", cowEncode("a")), ("future", cowEncode(@[future])),
                             ("when", cowEncode(initTime(1, 2))), ("v", cowEncode(7))])
    check cowDecode[TagRec](withUnknown).get() == TagRec(tag: "a", v: 7)
    check cowDecode[TagRec](cbMap([("tag", cowEncode("a")), ("junk", @[0x62'u8, 0xC3, 0x28])])).error.kind == cowCodec
    check cowDecode[TagRec](cbMap([("tag", cowEncode("a")), ("junk", @[0x9F'u8, 0xFF])])).error.kind == cowCodec
    check cowDecode[TagRec](@[0xA1'u8, 0x01, 0x01]).error.kind == cowCodec
    check cowDecode[TagRec](cbMap([("tag", cowEncode("a")), ("t_a_g", cowEncode("b"))])).error.kind == cowCodec
    check cowDecode[TagRec](@[0xC0'u8, 0x01, 0x00, 0x00]).error.kind == cowCodec
    check cowDecode[PosItem](cbMap([("sku", cowEncode("x"))])).error.kind == cowCodec
    check cowDecode[PosItem](cbMap([("sku", cowEncode("x")), ("qty", cowEncode(2))])).get().qty == 2
    # More than 32 keys use the hashed duplicate check.
    var many: seq[(string, seq[byte])]
    for i in 0 ..< 40:
      many.add(("f" & $i, cowEncode(i)))
    check cowInspectObject(cbMap(many)).get().len == 40
    check cowDecode[TagRec](cbMap(many)).get() == TagRec()
    many.add(("f_1", cowEncode(1)))
    check cowInspectObject(cbMap(many)).error.kind == cowCodec
    check cowDecode[TagRec](cbMap(many)).error.kind == cowCodec

  test "case objects encode only active fields and refuse fields of inactive branches":
    let circle = CbShape(id: 1, kind: skCircle, radius: 2.5, label: "c")
    let rect = CbShape(id: 2, kind: skRect, w: 3, h: -4, filled: true, color: "red", label: "r")
    let poly = CbShape(id: 3, kind: skPoly, w: 1000, h: 0, filled: false, label: "p")
    let none0 = CbShape(id: 4, kind: skNone)
    for s in [circle, rect, poly, none0]:
      check cowDecode[CbShape](cowEncode(s)).get() == s
      check cowDecode[CbShape](cowEncodeResult(s).get()).get() == s
    check cowCborToDiag(cowEncode(circle)).get() == """{"id": 1, "kind": "skCircle", "radius": 2.5, "label": "c"}"""
    check cowCborToDiag(cowEncode(rect)).get() ==
      """{"id": 2, "kind": "skRect", "w": 3, "h": -4, "filled": true, "color": "red", "label": "r"}"""
    check cowCborToDiag(cowEncode(none0)).get() == """{"id": 4, "kind": "skNone", "label": ""}"""
    # The discriminator can come after the fields of its branch.
    check cowDecode[CbShape](cbMap([("radius", cowEncode(1.5)), ("kind", cowEncode("skCircle"))])).get() ==
      CbShape(kind: skCircle, radius: 1.5)
    # A field of an inactive branch is refused, also when the discriminator is missing.
    check cowDecode[CbShape](cbMap([("kind", cowEncode("skCircle")), ("radius", cowEncode(1.5)),
                                    ("w", cowEncode(3))])).error.kind == cowCodec
    check cowDecode[CbShape](cbMap([("radius", cowEncode(1.5))])).error.kind == cowCodec
    check cowDecode[CbShape](cbMap([("kind", cowEncode("skPoly")), ("w", cowEncode(2)),
                                    ("color", cowEncode("red"))])).error.kind == cowCodec
    # A missing field of the active branch needs a valid zero value.
    check cowDecode[CbShape](cbMap([("kind", cowEncode("skRect")), ("h", cowEncode(1))])).error.kind == cowCodec
    check cowDecode[CbShape](cbMap([("kind", cowEncode("skRect")), ("w", cowEncode(1))])).get() ==
      CbShape(kind: skRect, w: 1)
    # A missing discriminator is zero, and an unknown field is skipped.
    check cowDecode[CbShape](cbMap([("id", cowEncode(9)), ("future", cowEncode(@["x"]))])).get() ==
      CbShape(id: 9, kind: skNone)
    # A bad discriminator: an unknown member, an integer, a duplicate.
    check cowDecode[CbShape](cbMap([("kind", cowEncode("skHexagon"))])).error.kind == cowCodec
    check cowDecode[CbShape](cbMap([("kind", cowEncode(1))])).error.kind == cowCodec
    check cowDecode[CbShape](cbMap([("kind", cowEncode("skCircle")),
                                    ("kind", cowEncode("skCircle"))])).error.kind == cowCodec
    # A range discriminator with an else branch, a char discriminator and a holey enum discriminator.
    for sm in [CbSmall(n: 3, lo: "lo"), CbSmall(n: 15, mid: 7), CbSmall(n: 99, hi: @["a", "b"])]:
      check cowDecode[CbSmall](cowEncode(sm)).get() == sm
    check cowDecode[CbSmall](cbMap([("n", cowEncode(101))])).error.kind == cowCodec
    check cowDecode[CbSmall](cbMap([("n", cowEncode(15))])).error.kind == cowCodec
    check cowDecode[CbSmall](cbMap([("n", cowEncode(15)), ("lo", cowEncode("x")),
                                    ("mid", cowEncode(1))])).error.kind == cowCodec
    for cc in [CbCharCase(c: 'q', word: "w"), CbCharCase(c: '#', code: -7)]:
      check cowDecode[CbCharCase](cowEncode(cc)).get() == cc
    var tw = initTable[string, int]()
    tw["k"] = 2
    for hc in [CbHoleyCase(hk: hdZero), CbHoleyCase(hk: hdTen, ten: "t"), CbHoleyCase(hk: hdTwenty, twenty: tw)]:
      check cowDecode[CbHoleyCase](cowEncode(hc)).get() == hc
    # An inherited case object of RootObj keeps its type header.
    var dc = cowDecode[CbChildCase](cowEncode(CbChildCase(flag: true, x: 5, extra: "e"))).get()
    check dc.flag and dc.x == 5 and dc.extra == "e" and isCbChild(dc)
    # A case object with only private fields in another module round-trips.
    let pt = makePrivCaseText(1, "hello")
    var dpt = cowDecode[PrivCaseRec](cowEncode(pt)).get()
    check privCaseText(dpt) == privCaseText(pt) and isPrivCaseRec(dpt)
    let pn = makePrivCaseNums(2, @[1, 2], 3)
    check privCaseText(cowDecode[PrivCaseRec](cowEncode(pn)).get()) == privCaseText(pn)
    # decodeFrom into a value of another branch with heap fields changes the branch cleanly.
    var reused = CbShape(id: 7, kind: skPoly, w: 5, filled: true, color: repeat("z", 100), label: repeat("y", 100))
    var p = 0
    decodeFrom(cowEncode(circle), p, reused).get()
    check reused == circle
    # Containers of case objects.
    check cowDecode[seq[CbShape]](cowEncode(@[circle, rect])).get() == @[circle, rect]
    check cowDecode[Opt[CbShape]](cowEncode(Opt.some(rect))).get().get() == rect
    var tbl = initTable[string, CbShape]()
    tbl["c"] = circle
    check cowDecode[Table[string, CbShape]](cowEncode(tbl)).get()["c"] == circle
    # Unions and bitfields stay refused at compile time.
    check not compiles(cowEncode(BadUnion(a: 1)))
    check not compiles(cowDecode[BadBitfield](@[]))

  test "Option and Opt use null, and a nested optional uses tag 27999":
    check cowEncode(some(5)) == @[0x05'u8]
    check cowEncode(Opt.some("a")) == @[0x61'u8, 0x61]
    check cowEncode(Opt.none(Opt[int])) == @[0xF6'u8]
    check cowEncode(Opt.some(Opt.none(int))) == @[0xD9'u8, 0x6D, 0x5F, 0xF6]
    check cowEncode(Opt.some(Opt.some(3))) == @[0xD9'u8, 0x6D, 0x5F, 0x03]
    check cowEncode(some(some(none(int)))) == @[0xD9'u8, 0x6D, 0x5F, 0xD9, 0x6D, 0x5F, 0xF6]
    check cowDecode[Opt[Opt[int]]](@[0xF6'u8]).get().isNone
    check cowDecode[Opt[Opt[int]]](@[0xD9'u8, 0x6D, 0x5F, 0xF6]).get().get().isNone
    check cowDecode[Opt[Opt[int]]](@[0xD9'u8, 0x6D, 0x5F, 0x03]).get().get().get() == 3
    check cowDecode[Option[Option[Option[int]]]](cowEncode(some(some(none(int))))).get().get().get().isNone
    check cowDecode[Opt[Opt[int]]](@[0x03'u8]).error.kind == cowCodec
    check cowDecode[Opt[int]](@[0xD9'u8, 0x6D, 0x5F, 0x03]).error.kind == cowCodec
    check cowEncode(Opt.some(DistOpt(Opt.none(int)))) == @[0xD9'u8, 0x6D, 0x5F, 0xF6]
    check $cowCborToJson(cowEncode(Opt.some(Opt.some(3)))).get() == """{"$some":3}"""

  test "Time and Duration keep nanoseconds and use different tags":
    check cowEncode(initTime(5, 7)) == @[0xD9'u8, 0x6D, 0x5D, 0x82, 0x05, 0x07]
    check cowEncode(initDuration(seconds = 5, nanoseconds = 7)) == @[0xD9'u8, 0x6D, 0x5E, 0x82, 0x05, 0x07]
    check cowEncode(initDuration(nanoseconds = -1)) ==
      @[0xD9'u8, 0x6D, 0x5E, 0x82, 0x20, 0x1A, 0x3B, 0x9A, 0xC9, 0xFF]
    for t in [initTime(1_700_000_000, 123_456_789), initTime(-5, 999_999_999), initTime(low(int64) div 2, 1)]:
      check cowDecode[Time](cowEncode(t)).get() == t
    for d in [initDuration(nanoseconds = -1), initDuration(seconds = 3, nanoseconds = 999_999_999),
              initDuration(days = -7), DurationZero]:
      check cowDecode[Duration](cowEncode(d)).get() == d
    check cowDecode[Duration](cowEncode(initTime(5, 7))).error.kind == cowCodec
    check cowDecode[Time](cowEncode(initDuration(seconds = 5))).isErr
    # `$` of a `Time` has side effects, so `Result[Time].error` does not compile here.
    check cowDecode[Time](@[0xD9'u8, 0x6D, 0x5D, 0x82, 0x00, 0x1A, 0x3B, 0x9A, 0xCA, 0x00]).isErr
    check cowDecode[Time](@[0xD9'u8, 0x6D, 0x5D, 0x82, 0x00, 0x20]).isErr
    check cowDecode[Time](@[0xD9'u8, 0x6D, 0x5D, 0x81, 0x00]).isErr
    check $cowCborToJson(cowEncode(initTime(5, 7))).get() == """{"$time":{"sec":5,"nsec":7}}"""
    check cowCborToDiag(cowEncode(initDuration(seconds = -3, nanoseconds = 5))).get() == "27998([-3, 5])"

  test "sets, tables and tuples refuse duplicates, NaN keys, and wrong lengths":
    check cowDecode[set[uint8]](@[0x82'u8, 0x02, 0x01]).error.kind == cowCodec
    check cowDecode[set[uint8]](@[0x82'u8, 0x01, 0x01]).error.kind == cowCodec
    check cowDecode[set[uint8]](@[0x82'u8, 0x01, 0x02]).get() == {1'u8, 2}
    var zeroKeys = @[0xA2'u8]
    encodeInto(zeroKeys, 0.0)
    encodeInto(zeroKeys, 1)
    encodeInto(zeroKeys, copySign(0.0, -1.0))
    encodeInto(zeroKeys, 2)
    check cowDecode[Table[float, int]](zeroKeys).error.kind == cowCodec
    check cowDecode[OrderedTable[float, int]](zeroKeys).error.kind == cowCodec
    var ot = initOrderedTable[int, string]()
    ot[3] = "c"
    ot[1] = "a"
    check cowEncode(ot) == @[0xA2'u8, 0x03, 0x61, byte('c'), 0x01, 0x61, byte('a')]
    var order: seq[int]
    for k in cowDecode[OrderedTable[int, string]](cowEncode(ot)).get().keys:
      order.add(k)
    check order == @[3, 1]
    check $cowCborToJson(cowEncode(ot)).get() == """{"3":"c","1":"a"}"""
    check cowDecode[(int, string)](cowEncode((1, "a"))).get() == (1, "a")
    check cowDecode[(int, string)](@[0x83'u8, 0x01, 0x61, byte('a'), 0x02]).error.kind == cowCodec
    check cowDecode[array[3, int]](cowEncode([1, 2])).error.kind == cowCodec
    check cowDecode[tuple[]](cowEncode(default(tuple[]))).isOk

  test "schema-free inspection, JSON and diagnostic notation read nested records":
    check cowCborToDiag(cowEncode(CbDiag(name: "alice", raw: @[0xDE'u8, 0xAD, 0xBE, 0xEF], score: 42))).get() ==
      """{"name": "alice", "raw": h'deadbeef', "score": 42, "opt": null}"""
    let rich = cbRichSample()
    let enc = cowEncode(rich)
    let fieldsRaw = cowInspectObject(enc).get()
    var names: seq[string]
    for f in fieldsRaw:
      names.add(f.name)
      check cowCborToJson(f.raw).isOk and cowCborToDiag(f.raw).isOk
    check names == @["name", "raw", "score", "color", "shapes", "tags", "nested", "at", "took", "ratio", "bin"]
    check fieldsRaw[1].kind == cckBytes and fieldsRaw[2].kind == cckNegInt and fieldsRaw[4].kind == cckArray
    check fieldsRaw[5].kind == cckMap and fieldsRaw[6].kind == cckTag and fieldsRaw[9].kind == cckFloat
    check cowDecode[seq[CbShape]](fieldsRaw[4].raw).get() == rich.shapes
    let js = cowCborToJson(enc).get()
    check js["name"].getStr == "alice"
    check js["raw"]["$bytes"].getStr == "deadbeef"
    check js["score"].getBiggestInt == low(int64)
    check js["color"].getStr == "ccBlue"
    check js["shapes"][1]["kind"].getStr == "skRect"
    check js["shapes"][1]["color"].getStr == "red"
    check js["tags"]["b"].getInt == 2
    check js["nested"]["$some"].kind == JNull
    check js["at"]["$time"]["nsec"].getInt == 9
    check js["took"]["$duration"]["sec"].getInt == -1
    check js["ratio"].getFloat == 0.25
    check js["bin"]["$bytes"].getStr == "ff007a"
    # Items that other encoders write: tag 1, a bignum tag, undefined, simple(16), NaN, 2^64 - 1.
    let foreign = @[0x86'u8, 0xC1, 0x1A, 0x51, 0x4B, 0x67, 0xB0, 0xC2, 0x42, 0x01, 0x00, 0xF7, 0xF0,
                    0xF9, 0x7E, 0x00, 0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    check cowCborToDiag(foreign).get() ==
      "[1(1363896240), 2(h'0100'), undefined, simple(16), NaN, 18446744073709551615]"
    check $cowCborToJson(foreign).get() ==
      """[{"$tag":1,"value":1363896240},{"$tag":2,"value":{"$bytes":"0100"}},{"$simple":23},""" &
      """{"$simple":16},"NaN",{"$bigint":"18446744073709551615"}]"""
    check $cowCborToJson(@[0x82'u8, 0xF9, 0x7C, 0x00, 0xFB, 0xFF, 0xF0, 0, 0, 0, 0, 0, 0]).get() ==
      """["Infinity","-Infinity"]"""
    # A key that is not a text string becomes its diagnostic notation in JSON.
    check $cowCborToJson(@[0xA2'u8, 0x01, 0x61, byte('a'), 0x41, 0x00, 0x02]).get() == """{"1":"a","h'00'":2}"""
    let clash = @[0xA2'u8, 0x01, 0x00, 0x61, byte('1'), 0x00]
    check cowCborToJson(clash).error.kind == cowCodec
    check cowCborToDiag(clash).get() == "{1: 0, \"1\": 0}"
    check cowCborToDiag(@[0xA2'u8, 0x01, 0x00, 0x18, 0x01, 0x00]).error.kind == cowCodec
    check cowInspectObject(cowEncode(@[1, 2])).error.kind == cowCodec
    check cowInspectObject(enc & @[0x00'u8]).error.kind == cowCodec
    check cowCborToJson(enc & @[0x00'u8]).error.kind == cowCodec
    check cowCborToDiag(newSeq[byte]()).error.kind == cowCodec
    # Text uses JSON escapes, and the budget counts the escaped length before it appends.
    check cowCborToDiag(cowEncode("a\"b\\c\n\x01\u00fc")).get() == "\"a\\\"b\\\\c\\n\\u0001\u00fc\""
    let controls = cowEncode(repeat('\x01', 1000))
    check cowCborToDiag(controls, maxBytes = 5_000).error.kind == cowCodec
    check cowCborToDiag(controls, maxBytes = 7_000).get().len == 6_002

  test "depth, budget and crafted counts fail before allocation":
    let hugeArr = @[0x9A'u8, 0x3B, 0x9A, 0xCA, 0x00]
    check cowDecode[seq[int]](hugeArr).error.kind == cowCodec
    check cowDecode[seq[EmptyObj]](hugeArr).error.kind == cowCodec
    check cowDecode[HashSet[int]](hugeArr).error.kind == cowCodec
    check cowDecode[set[uint8]](hugeArr).error.kind == cowCodec
    check cowCborToJson(hugeArr).error.kind == cowCodec
    check cowCborToDiag(hugeArr).error.kind == cowCodec
    let hugeMap = @[0xBA'u8, 0x3B, 0x9A, 0xCA, 0x00]
    check cowDecode[TagRec](hugeMap).error.kind == cowCodec
    check cowDecode[CbShape](hugeMap).error.kind == cowCodec
    check cowDecode[Table[int, int]](hugeMap).error.kind == cowCodec
    check cowInspectObject(hugeMap).error.kind == cowCodec
    check cowCborToJson(hugeMap).error.kind == cowCodec
    let hugeArr64 = @[0x9B'u8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    check cowDecode[seq[int]](hugeArr64).error.kind == cowCodec
    check cowCborToJson(hugeArr64).error.kind == cowCodec
    # Exactly MaxCodecDepth nested arrays convert. One more level fails.
    var nest: seq[byte]
    for _ in 0 ..< MaxCodecDepth:
      nest.add(0x81'u8)
    nest.add(0x00'u8)
    check cowCborToJson(nest).isOk and cowCborToDiag(nest).isOk
    check cowCborToJson(@[0x81'u8] & nest).error.kind == cowCodec
    check cowCborToDiag(@[0x81'u8] & nest).error.kind == cowCodec
    var tags: seq[byte]
    for _ in 0 ..< 100:
      tags.add(0xC1'u8)
    tags.add(0x00'u8)
    check cowCborToJson(tags).error.kind == cowCodec
    check cowInspectObject(cbMap([("t", tags)])).error.kind == cowCodec
    check cowDecode[TagRec](cbMap([("tag", cowEncode("a")), ("t", tags)])).error.kind == cowCodec
    check cowDecode[CbShape](cbMap([("label", cowEncode("a")), ("t", tags)])).error.kind == cowCodec
    # The budget limits JSON nodes and diagnostic text.
    check cowCborToJson(cowEncode(repeat("x", 1000)), maxBytes = 500).error.kind == cowCodec
    check cowCborToDiag(cowEncode(newSeq[byte](1000)), maxBytes = 500).error.kind == cowCodec
    check cowCborToJson(cowEncode(newSeq[int](100)), maxBytes = 1_000).error.kind == cowCodec
    # Encode and decode charge the same budget.
    let rec = TagRec(tag: repeat("x", 100), v: 1)
    check cowEncodeResult(rec, maxBytes = 99).error.kind == cowCodec
    check cowEncodeResult(rec, maxBytes = 100).isOk
    check cowDecode[TagRec](cowEncode(rec), maxBytes = 99).error.kind == cowCodec
    check cowDecode[TagRec](cowEncode(rec), maxBytes = 100).isOk

  test "Collection records and the index catalog are CBOR, and a 0.1.0 catalog is refused as unsupported":
    let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: v.close()
    let col = openCollection[CbShape](
      v, "shapes",
      @[indexDef[CbShape]("by_kind", proc(s: CbShape): seq[string] {.gcsafe, raises: [].} = @[$s.kind])],
    ).get()
    let s1 = CbShape(id: 1, kind: skCircle, radius: 2.0, label: "c")
    col.put("a", s1).get()
    col.put("b", CbShape(id: 2, kind: skPoly, w: 3, h: 4, filled: true, color: "red")).get()
    check col.get("a").get() == s1
    check col.queryExact("by_kind", "skPoly").get().len == 1
    let rawRec = v.readBytes(encodeTuple("shapes", "d", "a")).get()
    check cowCborToJson(rawRec).get()["radius"].getFloat == 2.0
    let cat = cowCborToJson(v.readBytes(encodeTuple("shapes", "m")).get()).get()
    check cat["formatVer"].getInt == 2
    check cat["entries"][0]["name"].getStr == "by_kind"
    for badVer in [1'u32, 99'u32]:
      let ns = "ver_" & $badVer
      v.put(encodeTuple(ns, "m"), cbMap([("formatVer", cowEncode(badVer))])).get()
      check openCollection[CbShape](v, ns).error.kind == cowUnsupportedFormat
      check openCollection[CbShape](v, ns, autoSyncIndexes = true).error.kind == cowUnsupportedFormat
      check openCollection[CbShape](v, ns, readOnly = true).error.kind == cowUnsupportedFormat

  test "inheritable non-RootObj types get valid m_type RTTI, and pure inheritable types are untouched":
    var child = cowDecode[PrivInhChild](cowEncode(makePrivInhChild(42, "alpha"))).get()
    check isPrivInhChild(child)
    check privInhChildVals(child) == (42, "alpha")
    var fin = cowDecode[PrivInhFinal](cowEncode(makePrivInhFinal(99, "omega"))).get()
    check isPrivInhFinal(fin)
    check privInhFinalVals(fin) == (99, "omega")
    let pureChild = cowDecode[PrivPureInhChild](cowEncode(makePrivPureInhChild(77, 88))).get()
    check privPureInhChildVals(pureChild) == (77, 88)
    # Decoding an empty map leaves offset-0 fields untouched (catching any stray m_type write).
    let pureEmpty = cowDecode[PrivPureInhChild](@[0xA0'u8]).get()
    check privPureInhChildVals(pureEmpty) == (0, 0)
    when (NimMajor, NimMinor, NimPatch) >= (2, 2, 2):
      let pureStr = cowDecode[PrivPureInhStrChild](cowEncode(makePrivPureInhStrChild(77, "pure"))).get()
      check privPureInhStrChildVals(pureStr) == (77, "pure")
      let pureStrEmpty = cowDecode[PrivPureInhStrChild](@[0xA0'u8]).get()
      check privPureInhStrChildVals(pureStrEmpty) == (0, "")
    type LocalInhAlias = PrivInhChild
    var aliasChild = cowDecode[LocalInhAlias](cowEncode(makePrivInhChild(11, "alias"))).get()
    check isPrivInhChild(aliasChild)
    check privInhChildVals(aliasChild) == (11, "alias")
    type
      PureSubOfNonPure {.pure.} = object of PrivInhBase
        tag: string
      QualChild = object of priv_rtti_helper.PrivInhBase
        qtag: string
      GenInhChild[B] = object of B
        gtag: string
      GenInhAlias[T] = T
    proc chkPureSub(b: var PrivInhBase): bool = b of PureSubOfNonPure
    proc chkQual(b: var PrivInhBase): bool = b of QualChild
    proc chkGen(b: var PrivInhBase): bool = b of GenInhChild[PrivInhBase]
    var ps = cowDecode[PureSubOfNonPure](cowEncode(PureSubOfNonPure(tag: "p"))).get()
    check chkPureSub(ps) and ps.tag == "p"
    var qc = cowDecode[QualChild](cowEncode(QualChild(qtag: "q"))).get()
    check chkQual(qc) and qc.qtag == "q"
    var gc = cowDecode[GenInhChild[PrivInhBase]](cowEncode(GenInhChild[PrivInhBase](gtag: "g"))).get()
    check chkGen(gc) and gc.gtag == "g"
    var ga = cowDecode[GenInhAlias[PrivInhChild]](cowEncode(makePrivInhChild(7, "ga"))).get()
    check isPrivInhChild(ga) and privInhChildVals(ga) == (7, "ga")

  test "cowCborToJson charges map text keys before allocation and does not double-charge non-text keys":
    # A map with a single 500-byte text key must fail under a tight maxBytes budget.
    let bigKeyMap = cbMap([(repeat("k", 500), cowEncode(1))])
    check cowCborToJson(bigKeyMap, maxBytes = 200).error.kind == cowCodec
    # A non-text map key (byte string of 40 bytes -> diagnostic ~83 bytes) should
    # fit inside a budget that covers diag text + JSON nodes once (not twice).
    let bkey = newSeq[byte](40)
    var rawMap: seq[byte] = @[0xA1'u8]
    rawMap.add(cowEncode(bkey))
    rawMap.add(cowEncode(1))
    # diag text = "h'" + 80 hex + "'" = 83 bytes; JSON charges: 3 * 64 (map + key + val) + 83 = 275
    # (double-charging `key.len` would require 358 bytes).
    check cowCborToJson(rawMap, maxBytes = 275).isOk
    check cowCborToJson(rawMap, maxBytes = 274).error.kind == cowCodec

  test "cowInspectObject small-map budget, JSON timestamp depth, ordered container labels, and VM xxHash64":
    # Small map (<= maxSmallKeys) must not pay the large HashSet overhead in cowInspectObject.
    let smallMap = cbMap([("a", cowEncode(1))])
    check cowInspectObject(smallMap, maxBytes = 64).isOk
    # Tagged Time/Duration at depth MaxCodecDepth - 1 would exceed MaxCodecDepth when expanded.
    var deepTime: seq[byte]
    for _ in 0 ..< MaxCodecDepth - 1:
      deepTime.add(0x81'u8)
    deepTime.add(cowEncode(initTime(123, 456)))
    check cowCborToJson(deepTime).error.kind == cowCodec
    check cowCborToDiag(deepTime).error.kind == cowCodec
    var deepDur: seq[byte]
    for _ in 0 ..< MaxCodecDepth - 1:
      deepDur.add(0x81'u8)
    deepDur.add(cowEncode(initDuration(seconds = 1, nanoseconds = 2)))
    check cowCborToJson(deepDur).error.kind == cowCodec
    # OrderedTable and OrderedSet budget errors report their own container label.
    let oneMap = @[0xA1'u8, 0x01, 0x02]
    let otErr = cowDecode[OrderedTable[int, int]](oneMap, maxBytes = 1)
    check otErr.isErr and "ordered table" in otErr.error.msg
    let oneArr = @[0x81'u8, 0x01]
    let osErr = cowDecode[OrderedSet[int]](oneArr, maxBytes = 1)
    check osErr.isErr and "ordered set" in osErr.error.msg
    # xxHash64 works at compile time (when nimvm) across both 32-byte stripe and 4-byte tail paths.
    const ctBytes = block:
      var a: array[45, byte]
      for i in 0 ..< a.len:
        a[i] = byte(i * 7 + 3)
      a
    const ctHash = xxHash64(ctBytes)
    check ctHash == xxHash64(ctBytes)

