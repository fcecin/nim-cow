## LLVM libFuzzer target: `cow/codec` RFC 8949 CBOR decoder and schema
## evolution (`cowDecode[T]` with `case` objects, `cowInspectObject`,
## `cowCborToJson`, `cowCborToDiag`, and the encode/decode round trip).

import std/[tables, times]
import cow

proc NimMain() {.importc.}
proc cAbort() {.importc: "abort", header: "<stdlib.h>".}
var inited = false

type
  Holey = enum
    hA = 1
    hB = 5
    hC = 42
  Color = enum
    cRed, cGreen, cBlue
  Inner = object
    name: string
    vals: seq[int32]
    flag: bool
  ShapeKind = enum
    skNone, skCircle, skRect
  Shape = object
    id: int32
    case kind: ShapeKind
    of skNone: discard
    of skCircle:
      radius: float64
    of skRect:
      w: range[1..1000]
      case filled: bool
      of true: color: string
      of false: discard
    tags: seq[string]
  KitchenSink = object
    i8: int8
    i64: int64
    u8: uint8
    u64: uint64
    f32: float32
    f64: float64
    b: bool
    ch: char
    s: string
    raw: seq[byte]
    arr: array[4, uint16]
    cs: set[Color]
    he: Holey
    rg: range[10..200]
    rf: range[-1.5..1.5]
    optS: Opt[string]
    optI: Opt[Inner]
    tab: Table[string, seq[int32]]
    otab: OrderedTable[int64, string]
    tup: (string, uint32, bool)
    shape: Shape
    nested: Opt[Opt[int16]]
    at: Time
    took: Duration
  TinyEvolved = object
    s: string
    optI: Opt[Inner]
    addedField: uint64
  StrictRange = object
    rg: range[1..100]
    optR: Opt[range[5..10]]
    he: Holey
  DeepNest = object
    grid: seq[seq[Table[string, Opt[array[0, uint8]]]]]

proc roundTrip[T](raw: openArray[byte]) =
  ## Each accepted input must encode again, decode again, and convert to
  ## JSON and to diagnostic notation.
  let r = cowDecode[T](raw)
  if r.isOk:
    let enc = cowEncode(r.value)
    doAssert cowDecode[T](enc).isOk
    doAssert cowCborToJson(enc).isOk
    doAssert cowCborToDiag(enc).isOk

proc runOne(raw: openArray[byte]) =
  let ins = cowInspectObject(raw)
  if ins.isOk:
    for f in ins.value:
      doAssert f.raw.len > 0
  discard cowCborToJson(raw)
  discard cowCborToDiag(raw)

  roundTrip[KitchenSink](raw)
  roundTrip[TinyEvolved](raw)
  roundTrip[StrictRange](raw)
  roundTrip[DeepNest](raw)
  roundTrip[Shape](raw)
  roundTrip[seq[Shape]](raw)

  discard cowDecode[Table[string, seq[string]]](raw)
  discard cowDecode[seq[float64]](raw)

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
