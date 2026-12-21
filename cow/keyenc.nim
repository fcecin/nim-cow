## FoundationDB Tuple Layer key encoding (`cow/keyenc.nim`).
##
## `KeyEncoder` builds composite keys in the FoundationDB Tuple Layer format.
## Bytewise key order matches tuple order, and each element starts with a
## typecode, so `inspectTuple` and `formatTuple` decode keys without a schema
## (for example `("users", 42, desc(100))`).
##
## | Typecode | Element |
## | --- | --- |
## | `0x00` | null |
## | `0x01` | byte string (`0x00` escaped as `0x00 0xFF`, terminated by `0x00`) |
## | `0x02` | text string (same escape and terminator) |
## | `0x0C..0x13` | negative integer (`0x14 - typecode` big-endian ones'-complement magnitude bytes) |
## | `0x14` | zero |
## | `0x15..0x1C` | positive integer (`typecode - 0x14` big-endian bytes, no leading zero) |
## | `0x20`, `0x21` | `float32`, `float64` (IEEE 754 big-endian; negative inverts all bits, non-negative flips sign bit) |
## | `0x26`, `0x27` | `false`, `true` |
## | `0xFE` | descending element (`nim-cow` extension) |
##
## `nim-cow` conventions on top of the FoundationDB Tuple Layer:
## * Every Nim `string` encodes with typecode `0x02`, even if it is not valid
##   UTF-8, so `encodeString(a) < encodeString(b)` iff `a < b` (including binary
##   composite values). Byte slices (`openArray[byte]`) use `0x01`.
## * Integers span `low(int64) .. high(uint64)` with width-independent bytes
##   (`encodeU8(7) == encodeI64(7)`). Typed readers reject out-of-range values.
## * Floats normalize `-0.0` to `+0.0` and all NaNs to a single canonical quiet
##   NaN that sorts after `+Inf`.
## * Descending elements emit `0xFE` followed by the bitwise NOT of the
##   ascending bytes; descending byte/text strings append an extra `0xFF`
##   (so escapes are `0xFF 0x00` and terminators are `0xFF 0xFF`), preventing
##   `desc("a")` followed by `null` from colliding with `desc("a\x00")`.
## * Decoding accepts canonical encodings only, rejecting non-minimal integers,
##   `-0.0`, non-canonical NaNs, and nested descending wrappers.
##
## Because `encodeString("a")` is a byte prefix of `encodeString("a\x00b")`,
## use `tupleRange(p)` to scan keys starting with complete tuple elements `p`,
## and `encodeStringPrefix(s)` for string-prefix scans.
##
## Decoder error contract: every `read*` and `skipRaw` call leaves `d.pos`
## unchanged on error.

{.push raises: [].}

import std/macros
import results
import ./types
import ./private/utf8
from ./private/layout import TupleTagBytes, TupleTagString

export results

const
  tagNull = 0x00'u8
  tagBytes = TupleTagBytes
  tagString = TupleTagString
  tagNegInt8 = 0x0C'u8 ## Negative integer with an 8-byte magnitude.
  tagIntZero = 0x14'u8
  tagPosInt8 = 0x1C'u8 ## Positive integer of 8 bytes.
  tagFloat32 = 0x20'u8
  tagFloat64 = 0x21'u8
  tagFalse = 0x26'u8
  tagTrue = 0x27'u8
  tagDesc = 0xFE'u8
  minInt64Mag = 0x8000_0000_0000_0000'u64 ## Magnitude of `low(int64)`.

type
  KeyEncoder* = object
    ## Incremental builder of FoundationDB Tuple Layer keys.
    buf: string

  KeyDecoder* = object
    ## Cursor over a key that `KeyEncoder` wrote.
    ## Each `read*` and `skipRaw` call keeps `pos` unchanged on an error.
    src: string
    pos: int

  TupleKind* = enum
    ## Kind of a decoded tuple element.
    tkNull    ## Typecode `0x00`.
    tkBytes   ## Typecode `0x01`, in `TupleAtom.bytesVal`.
    tkString  ## Typecode `0x02`, in `TupleAtom.strVal`.
    tkInt     ## An integer in the `int64` range, in `TupleAtom.intVal`.
    tkUint    ## An integer above `high(int64)`, in `TupleAtom.uintVal`.
    tkFloat32 ## Typecode `0x20`, in `TupleAtom.f32Val`.
    tkFloat64 ## Typecode `0x21`, in `TupleAtom.f64Val`.
    tkBool    ## Typecode `0x26` or `0x27`, in `TupleAtom.boolVal`.

  TupleAtom* = object
    ## One decoded tuple element. Only the field of `kind` holds the value.
    kind*: TupleKind
    descending*: bool ## The element has the `0xFE` descending wrapper.
    bytesVal*: seq[byte]
    strVal*: string
    intVal*: int64
    uintVal*: uint64
    f32Val*: float32
    f64Val*: float64
    boolVal*: bool

  Desc*[T] = object
    ## Marks a value for a descending element in `add` and `encodeTuple`.
    val*: T

func keyErr(msg: string, at: int): CowError =
  cowErr(cowCodec, "keyenc: " & msg & " at byte " & $at)

func hexByte(b: uint8): string =
  const digits = "0123456789abcdef"
  result = newString(2)
  result[0] = digits[int(b shr 4)]
  result[1] = digits[int(b and 0x0F'u8)]

# --- KeyEncoder ----------------------------------------------------------------

func newKeyEncoder*(cap = 32): KeyEncoder =
  ## Makes an empty `KeyEncoder` with `cap` bytes of capacity.
  KeyEncoder(buf: newStringOfCap(cap))

func len*(e: KeyEncoder): int {.inline.} =
  ## Returns the length of the key in `e`, in bytes.
  e.buf.len

func toKey*(e: KeyEncoder): string {.inline.} =
  ## Returns the encoded key.
  e.buf

func clear*(e: var KeyEncoder) {.inline.} =
  ## Makes `e` empty and keeps its buffer capacity.
  e.buf.setLen(0)

func addRaw*(e: var KeyEncoder, raw: string) {.inline.} =
  ## Appends `raw` with no typecode, for example a literal namespace such as
  ## `feed:`. These bytes are not a tuple element, so `inspectTuple` cannot
  ## decode the key. Use `skipRaw` and then `readAtom` to decode the elements
  ## after them. Do not append raw bytes that start with `0xFF` after an
  ## ascending byte or text string, because `0x00 0xFF` is an escaped zero.
  e.buf.add(raw)

func addRaw*(e: var KeyEncoder, raw: openArray[byte]) =
  ## Appends the bytes `raw` with no typecode (see the `string` overload).
  if raw.len > 0:
    let oldLen = e.buf.len
    e.buf.setLen(oldLen + raw.len)
    copyMem(addr e.buf[oldLen], unsafeAddr raw[0], raw.len)

func invertFrom(e: var KeyEncoder, start: int) {.inline.} =
  for i in start ..< e.buf.len:
    e.buf[i] = char(not uint8(e.buf[i]))

template addDescElement(e: var KeyEncoder, variableLen: bool, body: untyped) =
  ## Writes `0xFE`, the ascending element of `body` with all bits inverted,
  ## and one more `0xFF` for a byte or text string.
  e.buf.add(char(tagDesc))
  let start = e.buf.len
  body
  e.invertFrom(start)
  if variableLen:
    e.buf.add('\xFF')

func addNull*(e: var KeyEncoder) {.inline.} =
  ## Appends a null element (typecode `0x00`). It sorts before all other elements.
  e.buf.add(char(tagNull))

func addBool*(e: var KeyEncoder, v: bool) {.inline.} =
  ## Appends a boolean (`false < true`).
  e.buf.add(char(if v: tagTrue else: tagFalse))

func addIntParts(e: var KeyEncoder, negative: bool, mag: uint64) =
  ## Appends the integer `-mag` (if `negative`) or `mag` with the minimum
  ## number of bytes.
  if mag == 0'u64:
    e.buf.add(char(tagIntZero))
    return
  var n = 0
  var x = mag
  while x != 0'u64:
    inc n
    x = x shr 8
  let body = if negative: not mag else: mag
  e.buf.add(char(if negative: tagIntZero - uint8(n) else: tagIntZero + uint8(n)))
  for i in countdown(n - 1, 0):
    e.buf.add(char((body shr (8 * i)) and 0xFF'u64))

func addU64*(e: var KeyEncoder, v: uint64) {.inline.} =
  ## Appends an unsigned integer in ascending order (`0 < high(uint64)`).
  e.addIntParts(false, v)

func addI64*(e: var KeyEncoder, v: int64) {.inline.} =
  ## Appends a signed integer in ascending order (`low(int64) < 0 < high(int64)`).
  if v < 0:
    e.addIntParts(true, (not cast[uint64](v)) + 1'u64)
  else:
    e.addIntParts(false, uint64(v))

func addU8*(e: var KeyEncoder, v: uint8) {.inline.} =
  ## Appends `v` as an integer element in ascending order.
  e.addU64(uint64(v))

func addU16*(e: var KeyEncoder, v: uint16) {.inline.} =
  ## Appends `v` as an integer element in ascending order.
  e.addU64(uint64(v))

func addU32*(e: var KeyEncoder, v: uint32) {.inline.} =
  ## Appends `v` as an integer element in ascending order.
  e.addU64(uint64(v))

func addI8*(e: var KeyEncoder, v: int8) {.inline.} =
  ## Appends `v` as an integer element in ascending order.
  e.addI64(int64(v))

func addI16*(e: var KeyEncoder, v: int16) {.inline.} =
  ## Appends `v` as an integer element in ascending order.
  e.addI64(int64(v))

func addI32*(e: var KeyEncoder, v: int32) {.inline.} =
  ## Appends `v` as an integer element in ascending order.
  e.addI64(int64(v))

const
  CanonNanF64Bits = 0x7FF8_0000_0000_0000'u64
  CanonNanF32Bits = 0x7FC0_0000'u32
  Float64SignMask = 0x8000_0000_0000_0000'u64
  Float32SignMask = 0x8000_0000'u32

func isNanF64Bits(bits: uint64): bool {.inline.} =
  ((bits and 0x7FF0_0000_0000_0000'u64) == 0x7FF0_0000_0000_0000'u64) and
    ((bits and 0x000F_FFFF_FFFF_FFFF'u64) != 0'u64)

func isNanF32Bits(bits: uint32): bool {.inline.} =
  ((bits and 0x7F80_0000'u32) == 0x7F80_0000'u32) and
    ((bits and 0x007F_FFFF'u32) != 0'u32)

func float32ToSortableU32(v: float32): uint32 {.inline.} =
  ## IEEE 754 total order (`-Inf < -1.0 < 0.0 < +1.0 < +Inf < NaN`).
  ## Changes `-0.0` to `+0.0` and each NaN to the canonical quiet NaN.
  var bits = cast[uint32](v)
  if isNanF32Bits(bits):
    bits = CanonNanF32Bits
  elif bits == Float32SignMask:
    bits = 0'u32
  if (bits and Float32SignMask) != 0'u32:
    not bits
  else:
    bits xor Float32SignMask

func sortableU32ToFloat32(u: uint32): Result[float32, string] {.inline.} =
  let bits =
    if (u and Float32SignMask) != 0'u32:
      u xor Float32SignMask
    else:
      not u
  if bits == Float32SignMask:
    return err("non-canonical -0.0 in float32 element")
  if isNanF32Bits(bits) and bits != CanonNanF32Bits:
    return err("non-canonical NaN in float32 element")
  ok(cast[float32](bits))

func float64ToSortableU64(v: float64): uint64 {.inline.} =
  ## IEEE 754 total order (`-Inf < -1.0 < 0.0 < +1.0 < +Inf < NaN`).
  ## Changes `-0.0` to `+0.0` and each quiet, signaling or signed NaN to the
  ## canonical quiet NaN, which sorts after `+Inf`.
  var bits = cast[uint64](v)
  if isNanF64Bits(bits):
    bits = CanonNanF64Bits
  elif bits == Float64SignMask:
    bits = 0'u64
  if (bits and Float64SignMask) != 0'u64:
    not bits
  else:
    bits xor Float64SignMask

func sortableU64ToFloat64(u: uint64): Result[float64, string] {.inline.} =
  let bits =
    if (u and Float64SignMask) != 0'u64:
      u xor Float64SignMask
    else:
      not u
  if bits == Float64SignMask:
    return err("non-canonical -0.0 in float64 element")
  if isNanF64Bits(bits) and bits != CanonNanF64Bits:
    return err("non-canonical NaN in float64 element")
  ok(cast[float64](bits))

func addF32*(e: var KeyEncoder, v: float32) =
  ## Appends `float32` in canonical ascending total order (`-Inf < 0.0 < +Inf < NaN`).
  let u = float32ToSortableU32(v)
  e.buf.add(char(tagFloat32))
  for shift in [24, 16, 8, 0]:
    e.buf.add(char((u shr shift) and 0xFF'u32))

func addF64*(e: var KeyEncoder, v: float64) =
  ## Appends `float64` in canonical ascending total order (`-Inf < 0.0 < +Inf < NaN`).
  let u = float64ToSortableU64(v)
  e.buf.add(char(tagFloat64))
  for shift in [56, 48, 40, 32, 24, 16, 8, 0]:
    e.buf.add(char((u shr shift) and 0xFF'u64))

template addEscaped(e: var KeyEncoder, tag: uint8, data: untyped) =
  ## Writes `tag`, the bytes of `data` with each `0x00` as `0x00 0xFF`, and
  ## the end byte `0x00`. It iterates `data` directly, because an openArray
  ## view of an empty `seq` has a nil data pointer.
  e.buf.add(char(tag))
  for b in data:
    e.buf.add(char(b))
    if uint8(b) == 0'u8:
      e.buf.add('\xFF')
  e.buf.add('\x00')

func addBytes*(e: var KeyEncoder, data: openArray[byte]) =
  ## Appends a byte string element (typecode `0x01`).
  e.addEscaped(tagBytes, data)

func addString*(e: var KeyEncoder, s: string) =
  ## Appends a text string element (typecode `0x02`). Every Nim `string` uses
  ## this typecode even if it is not valid UTF-8, preserving bytewise order.
  e.addEscaped(tagString, s)

func addFixed*(e: var KeyEncoder, data: openArray[byte]) {.inline.} =
  ## Appends fixed-width bytes (for example a 32-byte hash) as a byte string
  ## element. `readFixed` checks the width.
  e.addBytes(data)

func addDescU8*(e: var KeyEncoder, v: uint8) =
  ## Appends `uint8` in descending order (`255` sorts first).
  e.addDescElement(false):
    e.addU8(v)

func addDescU16*(e: var KeyEncoder, v: uint16) =
  ## Appends `uint16` in descending order (`high(uint16)` sorts first).
  e.addDescElement(false):
    e.addU16(v)

func addDescU32*(e: var KeyEncoder, v: uint32) =
  ## Appends `uint32` in descending order (`high(uint32)` sorts first).
  e.addDescElement(false):
    e.addU32(v)

func addDescU64*(e: var KeyEncoder, v: uint64) =
  ## Appends `uint64` in descending order (`high(uint64)` sorts first).
  e.addDescElement(false):
    e.addU64(v)

func addDescI8*(e: var KeyEncoder, v: int8) =
  ## Appends `int8` in descending order (`high(int8)` sorts first).
  e.addDescElement(false):
    e.addI8(v)

func addDescI16*(e: var KeyEncoder, v: int16) =
  ## Appends `int16` in descending order (`high(int16)` sorts first).
  e.addDescElement(false):
    e.addI16(v)

func addDescI32*(e: var KeyEncoder, v: int32) =
  ## Appends `int32` in descending order (`high(int32)` sorts first).
  e.addDescElement(false):
    e.addI32(v)

func addDescI64*(e: var KeyEncoder, v: int64) =
  ## Appends `int64` in descending order (`high(int64)` sorts first).
  e.addDescElement(false):
    e.addI64(v)

func addDescF32*(e: var KeyEncoder, v: float32) =
  ## Appends `float32` in canonical descending order (`NaN < +Inf < 0.0 < -Inf`).
  e.addDescElement(false):
    e.addF32(v)

func addDescF64*(e: var KeyEncoder, v: float64) =
  ## Appends `float64` in canonical descending order (`NaN < +Inf < 0.0 < -Inf`).
  e.addDescElement(false):
    e.addF64(v)

func addDescNull*(e: var KeyEncoder) =
  ## Appends a descending null element. It sorts after all other elements.
  e.addDescElement(false):
    e.addNull()

func addDescBool*(e: var KeyEncoder, v: bool) =
  ## Appends a boolean in descending order (`true` sorts first).
  e.addDescElement(false):
    e.addBool(v)

func addDescBytes*(e: var KeyEncoder, data: openArray[byte]) =
  ## Appends a byte string in descending order.
  e.addDescElement(true):
    e.addBytes(data)

func addDescString*(e: var KeyEncoder, s: string) =
  ## Appends a text string in descending order.
  e.addDescElement(true):
    e.addString(s)

# --- Overloaded element API ------------------------------------------------------

func desc*[T](v: T): Desc[T] {.inline.} =
  ## Marks `v` for a descending element: `e.add(desc(score))`,
  ## `encodeTuple("feed", desc(ts))`.
  Desc[T](val: v)

func add*(e: var KeyEncoder, v: bool) {.inline.} =
  ## Appends a boolean element.
  e.addBool(v)

func add*[T: SomeInteger](e: var KeyEncoder, v: T) {.inline.} =
  ## Appends an integer element. An integer literal is an `int`.
  when T is SomeSignedInt:
    e.addI64(int64(v))
  else:
    e.addU64(uint64(v))

func add*(e: var KeyEncoder, v: float32) {.inline.} =
  ## Appends a `float32` element.
  e.addF32(v)

func add*(e: var KeyEncoder, v: float64) {.inline.} =
  ## Appends a `float64` element.
  e.addF64(v)

func add*(e: var KeyEncoder, v: string) {.inline.} =
  ## Appends a text string element.
  e.addString(v)

func add*(e: var KeyEncoder, v: openArray[byte]) {.inline.} =
  ## Appends a byte string element.
  e.addBytes(v)

func addDesc*(e: var KeyEncoder, v: bool) {.inline.} =
  ## Appends a descending boolean element.
  e.addDescBool(v)

func addDesc*[T: SomeInteger](e: var KeyEncoder, v: T) {.inline.} =
  ## Appends a descending integer element.
  when T is SomeSignedInt:
    e.addDescI64(int64(v))
  else:
    e.addDescU64(uint64(v))

func addDesc*(e: var KeyEncoder, v: float32) {.inline.} =
  ## Appends a descending `float32` element.
  e.addDescF32(v)

func addDesc*(e: var KeyEncoder, v: float64) {.inline.} =
  ## Appends a descending `float64` element.
  e.addDescF64(v)

func addDesc*(e: var KeyEncoder, v: string) {.inline.} =
  ## Appends a descending text string element.
  e.addDescString(v)

func addDesc*(e: var KeyEncoder, v: openArray[byte]) {.inline.} =
  ## Appends a descending byte string element.
  e.addDescBytes(v)

func add*[T](e: var KeyEncoder, v: Desc[T]) {.inline.} =
  ## Appends `v.val` as a descending element.
  e.addDesc(v.val)

func add*(e: var KeyEncoder, a: TupleAtom) =
  ## Appends the element `a`, for example an element of `inspectTuple`. The
  ## elements of `inspectTuple(k)` give the bytes of `k` again.
  case a.kind
  of tkNull:
    if a.descending: e.addDescNull() else: e.addNull()
  of tkBytes:
    if a.descending: e.addDescBytes(a.bytesVal) else: e.addBytes(a.bytesVal)
  of tkString:
    if a.descending: e.addDescString(a.strVal) else: e.addString(a.strVal)
  of tkInt:
    if a.descending: e.addDescI64(a.intVal) else: e.addI64(a.intVal)
  of tkUint:
    if a.descending: e.addDescU64(a.uintVal) else: e.addU64(a.uintVal)
  of tkFloat32:
    if a.descending: e.addDescF32(a.f32Val) else: e.addF32(a.f32Val)
  of tkFloat64:
    if a.descending: e.addDescF64(a.f64Val) else: e.addF64(a.f64Val)
  of tkBool:
    if a.descending: e.addDescBool(a.boolVal) else: e.addBool(a.boolVal)

macro encodeTuple*(elems: varargs[untyped]): untyped =
  ## Encodes the elements in order and returns the key, for example
  ## `encodeTuple("users", "by_age", 42'i64, desc(1.5))`. Each element must
  ## have an `add` overload for `KeyEncoder`.
  let enc = genSym(nskVar, "enc")
  var body = newStmtList(newVarStmt(enc, newCall(bindSym"newKeyEncoder")))
  for x in elems:
    body.add(newCall(bindSym("add", brOpen), enc, x))
  body.add(newCall(bindSym"toKey", enc))
  newBlockStmt(body)

# --- One-shot encoders --------------------------------------------------------

func encodeBool*(v: bool): string {.inline.} =
  ## One-shot ascending boolean key.
  var e = newKeyEncoder(1)
  e.addBool(v)
  e.toKey()

func encodeU8*(v: uint8): string {.inline.} =
  ## One-shot ascending integer key.
  var e = newKeyEncoder(2)
  e.addU8(v)
  e.toKey()

func encodeDescU8*(v: uint8): string {.inline.} =
  ## One-shot descending integer key.
  var e = newKeyEncoder(3)
  e.addDescU8(v)
  e.toKey()

func encodeU16*(v: uint16): string {.inline.} =
  ## One-shot ascending integer key.
  var e = newKeyEncoder(3)
  e.addU16(v)
  e.toKey()

func encodeDescU16*(v: uint16): string {.inline.} =
  ## One-shot descending integer key.
  var e = newKeyEncoder(4)
  e.addDescU16(v)
  e.toKey()

func encodeU32*(v: uint32): string {.inline.} =
  ## One-shot ascending integer key.
  var e = newKeyEncoder(5)
  e.addU32(v)
  e.toKey()

func encodeDescU32*(v: uint32): string {.inline.} =
  ## One-shot descending integer key.
  var e = newKeyEncoder(6)
  e.addDescU32(v)
  e.toKey()

func encodeU64*(v: uint64): string {.inline.} =
  ## One-shot ascending integer key.
  var e = newKeyEncoder(9)
  e.addU64(v)
  e.toKey()

func encodeDescU64*(v: uint64): string {.inline.} =
  ## One-shot descending integer key.
  var e = newKeyEncoder(10)
  e.addDescU64(v)
  e.toKey()

func encodeI8*(v: int8): string {.inline.} =
  ## One-shot ascending integer key.
  var e = newKeyEncoder(2)
  e.addI8(v)
  e.toKey()

func encodeDescI8*(v: int8): string {.inline.} =
  ## One-shot descending integer key.
  var e = newKeyEncoder(3)
  e.addDescI8(v)
  e.toKey()

func encodeI16*(v: int16): string {.inline.} =
  ## One-shot ascending integer key.
  var e = newKeyEncoder(3)
  e.addI16(v)
  e.toKey()

func encodeDescI16*(v: int16): string {.inline.} =
  ## One-shot descending integer key.
  var e = newKeyEncoder(4)
  e.addDescI16(v)
  e.toKey()

func encodeI32*(v: int32): string {.inline.} =
  ## One-shot ascending integer key.
  var e = newKeyEncoder(5)
  e.addI32(v)
  e.toKey()

func encodeDescI32*(v: int32): string {.inline.} =
  ## One-shot descending integer key.
  var e = newKeyEncoder(6)
  e.addDescI32(v)
  e.toKey()

func encodeI64*(v: int64): string {.inline.} =
  ## One-shot ascending integer key.
  var e = newKeyEncoder(9)
  e.addI64(v)
  e.toKey()

func encodeDescI64*(v: int64): string {.inline.} =
  ## One-shot descending integer key.
  var e = newKeyEncoder(10)
  e.addDescI64(v)
  e.toKey()

func encodeF32*(v: float32): string {.inline.} =
  ## One-shot ascending canonical `float32` key.
  var e = newKeyEncoder(5)
  e.addF32(v)
  e.toKey()

func encodeDescF32*(v: float32): string {.inline.} =
  ## One-shot descending canonical `float32` key.
  var e = newKeyEncoder(6)
  e.addDescF32(v)
  e.toKey()

func encodeF64*(v: float64): string {.inline.} =
  ## One-shot ascending canonical `float64` key.
  var e = newKeyEncoder(9)
  e.addF64(v)
  e.toKey()

func encodeDescF64*(v: float64): string {.inline.} =
  ## One-shot descending canonical `float64` key.
  var e = newKeyEncoder(10)
  e.addDescF64(v)
  e.toKey()

func encodeBytes*(data: openArray[byte]): string =
  ## One-shot ascending byte string key.
  var e = newKeyEncoder(data.len + 2)
  e.addBytes(data)
  e.toKey()

func encodeDescBytes*(data: openArray[byte]): string =
  ## One-shot descending byte string key.
  var e = newKeyEncoder(data.len + 4)
  e.addDescBytes(data)
  e.toKey()

func encodeString*(s: string): string =
  ## One-shot ascending text string key.
  var e = newKeyEncoder(s.len + 2)
  e.addString(s)
  e.toKey()

func encodeDescString*(s: string): string =
  ## One-shot descending text string key.
  var e = newKeyEncoder(s.len + 4)
  e.addDescString(s)
  e.toKey()

func encodeStringPrefix*(s: string): string =
  ## Returns `encodeString(s)` without its end byte. The result is a byte
  ## prefix of `encodeString(t)` exactly when `t` starts with `s`, so a byte
  ## prefix scan of `p & encodeStringPrefix(s)` gets the keys whose next text
  ## element starts with `s`.
  result = encodeString(s)
  result.setLen(result.len - 1)

func prefixBounds*(
    prefix: string
): tuple[startKey: string, hasStop: bool, stopKey: string] =
  ## Half-open byte range `[startKey, stopKey)` of all keys that start with
  ## the bytes of `prefix`. For a tuple prefix, use `tupleRange`.
  let (hasStop, stopKey) = prefixStop(prefix)
  (prefix, hasStop, stopKey)

func tupleRange*(prefix: string): tuple[startKey, stopKey: string] =
  ## Half-open byte range `[prefix, prefix & '\xFF')` of all keys whose tuple
  ## starts with the complete elements of `prefix` (the key `prefix` too).
  ## Each element starts with a typecode below `0xFF`, so the range does not
  ## get the keys where a text or byte string of `prefix` continues with an
  ## escaped `0x00` byte (`0x00 0xFF`).
  (prefix, prefix & '\xFF')

# --- KeyDecoder ---------------------------------------------------------------

func newKeyDecoder*(key: string, offset = 0): KeyDecoder =
  ## Makes a `KeyDecoder` that starts at byte `offset` of `key`.
  KeyDecoder(src: key, pos: max(0, min(offset, key.len)))

func pos*(d: KeyDecoder): int {.inline.} =
  ## Returns the byte position of `d`.
  d.pos

func remaining*(d: KeyDecoder): int {.inline.} =
  ## Returns the number of bytes after the position of `d`.
  d.src.len - d.pos

func atEnd*(d: KeyDecoder): bool {.inline.} =
  ## Returns `true` when `d` has no more bytes.
  d.pos >= d.src.len

func readRemaining*(d: var KeyDecoder): string =
  ## Returns all bytes after the position of `d` and moves to the end.
  if d.pos >= d.src.len:
    return ""
  result = d.src[d.pos .. ^1]
  d.pos = d.src.len

func skipRaw*(d: var KeyDecoder, expected: string): Result[void, CowError] =
  ## Checks and skips the raw bytes `expected` (see `addRaw`). Keeps `pos`
  ## unchanged on an error.
  if d.remaining() < expected.len:
    return err(keyErr("key shorter than expected raw prefix", d.pos))
  for i in 0 ..< expected.len:
    if d.src[d.pos + i] != expected[i]:
      return err(keyErr("raw prefix mismatch", d.pos + i))
  d.pos += expected.len
  ok()

func decodeByteAt(src: string, i: int, inv: bool): uint8 {.inline.} =
  if inv: not uint8(src[i]) else: uint8(src[i])

func parseEscapedPayload[T](
    src: string, start: int, pos: var int, inv: bool, dst: var T
): Result[void, CowError] =
  while true:
    if pos >= src.len:
      return err(keyErr("unterminated byte or text string", start))
    let b = decodeByteAt(src, pos, inv)
    inc pos
    if b != 0x00'u8:
      when T is string: dst.add(char(b))
      else: dst.add(b)
    elif pos < src.len and decodeByteAt(src, pos, inv) == 0xFF'u8:
      when T is string: dst.add('\x00')
      else: dst.add(0'u8)
      inc pos
    elif inv:
      if pos >= src.len or decodeByteAt(src, pos, inv) != 0x00'u8:
        return err(keyErr("bad end of descending byte or text string", pos))
      inc pos
      return ok()
    else:
      return ok()

func parseTupleInt(
    src: string, start: int, pos: var int, inv: bool, tag: uint8, atom: var TupleAtom
): Result[void, CowError] =
  if tag == tagIntZero:
    atom.kind = tkInt
    return ok()
  let negative = tag < tagIntZero
  let n = if negative: int(tagIntZero - tag) else: int(tag - tagIntZero)
  if src.len - pos < n:
    return err(keyErr("truncated integer", start))
  if decodeByteAt(src, pos, inv) == (if negative: 0xFF'u8 else: 0x00'u8):
    return err(keyErr("non-minimal integer", start))
  var v = 0'u64
  for i in 0 ..< n:
    v = (v shl 8) or uint64(decodeByteAt(src, pos + i, inv))
  pos += n
  if negative:
    let mask = if n == 8: high(uint64) else: (1'u64 shl (8 * n)) - 1'u64
    let mag = v xor mask
    if mag > minInt64Mag:
      return err(keyErr("integer below low(int64)", start))
    atom.kind = tkInt
    atom.intVal = cast[int64]((not mag) + 1'u64)
  elif v > uint64(high(int64)):
    atom.kind = tkUint
    atom.uintVal = v
  else:
    atom.kind = tkInt
    atom.intVal = int64(v)
  ok()

func parseElement(src: string, start: int, atom: var TupleAtom): Result[int, CowError] =
  ## Decodes the element at `src[start]` into `atom` and returns the next byte
  ## position. Descending elements are read through an inverted-bit view where
  ## byte and text strings terminate with `0x00 0x00`.
  if start >= src.len:
    return err(keyErr("missing tuple element", start))
  var pos = start
  var inv = false
  if uint8(src[pos]) == tagDesc:
    inv = true
    inc pos
    if pos >= src.len:
      return err(keyErr("truncated descending element", start))

  atom = TupleAtom(descending: inv)
  let tag = decodeByteAt(src, pos, inv)
  inc pos
  case tag
  of tagNull:
    atom.kind = tkNull
  of tagBytes:
    atom.kind = tkBytes
    atom.bytesVal = newSeqOfCap[byte](16)
    ?parseEscapedPayload(src, start, pos, inv, atom.bytesVal)
  of tagString:
    atom.kind = tkString
    atom.strVal = newStringOfCap(16)
    ?parseEscapedPayload(src, start, pos, inv, atom.strVal)
  of tagNegInt8 .. tagPosInt8:
    ?parseTupleInt(src, start, pos, inv, tag, atom)
  of tagFloat32:
    if src.len - pos < 4:
      return err(keyErr("truncated float32", start))
    var u = 0'u32
    for i in 0 ..< 4:
      u = (u shl 8) or uint32(decodeByteAt(src, pos + i, inv))
    let f = sortableU32ToFloat32(u)
    if f.isErr:
      return err(keyErr(f.error, start))
    pos += 4
    atom.kind = tkFloat32
    atom.f32Val = f.value
  of tagFloat64:
    if src.len - pos < 8:
      return err(keyErr("truncated float64", start))
    var u = 0'u64
    for i in 0 ..< 8:
      u = (u shl 8) or uint64(decodeByteAt(src, pos + i, inv))
    let f = sortableU64ToFloat64(u)
    if f.isErr:
      return err(keyErr(f.error, start))
    pos += 8
    atom.kind = tkFloat64
    atom.f64Val = f.value
  of tagFalse, tagTrue:
    atom.kind = tkBool
    atom.boolVal = tag == tagTrue
  of tagDesc:
    return err(keyErr("descending element inside a descending element", start))
  else:
    return err(keyErr("unknown tuple typecode 0x" & hexByte(tag), pos - 1))
  ok(pos)

func readAtom*(d: var KeyDecoder): Result[TupleAtom, CowError] =
  ## Reads the next element of any kind. Keeps `pos` unchanged on an error.
  var atom: TupleAtom
  let next = ?parseElement(d.src, d.pos, atom)
  d.pos = next
  ok(atom)

func kindName(desc: bool, kind: TupleKind): string =
  result = if desc: "descending " else: ""
  result.add(
    case kind
    of tkNull: "null"
    of tkBytes: "byte string"
    of tkString: "text string"
    of tkInt, tkUint: "integer"
    of tkFloat32: "float32"
    of tkFloat64: "float64"
    of tkBool: "boolean"
  )

func peekKind(
    d: KeyDecoder, desc: bool, kinds: set[TupleKind]
): Result[tuple[atom: TupleAtom, next: int], CowError] =
  ## Decodes the next element and checks its kind and direction. It does not
  ## move `d`.
  var atom: TupleAtom
  let next = ?parseElement(d.src, d.pos, atom)
  if atom.descending != desc or atom.kind notin kinds:
    var want = ""
    for k in kinds:
      want = kindName(desc, k)
      break
    return err(keyErr("expected " & want & ", found " & kindName(atom.descending, atom.kind), d.pos))
  ok((atom, next))

func readIntAs[T: SomeInteger](d: var KeyDecoder, desc: bool): Result[T, CowError] =
  let (atom, next) = ?d.peekKind(desc, {tkInt, tkUint})
  when T is SomeUnsignedInt:
    let v =
      if atom.kind == tkUint: atom.uintVal
      elif atom.intVal >= 0: uint64(atom.intVal)
      else: return err(keyErr("negative integer for " & $T, d.pos))
    if v > uint64(high(T)):
      return err(keyErr("integer out of range for " & $T, d.pos))
    d.pos = next
    ok(T(v))
  else:
    if atom.kind == tkUint or atom.intVal < int64(low(T)) or atom.intVal > int64(high(T)):
      return err(keyErr("integer out of range for " & $T, d.pos))
    d.pos = next
    ok(T(atom.intVal))

func readNull*(d: var KeyDecoder): Result[void, CowError] =
  ## Reads a null element. Keeps `pos` unchanged on an error.
  let (_, next) = ?d.peekKind(false, {tkNull})
  d.pos = next
  ok()

func readBool*(d: var KeyDecoder): Result[bool, CowError] =
  ## Reads an ascending boolean. Keeps `pos` unchanged on an error.
  let (atom, next) = ?d.peekKind(false, {tkBool})
  d.pos = next
  ok(atom.boolVal)

func readDescBool*(d: var KeyDecoder): Result[bool, CowError] =
  ## Reads a descending boolean. Keeps `pos` unchanged on an error.
  let (atom, next) = ?d.peekKind(true, {tkBool})
  d.pos = next
  ok(atom.boolVal)

func readU8*(d: var KeyDecoder): Result[uint8, CowError] =
  ## Reads an ascending integer in the `uint8` range. Keeps `pos` unchanged on an error.
  readIntAs[uint8](d, false)

func readDescU8*(d: var KeyDecoder): Result[uint8, CowError] =
  ## Reads a descending integer in the `uint8` range. Keeps `pos` unchanged on an error.
  readIntAs[uint8](d, true)

func readU16*(d: var KeyDecoder): Result[uint16, CowError] =
  ## Reads an ascending integer in the `uint16` range. Keeps `pos` unchanged on an error.
  readIntAs[uint16](d, false)

func readDescU16*(d: var KeyDecoder): Result[uint16, CowError] =
  ## Reads a descending integer in the `uint16` range. Keeps `pos` unchanged on an error.
  readIntAs[uint16](d, true)

func readU32*(d: var KeyDecoder): Result[uint32, CowError] =
  ## Reads an ascending integer in the `uint32` range. Keeps `pos` unchanged on an error.
  readIntAs[uint32](d, false)

func readDescU32*(d: var KeyDecoder): Result[uint32, CowError] =
  ## Reads a descending integer in the `uint32` range. Keeps `pos` unchanged on an error.
  readIntAs[uint32](d, true)

func readU64*(d: var KeyDecoder): Result[uint64, CowError] =
  ## Reads an ascending integer in the `uint64` range. Keeps `pos` unchanged on an error.
  readIntAs[uint64](d, false)

func readDescU64*(d: var KeyDecoder): Result[uint64, CowError] =
  ## Reads a descending integer in the `uint64` range. Keeps `pos` unchanged on an error.
  readIntAs[uint64](d, true)

func readI8*(d: var KeyDecoder): Result[int8, CowError] =
  ## Reads an ascending integer in the `int8` range. Keeps `pos` unchanged on an error.
  readIntAs[int8](d, false)

func readDescI8*(d: var KeyDecoder): Result[int8, CowError] =
  ## Reads a descending integer in the `int8` range. Keeps `pos` unchanged on an error.
  readIntAs[int8](d, true)

func readI16*(d: var KeyDecoder): Result[int16, CowError] =
  ## Reads an ascending integer in the `int16` range. Keeps `pos` unchanged on an error.
  readIntAs[int16](d, false)

func readDescI16*(d: var KeyDecoder): Result[int16, CowError] =
  ## Reads a descending integer in the `int16` range. Keeps `pos` unchanged on an error.
  readIntAs[int16](d, true)

func readI32*(d: var KeyDecoder): Result[int32, CowError] =
  ## Reads an ascending integer in the `int32` range. Keeps `pos` unchanged on an error.
  readIntAs[int32](d, false)

func readDescI32*(d: var KeyDecoder): Result[int32, CowError] =
  ## Reads a descending integer in the `int32` range. Keeps `pos` unchanged on an error.
  readIntAs[int32](d, true)

func readI64*(d: var KeyDecoder): Result[int64, CowError] =
  ## Reads an ascending integer in the `int64` range. Keeps `pos` unchanged on an error.
  readIntAs[int64](d, false)

func readDescI64*(d: var KeyDecoder): Result[int64, CowError] =
  ## Reads a descending integer in the `int64` range. Keeps `pos` unchanged on an error.
  readIntAs[int64](d, true)

func readF32*(d: var KeyDecoder): Result[float32, CowError] =
  ## Reads an ascending canonical `float32`. Keeps `pos` unchanged on an error.
  let (atom, next) = ?d.peekKind(false, {tkFloat32})
  d.pos = next
  ok(atom.f32Val)

func readDescF32*(d: var KeyDecoder): Result[float32, CowError] =
  ## Reads a descending canonical `float32`. Keeps `pos` unchanged on an error.
  let (atom, next) = ?d.peekKind(true, {tkFloat32})
  d.pos = next
  ok(atom.f32Val)

func readF64*(d: var KeyDecoder): Result[float64, CowError] =
  ## Reads an ascending canonical `float64`. Keeps `pos` unchanged on an error.
  let (atom, next) = ?d.peekKind(false, {tkFloat64})
  d.pos = next
  ok(atom.f64Val)

func readDescF64*(d: var KeyDecoder): Result[float64, CowError] =
  ## Reads a descending canonical `float64`. Keeps `pos` unchanged on an error.
  let (atom, next) = ?d.peekKind(true, {tkFloat64})
  d.pos = next
  ok(atom.f64Val)

func readString*(d: var KeyDecoder): Result[string, CowError] =
  ## Reads an ascending text string. Keeps `pos` unchanged on an error.
  var (atom, next) = ?d.peekKind(false, {tkString})
  d.pos = next
  ok(move(atom.strVal))

func readDescString*(d: var KeyDecoder): Result[string, CowError] =
  ## Reads a descending text string. Keeps `pos` unchanged on an error.
  var (atom, next) = ?d.peekKind(true, {tkString})
  d.pos = next
  ok(move(atom.strVal))

func readBytes*(d: var KeyDecoder): Result[seq[byte], CowError] =
  ## Reads an ascending byte string. Keeps `pos` unchanged on an error.
  var (atom, next) = ?d.peekKind(false, {tkBytes})
  d.pos = next
  ok(move(atom.bytesVal))

func readDescBytes*(d: var KeyDecoder): Result[seq[byte], CowError] =
  ## Reads a descending byte string. Keeps `pos` unchanged on an error.
  var (atom, next) = ?d.peekKind(true, {tkBytes})
  d.pos = next
  ok(move(atom.bytesVal))

func readFixed*(d: var KeyDecoder, n: int): Result[seq[byte], CowError] =
  ## Reads a byte string of exactly `n` bytes (see `addFixed`). Keeps `pos`
  ## unchanged on an error.
  var (atom, next) = ?d.peekKind(false, {tkBytes})
  if atom.bytesVal.len != n:
    return err(keyErr("byte string of " & $atom.bytesVal.len & " bytes, expected " & $n, d.pos))
  d.pos = next
  ok(move(atom.bytesVal))

# --- One-shot whole-key decoders ----------------------------------------------

template defineWholeKeyDecoder(name, reader: untyped, T: typedesc) =
  func name*(key: string): Result[T, CowError] =
    ## Decodes a key that holds exactly one element of the matching
    ## `encode*` proc. Returns `cowCodec` on truncation, a bad encoding, or
    ## trailing bytes.
    var d = newKeyDecoder(key)
    let val = ?d.reader()
    if not d.atEnd():
      return err(keyErr("trailing bytes after the element", d.pos))
    ok(val)

defineWholeKeyDecoder(decodeBool, readBool, bool)
defineWholeKeyDecoder(decodeU8, readU8, uint8)
defineWholeKeyDecoder(decodeDescU8, readDescU8, uint8)
defineWholeKeyDecoder(decodeU16, readU16, uint16)
defineWholeKeyDecoder(decodeDescU16, readDescU16, uint16)
defineWholeKeyDecoder(decodeU32, readU32, uint32)
defineWholeKeyDecoder(decodeDescU32, readDescU32, uint32)
defineWholeKeyDecoder(decodeU64, readU64, uint64)
defineWholeKeyDecoder(decodeDescU64, readDescU64, uint64)
defineWholeKeyDecoder(decodeI8, readI8, int8)
defineWholeKeyDecoder(decodeDescI8, readDescI8, int8)
defineWholeKeyDecoder(decodeI16, readI16, int16)
defineWholeKeyDecoder(decodeDescI16, readDescI16, int16)
defineWholeKeyDecoder(decodeI32, readI32, int32)
defineWholeKeyDecoder(decodeDescI32, readDescI32, int32)
defineWholeKeyDecoder(decodeI64, readI64, int64)
defineWholeKeyDecoder(decodeDescI64, readDescI64, int64)
defineWholeKeyDecoder(decodeF32, readF32, float32)
defineWholeKeyDecoder(decodeDescF32, readDescF32, float32)
defineWholeKeyDecoder(decodeF64, readF64, float64)
defineWholeKeyDecoder(decodeDescF64, readDescF64, float64)
defineWholeKeyDecoder(decodeString, readString, string)
defineWholeKeyDecoder(decodeDescString, readDescString, string)
defineWholeKeyDecoder(decodeBytes, readBytes, seq[byte])
defineWholeKeyDecoder(decodeDescBytes, readDescBytes, seq[byte])

# --- Schema-free inspection ---------------------------------------------------

func inspectTuple*(raw: string): Result[seq[TupleAtom], CowError] =
  ## Decodes all elements of the key `raw` without its schema. Returns
  ## `cowCodec` if a byte is not part of a canonical element (raw bytes of
  ## `addRaw` too).
  var d = newKeyDecoder(raw)
  var atoms: seq[TupleAtom]
  while not d.atEnd():
    atoms.add(?d.readAtom())
  ok(atoms)

func inspectTuple*(raw: openArray[byte]): Result[seq[TupleAtom], CowError] =
  ## Decodes all elements of the key bytes `raw` without its schema.
  inspectTuple(cowString(raw))

template addQuoted(s: var string, v: untyped, text: bool) =
  ## Appends the bytes of `v` in double quotes. Printable ASCII stays. With
  ## `text`, the bytes of a valid UTF-8 sequence stay too. Other bytes become
  ## `\xHH`.
  s.add('"')
  for b in v:
    let ch = char(b)
    case ch
    of '"': s.add("\\\"")
    of '\\': s.add("\\\\")
    of '\n': s.add("\\n")
    of '\r': s.add("\\r")
    of '\t': s.add("\\t")
    of '\x00' .. '\x08', '\x0B', '\x0C', '\x0E' .. '\x1F', '\x7F':
      s.add("\\x" & hexByte(uint8(ch)))
    of '\x80' .. '\xFF':
      if text:
        s.add(ch)
      else:
        s.add("\\x" & hexByte(uint8(ch)))
    else:
      s.add(ch)
  s.add('"')

func `$`*(a: TupleAtom): string =
  ## Shows one element, for example `42`, `"alice"`, `b"\x00\x01"`,
  ## `1.5'f32` or `desc(100)`. A text string that is not valid UTF-8 shows
  ## its bytes above `0x7F` as `\xHH`.
  var v = ""
  case a.kind
  of tkNull:
    v = "null"
  of tkBytes:
    v.add('b')
    v.addQuoted(a.bytesVal, false)
  of tkString:
    let text =
      a.strVal.len == 0 or
      validUtf8(a.strVal.toOpenArrayByte(0, a.strVal.len - 1), 0, a.strVal.len)
    v.addQuoted(a.strVal, text)
  of tkInt:
    v = $a.intVal
  of tkUint:
    v = $a.uintVal
  of tkFloat32:
    v = $a.f32Val & "'f32"
  of tkFloat64:
    v = $a.f64Val
  of tkBool:
    v = $a.boolVal
  if a.descending: "desc(" & v & ")" else: v

func formatTuple*(raw: string): Result[string, CowError] =
  ## Shows the key `raw` as a tuple without its schema, for example
  ## `("users", "i", "by_score", 0, desc(42), "pk1")`.
  let atoms = ?inspectTuple(raw)
  var s = "("
  for i, a in atoms:
    if i > 0:
      s.add(", ")
    s.add($a)
  s.add(')')
  ok(s)

func formatTuple*(raw: openArray[byte]): Result[string, CowError] =
  ## Shows the key bytes `raw` as a tuple without its schema.
  formatTuple(cowString(raw))
