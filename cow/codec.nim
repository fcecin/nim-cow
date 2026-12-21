## RFC 8949 CBOR codec for Nim value types (`cow/codec.nim`).
##
## `cow/index.openCollection[T]` uses this codec as the default record codec,
## avoiding boilerplate `encode` and `decode` procs for plain Nim objects,
## `case` objects, tuples, enums, sets, strings, arrays, sequences,
## `Option`/`Opt`, `Table`/`OrderedTable`, `HashSet`/`OrderedSet`, and
## `std/times.Time`/`Duration`.
##
## Each encoded value is a single deterministic RFC 8949 CBOR data item with
## definite lengths and shortest-form integer/length headers, readable by any
## standard CBOR library:
##
## * Unsigned integers and `char` use major type 0; signed integers use major
##   type 0 or 1.
## * `float32` uses `0xFA` and `float64` uses `0xFB`; decoding also accepts
##   half-precision floats (`0xF9`). Integers never decode as floats, and floats
##   never decode as integers.
## * `bool` uses `0xF4` (`false`) or `0xF5` (`true`).
## * Valid UTF-8 `string` values encode as text strings (major type 3); binary
##   `string` values encode as byte strings (major type 2) to preserve arbitrary
##   bytes. Decoding a `string` accepts either text or byte strings.
## * `seq[byte]` and `array[N, byte]` encode as byte strings.
## * `enum` values encode as text strings using member names (`$e`); integers
##   never decode as enums.
## * `seq`, `array`, `tuple`, `set`, `HashSet`, and `OrderedSet` encode as
##   arrays; `Table` and `OrderedTable` encode as maps.
## * `object` values encode as maps with field names as text keys. `case`
##   objects encode their fixed fields, discriminators, and active branch fields
##   only.
## * `none` (`Option` or `Opt`) encodes as `null` (`0xF6`). `some(x)` encodes
##   `x` directly unless `x` is itself an `Option` or `Opt`, in which case tag
##   `cborTagSome` wraps `x` to distinguish `some(none(int))` from
##   `none(Option[int])`.
## * `Time` uses tag `cborTagTime` and `Duration` uses tag `cborTagDuration`
##   around `[seconds, nanoseconds]`.
## * `distinct T` uses the wire representation of `T`.
##
## Safety:
##
## * Compile-time validation accepts plain value data only and rejects `ref`,
##   `ptr`, `pointer`, `cstring`, `proc`, `{.union.}`, bitfields, and stateful
##   stdlib containers (`CountTable`, `Deque`, `HeapQueue`, `Atomic`, `Lock`,
##   `Cond`, etc.) on both encode and decode.
## * Decoding accepts definite lengths only and rejects reserved heads, values
##   outside the target type's range (including `Natural`, subranges, and holey
##   enums), `NaN` in float subranges, duplicate map keys or set elements, and
##   trailing bytes.
## * Nesting depth is bounded by `MaxCodecDepth` and decode memory by `maxBytes`
##   (`DefaultMaxCodecBytes` by default). Lengths and counts exceeding the
##   remaining payload fail before any allocation.
## * Nim iterates `Table` and `HashSet` in hash-bucket order, so equal values
##   may encode in different key orders. `OrderedTable` and `OrderedSet`
##   preserve insertion order.
##
## Schema evolution:
##
## * Object field lookup uses Nim identifier equivalence (case- and underscore-
##   insensitive after the first character), so style-only renames (`user_id`
##   <-> `userId`) decode without migration.
## * Unknown fields are skipped. Missing fields receive their zero value when
##   valid for the type; missing `range[1..10]` or zero-less holey enum fields
##   fail with `cowCodec`.
## * Duplicate field names and fields belonging to inactive `case` branches fail.
## * Incompatible type changes (e.g., `string` -> `int`) fail with `cowCodec`
##   and require a custom versioned codec or migration.
##
## `cowInspectObject`, `cowCborToJson`, and `cowCborToDiag` inspect encoded
## records without the original Nim type definitions.

{.push raises: [].}

import std/[atomics, deques, heapqueue, json, locks, macros, options, rlocks, sets, strutils, tables, times, typetraits]
when compileOption("threads"):
  import std/typedthreads
import results
import ./types
import ./private/utf8

export results

type
  CowCborKind* = enum
    ## CBOR data item kind reported by `cowInspectObject`.
    cckUint   ## Major type 0: unsigned integer.
    cckNegInt ## Major type 1: negative integer.
    cckBytes  ## Major type 2: byte string.
    cckText   ## Major type 3: UTF-8 text string.
    cckArray  ## Major type 4: array.
    cckMap    ## Major type 5: map.
    cckTag    ## Major type 6: tagged item.
    cckBool   ## `false` (`0xF4`) or `true` (`0xF5`).
    cckNull   ## `null` (`0xF6`).
    cckFloat  ## Half-, single-, or double-precision float (`0xF9`, `0xFA`, `0xFB`).
    cckSimple ## `undefined` (`0xF7`) or another simple value.

  CowFieldRaw* = object
    ## Single CBOR map field returned by `cowInspectObject`.
    name*: string      ## Field text key.
    kind*: CowCborKind ## Value item kind.
    raw*: seq[byte]
      ## Complete encoded CBOR value item, ready for `cowDecode`,
      ## `cowCborToJson`, or `cowCborToDiag`.

const
  MaxCodecDepth* = 64
    ## Maximum nesting depth for `cowEncodeResult` and `cowDecode`. Each object
    ## field, container element, or `Option` payload adds one level (so a
    ## recursive `object -> seq[object]` chain supports up to 32 object levels).
  DefaultMaxCodecBytes* = 64 * 1024 * 1024
    ## Default decode memory budget (64 MiB) to guard against amplification attacks.
  cborTagTime* = 27997'u64
    ## Unassigned IANA CBOR tag wrapping `[seconds, nanoseconds]` for `std/times.Time`.
  cborTagDuration* = 27998'u64
    ## Unassigned IANA CBOR tag wrapping `[seconds, nanoseconds]` for `std/times.Duration`.
  cborTagSome* = 27999'u64
    ## Unassigned IANA CBOR tag wrapping `some(x)` when `x` is itself an `Option` or `Opt`.

const
  cborUint = 0'u8
  cborNegInt = 1'u8
  cborBytes = 2'u8
  cborText = 3'u8
  cborArray = 4'u8
  cborMap = 5'u8
  cborTag = 6'u8
  cborSimple = 7'u8
  cborFalse = 0xF4'u8
  cborTrue = 0xF5'u8
  cborNull = 0xF6'u8
  cborFloat16 = 0xF9'u8
  cborFloat32 = 0xFA'u8
  cborFloat64 = 0xFB'u8
  cborAiU8 = 24'u8
  cborAiU16 = 25'u8
  cborAiU32 = 26'u8
  cborAiU64 = 27'u8
  cborAiIndef = 31'u8
  nsPerSecond = 1_000_000_000'u64
  maxSmallKeys = 32
    ## A map with at most this number of keys finds duplicates with a linear
    ## scan and no allocation. A larger map uses a `HashSet`.
  jsonNodeCharge = 64'u64
    ## Budget charge of one `JsonNode` in `cowCborToJson`.
  cborKeyOverheadBytes = 16'u64
    ## Per-key Nim string header overhead charged when tracking map keys.
  cborKeySetSlotBytes = 32'u64
    ## Per-slot `HashSet[string]` budget charge for large-map key tracking.

# --- Internal implementation chapters (ordered include spine) ----------------

include ./private/codec_rtti
include ./private/codec_wire
include ./private/codec_typed
include ./private/codec_inspect
