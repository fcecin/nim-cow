## Core binary handle types, typed errors, binary key constructors, and
## metadata for `nim-cow` (`cow/types.nim`).
##
## All handles (`BlockRef`, `SnapId`) are small, fixed-size binary POD structs
## (`supportsCopyMem == true`): zero heap allocations, trivially copyable across
## async futures, state machines, broadcast events, and multi-threaded rings.

{.push raises: [].}

import std/[atomics, locks, macros, rlocks, typetraits]
import results
import ./private/endian

export results

const CowVersion* = "0.1.0"
  ## Version of the `nim-cow` package and of its on-disk format family.

when not (defined(gcArc) or defined(gcOrc) or defined(gcAtomicArc)):
  {.error: "nim-cow requires --mm:orc, --mm:arc, or --mm:atomicArc (--mm:refc is unsupported)".}

type
  CowErrorKind* = enum
    ## Structured error category returned in `Result[T, CowError]`.
    cowInvalidArg      ## Invalid caller argument (nil handle, bad offset/range/limit, unsafe name).
    cowClosed          ## Operation invoked on a closed volume or segment store.
    cowNotFound        ## Requested key, snapshot, segment, index, or metadata does not exist.
    cowStaleHandle     ## BlockRef or SnapId was invalidated by deletion, patch, close, or crash.
    cowVersionMismatch ## Optimistic CAS `putIfVersion` or `VolumeTx` read-set conflict.
    cowAlreadyLocked   ## Exclusive OS directory lock is held by another handle or process.
    cowFull            ## Quota (`maxBytes` / `maxKeys`), `ENOSPC`, or 4 GiB block/frame/segment limit exceeded.
    cowBitRot          ## Per-block or per-record CRC32C checksum mismatch on read.
    cowCorrupt         ## Corrupted WAL, snapshot, segment, sidecar index, or zone map on disk.
    cowSeqGap          ## Replication stream gap, out-of-order frame, or snapshot catch-up required.
    cowCodec           ## Binary key/value codec encode or decode failure.
    cowIo              ## Underlying OS filesystem I/O error.
    cowSchemaMismatch  ## Collection declared indexes do not match the stored index catalog.
    cowUnsupportedFormat ## File or frame has valid magic and header CRC32C but a newer version or unknown flags; disk is left untouched.
    cowReadOnly        ## Store or underlying filesystem refuses writes (e.g., `EROFS`).
    cowAlreadyExists   ## Unique secondary index in a `Collection` already maps that value to another primary key.

  CowError* = object
    ## Structured error returned by all fallible `nim-cow` operations.
    kind*: CowErrorKind
    msg*: string
    osCode*: int32
      ## OS error code from a failed system call (`errno` on POSIX,
      ## `GetLastError()` on Windows), such as `ENOSPC`, `EACCES`, or `EMFILE`;
      ## `0` when no system call failed.

  Durability* = enum
    ## Controls when `Volume` writes become durable (`VolumeConfig.durability`).
    ## A clean `close()` flushes and syncs any buffered writes in modes with a WAL.
    durSync
      ## Default for `openVolume`. Appends each write's WAL frame and calls
      ## `fsync` before updating RAM (WAL-before-RAM). Concurrent writers share
      ## one frame and one `fsync` via group commit; a call returning `ok()`
      ## survives power loss.
    durBuffered
      ## Appends each write's WAL frame to the OS page cache before updating RAM
      ## without calling `fsync`. Survives a process crash but not power loss
      ## until `sync()`, `flush(sync = true)`, `commit(flushNow = true)`, or a
      ## clean `close()`.
    durManual
      ## Buffers writes in RAM (`CowStats.pendingOps`) until `flush()`,
      ## `sync()`, `commit(flushNow = true)`, or a clean `close()`. Ideal for
      ## bulk loads and explicit batches. On `openMemoryVolume`, `flush()`
      ## writes frames to an in-memory WAL for `crash()` (`cow/testing`),
      ## `exportFrames`, and `applyFrames`.
    durMemory
      ## Default for `openMemoryVolume`. Disables WAL tracking so writes incur
      ## zero WAL memory overhead. `flush()` and WAL export APIs return
      ## `cowInvalidArg`; rejected by `openVolume`.

  BlockRef* = object
    ## A 24-byte naturally-aligned generational handle to an immutable byte
    ## block (or zero-copy sub-slice) living in a `Volume`'s Copy-on-Write
    ## libc-backed shared arena (`supportsCopyMem == true`).
    ##
    ## If the underlying block is later reclaimed or mutated in place via
    ## `patch`, `gen` advances (64-bit monotonic counter) and any read through
    ## an older handle fails cleanly with `cowStaleHandle`.
    ##
    ## Fields are private; inspect them via `volId`, `slot`, `gen`, `offset`,
    ## and `len`. Only `nim-cow` constructs handles, preventing callers from
    ## forging references to arbitrary memory.
    fVolId: uint32
    fSlot: uint32
    fGen: uint64
    fOffset: uint32
    fLen: uint32

  SnapId* = object
    ## A 16-byte handle to a frozen point-in-time MVCC snapshot of a `Volume`
    ## (`supportsCopyMem == true`). All blocks referenced by `SnapId` remain
    ## pinned and immutable until `releaseSnapshot(snap)` is called.
    ##
    ## Fields are private; `volId` returns the owning `Volume` ID.
    fVolId: uint32
    fSlot: uint32
    fSnap: uint64

  EntryMeta* = object
    ## Metadata for a live binary key in a `Volume`.
    handle*: BlockRef
    version*: uint64
    size*: uint32
    crc*: uint32
    bindSeq*: uint64
      ## Monotonic per-volume write tag assigned on every key mutation (`put`,
      ## `patch`, `clone`, `link`, and on reload via open, `crash()`, or
      ## snapshot install). Never repeats within an open volume, so it detects
      ## delete-and-reclone ABA even if the block and version match. Transient
      ## (not persisted on disk); compared by `putIfEntry` and `VolumeTx`.

  CowStats* = object
    ## Point-in-time `Volume` metrics captured atomically under one lock by
    ## `stats()`. Counters from `flushCount` through `groupCommitBatches` start
    ## at `0` on open and increase monotonically.
    liveKeys*: int
    liveBlocks*: int
    liveBytes*: uint64 ## Payload bytes of the live blocks in RAM (the `maxBytes` quota counts them).
    maxBytes*: uint64
    maxKeys*: uint64
    liveSnapshots*: int
    pinnedScratch*: int
    pendingOps*: int
    pendingBytes*: int64
    writtenFrameSeq*: uint64 ## Last WAL frame written to `wal.cow` (synced or not).
    durableFrameSeq*: uint64 ## Last WAL frame that `fsync` made durable.
    walBaseSeq*: uint64
    walBytes*: int64
    snapshotBytes*: int64
    walSynced*: bool
    walPoisoned*: bool
    lineageId*: uint64 ## Non-zero ID of the database history (`0` only on a nil volume).
    cowCopies*: uint64
    inPlacePatches*: uint64
    reclaimedBlocks*: uint64
    bitRotDetected*: uint64
    estimatedRamBytes*: uint64
      ## Estimated total RAM held by the volume: `liveBytes`, per-block header
      ## and allocator overhead, arena slot table, key bytes, live B-tree nodes,
      ## and pending/RAM-WAL/RAM-snapshot buffers. Excludes B-tree nodes pinned
      ## solely by open snapshots or cursors.
    diskBytes*: uint64
      ## `snapshotBytes + walBytes` for a disk volume (`0` for a RAM volume).
    flushCount*: uint64
      ## WAL frame appends (individual writes, group-commit batches, `flush()`,
      ## `commit(flushNow = true)`, or `applyFrames`).
    fsyncCount*: uint64
      ## `fsync` calls on `wal.cow` that made frames durable; with group commit,
      ## a single call covers concurrent writes from multiple threads.
    compactCount*: uint64 ## Completed `compact()` and auto-compaction runs.
    txCommits*: uint64 ## Successful `VolumeTx` commits (including `transact`).
    txConflicts*: uint64 ## Aborted `VolumeTx` commits that failed with `cowVersionMismatch`.
    groupCommitBatches*: uint64
      ## Batches drained by a group-commit leader (always `0` under `--threads:off`).

  CowOpKind* {.pure.} = enum
    ## Kind of one operation in a WAL frame (the `opKind` byte of format v1).
    Put = 1'u8
    Del = 2'u8
    Patch = 3'u8
    DelRange = 4'u8
    Clone = 5'u8

  WalOp* = object
    ## One operation of a WAL frame, as `decodeFrames` returns it. The meaning
    ## of the fields depends on `kind`:
    ## * `Put`: `data` is the new value of `key`.
    ## * `Del`: deletes `key`. `offset` and `data` are not used.
    ## * `Patch`: writes `data` into the value of `key` at byte `offset`.
    ## * `DelRange`: deletes the keys from `key` (included). If `offset` is
    ##   `1`, the range stops before the key in the bytes of `data`. If
    ##   `offset` is `0`, the range has no end.
    ## * `Clone`: `key` is the source key, and the bytes of `data` are the
    ##   destination key.
    kind*: CowOpKind
    key*: string
    offset*: int64
    data*: seq[byte]

  WriteBatch* = object
    ## Atomic multi-operation batch committed in one CoW step and sealed into
    ## a single CRC32C WAL frame on `flush()`. Stage operations with `put`,
    ## `putVal`, `patch`, `clone`, `del`, `delRange`, and `delPrefix`; inspect
    ## staged count with `len` and `isEmpty`.
    ops: seq[WalOp]

static:
  doAssert supportsCopyMem(BlockRef)
  doAssert sizeof(BlockRef) == 24
  doAssert supportsCopyMem(SnapId)
  doAssert sizeof(SnapId) == 16

func cowErr*(kind: CowErrorKind, msg: string, osCode = 0'i32): CowError {.inline.} =
  ## Constructs a structured `CowError`. `osCode` is the OS error code of a
  ## failed system call (see `CowError.osCode`).
  CowError(kind: kind, msg: msg, osCode: osCode)

proc cowErrResult*[T](e: CowError): Result[T, CowError] {.inline, gcsafe, raises: [].} =
  ## Internal helper constructing an error `Result[T, CowError]` without
  ## triggering Nim's `requiresInit` check on inactive `vResultPrivate` when
  ## `T` combines `Opt` with non-zero `range` fields.
  result.eResultPrivate = e

func `$`*(e: CowError): string {.inline.} =
  ## Formats `e` as its human-readable error message.
  e.msg

# --- Read-only handle getters -------------------------------------------------

func volId*(h: BlockRef): uint32 {.inline.} =
  ## ID of the `Volume` that owns the block of `h`.
  h.fVolId

func slot*(h: BlockRef): uint32 {.inline.} =
  ## Arena slot of the block of `h`.
  h.fSlot

func gen*(h: BlockRef): uint64 {.inline.} =
  ## Generation of the block of `h`. It advances when the slot is reused or
  ## patched in place, so an older handle reads `cowStaleHandle`.
  h.fGen

func offset*(h: BlockRef): uint32 {.inline.} =
  ## Byte offset of `h` in its block (non-zero for a `slice`).
  h.fOffset

func len*(h: BlockRef): uint32 {.inline.} =
  ## Byte length of `h`.
  h.fLen

func volId*(s: SnapId): uint32 {.inline.} =
  ## ID of the `Volume` that owns the snapshot `s`.
  s.fVolId

func isNil*(h: BlockRef): bool {.inline.} =
  ## Returns `true` if `h` is an uninitialized/null `BlockRef`.
  h.fVolId == 0'u32 or h.fGen == 0'u64

func isNil*(s: SnapId): bool {.inline.} =
  ## Returns `true` if `s` is an uninitialized/null `SnapId`.
  s.fVolId == 0'u32 or s.fSnap == 0'u64

func slice*(h: BlockRef, a, b: int): Result[BlockRef, CowError] {.inline.} =
  ## Zero-copy sub-slice `a ..< b` of `h` (pure value math; zero allocation).
  if h.isNil:
    return err(cowErr(cowInvalidArg, "cannot slice nil BlockRef"))
  if a < 0 or b < a or uint64(b) > uint64(h.fLen):
    return err(
      cowErr(
        cowInvalidArg,
        "slice bounds [" & $a & " ..< " & $b & "] out of range 0 ..< " & $h.fLen,
      )
    )
  ok(
    BlockRef(
      fVolId: h.fVolId,
      fSlot: h.fSlot,
      fGen: h.fGen,
      fOffset: h.fOffset + uint32(a),
      fLen: uint32(b - a),
    )
  )

# --- Binary key constructors (sortable, zero UTF-8 assumptions) --------------

func cowKey*(s: string): string {.inline.} =
  ## Binary key from raw Nim `string` bytes (may contain arbitrary binary / `\0`).
  s

func cowKey*(bytes: openArray[byte]): string {.inline.} =
  ## Binary key from an arbitrary byte slice.
  result = newString(bytes.len)
  if bytes.len > 0:
    copyMem(addr result[0], unsafeAddr bytes[0], bytes.len)

func cowKey*(x: uint64): string {.inline.} =
  ## Fixed 8-byte big-endian binary key: sorts in natural numeric order
  ## (`0'u64 < 1'u64 < 256'u64 < high(uint64)`).
  result = newString(8)
  for i in 0 ..< 8:
    result[i] = char((x shr ((7 - i) * 8)) and 0xFF'u64)

func cowKey*(x: int64): string {.inline.} =
  ## Fixed 8-byte order-preserving signed binary key
  ## (`low(int64) < -1 < 0 < 1 < high(int64)`).
  cowKey(cast[uint64](x) xor 0x8000_0000_0000_0000'u64)

func cowKey*(x: uint32): string {.inline.} =
  ## Fixed 4-byte big-endian binary key: sorts in natural numeric order.
  result = newString(4)
  for i in 0 ..< 4:
    result[i] = char((x shr ((3 - i) * 8)) and 0xFF'u32)

func cowKeyToU64*(key: openArray[char]): Result[uint64, CowError] =
  ## Decodes an 8-byte key produced by `cowKey(x: uint64)` (e.g., from a
  ## cursor, `keys`, or a `Collection` query). Returns `cowInvalidArg` if
  ## `key.len != 8`.
  if key.len != 8:
    return err(cowErr(cowInvalidArg, "a uint64 key has 8 bytes, not " & $key.len))
  var x = 0'u64
  for i in 0 ..< 8:
    x = (x shl 8) or uint64(uint8(key[i]))
  ok(x)

func cowKeyToI64*(key: openArray[char]): Result[int64, CowError] =
  ## Decodes an 8-byte key produced by `cowKey(x: int64)`. Returns
  ## `cowInvalidArg` if `key.len != 8`.
  let u = cowKeyToU64(key)
  if u.isErr:
    return err(cowErr(cowInvalidArg, "an int64 key has 8 bytes, not " & $key.len))
  ok(cast[int64](u.value xor 0x8000_0000_0000_0000'u64))

func cowKey*[N: static int](a: array[N, byte]): string {.inline.} =
  ## Fixed N-byte binary key (e.g. SHA-256 / BLAKE3 hash / fixed identifier).
  result = newString(N)
  when N > 0:
    copyMem(addr result[0], unsafeAddr a[0], N)

func cowBytes*(s: string): seq[byte] {.inline.} =
  ## Converts raw `string` bytes into `seq[byte]` (avoids name clashes with
  ## `stew/byteutils.toBytes`).
  result = newSeq[byte](s.len)
  if s.len > 0:
    copyMem(addr result[0], unsafeAddr s[0], s.len)

func cowString*(bytes: openArray[byte]): string {.inline.} =
  ## Converts raw `openArray[byte]` into a Nim `string` (avoids name clashes
  ## with `stew/byteutils.fromBytes`).
  result = newString(bytes.len)
  if bytes.len > 0:
    copyMem(addr result[0], unsafeAddr bytes[0], bytes.len)

# --- Compile-time POD validation ---------------------------------------------

proc podTypeError[T](): string {.compileTime.}

proc podArrayError[I, E](_: typedesc[array[I, E]]): string {.compileTime.} =
  podTypeError[E]()

func firstPodError(errs: openArray[string]): string {.compileTime.} =
  for e in errs:
    if e.len > 0:
      return e
  ""

macro podFieldsError(T: typedesc): string =
  ## Collects the type of each field (declared, inherited, tuple or variant)
  ## of `T` and returns the first field error.
  var impl = getTypeImpl(T)
  if impl.kind == nnkBracketExpr and impl.len >= 2:
    impl = getTypeImpl(impl[1])
  while impl.kind in {nnkSym, nnkDistinctTy}:
    impl = getTypeImpl(impl)
  proc collect(n: NimNode, outTypes: var seq[NimNode]) =
    if n.isNil:
      return
    case n.kind
    of nnkIdentDefs:
      if n.len >= 2:
        for i in 0 ..< n.len - 2:
          outTypes.add(n[^2])
    of nnkTupleConstr:
      for ch in n:
        outTypes.add(ch)
    of nnkOfInherit:
      if n.len >= 1:
        var bImpl = getTypeImpl(n[0])
        while bImpl.kind in {nnkSym, nnkDistinctTy}:
          bImpl = getTypeImpl(bImpl)
        collect(bImpl, outTypes)
    else:
      for ch in n:
        collect(ch, outTypes)
  var types: seq[NimNode]
  collect(impl, types)
  var arr = nnkBracket.newTree()
  for t in types:
    arr.add(newCall(nnkBracketExpr.newTree(bindSym"podTypeError", t)))
  if arr.len == 0:
    return newLit("")
  newCall(bindSym"firstPodError", arr)

template derivablePodProbe(T: typedesc): bool =
  ## `true` if a new object type can inherit from `T`, which needs a type
  ## header in `T`. This also finds a root with the `inheritable` pragma.
  compiles((block:
    type CowPodProbe = object of T
    discard))

macro hasOfInherit(T: typedesc): bool =
  ## `true` if the object type `T` inherits from another type. This also
  ## finds a `final` type, which no type can inherit from.
  var impl = getTypeImpl(T)
  if impl.kind == nnkBracketExpr and impl.len >= 2:
    impl = getTypeImpl(impl[1])
  for _ in 0 ..< 64:
    if impl.kind notin {nnkSym, nnkDistinctTy}:
      break
    let next = getTypeImpl(impl)
    if next == impl:
      break
    impl = next
  newLit(impl.kind == nnkObjectTy and impl.len >= 2 and impl[1].kind == nnkOfInherit)

proc podTypeError[T](): string {.compileTime.} =
  when T is distinct:
    podTypeError[distinctBase(T)]()
  elif T is cstring:
    "`" & $T & "` is a C string pointer"
  elif T is pointer or T is ptr:
    "`" & $T & "` is a raw pointer"
  elif T is (proc):
    "`" & $T & "` is a procedure"
  elif T is ref or T is string or T is seq:
    "`" & $T & "` uses the Nim heap"
  elif T is Lock or T is RLock or T is Cond or T is Atomic or T is AtomicFlag:
    "`" & $T & "` is a synchronization object"
  elif T is array:
    podArrayError(T)
  elif T is object:
    when T is RootObj or derivablePodProbe(T) or hasOfInherit(T):
      "`" & $T & "` is an inheritable object type with a hidden type information pointer"
    else:
      podFieldsError(T)
  elif T is tuple:
    podFieldsError(T)
  else:
    ""

proc validatePodType*[T](): string {.compileTime.} =
  ## Returns `""` if the bytes of `T` can be stored and loaded with `putVal` and
  ## `readVal`, or the reason why not. The check is recursive. It refuses
  ## pointers, `cstring`, procedures, `ref`, `string`, `seq`, `File`, locks,
  ## condition variables, atomics and inheritable objects (`object of
  ## RootObj`, the `inheritable` pragma and their `final` children, which
  ## hold a hidden pointer to type information) at any depth, in addition to
  ## types where `supportsCopyMem(T)` is `false`.
  when not supportsCopyMem(T):
    "`" & $T & "` is not a POD type (`supportsCopyMem` is false)"
  else:
    podTypeError[T]()

template requirePodType*(T: typedesc) =
  ## Stops compilation with the `validatePodType` reason if `T` is not a POD type.
  const podErr = validatePodType[T]()
  when podErr.len > 0:
    {.error: "nim-cow putVal/readVal requires a POD type: " & podErr.}

# --- Atomic WriteBatch builder -----------------------------------------------

func len*(b: WriteBatch): int {.inline.} =
  ## Number of staged operations in `b`.
  b.ops.len

func isEmpty*(b: WriteBatch): bool {.inline.} =
  ## Returns `true` if `b` has no staged operation.
  b.ops.len == 0

proc clear*(b: var WriteBatch) {.inline.} =
  ## Removes every staged operation from `b`, so that `b` can be reused.
  b.ops.setLen(0)

proc put*(b: var WriteBatch, key: string, data: openArray[byte]) =
  ## Stages a `Put` operation inside `b`.
  b.ops.add(WalOp(kind: CowOpKind.Put, key: key, data: @data))

proc put*(b: var WriteBatch, key: uint64, data: openArray[byte]) =
  ## Stages a `Put` operation under big-endian binary key `cowKey(key)`.
  b.put(cowKey(key), data)

proc put*(b: var WriteBatch, key: int64, data: openArray[byte]) =
  ## Stages a `Put` operation under signed order-preserving key `cowKey(key)`.
  b.put(cowKey(key), data)

proc put*(b: var WriteBatch, key: string, text: string) =
  ## Stages a `Put` operation with raw string bytes.
  b.ops.add(WalOp(kind: CowOpKind.Put, key: key, data: cowBytes(text)))

proc put*(b: var WriteBatch, key: uint64, text: string) =
  ## Stages a `Put` operation with raw string bytes under big-endian `uint64` key.
  b.ops.add(WalOp(kind: CowOpKind.Put, key: cowKey(key), data: cowBytes(text)))

proc put*(b: var WriteBatch, key: int64, text: string) =
  ## Stages a `Put` operation with raw string bytes under signed `int64` key.
  b.ops.add(WalOp(kind: CowOpKind.Put, key: cowKey(key), data: cowBytes(text)))

proc putVal*[T](b: var WriteBatch, key: string, val: T) =
  ## Stages a `Put` of the raw bytes of POD value `val` (see `validatePodType`).
  requirePodType(T)
  withPodBytes(val, buf):
    b.put(key, buf)

proc putVal*[T](b: var WriteBatch, key: uint64, val: T) =
  ## Stages a POD `Put` under big-endian `uint64` key `cowKey(key)`.
  b.putVal(cowKey(key), val)

proc putVal*[T](b: var WriteBatch, key: int64, val: T) =
  ## Stages a POD `Put` under signed `int64` key `cowKey(key)`.
  b.putVal(cowKey(key), val)

proc patch*(b: var WriteBatch, key: string, offset: int, delta: openArray[byte]) =
  ## Stages a `Patch` operation at byte `offset` (validated atomically by `commit`).
  b.ops.add(
    WalOp(kind: CowOpKind.Patch, key: key, offset: int64(offset), data: @delta)
  )

proc patch*(b: var WriteBatch, key: uint64, offset: int, delta: openArray[byte]) =
  ## Stages a `Patch` operation under big-endian binary key `cowKey(key)`.
  b.patch(cowKey(key), offset, delta)

proc patch*(b: var WriteBatch, key: int64, offset: int, delta: openArray[byte]) =
  ## Stages a `Patch` operation under signed `int64` key `cowKey(key)`.
  b.patch(cowKey(key), offset, delta)

proc patch*(b: var WriteBatch, key: string, offset: int, delta: string) =
  ## String convenience overload for staging a `Patch` operation inside `b`.
  b.ops.add(
    WalOp(kind: CowOpKind.Patch, key: key, offset: int64(offset), data: cowBytes(delta))
  )

proc patch*(b: var WriteBatch, key: uint64, offset: int, delta: string) =
  ## String convenience overload for staging a `uint64`-keyed `Patch` operation.
  b.patch(cowKey(key), offset, cowBytes(delta))

proc patch*(b: var WriteBatch, key: int64, offset: int, delta: string) =
  ## String convenience overload for staging an `int64`-keyed `Patch` operation.
  b.patch(cowKey(key), offset, cowBytes(delta))

proc clone*(b: var WriteBatch, srcKey, dstKey: string) =
  ## Stages an O(1) Copy-on-Write `reflink` clone from `srcKey` to `dstKey`.
  b.ops.add(WalOp(kind: CowOpKind.Clone, key: srcKey, data: cowBytes(dstKey)))

proc clone*(b: var WriteBatch, srcKey, dstKey: uint64) =
  ## Stages an O(1) `reflink` clone between big-endian `uint64` keys.
  b.clone(cowKey(srcKey), cowKey(dstKey))

proc clone*(b: var WriteBatch, srcKey, dstKey: int64) =
  ## Stages an O(1) `reflink` clone between signed `int64` keys.
  b.clone(cowKey(srcKey), cowKey(dstKey))

proc del*(b: var WriteBatch, key: string) =
  ## Stages a `Del` operation inside `b`.
  b.ops.add(WalOp(kind: CowOpKind.Del, key: key))

proc del*(b: var WriteBatch, key: uint64) =
  ## Stages a `Del` operation under big-endian binary key `cowKey(key)`.
  b.del(cowKey(key))

proc del*(b: var WriteBatch, key: int64) =
  ## Stages a `Del` operation under signed `int64` key `cowKey(key)`.
  b.del(cowKey(key))

proc delRange*(b: var WriteBatch, startKey, stopKey: string, hasStop = true) =
  ## Atomically deletes all keys in half-open byte range `[startKey, stopKey)`
  ## (or `[startKey, +inf)` when `hasStop == false`).
  b.ops.add(
    WalOp(
      kind: CowOpKind.DelRange,
      key: startKey,
      offset: if hasStop: 1'i64 else: 0'i64,
      data: if hasStop: cowBytes(stopKey) else: @[],
    )
  )

proc delRange*(
    b: var WriteBatch,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
) =
  ## Atomically deletes all keys in half-open byte range `[startKey, stopKey)`
  ## with optional open-ended bounds.
  b.delRange(startKey.get(""), stopKey.get(""), hasStop = stopKey.isSome)

proc delRange*(b: var WriteBatch, startKey, stopKey: uint64) =
  ## Stages deletion of `uint64` keys in `[startKey, stopKey)` (byte range
  ## `[cowKey(startKey), cowKey(stopKey))`).
  b.delRange(cowKey(startKey), cowKey(stopKey))

proc delRange*(b: var WriteBatch, startKey, stopKey: int64) =
  ## Stages deletion of `int64` keys in `[startKey, stopKey)` (byte range
  ## `[cowKey(startKey), cowKey(stopKey))`).
  b.delRange(cowKey(startKey), cowKey(stopKey))

func prefixStop*(prefix: string): tuple[hasStop: bool, stop: string] =
  ## Computes the exclusive upper bound `prefix++` for half-open prefix range
  ## `[prefix, stop)`. If `prefix` is empty or all `0xFF` bytes, `hasStop` is
  ## `false` (open-ended upper bound).
  if prefix.len == 0:
    return (false, "")
  var s = prefix
  var i = s.len - 1
  while i >= 0:
    let b = uint8(s[i])
    if b != 0xFF'u8:
      s[i] = char(b + 1'u8)
      s.setLen(i + 1)
      return (true, s)
    dec i
  (false, "")

proc delPrefix*(b: var WriteBatch, prefix: string) =
  ## Atomically deletes all keys starting with binary `prefix`.
  let (hasStop, stop) = prefixStop(prefix)
  b.delRange(prefix, stop, hasStop = hasStop)
