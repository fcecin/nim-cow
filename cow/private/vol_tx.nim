# ==============================================================================
# Volume Optimistic MVCC Transactions (`VolumeTx`) & Typed Codec/POD Helpers
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility).
#
# Invariants:
# - `VolumeTx` is a thread-local `ref` handle that buffers writes privately over
#   a pinned `SnapId` and validates every point read's existence, version, slot,
#   generation, and `bindSeq` atomically at commit time (via `writeLock -> st.lock`
#   or threaded group commit) to prevent write skew and delete+recreate ABA races.
# - Provides `cow/codec`-backed (`putEncoded`/`readEncoded`) and `typedesc` read wrappers.
# ==============================================================================

# --- Serializable Optimistic MVCC Transactions (`VolumeTx` / `transact`) -----

type
  VolumeTxObj = object
    vol: Volume
    snap: SnapId
    snapOwner: OwnedSnapshot
    maxBytes: uint64
    readSet: Table[string, TxReadEntry]
    writeOverlay: Table[string, Opt[seq[byte]]]
    deletedRanges: seq[KeyDelRange]
    batch: WriteBatch
    closed: bool
    didCommit: bool

  VolumeTx* = ref VolumeTxObj
    ## Optimistic serializable MVCC transaction over a `Volume`.
    ##
    ## * Reads execute against a frozen O(1) MVCC snapshot (`snap`) with
    ##   read-your-own-writes overlay and record every read key's exact
    ##   `(existed, version, slot, gen, bindSeq)` in `readSet`. `bindSeq` is
    ##   new for each write of a key, so a delete followed by a clone of the
    ##   same block back to the key is a conflict too.
    ## * Writes stage into an atomic `WriteBatch`.
    ## * `commit()` atomically validates the entire `readSet` under the volume
    ##   state lock (serialized by `writeLock` or group commit when writing),
    ##   returning `cowVersionMismatch` if any read key was created, modified,
    ##   or deleted since `beginTx()`, and atomically commits `batch` (with
    ##   WAL-before-RAM under `durSync` and `durBuffered`, or when
    ##   `flushNow = true`).
    ## * Releases its internal snapshot automatically on `commit()`, `abort()`,
    ##   or ARC/ORC destruction.
    ## * `committed(tx)` tells whether `commit()` applied the writes. A
    ##   post-commit hook error (for example from `onWrite`) does not undo them.

proc `=copy`(dest: var VolumeTxObj, src: VolumeTxObj) {.error.}
proc `=dup`(src: VolumeTxObj): VolumeTxObj {.error.}

proc beginTx*(v: Volume): Result[VolumeTx, CowError] =
  ## Begins an optimistic serializable MVCC transaction on `v` backed by an
  ## O(1) Copy-on-Write snapshot. Commit with `tx.commit(...)` or discard with
  ## `tx.abort()`.
  if v.raw.isNil:
    return err(volNilErr())
  if v.raw.readOnly:
    return err(volReadOnlyErr())
  let snap = ?v.snapshot()
  var maxB = 0'u64
  withLock v.raw.lock:
    maxB = v.raw.arena.maxBytes
  ok(
    VolumeTx(
      vol: v,
      snap: snap,
      snapOwner: OwnedSnapshot(vol: v, snap: snap, active: true),
      maxBytes: maxB,
      readSet: initTable[string, TxReadEntry](),
      writeOverlay: initTable[string, Opt[seq[byte]]](),
      closed: false,
    )
  )

func committed*(tx: VolumeTx): bool {.inline.} =
  ## Returns `true` once `commit()` has applied `tx`'s writes to the volume,
  ## even if `commit()` then returned an error from a post-commit hook.
  ## Retry a transaction only when this is `false`.
  not tx.isNil and tx.didCommit

proc abort*(tx: VolumeTx) =
  ## Discards staged writes and releases `tx`'s MVCC snapshot. Idempotent.
  if tx.isNil or tx.closed:
    return
  tx.closed = true
  tx.snapOwner.release()
  tx.snap = SnapId()

type TxResolveKind = enum
  trkMissing
  trkOverlay
  trkSnapshot

func txClosedErr(): CowError {.inline.} =
  cowErr(cowClosed, "transaction is closed")

proc txResolveSnapshotEntry(
    tx: VolumeTx, key: string, outSnap: var LiveEntry
): Result[TxResolveKind, CowError] {.gcsafe.} =
  ## Resolves `key` against `tx`'s staged write overlay and deleted ranges
  ## first; otherwise looks up `key` in `tx.snap` and records it in `tx.readSet`.
  if tx.isNil or tx.closed:
    return err(txClosedErr())
  if key in tx.writeOverlay:
    return ok(if tx.writeOverlay.getOrDefault(key).isSome: trkOverlay else: trkMissing)
  if tx.deletedRanges.coversKey(key):
    return ok(trkMissing)
  let (existed, ent) = ?lookupEntryAt(tx.vol, tx.snap, key)
  if key notin tx.readSet:
    tx.readSet[key] = TxReadEntry(
      existed: existed,
      version: ent.version,
      slot: ent.slot,
      gen: ent.gen,
      bindSeq: ent.bindSeq,
    )
  if not existed:
    return ok(trkMissing)
  outSnap = ent
  ok(trkSnapshot)

proc txReadOpt(tx: VolumeTx, key: string): Result[Opt[seq[byte]], CowError] {.gcsafe.} =
  var ent: LiveEntry
  case ?txResolveSnapshotEntry(tx, key, ent)
  of trkMissing:
    return ok(Opt.none(seq[byte]))
  of trkOverlay:
    return ok(tx.writeOverlay.getOrDefault(key))
  of trkSnapshot:
    return ok(Opt.some(?tx.vol.readBytes(entryHandle(tx.vol.raw.id, ent))))

proc exists*(tx: VolumeTx, key: string): Result[bool, CowError] =
  ## Checks whether `key` exists inside `tx` (recording `key` in `tx`'s
  ## conflict read-set unless already staged by `tx`).
  var ent: LiveEntry
  ok(?txResolveSnapshotEntry(tx, key, ent) != trkMissing)

proc exists*(tx: VolumeTx, key: uint64): Result[bool, CowError] =
  ## Big-endian `uint64` key overload of `exists`.
  tx.exists(cowKey(key))

proc exists*(tx: VolumeTx, key: int64): Result[bool, CowError] =
  ## Signed `int64` key overload of `exists`.
  tx.exists(cowKey(key))

proc readBytes*(tx: VolumeTx, key: string): Result[seq[byte], CowError] =
  ## Reads `key`'s bytes inside `tx` (seeing staged writes or frozen MVCC
  ## snapshot) and records `key` in `tx`'s serializable read-set.
  let bytesOpt = ?txReadOpt(tx, key)
  if bytesOpt.isNone:
    return err(volKeyNotFoundErr())
  ok(bytesOpt.get())

proc readBytes*(tx: VolumeTx, key: uint64): Result[seq[byte], CowError] =
  ## Big-endian `uint64` key overload of `readBytes`.
  tx.readBytes(cowKey(key))

proc readBytes*(tx: VolumeTx, key: int64): Result[seq[byte], CowError] =
  ## Signed `int64` key overload of `readBytes`.
  tx.readBytes(cowKey(key))

proc readString*(tx: VolumeTx, key: string): Result[string, CowError] =
  ## Reads `key` as a string inside `tx` and records `key` in `tx`'s read-set.
  ok(cowString(?tx.readBytes(key)))

proc readString*(tx: VolumeTx, key: uint64): Result[string, CowError] =
  ## Big-endian `uint64` key overload of `readString`.
  tx.readString(cowKey(key))

proc readString*(tx: VolumeTx, key: int64): Result[string, CowError] =
  ## Signed `int64` key overload of `readString`.
  tx.readString(cowKey(key))

proc readVal*[T](tx: VolumeTx, key: string): Result[T, CowError] =
  ## Reads a POD value inside `tx` (see `validatePodType`) and records `key` in
  ## `tx`'s read-set.
  requirePodType(T)
  let r = tx.readBytes(key)
  if r.isErr:
    return cowErrResult[T](r.error)
  if r.value.len != sizeof(T):
    return cowErrResult[T](podKeySizeMismatchErr(r.value.len, sizeof(T)))
  when sizeof(T) == 0:
    var val: T
    ok(val)
  else:
    var slot {.align: alignof(T).}: array[sizeof(T), byte]
    copyMem(addr slot[0], unsafeAddr r.value[0], sizeof(T))
    ok(podFromSlot[T](addr slot[0]))

proc readVal*[T](tx: VolumeTx, key: uint64): Result[T, CowError] =
  ## Big-endian `uint64` key overload of `readVal`.
  readVal[T](tx, cowKey(key))

proc readVal*[T](tx: VolumeTx, key: int64): Result[T, CowError] =
  ## Signed `int64` key overload of `readVal`.
  readVal[T](tx, cowKey(key))

proc put*(tx: VolumeTx, key: string, data: openArray[byte]) =
  ## Stages a `Put` write inside `tx` (visible immediately to subsequent reads
  ## in `tx`; committed atomically by `tx.commit()`).
  if tx.isNil or tx.closed:
    return
  tx.batch.put(key, data)
  tx.writeOverlay[key] = Opt.some(@data)

proc put*(tx: VolumeTx, key: uint64, data: openArray[byte]) =
  ## Big-endian `uint64` key overload of `put`.
  tx.put(cowKey(key), data)

proc put*(tx: VolumeTx, key: int64, data: openArray[byte]) =
  ## Signed `int64` key overload of `put`.
  tx.put(cowKey(key), data)

proc put*(tx: VolumeTx, key: string, text: string) =
  ## String value overload of `put`.
  tx.put(key, text.toOpenArrayByte(0, text.len - 1))

proc put*(tx: VolumeTx, key: uint64, text: string) =
  ## String value overload of `put` under big-endian `uint64` key `cowKey(key)`.
  tx.put(cowKey(key), text.toOpenArrayByte(0, text.len - 1))

proc put*(tx: VolumeTx, key: int64, text: string) =
  ## String value overload of `put` under signed `int64` key `cowKey(key)`.
  tx.put(cowKey(key), text.toOpenArrayByte(0, text.len - 1))

proc putVal*[T](tx: VolumeTx, key: string, val: T) =
  ## Stages a POD value write inside `tx` (see `validatePodType`).
  requirePodType(T)
  withPodBytes(val, buf):
    tx.put(key, buf)

proc putVal*[T](tx: VolumeTx, key: uint64, val: T) =
  ## Big-endian `uint64` key overload of `putVal`.
  tx.putVal(cowKey(key), val)

proc putVal*[T](tx: VolumeTx, key: int64, val: T) =
  ## Signed `int64` key overload of `putVal`.
  tx.putVal(cowKey(key), val)

proc patch*(
    tx: VolumeTx, key: string, offset: int, delta: openArray[byte]
): Result[void, CowError] =
  ## Stages a CoW partial `patch` inside `tx`, recording `key` in `tx`'s
  ## conflict read-set and updating `tx`'s read-your-own-writes view.
  if tx.isNil or tx.closed:
    return err(txClosedErr())
  if offset < 0:
    return err(negativePatchOffsetErr())
  if int64(offset) > int64(high(uint32)):
    return err(patchOffsetLimitErr())
  let endPos64 = uint64(offset) + uint64(delta.len)
  if not blockSizeFits(endPos64):
    return err(patchBlockTooLargeErr())
  let curOpt = ?txReadOpt(tx, key)
  var curBytes = if curOpt.isSome: curOpt.get() else: newSeq[byte]()
  let newLen64 = max(uint64(curBytes.len), endPos64)
  if tx.maxBytes > 0'u64 and newLen64 > tx.maxBytes:
    return err(volFullErr())
  if int(newLen64) > curBytes.len:
    curBytes.setLen(int(newLen64))
  if delta.len > 0:
    copyMem(addr curBytes[offset], unsafeAddr delta[0], delta.len)
  tx.batch.patch(key, offset, delta)
  tx.writeOverlay[key] = Opt.some(curBytes)
  ok()

proc patch*(tx: VolumeTx, key: uint64, offset: int, delta: openArray[byte]): Result[void, CowError] =
  ## Big-endian `uint64` key overload of `patch`.
  tx.patch(cowKey(key), offset, delta)

proc patch*(tx: VolumeTx, key: int64, offset: int, delta: openArray[byte]): Result[void, CowError] =
  ## Signed `int64` key overload of `patch`.
  tx.patch(cowKey(key), offset, delta)

proc patch*(tx: VolumeTx, key: string, offset: int, delta: string): Result[void, CowError] =
  ## String delta overload of `patch`.
  tx.patch(key, offset, delta.toOpenArrayByte(0, delta.len - 1))

proc patch*(tx: VolumeTx, key: uint64, offset: int, delta: string): Result[void, CowError] =
  ## String delta overload of `patch` under big-endian `uint64` key `cowKey(key)`.
  tx.patch(cowKey(key), offset, delta.toOpenArrayByte(0, delta.len - 1))

proc patch*(tx: VolumeTx, key: int64, offset: int, delta: string): Result[void, CowError] =
  ## String delta overload of `patch` under signed `int64` key `cowKey(key)`.
  tx.patch(cowKey(key), offset, delta.toOpenArrayByte(0, delta.len - 1))

proc clone*(tx: VolumeTx, srcKey, dstKey: string): Result[void, CowError] =
  ## Stages a `clone` inside `tx`, recording `srcKey` in `tx`'s conflict
  ## read-set (and copying `srcKey`'s bytes into `tx`'s read-your-own-writes
  ## overlay; the committed WAL op and block ref on `Volume` are O(1) reflink).
  let srcBytes = ?tx.readBytes(srcKey)
  tx.batch.clone(srcKey, dstKey)
  tx.writeOverlay[dstKey] = Opt.some(srcBytes)
  ok()

proc clone*(tx: VolumeTx, srcKey, dstKey: uint64): Result[void, CowError] =
  ## Big-endian `uint64` key overload of `clone`.
  tx.clone(cowKey(srcKey), cowKey(dstKey))

proc clone*(tx: VolumeTx, srcKey, dstKey: int64): Result[void, CowError] =
  ## Signed `int64` key overload of `clone`.
  tx.clone(cowKey(srcKey), cowKey(dstKey))

proc del*(tx: VolumeTx, key: string) =
  ## Stages a `Del` operation inside `tx`.
  if tx.isNil or tx.closed:
    return
  tx.batch.del(key)
  tx.writeOverlay[key] = Opt.none(seq[byte])

proc del*(tx: VolumeTx, key: uint64) =
  ## Big-endian `uint64` key overload of `del`.
  tx.del(cowKey(key))

proc del*(tx: VolumeTx, key: int64) =
  ## Signed `int64` key overload of `del`.
  tx.del(cowKey(key))

proc delRange*(
    tx: VolumeTx,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
) =
  ## Stages a `DelRange` operation `[startKey, stopKey)` inside `tx`.
  if tx.isNil or tx.closed:
    return
  let startKeyStr = startKey.get("")
  let hasStop = stopKey.isSome
  let stopKeyStr = if hasStop: stopKey.get() else: ""
  tx.batch.delRange(startKeyStr, stopKeyStr, hasStop = hasStop)
  let dr = KeyDelRange(startKey: startKeyStr, hasStop: hasStop, stopKey: stopKeyStr)
  tx.deletedRanges.add(dr)
  var toClear: seq[string]
  for k in tx.writeOverlay.keys:
    if dr.covers(k):
      toClear.add(k)
  for k in toClear:
    tx.writeOverlay[k] = Opt.none(seq[byte])

proc delRange*(tx: VolumeTx, startKey, stopKey: string) =
  ## Stages a bounded half-open `DelRange` operation `[startKey, stopKey)` inside `tx`.
  tx.delRange(Opt.some(startKey), Opt.some(stopKey))

proc delPrefix*(tx: VolumeTx, prefix: string) =
  ## Stages a `DelRange` deleting all keys starting with binary `prefix` inside `tx`.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  tx.delRange(startKey = startKey, stopKey = stopKey)

proc checkTxReadSetLocked(st: ptr VolumeState, tx: VolumeTx): Result[void, CowError] {.inline, gcsafe.} =
  checkTxReadSetLocked(st, tx.snap, addr tx.readSet)

proc commitTxImpl(
    tx: VolumeTx, flushNow: bool, sync: bool
): Result[void, CowError] =
  ## The commit of `commit(tx)`, without the counters of `CowStats`.
  if tx.isNil or tx.closed:
    return err(txClosedErr())
  let v = tx.vol
  if v.raw.isNil:
    tx.abort()
    return err(volNilErr())
  defer:
    tx.abort()

  let effFlush = flushNow or v.raw.walFirst
  let effSync = v.raw.commitSyncs(flushNow, sync)
  if tx.batch.ops.len == 0:
    withLock v.raw.lock:
      if v.raw.closeState != csOpen:
        return err(volClosedErr())
      ?checkTxReadSetLocked(v.raw, tx)
    tx.abort()
    tx.didCommit = true
    if flushNow:
      discard ?v.flush(sync = effSync)
    return ok()

  when compileOption("threads"):
    if v.raw.dir.len > 0 and effFlush and effSync:
      var req = GroupCommitReq(
        kind: gckTx,
        opsPtr: cast[ptr UncheckedArray[WalOp]](unsafeAddr tx.batch.ops[0]),
        opsLen: tx.batch.ops.len,
        txSnap: tx.snap,
        txReadSet: addr tx.readSet,
      )
      let r = submitGroupCommit(v, req)
      if req.txSnapReclaimed:
        tx.snapOwner.active = false
        tx.snap = SnapId()
        tx.closed = true
      # A request error means the leader rejected or failed the batch. Any
      # other error comes from a hook after the writes were applied.
      tx.didCommit = not req.err.active and req.accepted
      if r.isErr:
        return err(r.error)
      return ok()

  var hookPlan: PostWriteHookPlan
  var staged: seq[ReservedBlock]
  defer: freeStaged(staged)
  template applyTxRamLocked(appendPending: bool) =
    ?applyStagedBatchOpsLocked(v.raw, tx.batch.ops, staged, appendPending)
    # Release snapshot immediately inside the same lock so reclaimed CoW blocks
    # and `liveSnapshots` are accurate before post-commit hooks fire.
    releaseUserSnapshotLocked(v.raw, tx.snap)
    tx.snapOwner.active = false
    tx.snap = SnapId()
    tx.closed = true
    tx.didCommit = true
    finishWriteHooksLocked(v.raw, VolumeWriteKind.Commit, tx.batch.ops.len, hookPlan)

  withWalFirstWrite(
    v, effSync, not effFlush, pendingWal, stageOutcome, hookPlan, applyTxRamLocked
  ):
    if effFlush:
      ?checkWalFlushableLocked(v.raw)
    ?checkTxReadSetLocked(v.raw, tx)
    stageOutcome = ?stageValidatedBatchLocked(
      v.raw, tx.batch.ops, effFlush, effSync, staged, pendingWal, hookPlan
    )
  ok()

proc commit*(
    tx: VolumeTx, flushNow = false, sync = true
): Result[void, CowError] =
  ## Atomically validates `tx`'s read-set against live state and commits all
  ## staged writes in one atomic `WriteBatch` (returning `cowVersionMismatch`
  ## on any concurrent modification to a read key). Always releases `tx`'s
  ## internal snapshot on both success and failure.
  ##
  ## The durability follows `VolumeConfig.durability`.
  ## * With `durSync`, the commit writes and syncs one WAL frame before RAM
  ##   changes. `flushNow` and `sync` have no effect.
  ## * With `durBuffered`, the commit writes one WAL frame before RAM changes
  ##   and does not sync it. `flushNow = true` also syncs it, unless
  ##   `sync = false`.
  ## * With `durManual`, the writes stay in the RAM buffer until the next flush.
  ##   With `flushNow = true`, the commit writes one WAL frame before RAM
  ##   changes, and syncs it when `sync = true`.
  ##
  ## `CowStats.txCommits` counts a commit that applied its writes, and
  ## `CowStats.txConflicts` counts a commit that returned
  ## `cowVersionMismatch` and applied nothing.
  if tx.isNil or tx.closed or tx.vol.raw.isNil:
    return commitTxImpl(tx, flushNow, sync)
  let st = tx.vol.raw
  let r = commitTxImpl(tx, flushNow, sync)
  if tx.didCommit:
    bump(st.counters.txCommits)
  elif r.isErr and r.error.kind == cowVersionMismatch:
    bump(st.counters.txConflicts)
  r

proc transact*(
    v: Volume,
    body: proc(tx: VolumeTx): Result[void, CowError] {.gcsafe, raises: [].},
    maxRetries = 16,
    flushNow = false,
    sync = true,
): Result[void, CowError] =
  ## Runs `body` inside an optimistic serializable MVCC `VolumeTx`, retrying
  ## automatically up to `maxRetries` times on `cowVersionMismatch` conflicts.
  ## It retries only conflicts found before the commit applied the writes. A
  ## post-commit hook error returns at once and never runs `body` again.
  if maxRetries < 0:
    return err(cowErr(cowInvalidArg, "negative maxRetries"))
  for attempt in 0 .. maxRetries:
    let tx = ?v.beginTx()
    let br = body(tx)
    if br.isErr:
      tx.abort()
      if br.error.kind == cowVersionMismatch and attempt < maxRetries:
        continue
      return err(br.error)
    let cr = tx.commit(flushNow = flushNow, sync = sync)
    if cr.isOk:
      return ok()
    if cr.error.kind == cowVersionMismatch and not tx.didCommit and attempt < maxRetries:
      continue
    return err(cr.error)
  err(cowErr(cowVersionMismatch, "transaction exceeded maxRetries"))

# --- `cow/codec` helpers on `Volume`, `VolumeTx` and `WriteBatch` -------------

proc putEncodedRef*[T](
    v: Volume, key: string, val: T, maxBytes = DefaultMaxCodecBytes
): Result[BlockRef, CowError] =
  ## Encodes `val` with `cow/codec` and stores it under `key`, like
  ## `putEncoded`, and returns the `BlockRef` of the new block.
  v.putRef(key, ?cowEncodeResult(val, maxBytes = maxBytes))

proc putEncodedRef*[T](
    v: Volume, key: uint64, val: T, maxBytes = DefaultMaxCodecBytes
): Result[BlockRef, CowError] =
  ## Big-endian `uint64` key overload of `putEncodedRef`.
  v.putEncodedRef(cowKey(key), val, maxBytes)

proc putEncodedRef*[T](
    v: Volume, key: int64, val: T, maxBytes = DefaultMaxCodecBytes
): Result[BlockRef, CowError] =
  ## Signed `int64` key overload of `putEncodedRef`.
  v.putEncodedRef(cowKey(key), val, maxBytes)

proc putEncoded*[T](
    v: Volume, key: string, val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] =
  ## Encodes `val` with `cow/codec` (under the `maxBytes` budget that
  ## `readEncoded` also applies) and stores it under `key`.
  v.put(key, ?cowEncodeResult(val, maxBytes = maxBytes))

proc putEncoded*[T](
    v: Volume, key: uint64, val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] =
  ## Big-endian `uint64` key overload of `putEncoded`.
  v.putEncoded(cowKey(key), val, maxBytes)

proc putEncoded*[T](
    v: Volume, key: int64, val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] =
  ## Signed `int64` key overload of `putEncoded`.
  v.putEncoded(cowKey(key), val, maxBytes)

proc readEncoded*[T](
    v: Volume, key: string, maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] =
  ## Looks up `key` and decodes its `cow/codec` value directly from the pinned
  ## block (zero intermediate `seq[byte]` copy), after the CRC32C check.
  decodeFromView(
    T, "codec: value was not decoded", cb, v.readKeyView(key, cb), bytes, cowDecode[T](bytes, maxBytes)
  )

proc readEncoded*[T](
    v: Volume, key: uint64, maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] =
  ## Big-endian `uint64` key overload of `readEncoded`.
  readEncoded[T](v, cowKey(key), maxBytes)

proc readEncoded*[T](
    v: Volume, key: int64, maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] =
  ## Signed `int64` key overload of `readEncoded`.
  readEncoded[T](v, cowKey(key), maxBytes)

proc readEncodedAt*[T](
    v: Volume, snap: SnapId, key: string, maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] =
  ## Decodes the `cow/codec` value that `key` had inside frozen MVCC snapshot
  ## `snap`, directly from the pinned block.
  decodeFromView(
    T,
    "codec: value was not decoded",
    cb,
    v.readKeyViewAt(snap, key, cb),
    bytes,
    cowDecode[T](bytes, maxBytes),
  )

proc readEncodedAt*[T](
    v: Volume, snap: SnapId, key: uint64, maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] =
  ## Big-endian `uint64` key overload of `readEncodedAt`.
  readEncodedAt[T](v, snap, cowKey(key), maxBytes)

proc readEncodedAt*[T](
    v: Volume, snap: SnapId, key: int64, maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] =
  ## Signed `int64` key overload of `readEncodedAt`.
  readEncodedAt[T](v, snap, cowKey(key), maxBytes)

proc putEncoded*[T](
    tx: VolumeTx, key: string, val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] =
  ## Encodes `val` with `cow/codec` and stages it under `key` inside `tx`.
  if tx.isNil or tx.closed:
    return err(txClosedErr())
  tx.put(key, ?cowEncodeResult(val, maxBytes = maxBytes))
  ok()

proc putEncoded*[T](
    tx: VolumeTx, key: uint64, val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] =
  ## Big-endian `uint64` key overload of `putEncoded`.
  tx.putEncoded(cowKey(key), val, maxBytes)

proc putEncoded*[T](
    tx: VolumeTx, key: int64, val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] =
  ## Signed `int64` key overload of `putEncoded`.
  tx.putEncoded(cowKey(key), val, maxBytes)

proc readEncoded*[T](
    tx: VolumeTx, key: string, maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] =
  ## Reads and decodes the `cow/codec` value of `key` inside `tx` (seeing
  ## staged writes) and records `key` in `tx`'s read-set.
  let r = tx.readBytes(key)
  if r.isErr:
    return cowErrResult[T](r.error)
  cowDecode[T](r.value, maxBytes)

proc readEncoded*[T](
    tx: VolumeTx, key: uint64, maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] =
  ## Big-endian `uint64` key overload of `readEncoded`.
  readEncoded[T](tx, cowKey(key), maxBytes)

proc readEncoded*[T](
    tx: VolumeTx, key: int64, maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] =
  ## Signed `int64` key overload of `readEncoded`.
  readEncoded[T](tx, cowKey(key), maxBytes)

proc putEncoded*[T](
    b: var WriteBatch, key: string, val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] =
  ## Encodes `val` with `cow/codec` and stages a `Put` of it under `key`.
  ## On an encode error, `b` is unchanged.
  b.put(key, ?cowEncodeResult(val, maxBytes = maxBytes))
  ok()

proc putEncoded*[T](
    b: var WriteBatch, key: uint64, val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] =
  ## Big-endian `uint64` key overload of `putEncoded`.
  b.putEncoded(cowKey(key), val, maxBytes)

proc putEncoded*[T](
    b: var WriteBatch, key: int64, val: T, maxBytes = DefaultMaxCodecBytes
): Result[void, CowError] =
  ## Signed `int64` key overload of `putEncoded`.
  b.putEncoded(cowKey(key), val, maxBytes)

# --- `typedesc` forms of the typed reads (`vol.readVal("k", T)`) ---------------

proc readVal*[T](v: Volume, h: BlockRef, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readVal[T](v, h)` in method-call form: `vol.readVal(h, Point)`.
  readVal[T](v, h)

proc readVal*[T](v: Volume, key: string, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readVal[T](v, key)` in method-call form: `vol.readVal("k", Point)`.
  readVal[T](v, key)

proc readVal*[T](v: Volume, key: uint64, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readVal[T](v, key)` in method-call form for a big-endian `uint64` key.
  readVal[T](v, key)

proc readVal*[T](v: Volume, key: int64, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readVal[T](v, key)` in method-call form for a signed `int64` key.
  readVal[T](v, key)

proc readValAt*[T](v: Volume, snap: SnapId, key: string, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readValAt[T](v, snap, key)` in method-call form: `vol.readValAt(snap, "k", Point)`.
  readValAt[T](v, snap, key)

proc readValAt*[T](v: Volume, snap: SnapId, key: uint64, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readValAt[T](v, snap, key)` in method-call form for a big-endian `uint64` key.
  readValAt[T](v, snap, key)

proc readValAt*[T](v: Volume, snap: SnapId, key: int64, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readValAt[T](v, snap, key)` in method-call form for a signed `int64` key.
  readValAt[T](v, snap, key)

proc readVal*[T](tx: VolumeTx, key: string, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readVal[T](tx, key)` in method-call form: `tx.readVal("k", Point)`.
  readVal[T](tx, key)

proc readVal*[T](tx: VolumeTx, key: uint64, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readVal[T](tx, key)` in method-call form for a big-endian `uint64` key.
  readVal[T](tx, key)

proc readVal*[T](tx: VolumeTx, key: int64, _: typedesc[T]): Result[T, CowError] {.inline.} =
  ## `readVal[T](tx, key)` in method-call form for a signed `int64` key.
  readVal[T](tx, key)

proc readEncoded*[T](
    v: Volume, key: string, _: typedesc[T], maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] {.inline.} =
  ## `readEncoded[T](v, key)` in method-call form: `vol.readEncoded("k", User)`.
  readEncoded[T](v, key, maxBytes)

proc readEncoded*[T](
    v: Volume, key: uint64, _: typedesc[T], maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] {.inline.} =
  ## `readEncoded[T](v, key)` in method-call form for a big-endian `uint64` key.
  readEncoded[T](v, key, maxBytes)

proc readEncoded*[T](
    v: Volume, key: int64, _: typedesc[T], maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] {.inline.} =
  ## `readEncoded[T](v, key)` in method-call form for a signed `int64` key.
  readEncoded[T](v, key, maxBytes)

proc readEncodedAt*[T](
    v: Volume, snap: SnapId, key: string, _: typedesc[T], maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] {.inline.} =
  ## `readEncodedAt[T](v, snap, key)` in method-call form:
  ## `vol.readEncodedAt(snap, "k", User)`.
  readEncodedAt[T](v, snap, key, maxBytes)

proc readEncodedAt*[T](
    v: Volume, snap: SnapId, key: uint64, _: typedesc[T], maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] {.inline.} =
  ## `readEncodedAt[T](v, snap, key)` in method-call form for a big-endian `uint64` key.
  readEncodedAt[T](v, snap, key, maxBytes)

proc readEncodedAt*[T](
    v: Volume, snap: SnapId, key: int64, _: typedesc[T], maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] {.inline.} =
  ## `readEncodedAt[T](v, snap, key)` in method-call form for a signed `int64` key.
  readEncodedAt[T](v, snap, key, maxBytes)

proc readEncoded*[T](
    tx: VolumeTx, key: string, _: typedesc[T], maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] {.inline.} =
  ## `readEncoded[T](tx, key)` in method-call form: `tx.readEncoded("k", User)`.
  readEncoded[T](tx, key, maxBytes)

proc readEncoded*[T](
    tx: VolumeTx, key: uint64, _: typedesc[T], maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] {.inline.} =
  ## `readEncoded[T](tx, key)` in method-call form for a big-endian `uint64` key.
  readEncoded[T](tx, key, maxBytes)

proc readEncoded*[T](
    tx: VolumeTx, key: int64, _: typedesc[T], maxBytes = DefaultMaxCodecBytes
): Result[T, CowError] {.inline.} =
  ## `readEncoded[T](tx, key)` in method-call form for a signed `int64` key.
  readEncoded[T](tx, key, maxBytes)
