# ==============================================================================
# Volume Public Write API (`put*`, `putIf*`, `inc`, `patch`, `clone`, `del*`, `WriteBatch`, `alloc`/`link`)
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility).
#
# Invariants:
# - Single-key and batch mutations route through group commit on threaded durable
#   disk volumes or `writeLock -> st.lock` otherwise; `durManual` buffers in RAM.
# - Staged volatile blocks (`alloc` -> `link` / `release`) promote zero-copy into
#   the B-tree with full quota and WAL-before-RAM enforcement.
# ==============================================================================

# --- Write preconditions & WAL-before-RAM staging templates ------------------

func checkWritable(v: Volume): Result[void, CowError] {.inline.} =
  if v.raw.isNil:
    return err(volNilErr())
  if v.raw.readOnly:
    return err(volReadOnlyErr())
  ok()

func checkWritable(v: Volume, key: string): Result[void, CowError] {.inline.} =
  ?checkWritable(v)
  if uint64(key.len) > uint64(high(uint32)):
    return err(volKeyTooLongErr())
  ok()

template stageOneOpWalLocked(
    st: ptr VolumeState,
    allowUnlockExpr: bool,
    pendingWal, hookPlan, outOutcome, opBufSym, appendBody: untyped,
) =
  block:
    var opBufSym: CBuf
    try:
      appendBody
      outOutcome = ?stageWalBeforeRamLocked(
        st, opBufSym, 1, sync = st.syncEachWrite, allowUnlock = allowUnlockExpr,
        pendingWal, hookPlan,
      )
    finally:
      opBufSym.freeBuf()

proc stageSinglePutWalBeforeRamLocked(
    st: ptr VolumeState,
    key: string,
    data: openArray[byte],
    reserved: var ReservedBlock,
    pendingWal: var PendingWalFrame,
    hookPlan: var PostWriteHookPlan,
): Result[WalStageOutcome, CowError] {.gcsafe.} =
  ## Checks size/quota limits, reserves block memory before writing the WAL,
  ## and stages or persists the single-Put WAL frame under `st.lock`.
  let need = uint64(data.len)
  if not blockSizeFits(need):
    return err(volBlockTooLargeErr())
  if st.arena.maxBytes > 0'u64 and
      (need > st.arena.maxBytes or st.arena.activeBytes() > st.arena.maxBytes - need):
    return err(volFullErr())
  # Reserve the value block before the WAL write.
  reserved = ?reserveBlock(need)
  var outcome: WalStageOutcome
  stageOneOpWalLocked(
    st, canUnlockForQuotaLocked(st, need), pendingWal, hookPlan, outcome, opBuf
  ):
    appendRawPutOp(opBuf, key, data)
  ok(outcome)

template withWalFirstWrite(
    v: Volume,
    syncExpr, appendPendingExpr: bool,
    pendingWal, stageOutcome, hookPlan, applyRamLocked: untyped,
    onDiskErr: untyped,
    stageLockedBody: untyped,
) =
  ## Runs a single-op or batch mutation under `writeLock -> st.lock` with the
  ## two-phase WAL-before-RAM protocol (stage under `st.lock`, unlock `st.lock`
  ## across disk write/`fsync`, re-lock to finish metadata and apply RAM) and
  ## runs post-mutation auto-compact and hooks after releasing both locks.
  block:
    withLock v.raw.writeLock:
      var pendingWal: PendingWalFrame
      var stageOutcome = wsoApplyNow
      withLock v.raw.lock:
        if v.raw.closeState != csOpen:
          return err(volClosedErr())
        stageLockedBody
        if stageOutcome != wsoDeferredDisk:
          applyRamLocked(appendPending = appendPendingExpr)
      if stageOutcome == wsoDeferredDisk:
        let walAppendRes = appendWalFrameDiskUnderWriteLock(
          v.raw, pendingWal.frame, sync = syncExpr
        )
        if walAppendRes.isErr:
          onDiskErr
          return err(walAppendRes.error)
        withLock v.raw.lock:
          finishWalFrameMetaLocked(v.raw, pendingWal, sync = syncExpr, hookPlan)
          applyRamLocked(appendPending = false)
    ?runPostMutationAutoCompactAndHooks(v, hookPlan)

template withWalFirstWrite(
    v: Volume,
    syncExpr, appendPendingExpr: bool,
    pendingWal, stageOutcome, hookPlan, applyRamLocked: untyped,
    stageLockedBody: untyped,
) =
  withWalFirstWrite(
    v, syncExpr, appendPendingExpr,
    pendingWal, stageOutcome, hookPlan, applyRamLocked, (discard), stageLockedBody,
  )

template withSingleWalFirstWrite(
    v: Volume,
    pendingWal, stageOutcome, hookPlan, applyRamLocked: untyped,
    stageLockedBody: untyped,
) =
  withWalFirstWrite(
    v, v.raw.syncEachWrite, not v.raw.walFirst,
    pendingWal, stageOutcome, hookPlan, applyRamLocked, stageLockedBody,
  )

# --- Single-key writes (`put*`, `putVal*`, `putIf*`, `inc`) ------------------

proc putRef*(v: Volume, key: string, data: openArray[byte]): Result[BlockRef, CowError] =
  ## Stores `data` under binary `key` like `put`, and returns the `BlockRef`
  ## of the new block for zero-copy reads (`readView`, `readString(h)`).
  ## Copy-on-write, so old snapshots do not change. The `Put` op is durable
  ## as `VolumeConfig.durability` says.
  ?checkWritable(v, key)
  when compileOption("threads"):
    if v.raw.dir.len > 0 and v.raw.syncEachWrite:
      var req = GroupCommitReq(
        kind: gckPut,
        keyPtr: if key.len > 0: cast[ptr UncheckedArray[char]](unsafeAddr key[0]) else: nil,
        keyLen: key.len,
        dataPtr: if data.len > 0: cast[ptr UncheckedArray[byte]](unsafeAddr data[0]) else: nil,
        dataLen: data.len,
      )
      ?submitGroupCommit(v, req)
      return ok(req.outHandle)
  var outHandle: BlockRef
  var hookPlan: PostWriteHookPlan
  var reserved: ReservedBlock
  defer: freeReserved(reserved)
  template applyRamLocked(appendPending: bool) =
    outHandle = ?putBlockLocked(v.raw, key, data, addr reserved)
    if appendPending and v.raw.trackWal:
      v.raw.pendingOps.addPut(key, data)
    finishWriteHooksLocked(v.raw, VolumeWriteKind.Put, 1, hookPlan)

  withSingleWalFirstWrite(v, pendingWal, stageOutcome, hookPlan, applyRamLocked):
    var oldEnt: LiveEntry
    let existed = v.raw.entries.tryGet(key, oldEnt)
    ?checkNewKeyQuotaLocked(v.raw, existed)
    if v.raw.walFirst:
      stageOutcome = ?stageSinglePutWalBeforeRamLocked(
        v.raw, key, data, reserved, pendingWal, hookPlan
      )
  ok(outHandle)

proc putRef*(v: Volume, key: uint64, data: openArray[byte]): Result[BlockRef, CowError] =
  ## `putRef` under sortable 8-byte big-endian key `cowKey(key)`.
  v.putRef(cowKey(key), data)

proc putRef*(v: Volume, key: int64, data: openArray[byte]): Result[BlockRef, CowError] =
  ## `putRef` under signed order-preserving 8-byte key `cowKey(key)`.
  v.putRef(cowKey(key), data)

proc putRef*(v: Volume, key: string, text: string): Result[BlockRef, CowError] =
  ## `putRef` of the raw bytes of `text` under binary `key`.
  v.putRef(key, text.toOpenArrayByte(0, text.len - 1))

proc putRef*(v: Volume, key: uint64, text: string): Result[BlockRef, CowError] =
  ## `putRef` of the raw bytes of `text` under big-endian key `cowKey(key)`.
  v.putRef(cowKey(key), text.toOpenArrayByte(0, text.len - 1))

proc putRef*(v: Volume, key: int64, text: string): Result[BlockRef, CowError] =
  ## `putRef` of the raw bytes of `text` under signed key `cowKey(key)`.
  v.putRef(cowKey(key), text.toOpenArrayByte(0, text.len - 1))

proc put*(v: Volume, key: string, data: openArray[byte]): Result[void, CowError] =
  ## Stores `data` under binary `key` (copy-on-write, so old snapshots do not
  ## change). The `Put` op is durable as `VolumeConfig.durability` says. Use
  ## `putRef` to get the `BlockRef` of the new block.
  discard ?v.putRef(key, data)
  ok()

proc put*(v: Volume, key: uint64, data: openArray[byte]): Result[void, CowError] =
  ## Stores `data` under sortable 8-byte big-endian key `cowKey(key)`.
  v.put(cowKey(key), data)

proc put*(v: Volume, key: int64, data: openArray[byte]): Result[void, CowError] =
  ## Stores `data` under signed order-preserving 8-byte key `cowKey(key)`.
  v.put(cowKey(key), data)

proc put*(v: Volume, key: string, text: string): Result[void, CowError] =
  ## Stores raw bytes of `text` under binary `key`.
  v.put(key, text.toOpenArrayByte(0, text.len - 1))

proc put*(v: Volume, key: uint64, text: string): Result[void, CowError] =
  ## Stores raw bytes of `text` under sortable 8-byte big-endian key `cowKey(key)`.
  v.put(cowKey(key), text.toOpenArrayByte(0, text.len - 1))

proc put*(v: Volume, key: int64, text: string): Result[void, CowError] =
  ## Stores raw bytes of `text` under signed order-preserving 8-byte key `cowKey(key)`.
  v.put(cowKey(key), text.toOpenArrayByte(0, text.len - 1))

proc putValRef*[T](v: Volume, key: string, val: T): Result[BlockRef, CowError] =
  ## Stores a POD value directly as raw binary bytes, like `putVal`, and
  ## returns the `BlockRef` of the new block.
  requirePodType(T)
  withPodBytes(val, buf):
    v.putRef(key, buf)

proc putValRef*[T](v: Volume, key: uint64, val: T): Result[BlockRef, CowError] =
  ## `putValRef` under big-endian `uint64` key `cowKey(key)`.
  v.putValRef(cowKey(key), val)

proc putValRef*[T](v: Volume, key: int64, val: T): Result[BlockRef, CowError] =
  ## `putValRef` under signed `int64` key `cowKey(key)`.
  v.putValRef(cowKey(key), val)

proc putVal*[T](v: Volume, key: string, val: T): Result[void, CowError] =
  ## Stores a POD value directly as raw binary bytes. `T` must pass
  ## `validatePodType` (no pointers, `cstring`, procs, `ref`, `string`, `seq`,
  ## locks or atomics at any depth), or compilation fails.
  discard ?v.putValRef(key, val)
  ok()

proc putVal*[T](v: Volume, key: uint64, val: T): Result[void, CowError] =
  ## `putVal` under big-endian `uint64` key `cowKey(key)`.
  v.putVal(cowKey(key), val)

proc putVal*[T](v: Volume, key: int64, val: T): Result[void, CowError] =
  ## `putVal` under signed `int64` key `cowKey(key)`.
  v.putVal(cowKey(key), val)

type PutCondKind = enum
  pckVersion ## `putIfVersion`: the version of the key must match.
  pckEntry   ## `putIfEntry`: `version`, `bindSeq`, `slot` and `gen` must match.

proc putIfCondImpl(
    v: Volume,
    key: string,
    kind: PutCondKind,
    expectedVersion: uint64,
    expected: EntryMeta,
    data: openArray[byte],
): Result[EntryMeta, CowError] =
  ## Conditional write core of `putIfVersion` and `putIfEntry`.
  ## The condition is checked under the volume lock in the same critical
  ## section that commits the write.
  ?checkWritable(v)
  let expectedHandle = expected.handle
  if kind == pckEntry and
      (expectedHandle.isNil or expectedHandle.volId != v.raw.id):
    return err(cowErr(cowInvalidArg, "expected handle is nil or belongs to another volume"))
  if uint64(key.len) > uint64(high(uint32)):
    return err(volKeyTooLongErr())
  var outMeta: EntryMeta
  var hookPlan: PostWriteHookPlan
  var targetVer = 0'u64
  var reserved: ReservedBlock
  defer: freeReserved(reserved)
  template applyRamLocked(appendPending: bool) =
    var bseq = 0'u64
    let h = ?putBlockLocked(
      v.raw, key, data, addr reserved, fixedVersion = Opt.some(targetVer), outBindSeq = addr bseq
    )
    if appendPending and v.raw.trackWal:
      v.raw.pendingOps.addPut(key, data)
    let hdr = v.raw.arena.slots[int(h.slot)].hdr
    outMeta = EntryMeta(
      handle: h, version: targetVer, size: hdr.len, crc: hdr.crc, bindSeq: bseq
    )
    finishWriteHooksLocked(v.raw, VolumeWriteKind.Put, 1, hookPlan)

  withSingleWalFirstWrite(v, pendingWal, stageOutcome, hookPlan, applyRamLocked):
    var oldEnt: LiveEntry
    let existed = v.raw.entries.tryGet(key, oldEnt)
    let curVer = if existed: oldEnt.version else: 0'u64
    case kind
    of pckEntry:
      if not existed:
        return err(volKeyNotFoundErr())
      if oldEnt.slot != expectedHandle.slot or oldEnt.gen != expectedHandle.gen or
          oldEnt.version != expected.version or oldEnt.bindSeq != expected.bindSeq:
        return err(
          cowErr(cowVersionMismatch, "entry conflict: the key was written after the expected entry")
        )
    of pckVersion:
      if curVer != expectedVersion:
        return err(
          cowErr(
            cowVersionMismatch,
            "version conflict: expected " & $expectedVersion & ", actual " & $curVer,
          )
        )
    ?checkNewKeyQuotaLocked(v.raw, existed)
    targetVer = curVer + 1'u64
    if v.raw.walFirst:
      stageOutcome = ?stageSinglePutWalBeforeRamLocked(
        v.raw, key, data, reserved, pendingWal, hookPlan
      )
  ok(outMeta)

proc putIfVersion*(
    v: Volume, key: string, expectedVersion: uint64, data: openArray[byte]
): Result[EntryMeta, CowError] =
  ## Optimistic Compare-And-Swap write: succeeds only if `key`'s current version
  ## equals `expectedVersion` (use `0` for create-if-absent).
  putIfCondImpl(v, key, pckVersion, expectedVersion, EntryMeta(), data)

proc putIfVersion*(
    v: Volume, key: uint64, expectedVersion: uint64, data: openArray[byte]
): Result[EntryMeta, CowError] =
  ## Big-endian `uint64` key overload of `putIfVersion`.
  v.putIfVersion(cowKey(key), expectedVersion, data)

proc putIfVersion*(
    v: Volume, key: int64, expectedVersion: uint64, data: openArray[byte]
): Result[EntryMeta, CowError] =
  ## Signed `int64` key overload of `putIfVersion`.
  v.putIfVersion(cowKey(key), expectedVersion, data)

proc putIfVersion*(
    v: Volume, key: string, expectedVersion: uint64, val: string
): Result[EntryMeta, CowError] =
  ## String convenience overload for optimistic Compare-And-Swap `putIfVersion`.
  v.putIfVersion(key, expectedVersion, val.toOpenArrayByte(0, val.len - 1))

proc putIfVersion*(
    v: Volume, key: uint64, expectedVersion: uint64, val: string
): Result[EntryMeta, CowError] =
  ## String convenience overload for `uint64`-keyed `putIfVersion`.
  v.putIfVersion(cowKey(key), expectedVersion, val.toOpenArrayByte(0, val.len - 1))

proc putIfVersion*(
    v: Volume, key: int64, expectedVersion: uint64, val: string
): Result[EntryMeta, CowError] =
  ## String convenience overload for `int64`-keyed `putIfVersion`.
  v.putIfVersion(cowKey(key), expectedVersion, val.toOpenArrayByte(0, val.len - 1))

proc putIfEntry*(
    v: Volume, key: string, expected: EntryMeta, val: openArray[byte]
): Result[BlockRef, CowError] =
  ## Entry-level single-key Compare-And-Swap. It writes `val` only if `key`
  ## still has the exact entry `expected` (from `stat`, `statAt`, `putIfVersion`
  ## or `link`). It compares `version`, `bindSeq`, `slot` and `gen` in one
  ## critical section. `bindSeq` is new for each write of the key, so every
  ## write after `expected` gives `cowVersionMismatch`, also a delete followed
  ## by a `clone` of the same block back to `key`. Returns `cowNotFound` if
  ## `key` is missing.
  ok((?putIfCondImpl(v, key, pckEntry, 0'u64, expected, val)).handle)

proc putIfEntry*(
    v: Volume, key: uint64, expected: EntryMeta, val: openArray[byte]
): Result[BlockRef, CowError] =
  ## Big-endian `uint64` key overload of `putIfEntry`.
  v.putIfEntry(cowKey(key), expected, val)

proc putIfEntry*(
    v: Volume, key: int64, expected: EntryMeta, val: openArray[byte]
): Result[BlockRef, CowError] =
  ## Signed `int64` key overload of `putIfEntry`.
  v.putIfEntry(cowKey(key), expected, val)

proc putIfEntry*(
    v: Volume, key: string, expected: EntryMeta, val: string
): Result[BlockRef, CowError] =
  ## String value overload of `putIfEntry`.
  v.putIfEntry(key, expected, val.toOpenArrayByte(0, val.len - 1))

proc putIfEntry*(
    v: Volume, key: uint64, expected: EntryMeta, val: string
): Result[BlockRef, CowError] =
  ## String value overload of `putIfEntry` with a big-endian `uint64` key.
  v.putIfEntry(cowKey(key), expected, val.toOpenArrayByte(0, val.len - 1))

proc putIfEntry*(
    v: Volume, key: int64, expected: EntryMeta, val: string
): Result[BlockRef, CowError] =
  ## String value overload of `putIfEntry` with a signed `int64` key.
  v.putIfEntry(cowKey(key), expected, val.toOpenArrayByte(0, val.len - 1))

proc incImpl(v: Volume, key: string, delta: int64): Result[int64, CowError] =
  ## Core of `inc`. It reads the counter, adds `delta` and writes the sum in
  ## the critical section of one `writeLock` hold, with the protocol of
  ## `putIfCondImpl` (WAL before RAM for `durSync` and `durBuffered`).
  ?checkWritable(v, key)
  when compileOption("threads"):
    if v.raw.dir.len > 0 and v.raw.syncEachWrite:
      # The group-commit leader reads, adds and writes in its critical
      # section, so concurrent `inc` calls share one frame and one `fsync`.
      var req = GroupCommitReq(
        kind: gckInc,
        keyPtr: if key.len > 0: cast[ptr UncheckedArray[char]](unsafeAddr key[0]) else: nil,
        keyLen: key.len,
        incDelta: delta,
      )
      ?submitGroupCommit(v, req)
      return ok(req.outInc)
  var outVal = 0'i64
  var newBytes: array[CounterBytes, byte]
  var hookPlan: PostWriteHookPlan
  var targetVer = 0'u64
  var reserved: ReservedBlock
  defer: freeReserved(reserved)
  template applyRamLocked(appendPending: bool) =
    discard ?putBlockLocked(
      v.raw, key, newBytes, addr reserved, fixedVersion = Opt.some(targetVer)
    )
    if appendPending and v.raw.trackWal:
      v.raw.pendingOps.addPut(key, newBytes)
    finishWriteHooksLocked(v.raw, VolumeWriteKind.Put, 1, hookPlan)

  withSingleWalFirstWrite(v, pendingWal, stageOutcome, hookPlan, applyRamLocked):
    var cur = 0'i64
    var oldVer = 0'u64
    let existed = ?readCounterLocked(v.raw, key, cur, addr oldVer)
    outVal = ?addCounterChecked(cur, delta)
    newBytes = encodeCounterLE(outVal)
    ?checkNewKeyQuotaLocked(v.raw, existed)
    targetVer = oldVer + 1'u64
    if v.raw.walFirst:
      stageOutcome = ?stageSinglePutWalBeforeRamLocked(
        v.raw, key, newBytes, reserved, pendingWal, hookPlan
      )
  ok(outVal)

proc inc*(v: Volume, key: string, delta = 1'i64): Result[int64, CowError] =
  ## Adds `delta` to the `int64` value of `key` (an atomic counter), stores
  ## the sum and returns it. A missing key starts at `0`. The value is 8 bytes,
  ## little-endian (on x86-64 and ARM64 this is the `putVal` form of an
  ## `int64`, so `readVal[int64]` reads it). The read, the add and the write
  ## occur under one hold of the volume write lock, so concurrent `inc`
  ## calls never lose an increment. The write is durable as
  ## `VolumeConfig.durability` says. On a `durSync` disk volume, concurrent
  ## `inc` calls share one WAL frame and one `fsync` with the other writes
  ## (group commit).
  ##
  ## A value that does not have 8 bytes, and a sum outside `int64`, give
  ## `cowInvalidArg`. Then nothing changes.
  incImpl(v, key, delta)

proc inc*(v: Volume, key: uint64, delta = 1'i64): Result[int64, CowError] =
  ## `inc` under the big-endian `uint64` key `cowKey(key)`.
  incImpl(v, cowKey(key), delta)

proc inc*(v: Volume, key: int64, delta = 1'i64): Result[int64, CowError] =
  ## `inc` under the signed `int64` key `cowKey(key)`.
  incImpl(v, cowKey(key), delta)

# --- Partial updates, clones & deletes (`patch`, `clone`, `del`, `delRange`) -

proc patch*(
    v: Volume, key: string, offset: int, delta: openArray[byte]
): Result[BlockRef, CowError] =
  ## Copy-on-Write partial update at `offset`:
  ## * Mutates in place with zero allocation when unshared, advancing `gen` so
  ##   pre-patch `BlockRef` handles stay strictly immutable (`cowStaleHandle`).
  ## * Clones a new block automatically when shared by a snapshot, clone, or
  ##   concurrent reader.
  ?checkWritable(v)
  if offset < 0:
    return err(negativePatchOffsetErr())
  if int64(offset) > int64(high(uint32)):
    return err(patchOffsetLimitErr())
  if uint64(key.len) > uint64(high(uint32)):
    return err(volKeyTooLongErr())
  var outHandle: BlockRef
  var hookPlan: PostWriteHookPlan
  var reserved: ReservedBlock
  defer: freeReserved(reserved)
  template applyRamLocked(appendPending: bool) =
    outHandle = ?applyPatchDirectLocked(v.raw, key, int64(offset), delta, addr reserved)
    if appendPending and v.raw.trackWal:
      v.raw.pendingOps.addPatch(key, uint32(offset), delta)
    finishWriteHooksLocked(v.raw, VolumeWriteKind.Patch, 1, hookPlan)

  withSingleWalFirstWrite(v, pendingWal, stageOutcome, hookPlan, applyRamLocked):
    var oldEnt: LiveEntry
    let existed = v.raw.entries.tryGet(key, oldEnt)
    ?checkNewKeyQuotaLocked(v.raw, existed)
    if v.raw.walFirst:
      let op = WalOp(kind: CowOpKind.Patch, key: key, offset: int64(offset), data: @delta)
      var worstAlloc = 0'u64
      var allocSizes: seq[int64]
      ?validateOpsBatchLocked(
        v.raw, [op], includePendingWal = true, outWorstAlloc = addr worstAlloc,
        outAllocSizes = addr allocSizes,
      )
      # Reserve the patched block before the WAL write.
      reserved = ?reserveBlock(uint64(max(0'i64, allocSizes[0])))
      stageOneOpWalLocked(
        v.raw, canUnlockForQuotaLocked(v.raw, worstAlloc), pendingWal, hookPlan,
        stageOutcome, opBuf,
      ):
        appendRawPatchOp(opBuf, key, uint32(offset), delta)
    else:
      if existed:
        ?verifyBlockLocked(v.raw, v.raw.arena.slots[int(oldEnt.slot)].hdr)
  ok(outHandle)

proc patch*(
    v: Volume, key: uint64, offset: int, delta: openArray[byte]
): Result[BlockRef, CowError] =
  ## Big-endian `uint64` key overload of `patch`.
  v.patch(cowKey(key), offset, delta)

proc patch*(
    v: Volume, key: int64, offset: int, delta: openArray[byte]
): Result[BlockRef, CowError] =
  ## Signed `int64` key overload of `patch`.
  v.patch(cowKey(key), offset, delta)

proc patch*(
    v: Volume, key: string, offset: int, delta: string
): Result[BlockRef, CowError] =
  ## String convenience overload for Copy-on-Write partial `patch`.
  v.patch(key, offset, delta.toOpenArrayByte(0, delta.len - 1))

proc patch*(
    v: Volume, key: uint64, offset: int, delta: string
): Result[BlockRef, CowError] =
  ## String convenience overload for `uint64`-keyed Copy-on-Write `patch`.
  v.patch(cowKey(key), offset, delta.toOpenArrayByte(0, delta.len - 1))

proc patch*(
    v: Volume, key: int64, offset: int, delta: string
): Result[BlockRef, CowError] =
  ## String convenience overload for `int64`-keyed Copy-on-Write `patch`.
  v.patch(cowKey(key), offset, delta.toOpenArrayByte(0, delta.len - 1))

proc clone*(v: Volume, srcKey, dstKey: string): Result[BlockRef, CowError] =
  ## O(1) Copy-on-Write `reflink` clone (`cp --reflink=always`): `dstKey` shares
  ## the exact same physical block as `srcKey` until either key is mutated, and
  ## logs a compact O(1) `Clone` op in the WAL (no payload byte duplication).
  ?checkWritable(v)
  if uint64(srcKey.len) > uint64(high(uint32)) or uint64(dstKey.len) > uint64(high(uint32)):
    return err(volKeyTooLongErr())
  var outHandle: BlockRef
  var hookPlan: PostWriteHookPlan
  template applyRamLocked(appendPending: bool) =
    var curSrc: LiveEntry
    if not v.raw.entries.tryGet(srcKey, curSrc):
      return err(volSrcKeyNotFoundErr())
    v.raw.arena.retainSlot(curSrc.slot)
    var curDst: LiveEntry
    let curExisted = v.raw.entries.tryGet(dstKey, curDst)
    let ver = nextVersion(curExisted, curDst)
    let h = entryHandle(v.raw.id, curSrc)
    putLiveEntry(
      v.raw.arena, v.raw.entries, dstKey,
      liveEntryFor(h, ver, takeBindSeq(addr v.raw.nextBindSeq)),
    )
    if appendPending and v.raw.trackWal:
      v.raw.pendingOps.addClone(srcKey, dstKey)
    outHandle = h
    finishWriteHooksLocked(v.raw, VolumeWriteKind.Clone, 1, hookPlan)

  withSingleWalFirstWrite(v, pendingWal, stageOutcome, hookPlan, applyRamLocked):
    var srcEnt: LiveEntry
    if not v.raw.entries.tryGet(srcKey, srcEnt):
      return err(volSrcKeyNotFoundErr())
    var oldDst: LiveEntry
    let existed = v.raw.entries.tryGet(dstKey, oldDst)
    ?checkNewKeyQuotaLocked(v.raw, existed)
    if v.raw.walFirst:
      stageOneOpWalLocked(
        v.raw, v.raw.dir.len > 0, pendingWal, hookPlan, stageOutcome, opBuf
      ):
        appendRawCloneOp(opBuf, srcKey, dstKey)
  ok(outHandle)

proc clone*(v: Volume, srcKey, dstKey: uint64): Result[BlockRef, CowError] =
  ## Big-endian `uint64` key overload of `clone`.
  v.clone(cowKey(srcKey), cowKey(dstKey))

proc clone*(v: Volume, srcKey, dstKey: int64): Result[BlockRef, CowError] =
  ## Signed `int64` key overload of `clone`.
  v.clone(cowKey(srcKey), cowKey(dstKey))

proc del*(v: Volume, key: string): Result[bool, CowError] =
  ## Deletes `key` from the live map. Any snapshot referencing its block keeps
  ## the block pinned until that snapshot is released.
  ?checkWritable(v)
  when compileOption("threads"):
    if v.raw.dir.len > 0 and v.raw.syncEachWrite:
      var req = GroupCommitReq(
        kind: gckDel,
        keyPtr: if key.len > 0: cast[ptr UncheckedArray[char]](unsafeAddr key[0]) else: nil,
        keyLen: key.len,
      )
      ?submitGroupCommit(v, req)
      return ok(req.outExisted)
  var outExisted = false
  var hookPlan: PostWriteHookPlan
  template applyRamLocked(appendPending: bool) =
    let existed = delLiveEntry(v.raw.arena, v.raw.entries, key)
    if existed:
      if appendPending and v.raw.trackWal:
        v.raw.pendingOps.addDel(key)
      finishWriteHooksLocked(v.raw, VolumeWriteKind.Del, 1, hookPlan)
    outExisted = existed

  withSingleWalFirstWrite(v, pendingWal, stageOutcome, hookPlan, applyRamLocked):
    if v.raw.walFirst and key in v.raw.entries:
      stageOneOpWalLocked(
        v.raw, v.raw.dir.len > 0, pendingWal, hookPlan, stageOutcome, opBuf
      ):
        appendRawDelOp(opBuf, key)
  ok(outExisted)

proc del*(v: Volume, key: uint64): Result[bool, CowError] =
  ## Big-endian `uint64` key overload of `del`.
  v.del(cowKey(key))

proc del*(v: Volume, key: int64): Result[bool, CowError] =
  ## Signed `int64` key overload of `del`.
  v.del(cowKey(key))

proc delRange*(
    v: Volume,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
): Result[int, CowError] =
  ## Deletes all keys in half-open byte range `[startKey, stopKey)` (omitted
  ## bounds are open-ended), returning the number of keys removed, as one
  ## atomic `DelRange` WAL op.
  ?checkWritable(v)
  let startKeyStr = startKey.get("")
  let hasStop = stopKey.isSome
  let stopKeyStr = if hasStop: stopKey.get() else: ""
  if uint64(startKeyStr.len) > uint64(high(uint32)) or uint64(stopKeyStr.len) > uint64(high(uint32)):
    return err(volKeyTooLongErr())
  var outCount = 0
  var matchedCount = 0
  var hookPlan: PostWriteHookPlan
  template applyRamLocked(appendPending: bool) =
    let op = initDelRangeOp(startKeyStr, hasStop, stopKeyStr)
    discard applyOpLocked(v.raw, op)
    if appendPending and v.raw.trackWal:
      v.raw.pendingOps.addDelRange(startKeyStr, hasStop, stopKeyStr)
    finishWriteHooksLocked(v.raw, VolumeWriteKind.DelRange, 1, hookPlan)
    outCount = matchedCount

  withSingleWalFirstWrite(v, pendingWal, stageOutcome, hookPlan, applyRamLocked):
    matchedCount = v.raw.entries.countRange(
      hasStart = startKey.isSome, startKey = startKeyStr, hasStop = hasStop, stopKey = stopKeyStr
    )
    if matchedCount == 0:
      return ok(0)
    if v.raw.walFirst:
      stageOneOpWalLocked(
        v.raw, v.raw.dir.len > 0, pendingWal, hookPlan, stageOutcome, opBuf
      ):
        appendRawDelRangeOp(opBuf, startKeyStr, hasStop, stopKeyStr)
  ok(outCount)

proc delRange*(v: Volume, startKey, stopKey: string): Result[int, CowError] =
  ## Deletes all keys in bounded half-open byte range `[startKey, stopKey)`.
  v.delRange(Opt.some(startKey), Opt.some(stopKey))

proc delRange*(v: Volume, startKey, stopKey: uint64): Result[int, CowError] =
  ## Deletes the `uint64` keys in `[startKey, stopKey)` (the byte range
  ## `[cowKey(startKey), cowKey(stopKey))`) and returns how many it removed.
  ## The range also holds each other key with bytes in it, for example an
  ## `int64` key, because both types use one 8-byte space. Keep one numeric
  ## key type in a key range.
  v.delRange(Opt.some(cowKey(startKey)), Opt.some(cowKey(stopKey)))

proc delRange*(v: Volume, startKey, stopKey: int64): Result[int, CowError] =
  ## Deletes the `int64` keys in `[startKey, stopKey)` (the byte range
  ## `[cowKey(startKey), cowKey(stopKey))`) and returns how many it removed.
  ## As for the `uint64` form, keep one numeric key type in a key range.
  v.delRange(Opt.some(cowKey(startKey)), Opt.some(cowKey(stopKey)))

proc delPrefix*(v: Volume, prefix: string): Result[int, CowError] =
  ## Deletes all keys starting with binary `prefix`, returning how many were removed.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  v.delRange(startKey = startKey, stopKey = stopKey)

# --- Atomic WriteBatch commits -----------------------------------------------

proc commitImpl(
    v: Volume,
    batch: WriteBatch,
    flushNow: bool,
    sync: bool,
    expectEpoch = Opt.none(uint64),
): Result[void, CowError] =
  ## Core of `commit` and `commitAtEpoch`. When `expectEpoch.isSome`, the batch
  ## fails with `cowVersionMismatch` if `stateEpoch != expectEpoch.get()`. The
  ## check runs in the same critical section as the validation of the batch.
  ?checkWritable(v)
  let effFlush = flushNow or v.raw.walFirst
  let effSync = v.raw.commitSyncs(flushNow, sync)
  when compileOption("threads"):
    if v.raw.dir.len > 0 and (batch.ops.len > 0 or flushNow) and effFlush and effSync:
      var req = GroupCommitReq(
        kind: gckBatch,
        opsPtr: if batch.ops.len > 0: cast[ptr UncheckedArray[WalOp]](unsafeAddr batch.ops[0]) else: nil,
        opsLen: batch.ops.len,
        checkEpoch: expectEpoch.isSome and batch.ops.len > 0,
        expectEpoch: expectEpoch.get(0'u64),
      )
      return submitGroupCommit(v, req)
  var hookPlan: PostWriteHookPlan
  if batch.ops.len == 0:
    withLock v.raw.writeLock:
      withLock v.raw.lock:
        if v.raw.closeState != csOpen:
          return err(volClosedErr())
        if effFlush:
          ?checkWalFlushableLocked(v.raw)
        if not flushNow:
          return ok()
      discard ?flushUnderWriteLock(
        v.raw, sync = effSync, allowAutoCompact = true, outEvents = addr hookPlan.hookEvents,
        outNeedAutoCompact = addr hookPlan.needAutoCompact,
      )
      withLock v.raw.lock:
        reservePostMutationHooksLocked(v.raw, hookPlan)
    return runPostMutationAutoCompactAndHooks(v, hookPlan)

  var staged: seq[ReservedBlock]
  defer: freeStaged(staged)
  template applyBatchRamLocked(appendPending: bool) =
    ?applyStagedBatchOpsLocked(v.raw, batch.ops, staged, appendPending)
    finishWriteHooksLocked(v.raw, VolumeWriteKind.Commit, batch.ops.len, hookPlan)

  withWalFirstWrite(
    v, effSync, not effFlush, pendingWal, stageOutcome, hookPlan, applyBatchRamLocked
  ):
    if expectEpoch.isSome and v.raw.stateEpoch != expectEpoch.get():
      return err(replacedStateErr())
    if effFlush:
      ?checkWalFlushableLocked(v.raw)
    stageOutcome = ?stageValidatedBatchLocked(
      v.raw, batch.ops, effFlush, effSync, staged, pendingWal, hookPlan
    )
  ok()

proc commit*(
    v: Volume, batch: WriteBatch, flushNow = false, sync = true
): Result[void, CowError] =
  ## Applies every op in `batch` atomically under the volume lock. Pre-validates
  ## every op's bounds, source keys, quota, and WAL frame size before mutating
  ## live RAM or writing to disk.
  ##
  ## The durability follows `VolumeConfig.durability`.
  ## * With `durSync`, the commit writes and syncs one WAL frame before RAM
  ##   changes. `flushNow` and `sync` have no effect.
  ## * With `durBuffered`, the commit writes one WAL frame before RAM changes
  ##   and does not sync it. `flushNow = true` also syncs it, unless
  ##   `sync = false`.
  ## * With `durManual`, the ops stay in the RAM buffer until the next flush.
  ##   With `flushNow = true`, the commit writes one WAL frame before RAM
  ##   changes, and syncs it when `sync = true`.
  commitImpl(v, batch, flushNow, sync)

proc replaceEpoch*(v: Volume): uint64 =
  ## Internal for `Collection`. Returns a number that changes each time a
  ## wholesale state replacement (`crash`, `applySnapshot`,
  ## `applySnapshotFromFile`, or a recovery) swaps the live state of `v`.
  if v.raw.isNil:
    return 0'u64
  withLock v.raw.lock:
    return v.raw.stateEpoch

proc commitAtEpoch*(
    v: Volume, batch: WriteBatch, epoch: uint64, flushNow = false, sync = true
): Result[void, CowError] =
  ## Internal for `Collection`. Like `commit`, but it fails with
  ## `cowVersionMismatch` and changes nothing if the live state was replaced
  ## after `replaceEpoch` gave `epoch`. A caller that computed the batch from
  ## values that it read after `epoch` thus never applies it to another state.
  commitImpl(v, batch, flushNow, sync, expectEpoch = Opt.some(epoch))

# --- Volatile-to-Durable Promotion (zero-copy ingress -> storage) ------------

proc alloc*(v: Volume, data: openArray[byte]): Result[BlockRef, CowError] =
  ## Allocates an anonymous volatile CoW block (never touches the WAL until
  ## promoted via `link()`). Free it with `release()` if not promoted.
  ?checkWritable(v)
  withLock v.raw.writeLock:
    withLock v.raw.lock:
      if v.raw.closeState != csOpen:
        return err(volClosedErr())
      let h = ?v.raw.arena.allocBlock(data)
      v.raw.scratchSlots.inclUniq(h.slot)
      return ok(h)

proc alloc*(v: Volume, text: string): Result[BlockRef, CowError] =
  ## String convenience overload of `alloc`.
  v.alloc(text.toOpenArrayByte(0, text.len - 1))

proc appendLinkWalOp(
    dst: var CBuf, source: Opt[string], key: string, hdr: ptr BlockHeader
) {.inline, gcsafe.} =
  if source.isSome:
    appendRawCloneOp(dst, source.get(), key)
  elif hdr.len > 0'u32:
    let dp = dataPtr(hdr)
    appendRawPutOp(dst, key, dp.toOpenArray(0, int(hdr.len) - 1))
  else:
    var empty: array[0, byte]
    appendRawPutOp(dst, key, empty)

proc addLink(
    p: var PendingOps, source: Opt[string], key: string, hdr: ptr BlockHeader
) {.inline, gcsafe.} =
  appendLinkWalOp(p.buf, source, key, hdr)
  inc p.count

proc link*(v: Volume, h: BlockRef, key: string): Result[EntryMeta, CowError] =
  ## Promotes a verified block without copying it in RAM. Consumes the scratch
  ## pin on success. Re-linking a live block scans for a source key to log a
  ## WAL `Clone` and preserve sharing on replay. Prefer `clone` if the key is known.
  ?checkWritable(v, key)
  var outMeta: EntryMeta
  var hookPlan: PostWriteHookPlan
  var source = Opt.none(string)
  var hadTempPin = false
  template applyLinkRamLocked(appendPending: bool) =
    let curHdrRes = v.raw.arena.resolveSlot(h)
    if curHdrRes.isErr:
      if hadTempPin:
        v.raw.arena.releaseSlot(h.slot)
      return err(curHdrRes.error)
    let curHdr = curHdrRes.value
    if hadTempPin:
      # Phase 1 holds one temporary retainSlot(h.slot): if exclSwap
      # transfers the scratch pin to entries, release our temporary ref;
      # otherwise (live or snapshot-only block), transfer the temp ref directly.
      if v.raw.scratchSlots.exclSwap(h.slot):
        v.raw.arena.releaseSlot(h.slot)
    else:
      if not v.raw.scratchSlots.exclSwap(h.slot):
        v.raw.arena.retainSlot(h.slot)
    var curOld: LiveEntry
    let curExisted = v.raw.entries.tryGet(key, curOld)
    let ver = nextVersion(curExisted, curOld)
    let bseq = takeBindSeq(addr v.raw.nextBindSeq)
    putLiveEntry(v.raw.arena, v.raw.entries, key, liveEntryFor(h, ver, bseq))
    if appendPending and v.raw.trackWal:
      v.raw.pendingOps.addLink(source, key, curHdr)
    outMeta = EntryMeta(
      handle: h, version: ver, size: curHdr.len, crc: curHdr.crc, bindSeq: bseq
    )
    finishWriteHooksLocked(v.raw, VolumeWriteKind.Link, 1, hookPlan)

  template releaseTempPinOnDiskErr() =
    withLock v.raw.lock:
      v.raw.arena.releaseSlot(h.slot)

  withWalFirstWrite(
    v, v.raw.syncEachWrite, not v.raw.walFirst,
    pendingWal, stageOutcome, hookPlan, applyLinkRamLocked, releaseTempPinOnDiskErr(),
  ):
    let hdr = ?v.raw.arena.resolveSlot(h)
    if h.offset != 0'u32 or h.len != hdr.len:
      return err(cowErr(cowInvalidArg, "cannot link a sub-slice; link the full BlockRef"))
    ?verifyBlockLocked(v.raw, hdr)
    var oldEnt: LiveEntry
    let existed = v.raw.entries.tryGet(key, oldEnt)
    ?checkNewKeyQuotaLocked(v.raw, existed)
    # Scratch and snapshot-only blocks need a Put. A live alias needs a Clone
    # so recovery never has to allocate a second block under the same quota.
    let isScratch = v.raw.scratchSlots.contains(h.slot)
    if not isScratch and v.raw.trackWal:
      source = findKeyForSlot(v.raw.entries.rootNode, h.slot)
    if v.raw.walFirst:
      stageOneOpWalLocked(
        v.raw, v.raw.dir.len > 0, pendingWal, hookPlan, stageOutcome, opBuf
      ):
        appendLinkWalOp(opBuf, source, key, hdr)
      if stageOutcome == wsoDeferredDisk:
        # Pin h.slot across the unlocked disk sync so a concurrent releaseSnapshot()
        # or cursor.close() cannot retire a snapshot-only BlockRef mid-fsync.
        v.raw.arena.retainSlot(h.slot)
        hadTempPin = true
  ok(outMeta)

proc link*(v: Volume, h: BlockRef, key: uint64): Result[EntryMeta, CowError] =
  ## Big-endian `uint64` key overload of `link`.
  v.link(h, cowKey(key))

proc link*(v: Volume, h: BlockRef, key: int64): Result[EntryMeta, CowError] =
  ## Signed `int64` key overload of `link`.
  v.link(h, cowKey(key))

proc release*(v: Volume, h: BlockRef): Result[void, CowError] =
  ## Releases an unlinked volatile scratch block allocated by `alloc()`.
  if v.raw.isNil:
    return err(volNilErr())
  withLock v.raw.writeLock:
    withLock v.raw.lock:
      if v.raw.closed:
        return err(volClosedErr())
      discard ?v.raw.arena.resolveSlot(h)
      if not v.raw.scratchSlots.exclSwap(h.slot):
        return err(cowErr(cowStaleHandle, "block handle is not an active scratch allocation"))
      v.raw.arena.releaseSlot(h.slot)
      return ok()

# --- Public Durability Entry Points (`flush`, `sync`, `compact`) -------------

proc flush*(v: Volume, sync = true): Result[uint64, CowError] =
  ## Writes all buffered writes (`CowStats.pendingOps`) into one atomic
  ## CRC32C-protected WAL frame and returns the sequence of the last written
  ## frame. With `sync = true` it also calls `fsync` on `wal.cow` (and its
  ## directory), like `sync()`. If `pendingOps == 0` but earlier
  ## `flush(sync = false)` frames have not yet been synced to disk,
  ## `flush(sync = true)` fsyncs `wal.cow` + directory and emits
  ## `onFlush(opsFlushed = 0, synced = true)`.
  ?checkWritable(v)
  when compileOption("threads"):
    if v.raw.dir.len > 0 and sync and not v.raw.closingOrClosed.load(moAcquire):
      var req = GroupCommitReq(
        kind: gckFlush,
        allowDuringClosing: tlsInHookRaw(v.raw),
      )
      ?submitGroupCommit(v, req)
      return ok(req.outSeq)
  var hookPlan: PostWriteHookPlan
  var res: Result[uint64, CowError]
  withLock v.raw.writeLock:
    res = flushUnderWriteLock(
      v.raw, sync = sync, outEvents = addr hookPlan.hookEvents,
      outNeedAutoCompact = addr hookPlan.needAutoCompact,
    )
    withLock v.raw.lock:
      reservePostMutationHooksLocked(v.raw, hookPlan, allowDuringClosing = true)
  discard runPostMutationAutoCompactAndHooks(v, hookPlan)
  res

proc sync*(v: Volume): Result[void, CowError] =
  ## Makes every write durable: writes the buffered writes into one WAL
  ## frame and calls `fsync` on `wal.cow` and its directory. It is
  ## `flush(sync = true)` without the sequence number. A `durSync` volume has
  ## nothing to sync. `durBuffered` and `durManual` volumes use it for a
  ## durable point before `close()`. Concurrent synced writers share one
  ## `fsync` (group commit).
  discard ?v.flush(sync = true)
  ok()

proc compact*(v: Volume): Result[uint64, CowError] =
  ## Compacts the live volume into an atomic, deduplicated CRC32C snapshot
  ## (`snapshot.cow.tmp` -> `fsync` -> rename -> `fsyncDir`) and truncates or
  ## trims `wal.cow` only after the snapshot rename is durable. Returns the
  ## sequence number of the snapshot.
  ##
  ## On healthy directory volumes, snapshot serialization and `fsync` run
  ## **non-blocking and streaming** over an internal O(1) CoW snapshot (64 KiB
  ## buffer) so concurrent readers, writers, and `flush()` calls do not stall.
  ?checkWritable(v)
  let st = v.raw
  var reservedHooks = false
  withLock st.lock:
    if isClosedForCallerLocked(st):
      return err(volClosedErr())
    if not st.hooks.onCompact.isNil or not st.hooks.onFlush.isNil:
      reservedHooks = reserveHookLocked(st, allowDuringClosing = true)
  var events: VolumeHookEvents
  var res: Result[uint64, CowError]
  if reservedHooks:
    withReservedVolHook(st):
      res = compactNonBlocking(v, autoCompacted = false, outEvents = addr events)
      if events.flush.isSome and not st.hooks.onFlush.isNil and hookDispatchAllowed(st):
        st.hooks.onFlush(st.hooks.ctx, v, events.flush.get())
      if events.compact.isSome and not st.hooks.onCompact.isNil and hookDispatchAllowed(st):
        st.hooks.onCompact(st.hooks.ctx, v, events.compact.get())
  else:
    res = compactNonBlocking(v, autoCompacted = false, outEvents = addr events)
  res
