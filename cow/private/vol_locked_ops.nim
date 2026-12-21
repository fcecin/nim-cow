# ==============================================================================
# Volume Locked RAM Mutations & In-Memory Buffer Recovery
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility).
#
# Invariants:
# - `*Locked` procedures execute under `st.lock` on live `VolumeState` and
#   perform zero blocking disk I/O. Lock-agnostic `(arena, entries)` mutators
#   (`putLiveEntry`, `applyPatchToArena`, `applyOpTo`, `buildStateFromDecoded`)
#   and pure counter codecs run either under `st.lock` on live state or unlocked
#   on private offline recovery/staging state.
# - Quota accounting (`maxBytes`, `maxKeys`), CoW B-tree root updates, and pending
#   WAL op-buffer appends stay strictly atomic with respect to snapshot readers.
# ==============================================================================

# --- Lock-agnostic `(arena, entries)` mutators & locked wrappers -------------

func entryHandle(volId: uint32, ent: LiveEntry): BlockRef {.inline.} =
  BlockRef(
    fVolId: volId,
    fSlot: ent.slot,
    fGen: ent.gen,
    fOffset: 0'u32,
    fLen: ent.size,
  )

func liveEntryFor(h: BlockRef, version, bindSeq: uint64): LiveEntry {.inline.} =
  LiveEntry(slot: h.slot, gen: h.gen, version: version, size: h.len, bindSeq: bindSeq)

func nextVersion(existed: bool, old: LiveEntry): uint64 {.inline.} =
  if existed: old.version + 1'u64 else: 1'u64

proc verifyBlockLocked(st: ptr VolumeState, hdr: ptr BlockHeader): Result[void, CowError] =
  # A write must never give damaged bytes a new checksum, even with
  # verifyOnRead disabled.
  if crc32(dataPtr(hdr), int(hdr.len)) != hdr.crc:
    inc st.bitRotDetected
    return err(blockBitRotErr())
  ok()

proc applyPatchToArena(
    arena: var BlockArena,
    entries: var BTree[string, LiveEntry],
    key: string,
    offset: int64,
    delta: openArray[byte],
    bindSeq: ptr uint64,
    maxKeys: uint64,
    reserved: ptr ReservedBlock = nil,
): Result[BlockRef, CowError] {.gcsafe.} =
  let arenaCtx = addr arena
  var oldEnt: LiveEntry
  if not entries.tryGet(key, oldEnt):
    ?checkNewKeyQuota(maxKeys, uint64(entries.len), existed = false)
    let h = ?arena.allocZeroPaddedBlock(offset, delta, reserved)
    var dummy: LiveEntry
    discard entries.putCow(
      key,
      liveEntryFor(h, 1'u64, takeBindSeq(bindSeq)),
      dummy,
      arenaCtx,
      arenaRetainEntry,
      arenaReleaseEntry,
    )
    return ok(h)
  # Important: path-copy shared B-tree nodes first so any snapshot sharing this
  # leaf retains its own logicalRef on oldEnt.slot -> patchBlock forces CoW.
  discard entries.ensurePathUniqueCow(
    key, arenaCtx, arenaRetainEntry, arenaReleaseEntry
  )
  let newH = (?arena.patchBlock(oldEnt.slot, offset, delta, reserved)).handle
  var replacedEnt: LiveEntry
  # Note: patchBlock already released oldEnt.slot if it CoW-cloned, or reused
  # it in-place (with bumped gen), so we must not release replacedEnt.slot.
  discard entries.putCow(
    key,
    liveEntryFor(newH, oldEnt.version + 1'u64, takeBindSeq(bindSeq)),
    replacedEnt,
    arenaCtx,
    arenaRetainEntry,
    arenaReleaseEntry,
  )
  ok(newH)

proc putLiveEntry(
    arena: var BlockArena,
    entries: var BTree[string, LiveEntry],
    key: string,
    ent: LiveEntry,
) {.inline, gcsafe.} =
  ## Inserts `ent` into `entries` (copy-on-write) and releases any replaced
  ## arena slot. Do not call after `patchBlock`, which handles old slot refcounting.
  var replacedEnt: LiveEntry
  if entries.putCow(
    key, ent, replacedEnt, addr arena, arenaRetainEntry, arenaReleaseEntry
  ):
    arena.releaseSlot(replacedEnt.slot)

proc delLiveEntry(
    arena: var BlockArena,
    entries: var BTree[string, LiveEntry],
    key: string,
): bool {.inline, gcsafe.} =
  ## Removes `key` from `entries` (copy-on-write) and releases its arena slot if found.
  var oldEnt: LiveEntry
  if entries.delCow(key, oldEnt, addr arena, arenaRetainEntry, arenaReleaseEntry):
    arena.releaseSlot(oldEnt.slot)
    return true
  false

proc putBlockLocked(
    st: ptr VolumeState,
    key: string,
    data: openArray[byte],
    reserved: ptr ReservedBlock,
    fixedVersion = Opt.none(uint64),
    outExisted: ptr bool = nil,
    outBindSeq: ptr uint64 = nil,
): Result[BlockRef, CowError] {.gcsafe.} =
  ## Allocates a block in `st.arena` (using `reserved` when non-nil), inserts
  ## its `LiveEntry` into `st.entries`, and releases any replaced arena slot.
  ## Caller holds `st.writeLock` and `st.lock`.
  let h = ?st.arena.allocBlock(data, reserved)
  var ver = fixedVersion.get(0'u64)
  if fixedVersion.isNone or not outExisted.isNil:
    var oldEnt: LiveEntry
    let existed = st.entries.tryGet(key, oldEnt)
    if not outExisted.isNil:
      outExisted[] = existed
    if fixedVersion.isNone:
      ver = nextVersion(existed, oldEnt)
  let bseq = takeBindSeq(addr st.nextBindSeq)
  if not outBindSeq.isNil:
    outBindSeq[] = bseq
  putLiveEntry(st.arena, st.entries, key, liveEntryFor(h, ver, bseq))
  ok(h)

proc applyOpTo(
    arena: var BlockArena,
    entries: var BTree[string, LiveEntry],
    volId: uint32,
    op: WalOp,
    bindSeq: ptr uint64,
    maxKeys: uint64 = 0'u64,
    reserved: ptr ReservedBlock = nil,
): Result[BlockRef, CowError] {.gcsafe.} =
  ## Applies `op` to `(arena, entries)`. Each new entry takes a bind sequence
  ## number from `bindSeq`. If `reserved` holds block memory from
  ## `stageOpAllocs`, a new value block uses it, so the op cannot fail because
  ## `malloc` fails.
  case op.kind
  of CowOpKind.Put:
    var oldEnt: LiveEntry
    let existed = entries.tryGet(op.key, oldEnt)
    ?checkNewKeyQuota(maxKeys, uint64(entries.len), existed)
    let h = ?arena.allocBlock(op.data, reserved)
    let ver = nextVersion(existed, oldEnt)
    putLiveEntry(
      arena, entries, op.key,
      liveEntryFor(h, ver, takeBindSeq(bindSeq)),
    )
    ok(h)
  of CowOpKind.Patch:
    applyPatchToArena(arena, entries, op.key, op.offset, op.data, bindSeq, maxKeys, reserved)
  of CowOpKind.Clone:
    let dstKey = cloneDstKey(op)
    var srcEnt: LiveEntry
    if not entries.tryGet(op.key, srcEnt):
      return err(volSrcKeyNotFoundErr())
    var oldDst: LiveEntry
    let existed = entries.tryGet(dstKey, oldDst)
    ?checkNewKeyQuota(maxKeys, uint64(entries.len), existed)
    arena.retainSlot(srcEnt.slot)
    let ver = nextVersion(existed, oldDst)
    putLiveEntry(
      arena, entries, dstKey,
      LiveEntry(
        slot: srcEnt.slot, gen: srcEnt.gen, version: ver, size: srcEnt.size,
        bindSeq: takeBindSeq(bindSeq),
      ),
    )
    ok(entryHandle(volId, srcEnt))
  of CowOpKind.Del:
    discard delLiveEntry(arena, entries, op.key)
    ok(BlockRef())
  of CowOpKind.DelRange:
    let hasStop = delRangeHasStop(op)
    let stopKey = delRangeStopKey(op)
    let victims = entries.scanRange(
      hasStart = true,
      startKey = op.key,
      hasStop = hasStop,
      stopKey = stopKey,
      reverse = false,
    )
    for item in victims:
      discard delLiveEntry(arena, entries, item[0])
    ok(BlockRef())

proc applyOpLocked(
    st: ptr VolumeState, op: WalOp, reserved: ptr ReservedBlock = nil
): Result[BlockRef, CowError] {.inline, gcsafe.} =
  applyOpTo(st.arena, st.entries, st.id, op, addr st.nextBindSeq, st.maxKeys, reserved)

proc freeStaged(staged: var seq[ReservedBlock]) {.gcsafe.} =
  ## Frees every reserved block that no op used.
  for i in 0 ..< staged.len:
    freeReserved(staged[i])

proc stageOpAllocs(
    sizes: openArray[int64], staged: var seq[ReservedBlock]
): Result[void, CowError] {.gcsafe.} =
  ## Reserves one block for each `sizes[i] >= 0` and appends one entry for each
  ## size to `staged` (`nil` for a negative size). On failure, frees the blocks
  ## that this call reserved and returns `cowFull`. Callers run it before any
  ## WAL write or RAM change, so a failure changes nothing.
  let base = staged.len
  staged.setLen(base + sizes.len)
  for i, sz in sizes:
    if sz >= 0'i64:
      let r = reserveBlock(uint64(sz))
      if r.isErr:
        for j in base ..< staged.len:
          freeReserved(staged[j])
        staged.setLen(base)
        return err(cowErr(cowFull, "cannot reserve batch memory: " & $r.error))
      staged[base + i] = r.value
  ok()

proc stagedAt(staged: var seq[ReservedBlock], i: int): ptr ReservedBlock {.inline.} =
  if i >= 0 and i < staged.len: addr staged[i] else: nil

proc applyPatchDirectLocked(
    st: ptr VolumeState, key: string, offset: int64, delta: openArray[byte],
    reserved: ptr ReservedBlock = nil,
): Result[BlockRef, CowError] {.inline, gcsafe.} =
  ## Zero-allocation-on-delta direct patch helper (avoids `@delta` copy; callers
  ## already enforced `maxKeys` before staging).
  applyPatchToArena(st.arena, st.entries, key, offset, delta, addr st.nextBindSeq, 0'u64, reserved)

type
  BuildStateSpec = object
    volId: uint32
    maxBytes: uint64
    maxKeys: uint64
    genBase: uint64
    hasSnap: bool
    bindSeq: ptr uint64

  SwapStateMeta = object
    builtSeq: uint64
    snapBase: SnapBase
    walSize: int64

proc installSnapshotEntry(
    arena: var BlockArena,
    entries: var BTree[string, LiveEntry],
    blockRefs: openArray[BlockRef],
    blockUsed: var openArray[bool],
    key: string,
    version: uint64,
    blockIdx: int,
    bindSeq: ptr uint64,
) {.inline, gcsafe.} =
  ## Binds `key` to deduplicated snapshot block `blockRefs[blockIdx]`, retaining
  ## shared slots and recording first use in `blockUsed`.
  let h = blockRefs[blockIdx]
  if blockUsed[blockIdx]:
    arena.retainSlot(h.slot)
  else:
    blockUsed[blockIdx] = true
  putLiveEntry(arena, entries, key, liveEntryFor(h, version, takeBindSeq(bindSeq)))

proc releaseUnusedSnapshotBlocks(
    arena: var BlockArena, blockRefs: openArray[BlockRef], blockUsed: openArray[bool]
) {.inline, gcsafe.} =
  for bi in 0 ..< blockRefs.len:
    if not blockUsed[bi]:
      arena.releaseSlot(blockRefs[bi].slot)

func nextGenBase(maxGen: uint64, margin = 1'u64): uint64 {.inline.} =
  if maxGen > high(uint64) - margin: 1'u64 else: maxGen + margin

proc adoptLineageLocked(
    st: ptr VolumeState, snapLineage, walLineage: uint64
) {.inline, gcsafe.} =
  if snapLineage != 0'u64:
    st.lineageId = snapLineage
  elif walLineage != 0'u64:
    st.lineageId = walLineage
  elif st.lineageId == 0'u64:
    st.lineageId = newRandomId64()

proc buildStateFromDecoded(
    spec: BuildStateSpec,
    decSnap: DecodedSnapshot,
    walFrames: openArray[WalFrame],
    outArena: var BlockArena,
    outEntries: var BTree[string, LiveEntry],
    builtSeq: var uint64,
): Result[void, CowError] {.gcsafe.} =
  ## Replays decoded snapshot + WAL frames into fresh temporary `(outArena, outEntries)`
  ## so any quota (`cowFull`) or replay error leaves the live volume 100% untouched.
  ## Each entry takes a new bind sequence number from `spec.bindSeq`.
  if spec.hasSnap and spec.maxKeys > 0'u64 and uint64(decSnap.entries.len) > spec.maxKeys:
    return err(volMaxKeysErr())
  outArena = initArena(spec.volId, maxBytes = spec.maxBytes, genBase = spec.genBase)
  outEntries = initBTree[string, LiveEntry]()
  builtSeq = if spec.hasSnap: decSnap.lastFrameSeq else: 0'u64

  if spec.hasSnap:
    var blockRefs = newSeqOfCap[BlockRef](decSnap.blocks.len)
    var blockUsed = newSeq[bool](decSnap.blocks.len)
    for b in decSnap.blocks:
      let hRes = outArena.allocBlock(b)
      if hRes.isErr:
        outEntries.clear()
        outArena.destroyArena()
        return err(snapLoadBlockErr(hRes.error))
      blockRefs.add(hRes.value)
    for e in decSnap.entries:
      installSnapshotEntry(
        outArena, outEntries, blockRefs, blockUsed,
        e.key, e.version, int(e.blockIdx), spec.bindSeq,
      )
    releaseUnusedSnapshotBlocks(outArena, blockRefs, blockUsed)

  for frame in walFrames:
    for op in frame.ops:
      let r = applyOpTo(outArena, outEntries, spec.volId, op, spec.bindSeq, spec.maxKeys)
      if r.isErr:
        outEntries.clear()
        outArena.destroyArena()
        return err(walReplayFrameErr(r.error, frame.seqNo))
    builtSeq = frame.seqNo
  ok()

proc recordWalFrameOffsetLocked(
    st: ptr VolumeState, seqNo: uint64, fileOff: int64, frame: openArray[byte]
) {.inline, gcsafe.} =
  st.walFrameIndex.add(WalFrameIndexEntry(
    seqNo: seqNo, fileOff: fileOff, payloadLen: uint32(frame.len - WalHeaderSize),
    frameCrc: walFrameChecksum(frame), lineageId: walFrameLineage(frame),
    timestampNs: walFrameTimestampNs(frame),
  ))

proc lowerBoundWalIndexLocked(
    st: ptr VolumeState, targetSeq: uint64
): int {.inline, gcsafe.} =
  ## Returns the first index in `st.walFrameIndex` with `seqNo >= targetSeq`.
  var lo = 0
  var hi = st.walFrameIndex.len
  while lo < hi:
    let mid = lo + ((hi - lo) shr 1)
    if st.walFrameIndex[mid].seqNo < targetSeq:
      lo = mid + 1
    else:
      hi = mid
  lo

proc findWalOffsetLocked(
    st: ptr VolumeState, targetSeq: uint64, outOffset: var int64
): bool {.inline, gcsafe.} =
  let lo = lowerBoundWalIndexLocked(st, targetSeq)
  if lo < st.walFrameIndex.len and st.walFrameIndex[lo].seqNo == targetSeq:
    outOffset = st.walFrameIndex[lo].fileOff
    return true
  false

proc swapInStateLocked(
    st: ptr VolumeState,
    nextArena: var BlockArena,
    nextEntries: var BTree[string, LiveEntry],
    meta: SwapStateMeta,
) {.gcsafe.} =
  ## Atomically installs a fully-built `(nextArena, nextEntries)` into `st`,
  ## retiring old slots safely (leaving any in-flight `readView` pins alive for
  ## `unpinReader` to free with zero UAF or leaks).
  inc st.stateEpoch
  st.activeRootPins = 0
  st.entries.clear()
  clearSnapshotsLocked(st)
  st.scratchSlots.clear()
  st.pendingOps.clear()
  st.arena.retireAndDetach()
  copyMem(addr st.arena, addr nextArena, sizeof(BlockArena))
  zeroMem(addr nextArena, sizeof(BlockArena))
  st.entries = move(nextEntries)
  st.writtenFrameSeq = meta.builtSeq
  st.snapBase = meta.snapBase
  st.walSize = meta.walSize
  st.walPoisoned = false
  markWalSyncedLocked(st)
  st.autoCompactFailedAtWalBytes = 0'i64
  st.walFrameIndex.clear()

# --- In-memory WAL & snapshot buffer recovery --------------------------------

proc decodeAndValidateRamWal(
    walBuf: openArray[byte], snapSeq, snapLineage: uint64, outValidWalLen: var int
): Result[WalDecodeResult, CowError] {.gcsafe.} =
  ## Decodes an in-memory WAL buffer and verifies format, lineage, intact
  ## middle frames, and strict sequence continuity from `snapSeq`.
  outValidWalLen = walBuf.len
  if walBuf.len == 0:
    return ok(WalDecodeResult())
  let decodedWal = decodeWalFrames(walBuf, sinceSeq = snapSeq)
  if decodedWal.unsupported:
    return err(cowErr(cowUnsupportedFormat, "WAL holds a frame with an unsupported format"))
  if decodedWal.mixedLineage or (
      decodedWal.lineageId != 0'u64 and snapLineage != 0'u64 and
      decodedWal.lineageId != snapLineage):
    return err(cowErr(cowCorrupt, "WAL and snapshot belong to different database histories"))
  if decodedWal.corruptMiddle:
    return err(walCorruptMiddleErr(int64(decodedWal.validBytes)))
  # Check snapshot-to-WAL continuity (rejects missing/stale snapshot gaps).
  if decodedWal.frames.len > 0:
    let expectedFirst = snapSeq + 1'u64
    if decodedWal.frames[0].seqNo != expectedFirst:
      return err(
        cowErr(
          cowCorrupt,
          "WAL continuity gap: expected seq #" & $expectedFirst &
          " after snapshot seq #" & $snapSeq & ", got #" & $decodedWal.frames[0].seqNo,
        )
      )
    for i in 1 ..< decodedWal.frames.len:
      if decodedWal.frames[i].seqNo != decodedWal.frames[i - 1].seqNo + 1'u64:
        return err(
          cowErr(
            cowCorrupt,
            "WAL sequence discontinuity: expected #" &
            $(decodedWal.frames[i - 1].seqNo + 1'u64) & ", got #" &
            $decodedWal.frames[i].seqNo,
          )
        )
  if decodedWal.truncatedTail:
    outValidWalLen = decodedWal.validBytes
  ok(decodedWal)

proc recoverFromBuffersLocked(
    st: ptr VolumeState,
    hasSnapFile: bool,
    snapBuf: openArray[byte],
    walBuf: openArray[byte],
    outValidWalLen: var int,
): Result[tuple[recoveredSeq: uint64, truncatedTail: bool], CowError] {.gcsafe.} =
  ## Validates snapshot & WAL and builds the replacement arena/B-tree off-line
  ## first (never destroys live RAM on `corruptMiddle`, corrupt snapshot, or
  ## `maxBytes` overflow), then atomically swaps it into `st`.
  if hasSnapFile and snapBuf.len == 0:
    return err(snapEmptyErr())

  var decSnap: DecodedSnapshot
  var snapSeq = 0'u64
  if snapBuf.len > 0:
    let snapRes = decodeSnapshot(snapBuf)
    if snapRes.isErr:
      return err(wrapErr(snapRes.error, SnapLoadCtx))
    decSnap = snapRes.value
    snapSeq = decSnap.lastFrameSeq

  let decodedWal = ?decodeAndValidateRamWal(walBuf, snapSeq, decSnap.lineageId, outValidWalLen)

  # Build complete replacement state off-line before touching live `st`.
  var nextArena: BlockArena
  var nextEntries: BTree[string, LiveEntry]
  var builtSeq = 0'u64
  let nextGenBase = nextGenBase(st.arena.maxGen)
  ?buildStateFromDecoded(
    BuildStateSpec(
      volId: st.id,
      maxBytes: st.arena.maxBytes,
      maxKeys: st.maxKeys,
      genBase: nextGenBase,
      hasSnap: snapBuf.len > 0,
      bindSeq: addr st.nextBindSeq,
    ),
    decSnap,
    decodedWal.frames,
    nextArena,
    nextEntries,
    builtSeq,
  )

  # Precondition: `recoverFromBuffersLocked` runs strictly on RAM volumes (`st.dir.len == 0`).
  doAssert st.dir.len == 0
  swapInStateLocked(
    st,
    nextArena,
    nextEntries,
    SwapStateMeta(
      builtSeq: builtSeq,
      snapBase: SnapBase(
        size: int64(snapBuf.len),
        crc: storedSnapshotCrc(snapBuf),
        lineageId: decSnap.lineageId,
        lastFrameSeq: snapSeq,
      ),
      walSize: int64(outValidWalLen),
    ),
  )
  adoptLineageLocked(st, decSnap.lineageId, decodedWal.lineageId)
  for f in decodedWal.frames:
    if f.fileOff + int64(f.frameLen) <= int64(outValidWalLen):
      let start = int(f.fileOff)
      recordWalFrameOffsetLocked(st, f.seqNo, f.fileOff,
        walBuf.toOpenArray(start, start + f.frameLen - 1))
  ok((st.writtenFrameSeq, decodedWal.truncatedTail))

# --- Atomic int64 counter codec ----------------------------------------------

const CounterBytes = 8
  ## The value of an `inc` counter is one little-endian `int64` of 8 bytes.

func decodeCounterLE(p: ptr UncheckedArray[byte]): int64 {.inline.} =
  cast[int64](loadU64LE(p.toOpenArray(0, CounterBytes - 1), 0))

func encodeCounterLE(x: int64): array[CounterBytes, byte] {.inline.} =
  storeU64LE(result, 0, cast[uint64](x))

func addCounterChecked(cur, delta: int64): Result[int64, CowError] {.inline.} =
  ## `cur + delta`, or `cowInvalidArg` if the sum is not in `int64`.
  if (delta > 0 and cur > high(int64) - delta) or (delta < 0 and cur < low(int64) - delta):
    return err(cowErr(cowInvalidArg, "inc overflows int64: " & $cur & " + " & $delta))
  ok(cur + delta)

proc readCounterLocked(
    st: ptr VolumeState, key: string, outVal: var int64, outVer: ptr uint64 = nil
): Result[bool, CowError] {.gcsafe.} =
  ## Caller holds `st.writeLock` and `st.lock`. Reads the live `inc` counter
  ## for `key` into `outVal` (and its version into `outVer` if non-nil) and
  ## returns `true`, or sets `0` and returns `false` if absent. Returns
  ## `cowInvalidArg` if the value is not 8 bytes, or `cowBitRot` on checksum
  ## mismatch.
  outVal = 0'i64
  if not outVer.isNil:
    outVer[] = 0'u64
  var ent: LiveEntry
  if not st.entries.tryGet(key, ent):
    return ok(false)
  if ent.size != uint32(CounterBytes):
    return err(
      cowErr(
        cowInvalidArg,
        "inc needs an 8-byte int64 value, but the key holds " & $ent.size & " bytes",
      )
    )
  let hdr = st.arena.slots[int(ent.slot)].hdr
  # Never compute a fresh checksum over damaged block bytes.
  ?verifyBlockLocked(st, hdr)
  outVal = decodeCounterLE(dataPtr(hdr))
  if not outVer.isNil:
    outVer[] = ent.version
  ok(true)
