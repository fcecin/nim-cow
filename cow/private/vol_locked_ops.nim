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

func liveEntryFor(h: BlockRef, version: uint64): LiveEntry {.inline.} =
  LiveEntry(slot: h.slot, gen: h.gen, version: version, size: h.len)

proc verifyBlockLocked(st: ptr VolumeState, hdr: ptr BlockHeader): Result[void, CowError] =
  # A write must never give damaged bytes a new checksum, even with
  # verifyOnRead disabled.
  if crc32c(dataPtr(hdr), int(hdr.len)) != hdr.crc:
    inc st.bitRotDetected
    return err(blockBitRotErr())
  ok()

proc applyPatchToArena(
    arena: var BlockArena,
    entries: var BTree[string, LiveEntry],
    key: string,
    offset: int64,
    delta: openArray[byte],
    modRev: ptr uint64,
    maxKeys: uint64,
    maxBytes = 0'u64,
    reserved: ptr ReservedBlock = nil,
): Result[BlockRef, CowError] {.gcsafe.} =
  let arenaCtx = addr arena
  var oldEnt: LiveEntry
  if not entries.tryGet(key, oldEnt):
    ?checkNewKeyQuota(maxKeys, uint64(entries.len), existed = false)
    if maxBytes > 0'u64 and reserved.isNil:
      if offset >= 0'i64:
        let endPos = addSatRam(uint64(offset), uint64(delta.len))
        var extra = addSatRam(endPos, BlockMetaRamBytes)
        extra = addSatRam(extra, arena.nextSlotCapGrowth())
        extra = addSatRam(extra, keyHeapRamBytes(key, AllocOverheadBytes))
        extra = addSatRam(extra, entries.estimateInsertNodeRam(key, AllocOverheadBytes))
        ?checkOfflineRamQuota(arena, entries, maxBytes, extra)
    let h = ?arena.allocZeroPaddedBlock(offset, delta, reserved)
    var dummy: LiveEntry
    discard entries.putCow(
      key,
      liveEntryFor(h, takeModRev(modRev)),
      dummy,
      arenaCtx,
      arenaRetainEntry,
      arenaReleaseEntry,
    )
    return ok(h)
  if maxBytes > 0'u64 and reserved.isNil:
    let oldHdr = arena.slots[int(oldEnt.slot)].hdr
    let endPos = if offset >= 0'i64: addSatRam(uint64(offset), uint64(delta.len)) else: 0'u64
    let newLen = max(uint64(oldHdr.len), endPos)
    let inPlace = oldHdr.logicalRefs == 1 and oldHdr.readerRefs == 0 and newLen == uint64(oldHdr.len)
    var extra = entries.estimateInsertNodeRam(key, AllocOverheadBytes)
    if not inPlace:
      extra = addSatRam(extra, addSatRam(newLen, BlockMetaRamBytes))
      extra = addSatRam(extra, arena.nextSlotCapGrowth())
    ?checkOfflineRamQuota(arena, entries, maxBytes, extra)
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
    liveEntryFor(newH, takeModRev(modRev)),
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
    outExisted: ptr bool = nil,
    outVersion: ptr uint64 = nil,
): Result[BlockRef, CowError] {.gcsafe.} =
  ## Allocates a block in `st.arena` (using `reserved` when non-nil), inserts
  ## its `LiveEntry` into `st.entries`, and releases any replaced arena slot.
  ## Caller holds `st.writeLock` and `st.lock`.
  let hRes = st.arena.allocBlock(data, reserved)
  if hRes.isErr:
    if hRes.error.kind == cowFull and st.liveSnapshotCount > 0 and hRes.error.osCode == 0:
      return err(volFullWithSnapsErr(st.liveSnapshotCount))
    return err(hRes.error)
  let h = hRes.value
  if not outExisted.isNil:
    outExisted[] = key in st.entries
  let ver = takeModRev(addr st.nextModRev)
  if not outVersion.isNil:
    outVersion[] = ver
  putLiveEntry(st.arena, st.entries, key, liveEntryFor(h, ver))
  ok(h)

proc applyOpTo(
    arena: var BlockArena,
    entries: var BTree[string, LiveEntry],
    volId: uint32,
    op: WalOp,
    modRev: ptr uint64,
    maxKeys: uint64 = 0'u64,
    maxBytes: uint64 = 0'u64,
    reserved: ptr ReservedBlock = nil,
): Result[BlockRef, CowError] {.gcsafe.} =
  ## Applies `op` to `(arena, entries)`. Each mutating op takes a monotonic
  ## modification revision from `modRev`. If `reserved` holds block memory from
  ## `stageOpAllocs`, a new value block uses it, so the op cannot fail because
  ## `malloc` fails.
  case op.kind
  of CowOpKind.Put:
    var oldEnt: LiveEntry
    let existed = entries.tryGet(op.key, oldEnt)
    ?checkNewKeyQuota(maxKeys, uint64(entries.len), existed)
    if maxBytes > 0'u64 and reserved.isNil:
      let need = uint64(op.data.len)
      var extra = 0'u64
      if need > 0'u64 or not arena.hasReusableEmptySlot():
        extra = addSatRam(need, BlockMetaRamBytes)
        extra = addSatRam(extra, arena.nextSlotCapGrowth())
      if not existed:
        extra = addSatRam(extra, keyHeapRamBytes(op.key, AllocOverheadBytes))
      extra = addSatRam(extra, entries.estimateInsertNodeRam(op.key, AllocOverheadBytes))
      ?checkOfflineRamQuota(arena, entries, maxBytes, extra)
    let h = ?arena.allocBlock(op.data, reserved)
    putLiveEntry(arena, entries, op.key, liveEntryFor(h, takeModRev(modRev)))
    ok(h)
  of CowOpKind.Patch:
    applyPatchToArena(arena, entries, op.key, op.offset, op.data, modRev, maxKeys, maxBytes, reserved)
  of CowOpKind.Clone:
    let dstKey = cloneDstKey(op)
    var srcEnt: LiveEntry
    if not entries.tryGet(op.key, srcEnt):
      return err(volSrcKeyNotFoundErr())
    var oldDst: LiveEntry
    let existed = entries.tryGet(dstKey, oldDst)
    ?checkNewKeyQuota(maxKeys, uint64(entries.len), existed)
    if maxBytes > 0'u64 and reserved.isNil:
      var extra = if existed: 0'u64 else: keyHeapRamBytes(dstKey, AllocOverheadBytes)
      extra = addSatRam(extra, entries.estimateInsertNodeRam(dstKey, AllocOverheadBytes))
      ?checkOfflineRamQuota(arena, entries, maxBytes, extra)
    arena.retainSlot(srcEnt.slot)
    putLiveEntry(
      arena, entries, dstKey,
      LiveEntry(slot: srcEnt.slot, gen: srcEnt.gen, version: takeModRev(modRev), size: srcEnt.size),
    )
    ok(entryHandle(volId, srcEnt))
  of CowOpKind.Del:
    discard delLiveEntry(arena, entries, op.key)
    ok(BlockRef())
  of CowOpKind.DelRange:
    # Delete in bounded 64-key chunks so a large DelRange never materializes
    # all K deleted keys into one giant GC `seq` while holding `st.lock`.
    const DelRangeChunk = 64
    let hasStop = delRangeHasStop(op)
    let stopKey = delRangeStopKey(op)
    var chunk = newSeqOfCap[string](DelRangeChunk)
    while true:
      chunk.setLen(0)
      var cur = initBorrowedCursor[string, LiveEntry](entries.rootNode)
      if cur.seek(op.key):
        while cur.valid and chunk.len < DelRangeChunk:
          if hasStop and cur.cmpKey(stopKey) >= 0:
            break
          chunk.add(cur.key())
          discard cur.next()
      if chunk.len == 0:
        break
      for k in chunk:
        discard delLiveEntry(arena, entries, k)
    ok(BlockRef())

proc collectSlotRef(ctx: pointer, ent: LiveEntry) {.gcsafe, raises: [].} =
  cast[ptr CVec[uint32]](ctx)[].add(ent.slot)

proc batchRetainSlots(st: ptr VolumeState, slots: var CVec[uint32]) {.gcsafe.} =
  ## Retains `slots` in bounded `ArenaReleaseBatch` brief `st.lock` holds,
  ## yielding between batches so Linux NPTL futex barging never starves readers.
  ## Caller holds `writeLock`.
  var i = 0
  while i < slots.len:
    let stop = min(slots.len, i + ArenaReleaseBatch)
    withLock st.lock:
      for j in i ..< stop:
        st.arena.retainSlot(slots[j])
    if stop < slots.len:
      yieldBetweenReleaseBatches()
    i = stop

proc batchReleaseSlots(st: ptr VolumeState, slots: var CVec[uint32], epoch: uint64) {.inline, gcsafe.} =
  ## Releases `slots` in bounded 64-slot brief `st.lock` holds with unlocked `freeHeader`.
  batchReleaseSlotsUnlocked(st, slots, epoch)

proc delRangeOnWorkTree(
    workTree: var BTree[string, LiveEntry],
    startKey: string,
    hasStop: bool,
    stopKey: string,
    retainedSlots, releasedSlots: ptr CVec[uint32],
) {.gcsafe.} =
  ## Deletes `[startKey, stopKey)` from private CoW clone `workTree` strictly
  ## outside `st.lock`, recording path-copy retains and removed slots.
  const DelRangeChunk = 64
  var chunk = newSeqOfCap[string](DelRangeChunk)
  while true:
    chunk.setLen(0)
    var cur = initBorrowedCursor[string, LiveEntry](workTree.rootNode)
    if cur.seek(startKey):
      while cur.valid and chunk.len < DelRangeChunk:
        if hasStop and cur.cmpKey(stopKey) >= 0:
          break
        chunk.add(cur.key())
        discard cur.next()
    if chunk.len == 0:
      break
    for k in chunk:
      var removed: LiveEntry
      if workTree.delCow(k, removed, retainedSlots, collectSlotRef, nil):
        releasedSlots[].add(removed.slot)

func opsCanUseUnlockedDelRange(ops: openArray[WalOp], maxBytes: uint64): bool {.inline.} =
  ## Returns `true` when `ops` contains at least one `DelRange`, every op is
  ## in `{Put, Del, DelRange}`, and either `maxBytes == 0` or no `Put` follows
  ## a `DelRange` (so `[Put catalog, DelRange oldGen]` index swaps still run
  ## unlocked, while tight-quota `[DelRange, Put]` batches run sequentially so
  ## deleted blocks free before new allocations and `liveBytes <= maxBytes`).
  var hasDelRange = false
  for op in ops:
    case op.kind
    of CowOpKind.DelRange:
      hasDelRange = true
    of CowOpKind.Put:
      if hasDelRange and maxBytes > 0'u64:
        return false
    of CowOpKind.Del:
      discard
    of CowOpKind.Patch, CowOpKind.Clone:
      return false
  hasDelRange

const UnlockedTreeMinOps = 256
  ## Without `maxBytes`, a single `{Put, Del, DelRange}` batch or combined
  ## group-commit batch of at least this many ops builds its CoW B-tree outside
  ## `st.lock` so readers never stall.

func opsCanUseUnlockedTree(ops: openArray[WalOp], maxBytes: uint64): bool {.inline.} =
  ## True when a `{Put, Del, DelRange}` batch should build its B-tree outside
  ## `st.lock`: any qualifying `DelRange` batch, or a large batch
  ## (`>= UnlockedTreeMinOps` ops) without `maxBytes` quota or `Patch`/`Clone`.
  if opsCanUseUnlockedDelRange(ops, maxBytes):
    return true
  if ops.len < UnlockedTreeMinOps or maxBytes > 0'u64:
    return false
  for op in ops:
    if op.kind in {CowOpKind.Patch, CowOpKind.Clone}:
      return false
  true

type PreparedUnlockedBatch = object
  workTree: BTree[string, LiveEntry]
  epoch: uint64
  retainedSlots: CVec[uint32]
  releasedSlots: CVec[uint32]

proc beginUnlockedWorkTree(
    st: ptr VolumeState, prep: var PreparedUnlockedBatch
) {.gcsafe.} =
  ## Pins a shallow clone of `st.entries` under `st.lock` so the caller (holding
  ## `st.writeLock`) can build a replacement persistent CoW B-tree outside `st.lock`.
  withLock st.lock:
    prep.workTree = cloneShallow(st.entries)
    prep.epoch = st.stateEpoch

proc allocPutHandlesBatched(
    st: ptr VolumeState,
    ops: openArray[WalOp],
    staged: var seq[ReservedBlock],
    stagedBase: int,
    putHandles: var seq[BlockRef],
): Result[void, CowError] {.gcsafe.} =
  ## Installs `Put` block slots for `ops` in bounded `ArenaReleaseBatch`
  ## `st.lock` holds, rolling back all allocated slots on error.
  putHandles.setLen(ops.len)
  var allocErr = Opt.none(CowError)
  var i = 0
  while i < ops.len and allocErr.isNone:
    let stop = min(ops.len, i + ArenaReleaseBatch)
    withLock st.lock:
      for j in i ..< stop:
        if ops[j].kind == CowOpKind.Put:
          let si = stagedBase + j
          let resPtr = if si < staged.len: addr staged[si] else: nil
          let hRes = st.arena.allocBlock(ops[j].data, reserved = resPtr)
          if hRes.isErr:
            allocErr = Opt.some(hRes.error)
            for k in 0 ..< j:
              if ops[k].kind == CowOpKind.Put:
                st.arena.releaseSlot(putHandles[k].slot)
            break
          putHandles[j] = hRes.value
    if allocErr.isNone and stop < ops.len:
      yieldBetweenReleaseBatches()
    i = stop
  if allocErr.isSome:
    return err(allocErr.get())
  ok()

proc applyOpsToUnlockedWorkTree(
    st: ptr VolumeState,
    ops: openArray[WalOp],
    putHandles: openArray[BlockRef],
    prep: var PreparedUnlockedBatch,
) {.gcsafe.} =
  ## Applies `{Put, Del, DelRange}` `ops` (whose `Put` handles were installed
  ## by `allocPutHandlesBatched`) onto `prep.workTree` strictly outside `st.lock`.
  for i, op in ops:
    case op.kind
    of CowOpKind.Put:
      let h = putHandles[i]
      let ver = takeModRev(addr st.nextModRev)
      var replaced: LiveEntry
      if prep.workTree.putCow(
        op.key, liveEntryFor(h, ver), replaced,
        addr prep.retainedSlots, collectSlotRef, nil,
      ):
        prep.releasedSlots.add(replaced.slot)
    of CowOpKind.Del:
      var removed: LiveEntry
      if prep.workTree.delCow(
        op.key, removed, addr prep.retainedSlots, collectSlotRef, nil
      ):
        prep.releasedSlots.add(removed.slot)
    of CowOpKind.DelRange:
      delRangeOnWorkTree(
        prep.workTree, op.key, delRangeHasStop(op), delRangeStopKey(op),
        addr prep.retainedSlots, addr prep.releasedSlots,
      )
    else:
      discard

proc applySinglePutToUnlockedWorkTree(
    st: ptr VolumeState,
    key: string,
    h: BlockRef,
    prep: var PreparedUnlockedBatch,
    outExisted: var bool,
) {.inline, gcsafe.} =
  ## Applies a single pre-installed `Put` handle onto `prep.workTree` strictly
  ## outside `st.lock` (used when coalescing `gckPut` alongside large batches).
  let ver = takeModRev(addr st.nextModRev)
  var replaced: LiveEntry
  outExisted = prep.workTree.putCow(
    key, liveEntryFor(h, ver), replaced,
    addr prep.retainedSlots, collectSlotRef, nil,
  )
  if outExisted:
    prep.releasedSlots.add(replaced.slot)

proc finishUnlockedWorkTreeBuild(
    st: ptr VolumeState, prep: var PreparedUnlockedBatch
) {.inline, gcsafe.} =
  ## Applies collected path-copy `retainSlot`s in `ArenaReleaseBatch` holds.
  batchRetainSlots(st, prep.retainedSlots)
  prep.retainedSlots.freeVec()

proc buildUnlockedBatchWorkTree(
    st: ptr VolumeState,
    ops: openArray[WalOp],
    staged: var seq[ReservedBlock],
    prep: var PreparedUnlockedBatch,
    stagedBase = 0,
): Result[void, CowError] {.gcsafe.} =
  ## Builds the post-batch persistent CoW B-tree strictly OUTSIDE `st.lock`
  ## (caller holds `writeLock` so `st.entries` is constant while concurrent
  ## readers continue unblocked). Installs `Put` block slots in bounded
  ## `ArenaReleaseBatch` lock holds (O(1) per pre-filled block), runs all
  ## `Put`/`Del`/`DelRange` on a shallow clone, and applies path-copy
  ## `retainSlot`s in `ArenaReleaseBatch` batches before returning `prep` ready
  ## for an O(1) root swap under `st.lock`.
  var putHandles: seq[BlockRef]
  ?allocPutHandlesBatched(st, ops, staged, stagedBase, putHandles)
  beginUnlockedWorkTree(st, prep)
  applyOpsToUnlockedWorkTree(st, ops, putHandles, prep)
  finishUnlockedWorkTreeBuild(st, prep)
  ok()

proc finishUnlockedBatchCleanup(
    st: ptr VolumeState,
    prep: var PreparedUnlockedBatch,
    oldRoot: BTreeNode[string, LiveEntry],
) {.gcsafe.} =
  ## Releases removed slots and detached previous root strictly outside `st.lock`.
  batchReleaseSlots(st, prep.releasedSlots, prep.epoch)
  prep.releasedSlots.freeVec()
  reclaimDetachedRootUnlocked(st, oldRoot, prep.epoch)

proc refreshEventLiveBytes(st: ptr VolumeState, ev: var VolumeWriteEvent) {.gcsafe.} =
  ## Refreshes `ev.liveBytes` after `finishUnlockedBatchCleanup` released dead
  ## slots so `onWrite` observes post-delete arena bytes. Caller holds `writeLock`.
  withLock st.lock:
    ev.liveBytes = st.arena.liveBytes

proc applyOpLocked(
    st: ptr VolumeState, op: WalOp, reserved: ptr ReservedBlock = nil
): Result[BlockRef, CowError] {.inline, gcsafe.} =
  applyOpTo(st.arena, st.entries, st.id, op, addr st.nextModRev, st.maxKeys, 0'u64, reserved)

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
  ## already enforced `maxKeys` and `maxBytes` before staging).
  applyPatchToArena(st.arena, st.entries, key, offset, delta, addr st.nextModRev, 0'u64, 0'u64, reserved)

type
  BuildStateSpec = object
    volId: uint32
    maxBytes: uint64
    maxKeys: uint64
    genBase: uint64
    hasSnap: bool

  SwapStateMeta = object
    builtSeq: uint64
    builtModRev: uint64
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
) {.inline, gcsafe.} =
  ## Binds `key` to deduplicated snapshot block `blockRefs[blockIdx]`, retaining
  ## shared slots and recording first use in `blockUsed`.
  let h = blockRefs[blockIdx]
  if blockUsed[blockIdx]:
    arena.retainSlot(h.slot)
  else:
    blockUsed[blockIdx] = true
  putLiveEntry(arena, entries, key, liveEntryFor(h, version))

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
    builtModRev: var uint64,
): Result[void, CowError] {.gcsafe.} =
  ## Replays decoded snapshot + WAL frames into fresh temporary `(outArena, outEntries)`
  ## so any quota (`cowFull`) or replay error leaves the live volume 100% untouched.
  if spec.hasSnap and spec.maxKeys > 0'u64 and uint64(decSnap.entries.len) > spec.maxKeys:
    return err(volMaxKeysErr())
  outArena = initArena(spec.volId, maxBytes = spec.maxBytes, genBase = spec.genBase)
  outEntries = initBTree[string, LiveEntry]()
  builtSeq = if spec.hasSnap: decSnap.lastFrameSeq else: 0'u64
  builtModRev = if spec.hasSnap: decSnap.modRev else: 0'u64

  if spec.hasSnap:
    var blockRefs = newSeqOfCap[BlockRef](decSnap.blocks.len)
    var blockUsed = newSeq[bool](decSnap.blocks.len)
    for b in decSnap.blocks:
      if spec.maxBytes > 0'u64:
        let need = uint64(b.len)
        var extra = 0'u64
        if need > 0'u64 or not outArena.hasReusableEmptySlot():
          extra = addSatRam(need, BlockMetaRamBytes)
          extra = addSatRam(extra, outArena.nextSlotCapGrowth())
        let qr = checkOfflineRamQuota(outArena, outEntries, spec.maxBytes, extra)
        if qr.isErr:
          outEntries.clear()
          outArena.destroyArena()
          return err(snapLoadBlockErr(qr.error))
      let hRes = outArena.allocBlock(b)
      if hRes.isErr:
        outEntries.clear()
        outArena.destroyArena()
        return err(snapLoadBlockErr(hRes.error))
      blockRefs.add(hRes.value)
    for e in decSnap.entries:
      if e.version > builtModRev:
        builtModRev = e.version
      if spec.maxBytes > 0'u64:
        let extra = addSatRam(
          keyHeapRamBytes(e.key, AllocOverheadBytes),
          outEntries.estimateInsertNodeRam(e.key, AllocOverheadBytes),
        )
        let qr = checkOfflineRamQuota(outArena, outEntries, spec.maxBytes, extra)
        if qr.isErr:
          outEntries.clear()
          outArena.destroyArena()
          return err(snapLoadBlockErr(qr.error))
      installSnapshotEntry(
        outArena, outEntries, blockRefs, blockUsed,
        e.key, e.version, int(e.blockIdx),
      )
    releaseUnusedSnapshotBlocks(outArena, blockRefs, blockUsed)

  for frame in walFrames:
    for op in frame.ops:
      let r = applyOpTo(
        outArena, outEntries, spec.volId, op, addr builtModRev, spec.maxKeys, spec.maxBytes
      )
      if r.isErr:
        outEntries.clear()
        outArena.destroyArena()
        return err(walReplayFrameErr(r.error, frame.seqNo))
    builtSeq = frame.seqNo
  ok()

proc recordWalFrameOffsetLocked(
    st: ptr VolumeState, seqNo: uint64, fileOff: int64, frame: openArray[byte]
) {.inline, gcsafe.} =
  st.walFrameIndex.addUnzeroed(WalFrameIndexEntry(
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

type DetachedSwapState = object
  ## Old state detached in O(1) under `st.lock` during a wholesale state swap so
  ## O(N) B-tree, snapshot, and arena deallocation runs outside `st.lock`.
  entries: BTree[string, LiveEntry]
  arena: BlockArena
  snaps: CVec[SnapSlot]
  active: bool

proc reclaimDetachedSwapUnlocked(
    st: ptr VolumeState, detached: var DetachedSwapState
) {.gcsafe.} =
  ## Frees `detached` strictly outside `st.lock`. When in-flight readers still
  ## hold blocks from `detached.arena`, retires blocks in `ArenaReleaseBatch` batches under
  ## brief `st.lock` holds and frees dead `BlockHeader`s outside the lock.
  if not detached.active:
    return
  detached.active = false
  detached.entries.clear()
  for i in 0 ..< detached.snaps.len:
    let sd = detached.snaps[i].data
    if not sd.isNil:
      releaseSnapMem(sd)
  detached.snaps.freeVec()
  if detached.arena.activeReaderPins <= 0 or st.isNil:
    detached.arena.destroyArena()
    return
  detached.arena.emptySlot = -1'i32
  var i = 0
  let total = detached.arena.slots.len
  while i < total:
    let stop = min(total, i + ArenaReleaseBatch)
    var toFree: array[ArenaReleaseBatch, ptr BlockHeader]
    var nFree = 0
    withLock st.lock:
      for j in i ..< stop:
        let hdr = detached.arena.slots[j].hdr
        if not hdr.isNil:
          hdr.logicalRefs = DetachedRefs
          detached.arena.slots[j].retired = true
          detached.arena.slots[j].countedRetired = false
          if hdr.readerRefs <= 0:
            toFree[nFree] = hdr
            inc nFree
          detached.arena.slots[j].hdr = nil
    for k in 0 ..< nFree:
      cFree(toFree[k])
    if stop < total:
      yieldBetweenReleaseBatches()
    i = stop
  detached.arena.slots.freeVec()
  detached.arena.freeSlots.freeVec()
  detached.arena.liveBlocks = 0
  detached.arena.liveBytes = 0'u64
  detached.arena.retiredBytes = 0'u64
  detached.arena.activeReaderPins = 0

proc swapInStateLocked(
    st: ptr VolumeState,
    nextArena: var BlockArena,
    nextEntries: var BTree[string, LiveEntry],
    meta: SwapStateMeta,
    outDetached: ptr DetachedSwapState = nil,
) {.gcsafe.} =
  ## Atomically installs a fully-built `(nextArena, nextEntries)` into `st`,
  ## retiring old slots safely (leaving any in-flight `readView` pins alive for
  ## `unpinReader` to free with zero UAF or leaks). When `outDetached` is
  ## non-nil, detaches the old B-tree, snapshots, and arena in O(1) so the
  ## caller frees them via `reclaimDetachedSwapUnlocked` outside `st.lock`.
  inc st.stateEpoch
  st.activeRootPins = 0
  if not outDetached.isNil:
    outDetached[].entries = move(st.entries)
    outDetached[].snaps = st.snapshots
    zeroMem(addr st.snapshots, sizeof(st.snapshots))
    st.freeSnapSlots.clear()
    st.liveSnapshotCount = 0
    copyMem(addr outDetached[].arena, addr st.arena, sizeof(BlockArena))
    zeroMem(addr st.arena, sizeof(BlockArena))
    outDetached[].active = true
  else:
    st.entries.clear()
    clearSnapshotsLocked(st)
    st.arena.retireAndDetach()
  st.pendingOps.clear()
  copyMem(addr st.arena, addr nextArena, sizeof(BlockArena))
  zeroMem(addr nextArena, sizeof(BlockArena))
  st.entries = move(nextEntries)
  st.writtenFrameSeq = meta.builtSeq
  st.nextModRev = meta.builtModRev
  st.snapBase = meta.snapBase
  st.walSize = meta.walSize
  st.walPoisoned = false
  markWalSyncedLocked(st)
  st.autoCompactFailedAtWalBytes = 0'i64
  st.walFrameIndex.clear()
  st.walFrameIndex.shrinkToFit(minCap = 256)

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
  var builtModRev = 0'u64
  let nextGenBase = nextGenBase(st.arena.maxGen)
  ?buildStateFromDecoded(
    BuildStateSpec(
      volId: st.id,
      maxBytes: st.arena.maxBytes,
      maxKeys: st.maxKeys,
      genBase: nextGenBase,
      hasSnap: snapBuf.len > 0,
    ),
    decSnap,
    decodedWal.frames,
    nextArena,
    nextEntries,
    builtSeq,
    builtModRev,
  )

  # Precondition: `recoverFromBuffersLocked` runs strictly on RAM volumes (`st.dir.len == 0`).
  doAssert st.dir.len == 0
  swapInStateLocked(
    st,
    nextArena,
    nextEntries,
    SwapStateMeta(
      builtSeq: builtSeq,
      builtModRev: builtModRev,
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
