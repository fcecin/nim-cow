# ==============================================================================
# Volume Internal State, Registry, Snapshots, Pending WAL & Disk I/O Helpers
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility; zero extra exports).
#
# Invariants:
# - Lock hierarchy: `writeLock` (outer, disk I/O & sync) -> `st.lock` (brief RAM
#   pointer/refcount swaps). `groupLock` is a disjoint leaf lock (group-commit queue
#   only) and is never nested with `writeLock` or `st.lock`.
# - All `VolumeState` structures live in off-GC libc memory (`cmem`) so OS threads
#   share handles without GC aliasing; refcount drop to 0 triggers teardown.
# - Helpers suffixed `Locked` require `st.lock`; `*Io` helpers perform pure OS
#   file I/O without acquiring `st.lock` themselves (called unlocked on hot
#   paths, and under lock only on serialized recovery/fallback paths).
# ==============================================================================

# --- Arena <-> Persistent CoW BTree value refcount hooks ---------------------

proc arenaRetainEntry(ctx: pointer, ent: LiveEntry) {.gcsafe, raises: [].} =
  cast[ptr BlockArena](ctx)[].retainSlot(ent.slot)

proc arenaReleaseEntry(ctx: pointer, ent: LiveEntry) {.gcsafe, raises: [].} =
  cast[ptr BlockArena](ctx)[].releaseSlot(ent.slot)

# --- B-tree slot lookup helper -----------------------------------------------

proc findKeyForSlot(root: BTreeNode[string, LiveEntry], slot: uint32): Opt[string] {.gcsafe.} =
  ## Scans `root` without copying intermediate keys and returns the first key
  ## bound to arena `slot`, if any.
  var cur = initBorrowedCursor[string, LiveEntry](root)
  discard cur.seekFirst()
  while cur.valid:
    if cur.val().slot == slot:
      return Opt.some(cur.key())
    discard cur.next()
  Opt.none(string)

# --- Process-global volume registry (100% libc memory, gcsafe) ---------------

var gVolRegistry: HandleRegistry[VolumeState]
initRegistry(gVolRegistry)

proc allocAndRegisterVolume(st: ptr VolumeState): uint32 {.gcsafe.} =
  ## Atomically allocates a non-zero, non-colliding `volId` and registers `st`.
  result = gVolRegistry.register(st, addr st.handleRefs)
  st.id = result
  st.arena.volId = result

proc unregisterVolume(volId: uint32) {.gcsafe.} =
  gVolRegistry.unregister(volId)

# --- Libc-backed snapshot, reader-pin & namespace-lock helpers ---------------

proc retainSnapMem(sd: SnapData) {.inline, gcsafe.} =
  if not sd.isNil:
    discard sd.memRefs.fetchAdd(1, moRelaxed)

proc releaseSnapMem(sd: SnapData) {.gcsafe.} =
  if not sd.isNil:
    if sd.memRefs.fetchSub(1, moAcquireRelease) == 1:
      # If `sd.root` is still non-nil (e.g. cursor outlived Volume.close/crash),
      # release the B-tree nodes without touching the already-reset arena.
      if not sd.root.isNil:
        releaseNode(sd.root)
        sd.root = nil
      cFree(sd)

proc findSnapLocked(st: ptr VolumeState, slotIdx: uint32, snapId: uint64): SnapData {.inline, gcsafe.} =
  ## O(1) indexed lookup in the snapshot slot table.
  let idx = int(slotIdx)
  if idx >= 0 and idx < st.snapshots.len and st.snapshots[idx].id == snapId:
    return st.snapshots[idx].data
  nil

proc takeSnapshotLocked(
    st: ptr VolumeState
): tuple[snapId: uint64, slot: uint32, data: SnapData] {.gcsafe.} =
  ## True **O(1)** snapshot: atomically increments the CoW B-tree root refCount
  ## and stores the entry in an O(1)-indexed slot table.
  inc st.nextSnapId
  let snapId = st.nextSnapId
  let data = cast[SnapData](cCalloc(1, sizeof(SnapDataObj)))
  retainNode(st.entries.rootNode)
  data.root = st.entries.rootNode
  data.count = st.entries.len
  data.openedAtNs = getMonoTime().ticks
  data.frameSeq = st.writtenFrameSeq
  data.releasedByUser = false
  data.activeCursors = 0
  data.memRefs.store(1, moRelaxed)
  var slotIdx: uint32
  if st.freeSnapSlots.len > 0:
    slotIdx = st.freeSnapSlots.pop()
    st.snapshots[int(slotIdx)] = SnapSlot(id: snapId, data: data)
  else:
    slotIdx = uint32(st.snapshots.len)
    st.snapshots.add(SnapSlot(id: snapId, data: data))
  inc st.liveSnapshotCount
  (snapId, slotIdx, data)

proc collectDeadSlot(ctx: pointer, ent: LiveEntry) {.gcsafe, raises: [].} =
  cast[ptr CVec[uint32]](ctx)[].add(ent.slot)

const ArenaReleaseBatch = 64

when defined(posix) and compileOption("threads"):
  proc cowSchedYield(): cint {.importc: "sched_yield", header: "<sched.h>", gcsafe, raises: [].}

proc yieldBetweenReleaseBatches() {.inline, gcsafe.} =
  when defined(posix) and compileOption("threads"):
    discard cowSchedYield()

proc batchReleaseSlotsUnlocked(
    st: ptr VolumeState, slots: var CVec[uint32], epoch: uint64
) {.gcsafe.} =
  ## Releases `slots` in bounded 64-slot brief `st.lock` holds, deferring libc
  ## `freeHeader` outside `st.lock` and yielding between batches so Linux NPTL
  ## futex barging never starves concurrent readers during heavy teardown.
  if slots.len == 0 or st.isNil:
    return
  var toFree: array[ArenaReleaseBatch, ptr BlockHeader]
  var i = 0
  while i < slots.len:
    let stop = min(slots.len, i + ArenaReleaseBatch)
    var nFree = 0
    withLock st.lock:
      if st.closed or st.stateEpoch != epoch:
        return
      for j in i ..< stop:
        let hdr = st.arena.releaseSlotDeferred(slots[j])
        if not hdr.isNil:
          toFree[nFree] = hdr
          inc nFree
    for k in 0 ..< nFree:
      freeHeader(toFree[k])
    if stop < slots.len:
      yieldBetweenReleaseBatches()
    i = stop

template collectDeadBlocks(
    st: ptr VolumeState, dead: var CVec[ptr BlockHeader], body: untyped
) =
  ## Caller holds `st.lock`. Redirects large dead blocks (`>= DeferFreeBytes`)
  ## freed by `releaseSlot`/`unpinReader` into `dead`; call `freeDeadBlocks(dead)`
  ## after releasing `st.lock`.
  st.arena.deadSink = addr dead
  try:
    body
  finally:
    st.arena.deadSink = nil

proc freeDeadBlocks(dead: var CVec[ptr BlockHeader]) {.gcsafe.} =
  for i in 0 ..< dead.len:
    freeHeader(dead[i])
  dead.freeVec()

proc reclaimDetachedRootUnlocked(
    st: ptr VolumeState, root: BTreeNode[string, LiveEntry], epoch: uint64
) {.gcsafe.} =
  ## Frees uniquely-owned CoW B-tree nodes and keys strictly OUTSIDE `st.lock`,
  ## then releases dead arena slots in bounded batches per brief `st.lock` hold
  ## so closing a snapshot after heavy churn never freezes concurrent readers.
  if root.isNil:
    return
  var deadSlots: CVec[uint32]
  defer:
    deadSlots.freeVec()
  releaseNodeCow(root, addr deadSlots, collectDeadSlot)
  batchReleaseSlotsUnlocked(st, deadSlots, epoch)

proc detachSnapshotIfUnusedLocked(
    st: ptr VolumeState,
    slotIdx: uint32,
    snapId: uint64,
    outRoot: var BTreeNode[string, LiveEntry],
    outEpoch: var uint64,
    outSd: var SnapData,
) {.gcsafe.} =
  ## Detaches a snapshot's B-tree root under `st.lock` when both user and
  ## cursors are done, returning `(outRoot, outEpoch, outSd)` so node/key
  ## deallocation runs strictly outside `st.lock`.
  let idx = int(slotIdx)
  if idx < 0 or idx >= st.snapshots.len or st.snapshots[idx].id != snapId:
    return
  let sd = st.snapshots[idx].data
  if sd.isNil:
    return
  if sd.releasedByUser and sd.activeCursors == 0:
    st.snapshots[idx].id = 0'u64
    st.snapshots[idx].data = nil
    st.freeSnapSlots.add(slotIdx)
    dec st.liveSnapshotCount
    outRoot = sd.root
    sd.root = nil
    outEpoch = st.stateEpoch
    outSd = sd

proc unpinSnapshot(
    st: ptr VolumeState, slotIdx: uint32, snapId: uint64, sd: SnapData
) {.gcsafe.} =
  var deadRoot: BTreeNode[string, LiveEntry] = nil
  var deadEpoch = 0'u64
  var deadSd: SnapData = nil
  if not st.isNil:
    withLock st.lock:
      if not st.closed:
        let curSd = findSnapLocked(st, slotIdx, snapId)
        if not curSd.isNil:
          if curSd.activeCursors > 0:
            dec curSd.activeCursors
          detachSnapshotIfUnusedLocked(st, slotIdx, snapId, deadRoot, deadEpoch, deadSd)
  if not deadRoot.isNil:
    reclaimDetachedRootUnlocked(st, deadRoot, deadEpoch)
  if not deadSd.isNil:
    releaseSnapMem(deadSd)
  releaseSnapMem(sd)

type PinnedSnapshot = object
  ## An internal O(1) MVCC snapshot pinned for unlocked streaming (`compact`,
  ## `backupTo`, `exportSnapshot`, `verify`), together with its frame sequence,
  ## lineage, `modRev`, and `stateEpoch` at pin time. Release with
  ## `unpinSnapshot(st, pin)` (or `unpinSnapshotLocked` +
  ## `releaseSnapMem(pin.sd)`).
  frameSeq: uint64
  lineageId: uint64
  modRev: uint64
  startEpoch: uint64
  snapId: uint64
  snapSlot: uint32
  sd: SnapData

proc pinSnapshotLocked(st: ptr VolumeState): PinnedSnapshot {.gcsafe.} =
  ## Takes an O(1) internal MVCC snapshot already marked `releasedByUser = true`
  ## with one active cursor pin and one retained `SnapData` memRef.
  let (snapId, snapSlot, sd) = takeSnapshotLocked(st)
  sd.releasedByUser = true
  sd.activeCursors = 1
  retainSnapMem(sd)
  PinnedSnapshot(
    frameSeq: st.writtenFrameSeq,
    lineageId: st.lineageId,
    modRev: st.nextModRev,
    startEpoch: st.stateEpoch,
    snapId: snapId,
    snapSlot: snapSlot,
    sd: sd,
  )

proc unpinSnapshot(st: ptr VolumeState, pin: PinnedSnapshot) {.inline, gcsafe.} =
  unpinSnapshot(st, pin.snapSlot, pin.snapId, pin.sd)

const PinBatch = 64
  ## Arena blocks pinned per brief lock hold during unlocked streaming scans.

type
  SnapshotSlotRef = tuple[slot: uint32, gen: uint64]
  PinnedReaderSlot = tuple[slot: uint32, hdr: ptr BlockHeader]

  PinBatchStatus = enum
    pbsOk
    pbsClosed
    pbsEpochChanged
    pbsSlotMissing
    pbsInvalidated

proc pinReaderBatchLocked(
    st: ptr VolumeState,
    slotOrder: openArray[SnapshotSlotRef],
    startIdx, batchLen: int,
    expectedEpoch: uint64,
    checkRetired: bool,
    pinned: var openArray[PinnedReaderSlot],
): PinBatchStatus {.gcsafe.} =
  ## Caller holds `st.lock`. Pins `batchLen` arena blocks for unlocked reading,
  ## rolling back any partial pins if a slot is missing or invalidated.
  if st.closed:
    return pbsClosed
  if st.stateEpoch != expectedEpoch:
    return pbsEpochChanged
  var pinnedCount = 0
  var failStatus = pbsOk
  for b in 0 ..< batchLen:
    let item = slotOrder[startIdx + b]
    let si = int(item.slot)
    if si < 0 or si >= st.arena.slots.len:
      failStatus = pbsSlotMissing
      break
    let sl = st.arena.slots[si]
    if sl.hdr.isNil or (checkRetired and sl.retired) or sl.gen != item.gen:
      failStatus = pbsInvalidated
      break
    inc sl.hdr.readerRefs
    inc st.arena.activeReaderPins
    pinned[pinnedCount] = (item.slot, sl.hdr)
    inc pinnedCount
  if failStatus != pbsOk:
    for u in 0 ..< pinnedCount:
      st.arena.unpinReader(pinned[u].slot, pinned[u].hdr)
  failStatus

proc unpinReaderBatchLocked(
    st: ptr VolumeState,
    pinned: openArray[PinnedReaderSlot],
    batchLen: int,
    bitRot: bool,
) {.inline, gcsafe.} =
  ## Caller holds `st.lock`. Unpins a reader batch and records `bitRotDetected`.
  if bitRot:
    inc st.bitRotDetected
  for b in 0 ..< batchLen:
    st.arena.unpinReader(pinned[b].slot, pinned[b].hdr)

proc clearSnapshotsLocked(st: ptr VolumeState) {.gcsafe.} =
  for i in 0 ..< st.snapshots.len:
    let sd = st.snapshots[i].data
    if not sd.isNil:
      # Do not clear sd.root here — live cursors on other threads may still be
      # reading sd.root lock-free; releaseSnapMem drops sd.root when memRefs==0.
      releaseSnapMem(sd)
  st.snapshots.clear()
  st.freeSnapSlots.clear()
  st.liveSnapshotCount = 0

proc acquireNsExclusive*(box: ptr NsLockBox) {.gcsafe.} =
  ## Internal: acquires exclusive namespace ownership in strict FIFO ticket order
  ## (waits for active shared writers and earlier exclusive callers).
  acquire(box.lock)
  inc box.exclusiveWaiters
  let ticket = box.nextTicket
  inc box.nextTicket
  while box.exclusive or box.sharedCount > 0 or box.sharedGrants > 0 or
      ticket != box.servingTicket:
    wait(box.cond, box.lock)
  dec box.exclusiveWaiters
  box.exclusive = true
  release(box.lock)

proc releaseNsExclusive*(box: ptr NsLockBox) {.gcsafe.} =
  ## Internal: releases exclusive namespace ownership, advances the FIFO ticket,
  ## and grants waiting shared callers one turn before the next exclusive waiter.
  acquire(box.lock)
  box.exclusive = false
  inc box.servingTicket
  box.sharedGrants = box.sharedWaiters
  broadcast(box.cond)
  release(box.lock)

proc acquireNsShared*(box: ptr NsLockBox) {.gcsafe.} =
  ## Internal: acquires shared namespace ownership for optimistic `VolumeTx` writes.
  acquire(box.lock)
  inc box.sharedWaiters
  while box.exclusive or (box.exclusiveWaiters > 0 and box.sharedGrants == 0):
    wait(box.cond, box.lock)
  dec box.sharedWaiters
  if box.sharedGrants > 0:
    dec box.sharedGrants
  inc box.sharedCount
  release(box.lock)

proc releaseNsShared*(box: ptr NsLockBox) {.gcsafe.} =
  ## Internal: releases shared namespace ownership.
  acquire(box.lock)
  dec box.sharedCount
  if box.sharedCount == 0:
    broadcast(box.cond)
  release(box.lock)

var gColWriteDepth {.threadvar.}: int
  ## Collection write-lock nesting depth held by the current thread.

proc colWriteDepth*(): int {.inline, gcsafe.} =
  ## Internal: current thread's nested Collection write depth.
  gColWriteDepth

proc incColWriteDepth*() {.inline, gcsafe.} =
  ## Internal: enters a Collection write scope on the current thread.
  inc gColWriteDepth

proc decColWriteDepth*() {.inline, gcsafe.} =
  ## Internal: exits a Collection write scope on the current thread.
  dec gColWriteDepth

proc usesSyncCommit*(v: Volume, flushNow, sync: bool): bool {.inline, gcsafe.} =
  ## Internal: returns `true` when commits on `v` perform synchronous disk WAL
  ## flushes that benefit from multi-threaded group commit coalescing.
  when compileOption("threads"):
    if v.raw.isNil:
      return false
    withLock v.raw.lock:
      if v.raw.closed or v.raw.dir.len == 0:
        return false
      return v.raw.durability == durSync or (flushNow and sync)
  else:
    false

proc getOrCreateNsLock*(v: Volume, namespace: string): Result[ptr NsLockBox, CowError] {.gcsafe.} =
  ## Internal: returns a libc-backed `ptr NsLockBox` shared by all `Collection`
  ## handles opened on `(v, namespace)`.
  if v.raw.isNil:
    return err(volNilErr())
  withLock v.raw.lock:
    if v.raw.closed:
      return err(volClosedErr())
    for i in 0 ..< v.raw.nsLocks.len:
      if eqCBytesStr(v.raw.nsLocks[i].ns, namespace):
        return ok(v.raw.nsLocks[i].box)
    let box = cast[ptr NsLockBox](cCalloc(1, sizeof(NsLockBox)))
    initLock(box.lock)
    initCond(box.cond)
    v.raw.nsLocks.add(NsLockSlot(ns: initCBytes(namespace), box: box))
    return ok(box)

# --- Pending WAL op buffer helpers (zero Nim heap in VolumeState) ------------

proc clear(p: var PendingOps) {.inline, gcsafe.} =
  p.buf.clear()
  p.count = 0

proc free(p: var PendingOps) {.inline, gcsafe.} =
  p.buf.freeBuf()
  p.count = 0

proc addPut(p: var PendingOps, key: string, data: openArray[byte]) {.inline, gcsafe.} =
  appendRawPutOp(p.buf, key, data)
  inc p.count

proc addPatch(p: var PendingOps, key: string, offset: uint32, delta: openArray[byte]) {.inline, gcsafe.} =
  appendRawPatchOp(p.buf, key, offset, delta)
  inc p.count

proc addDel(p: var PendingOps, key: string) {.inline, gcsafe.} =
  appendRawDelOp(p.buf, key)
  inc p.count

proc addClone(p: var PendingOps, srcKey, dstKey: string) {.inline, gcsafe.} =
  appendRawCloneOp(p.buf, srcKey, dstKey)
  inc p.count

proc addDelRange(p: var PendingOps, startKey: string, hasStop: bool, stopKey: string) {.inline, gcsafe.} =
  appendRawDelRangeOp(p.buf, startKey, hasStop, stopKey)
  inc p.count

proc addEncoded(p: var PendingOps, op: WalOp) {.inline, gcsafe.} =
  appendEncodedOp(p.buf, op)
  inc p.count

proc liveFrameTimestampNs(): int64 {.inline, gcsafe.} =
  ## Returns the `timestampNs` of a new WAL frame. This is the wall-clock
  ## time in nanoseconds since the Unix epoch (UTC). The sequence numbers
  ## give the order of the frames, so a clock step does not change recovery.
  const maxSeconds = high(int64) div 1_000_000_000'i64 - 1'i64
  let t = getTime()
  let seconds = t.toUnix()
  if seconds < -maxSeconds or seconds > maxSeconds:
    return 0'i64 # The time is outside the `int64` nanosecond range, so it is not known.
  seconds * 1_000_000_000'i64 + int64(t.nanosecond)

# --- Hook event constructors -------------------------------------------------

proc makeWriteEventLocked(
    st: ptr VolumeState, kind: VolumeWriteKind, opCount: int
): VolumeWriteEvent {.inline, gcsafe.} =
  VolumeWriteEvent(
    kind: kind,
    opCount: opCount,
    pendingOps: st.pendingOps.count,
    pendingBytes: int64(st.pendingOps.buf.len),
    writtenFrameSeq: st.writtenFrameSeq,
    durableFrameSeq: st.durableFrameSeq,
    walBytes: st.walSize,
    snapshotBytes: st.snapBase.size,
    liveBytes: st.arena.liveBytes,
    maxBytes: st.arena.maxBytes,
    liveSnapshots: st.liveSnapshotCount,
  )

proc makeCompactEventLocked(
    st: ptr VolumeState, autoCompacted: bool
): VolumeCompactEvent {.inline, gcsafe.} =
  VolumeCompactEvent(
    seqNo: st.writtenFrameSeq,
    snapshotBytes: st.snapBase.size,
    liveKeys: st.entries.len,
    liveBlocks: st.arena.liveBlocks,
    liveBytes: st.arena.liveBytes,
    autoCompacted: autoCompacted,
  )

# --- RAM estimation & `maxBytes` quota helpers -------------------------------

func addSatRam(a, b: uint64): uint64 {.inline.} =
  if b >= high(uint64) - a: high(uint64) else: a + b

func btreeLeafRamBytes(): uint64 {.inline.} =
  uint64(leafNodeSize[string, LiveEntry]()) + AllocOverheadBytes

func btreeInternalRamBytes(): uint64 {.inline.} =
  uint64(sizeof(BTreeNodeObj[string, LiveEntry])) + AllocOverheadBytes

proc estimatedDataRamBytes(
    arena: BlockArena, entries: BTree[string, LiveEntry]
): uint64 {.gcsafe.} =
  ## Active RAM bytes held by `(arena, entries)`: non-retired payload bytes,
  ## block headers + allocator overhead, arena slot/free-slot tables, heap keys,
  ## and live B-tree nodes.
  result = arena.activeBytes()
  result = addSatRam(result, uint64(arena.liveBlocks) * BlockMetaRamBytes)
  result = addSatRam(result, uint64(arena.slots.cap) * uint64(sizeof(BlockSlot)))
  result = addSatRam(result, uint64(arena.freeSlots.cap) * uint64(sizeof(uint32)))
  result = addSatRam(
    result, uint64(entries.heapKeyBytes) + uint64(entries.heapKeys) * AllocOverheadBytes
  )
  let leafNodes = uint64(entries.leafNodeCount)
  let internalNodes = uint64(entries.internalNodeCount)
  if leafNodes > 0'u64 or internalNodes > 0'u64:
    result = addSatRam(
      result, leafNodes * btreeLeafRamBytes() + internalNodes * btreeInternalRamBytes()
    )

proc quotaUsedRamLocked(st: ptr VolumeState): uint64 {.gcsafe.} =
  ## Current `estimatedRamBytes` charged against `VolumeConfig.maxBytes`
  ## (including blocks still pinned in RAM by in-flight unlocked readers).
  result = estimatedDataRamBytes(st.arena, st.entries)
  result = addSatRam(result, st.arena.retiredBytes)
  result = addSatRam(
    result, uint64(st.pendingOps.buf.cap) + uint64(st.ramWal.cap) + uint64(st.ramSnap.cap)
  )
  result = addSatRam(
    result, uint64(st.walFrameIndex.cap) * uint64(sizeof(WalFrameIndexEntry))
  )

proc estimatedRamBytesLocked(st: ptr VolumeState): uint64 {.inline, gcsafe.} =
  ## Computes `CowStats.estimatedRamBytes`. The caller holds `st.lock`.
  quotaUsedRamLocked(st)

func nextBufCapGrowth(curLen, curCap: int, addLen: uint64): uint64 {.inline.} =
  ## Exact `CBuf.reserve` capacity increase when appending `addLen` bytes.
  let curLen64 = uint64(max(0, curLen))
  let curCap64 = uint64(max(0, curCap))
  if addLen == 0'u64 or (addLen <= curCap64 and curLen64 <= curCap64 - addLen):
    return 0'u64
  if addLen > uint64(high(int)) - curLen64:
    return high(uint64)
  let need = curLen64 + addLen
  var newCap = if curCap64 == 0'u64: 64'u64 else: curCap64
  while newCap < need:
    if newCap > uint64(high(int)) div 2'u64:
      newCap = need
      break
    newCap = newCap * 2'u64
  newCap - curCap64

func nextWalFrameIndexGrowthLocked(st: ptr VolumeState, walFirst: bool): uint64 {.inline.} =
  if not walFirst or st.walFrameIndex.len < st.walFrameIndex.cap:
    return 0'u64
  let addEntries = if st.walFrameIndex.cap == 0: 16 else: st.walFrameIndex.cap
  uint64(addEntries) * uint64(sizeof(WalFrameIndexEntry))

func nextPendingOrRamWalGrowthLocked(
    st: ptr VolumeState, walFirst: bool, opWireBytes: uint64
): uint64 {.inline.} =
  if not st.trackWal:
    return 0'u64
  if not walFirst:
    result = nextBufCapGrowth(st.pendingOps.buf.len, st.pendingOps.buf.cap, opWireBytes)
    if st.dir.len == 0:
      # On a `durManual` RAM volume, the next `flush` copies pending ops into
      # `ramWal` and frees `pendingOps.buf`. Charge whichever state is larger.
      let frameBytes = addSatRam(
        uint64(WalHeaderSize) + WalOpCountPrefixBytes + uint64(st.pendingOps.buf.len),
        opWireBytes,
      )
      let flushGrowth = addSatRam(
        nextWalFrameIndexGrowthLocked(st, walFirst = true),
        nextBufCapGrowth(st.ramWal.len, st.ramWal.cap, frameBytes),
      )
      let freed = uint64(st.pendingOps.buf.cap)
      if flushGrowth > freed:
        result = max(result, flushGrowth - freed)
    return
  result = nextWalFrameIndexGrowthLocked(st, walFirst = true)
  if st.dir.len == 0:
    let frameBytes = addSatRam(
      uint64(WalHeaderSize) + WalOpCountPrefixBytes + uint64(st.pendingOps.buf.len),
      opWireBytes,
    )
    result = addSatRam(result, nextBufCapGrowth(st.ramWal.len, st.ramWal.cap, frameBytes))

proc singlePutRamDemandLocked(
    st: ptr VolumeState, key: string, dataLen: uint64, existed: bool, walFirst: bool
): uint64 {.gcsafe.} =
  ## Exact worst-case `estimatedRamBytes` increase for a single `Put(key, data)`.
  if dataLen > 0'u64 or not st.arena.hasReusableEmptySlot():
    result = addSatRam(dataLen, BlockMetaRamBytes)
    result = addSatRam(result, st.arena.nextSlotCapGrowth())
  if not existed:
    result = addSatRam(result, keyHeapRamBytes(key, AllocOverheadBytes))
  result = addSatRam(result, st.entries.estimateInsertNodeRam(key, AllocOverheadBytes))
  let opWire = addSatRam(PutOpWireOverhead + uint64(key.len), dataLen)
  result = addSatRam(result, nextPendingOrRamWalGrowthLocked(st, walFirst, opWire))

proc singleCloneRamDemandLocked(
    st: ptr VolumeState, srcKey, dstKey: string, existed: bool, walFirst: bool
): uint64 {.gcsafe.} =
  ## Exact worst-case `estimatedRamBytes` increase for a single `Clone(src, dst)`.
  if not existed:
    result = keyHeapRamBytes(dstKey, AllocOverheadBytes)
  result = addSatRam(result, st.entries.estimateInsertNodeRam(dstKey, AllocOverheadBytes))
  let opWire = addSatRam(CloneOpWireOverhead + uint64(srcKey.len), uint64(dstKey.len))
  result = addSatRam(result, nextPendingOrRamWalGrowthLocked(st, walFirst, opWire))

proc checkRamQuotaLocked(st: ptr VolumeState, needRam: uint64): Result[void, CowError] {.inline, gcsafe.} =
  let quota = st.arena.maxBytes
  if quota > 0'u64:
    let used = quotaUsedRamLocked(st)
    if needRam > quota or used > quota - needRam:
      return err(volFullWithSnapsErr(st.liveSnapshotCount))
  ok()

proc checkOfflineRamQuota(
    arena: BlockArena, entries: BTree[string, LiveEntry], maxBytes: uint64, extraRam = 0'u64
): Result[void, CowError] {.inline, gcsafe.} =
  if maxBytes > 0'u64:
    let used = estimatedDataRamBytes(arena, entries)
    if extraRam > maxBytes or used > maxBytes - extraRam:
      return err(volFullErr())
  ok()

# --- WAL durability markers --------------------------------------------------

proc markWalSyncedLocked(st: ptr VolumeState) {.inline, gcsafe.} =
  ## Records that `fsync` made every written WAL frame durable.
  st.walSynced = true
  st.durableFrameSeq = st.writtenFrameSeq

proc markWalWrittenLocked(st: ptr VolumeState, seqNo: uint64, synced: bool) {.inline, gcsafe.} =
  ## Records a new WAL frame. RAM volumes have no `fsync`, so their frames are
  ## durable for the life of the volume as soon as they are written.
  bump(st.counters.flushes)
  st.writtenFrameSeq = seqNo
  if synced or st.dir.len == 0:
    markWalSyncedLocked(st)
  else:
    st.walSynced = false

# --- State teardown, handle refcounting & getters ----------------------------

proc destroyVolumeState(st: ptr VolumeState) {.gcsafe.} =
  if st.isNil:
    return
  unregisterVolume(st.id)
  var hooksToDestroy: VolumeHooks
  withLock st.lock:
    st.closed = true
    st.closeState = csClosed
    st.closingOrClosed.store(true, moRelease)
    st.hooksClosingDone = true
    hooksToDestroy = st.hooks
    st.hooks = default(VolumeHooks)
    closeOsFile(st.walFile)
    releaseDirLock(st.dirLock)
    st.entries.clear()
    clearSnapshotsLocked(st)
    st.snapshots.freeVec()
    st.freeSnapSlots.freeVec()
    st.pendingOps.free()
    st.ramSnap.freeBuf()
    st.ramWal.freeBuf()
    st.walFrameIndex.freeVec()
    st.arena.destroyArena()
    for i in 0 ..< st.nsLocks.len:
      freeCBytes(st.nsLocks[i].ns)
      if not st.nsLocks[i].box.isNil:
        deinitCond(st.nsLocks[i].box.cond)
        deinitLock(st.nsLocks[i].box.lock)
        cFree(st.nsLocks[i].box)
    st.nsLocks.freeVec()
    st.closeErr.freeError()
    freeCBytes(st.dir)
  when compileOption("threads"):
    deinitCond(st.groupCond)
    deinitLock(st.groupLock)
  deinitCond(st.scrubCond)
  deinitCond(st.compactCond)
  deinitCond(st.closeCond)
  deinitLock(st.lock)
  deinitLock(st.writeLock)
  cFree(st)
  destroy(hooksToDestroy)

proc closeVolumeRawFromDestroy(st: ptr VolumeState) {.gcsafe.}

proc retainVolumeRef(st: ptr VolumeState) {.inline, gcsafe.} =
  retainHandleRef(st)

proc dropVolumeRef(st: ptr VolumeState) {.gcsafe.} =
  dropHandleRef(st, unregisterVolume, closeVolumeRawFromDestroy, destroyVolumeState)

proc `=destroy`*(v: Volume) =
  dropVolumeRef(v.raw)

proc `=copy`*(dest: var Volume, src: Volume) =
  if dest.raw == src.raw:
    return
  retainVolumeRef(src.raw)
  dropVolumeRef(dest.raw)
  dest.raw = src.raw

proc `=dup`*(src: Volume): Volume =
  retainVolumeRef(src.raw)
  result.raw = src.raw

template withReservedVolHook(stExpr: typed, body: untyped): untyped =
  withReservedHook(stExpr, dropVolumeRef, body)

func isNil*(v: Volume): bool {.inline.} =
  ## Returns `true` if `v` is an uninitialized `Volume` handle.
  v.raw.isNil

func id*(v: Volume): uint32 {.inline.} =
  ## Returns the process-local numeric volume identifier (`0` if nil).
  if v.raw.isNil: 0'u32 else: v.raw.id

func tracksWal*(v: Volume): bool {.inline.} =
  ## Returns `true` if `v` records WAL frames (every `Durability` except `durMemory`).
  not v.raw.isNil and v.raw.trackWal

proc isClosed*(v: Volume): bool =
  ## Returns `true` if `v` is nil, closing, or closed.
  v.raw.isNil or v.raw.closingOrClosed.load(moAcquire)

proc dir*(v: Volume): string =
  ## Returns the absolute volume directory (`""` for a RAM volume or a nil handle).
  if v.raw.isNil: "" else: v.raw.dir.toString()

func isReadOnly*(v: Volume): bool {.inline.} =
  ## Returns `true` if `v` was opened with `readOnly = true`.
  not v.raw.isNil and v.raw.readOnly

proc volumeById*(volId: uint32): Result[Volume, CowError] {.gcsafe.} =
  ## Looks up an open `Volume` by its numeric `volId` (thread-safe & gcsafe)
  ## and returns a new handle, or `cowNotFound` / `cowClosed`. It is a weak
  ## reference: a hook context or a registry can keep the `volId` without
  ## keeping the volume open. To give a volume to a thread, pass the
  ## `Volume` itself in the thread argument: the handle is a copyable,
  ## atomic-refcounted pointer to libc memory. Uses a CAS loop on
  ## `handleRefs > 0` so a closing volume can never be resurrected into a
  ## use-after-free.
  if volId == 0'u32:
    return err(cowErr(cowInvalidArg, "invalid volume id 0"))
  var st: ptr VolumeState = nil
  case gVolRegistry.retainById(volId, st)
  of rlsOk:
    ok(Volume(raw: st))
  of rlsClosing:
    err(cowErr(cowClosed, "volume #" & $volId & " is closing"))
  of rlsNotFound:
    err(cowErr(cowNotFound, "volume #" & $volId & " is not open"))

# --- Volume file paths & compaction lock barrier -----------------------------

proc snapPath(dir: string): string {.inline.} =
  dir / SnapFileName

proc snapTmpPath(dir: string): string {.inline.} =
  dir / SnapTmpFileName

proc walPath(dir: string): string {.inline.} =
  dir / WalFileName

proc walTmpPath(dir: string): string {.inline.} =
  dir / WalTmpFileName

proc rollbackPath(dir: string): string {.inline.} =
  dir / RollbackFileName

proc rollbackTmpPath(dir: string): string {.inline.} =
  dir / RollbackTmpFileName

# --- Volume-local error constructors -----------------------------------------

func volKeyNotFoundErr(): CowError {.inline.} =
  cowErr(cowNotFound, "key not found")

func volKeyNotFoundSnapErr(): CowError {.inline.} =
  cowErr(cowNotFound, "key not found in snapshot")

func volSrcKeyNotFoundErr(): CowError {.inline.} =
  cowErr(cowNotFound, "source key not found")

func volEmptyDirErr(): CowError {.inline.} =
  cowErr(cowInvalidArg, "volume directory is empty")

func snapEmptyErr(): CowError {.inline.} =
  cowErr(cowCorrupt, "snapshot file is empty (0 bytes)")

func walCorruptMiddleErr(byteOff: int64): CowError =
  cowErr(
    cowCorrupt,
    "corrupted WAL frame detected in middle of WAL at byte " &
      $byteOff & " (refusing to silently discard later frames)",
  )

func walSeqExhaustedErr(): CowError {.inline.} =
  cowErr(cowFull, "WAL sequence space exhausted")

func blockBitRotErr(): CowError {.inline.} =
  cowErr(cowBitRot, "checksum mismatch (bit-rot detected)")

func walSyncFailedErr(e: CowError): CowError {.inline.} =
  wrapErr(e, "WAL sync failed")

func walDirFsyncFailedErr(e: CowError): CowError {.inline.} =
  wrapErr(e, "WAL dir fsync failed")

func snapLoadBlockErr(e: CowError): CowError {.inline.} =
  wrapErr(e, "failed to load snapshot block")

func walReplayFrameErr(e: CowError, seqNo: uint64): CowError {.inline.} =
  wrapErr(e, "failed replaying WAL frame #" & $seqNo)

func snapChangedAtErr(path: string): CowError {.inline.} =
  cowErr(cowCorrupt, "snapshot changed at " & path)

func unexpectedSnapAtErr(path: string): CowError {.inline.} =
  cowErr(cowCorrupt, "unexpected snapshot at " & path)

func missingSnapAtErr(path: string): CowError {.inline.} =
  cowErr(cowCorrupt, "missing snapshot at " & path)

proc snapOrRollbackPath(dir: string, fromRollback: bool): string {.inline.} =
  ## Returns `rollback.cow` when reading from a committed two-phase install,
  ## or `snapshot.cow` otherwise.
  if fromRollback: rollbackPath(dir) else: snapPath(dir)

proc acquireWriteLockWaitCompact(st: ptr VolumeState) {.gcsafe.} =
  ## Acquires `st.writeLock` after ensuring no `compactNonBlocking` is in flight.
  ## Waits on `st.compactCond` strictly without holding `st.writeLock` so an
  ## in-flight streaming compaction can always finish Phase 3 without deadlocking.
  while true:
    withLock st.lock:
      while st.compactInProgress:
        wait(st.compactCond, st.lock)
    acquire(st.writeLock)
    var retry = false
    withLock st.lock:
      if st.compactInProgress:
        retry = true
    if not retry:
      return
    release(st.writeLock)

# --- Unlocked `verify` disk scrubs and file replaces -------------------------
#
# A `verify` disk scrub reads `snapshot.cow` (or `rollback.cow`) and the WAL
# prefix without `writeLock`, so writers do not wait for it. A `writeLock`
# holder that renames over these files or cuts the WAL prefix first sets
# `diskReplacers` and waits until each scrub closes its files. On Windows, a
# rename cannot replace a file that another handle holds open. A scrub checks
# `diskReplacers` at each 64 KiB step, stops, and starts again after the
# replace with the new file metadata.

type ScrubGate = object
  ## The stop check of one unlocked `verify` disk scrub.
  raw: ptr VolumeState
  stopped: bool ## The scrub stopped for a replace or a close, and did not finish.

proc scrubMustStop(gate: ptr ScrubGate): bool {.gcsafe.} =
  ## Returns `true` if a writer waits to replace a file of the volume, or if
  ## the volume closed. A nil `gate` (a scrub under `writeLock`, or a scrub
  ## of a directory without an open volume) never stops.
  if gate.isNil or gate.raw.isNil:
    return false
  withLock gate.raw.lock:
    if gate.raw.diskReplacers > 0 or gate.raw.closed:
      gate.stopped = true
  gate.stopped

func scrubStoppedErr(): CowError =
  cowErr(cowIo, "verify stopped for a concurrent change of the volume files")

proc drainDiskScrubsLocked(st: ptr VolumeState) {.gcsafe.} =
  ## Waits until no unlocked `verify` disk scrub holds a file of the volume
  ## open. The caller holds `st.lock`, and `diskReplacers` or `closed` is set,
  ## so each scrub stops at its next step.
  while st.diskScrubs > 0:
    wait(st.scrubCond, st.lock)

proc beginDiskReplaceLocked(st: ptr VolumeState) {.gcsafe.} =
  ## Starts a rename over `snapshot.cow`, `rollback.cow` or `wal.cow`, or a
  ## cut of the WAL prefix. The caller holds `writeLock` and `st.lock`.
  ## Only reader state can change during the wait, because each writer needs
  ## `writeLock`. Pair it with `endDiskReplaceLocked`.
  inc st.diskReplacers
  drainDiskScrubsLocked(st)

proc endDiskReplaceLocked(st: ptr VolumeState) {.gcsafe.} =
  ## Ends a replace of `beginDiskReplaceLocked`. The caller holds `st.lock`.
  dec st.diskReplacers
  if st.diskReplacers == 0:
    broadcast(st.scrubCond)

# --- WAL disk I/O helpers (rollback, checks, append, truncate) ---------------

proc rollbackWalDiskIo(
    walFile: var OsFile, path: string, preSize: int64, outPoisoned: var bool
) {.gcsafe.} =
  ## Rewinds `wal.cow` back to `preSize` after a failed write or `fsync` without
  ## touching `VolumeState` fields read under `st.lock`. Caller holds `st.writeLock`.
  if walFile.open:
    let tr = osTruncate(walFile, preSize)
    if tr.isOk:
      if osSync(walFile).isOk:
        return
      # fsyncgate: never retry fsync on a fresh fd after an osSync error.
      outPoisoned = true
      closeOsFile(walFile)
      return
    closeOsFile(walFile)
  if truncateFileInPlace(path, preSize, sync = true).isErr:
    outPoisoned = true

proc rollbackWalDiskLocked(st: ptr VolumeState, path: string, preSize: int64) {.gcsafe.} =
  var poisoned = false
  rollbackWalDiskIo(st.walFile, path, preSize, poisoned)
  if poisoned:
    st.walPoisoned = true
    st.walSynced = false

proc checkSnapshotBaseIo(path: string, base: SnapBase): Result[void, CowError] =
  # Recovery skips frames covered by a snapshot, so its absence matters too.
  # Check the stored checksum and the header identity here, and the full
  # image on recovery and export.
  let opened = openOsFile(path, omRead)
  if opened.isErr:
    if base.size == 0 and opened.error.kind == cowNotFound:
      return ok()
    return err(opened.error)
  var f = opened.value
  defer: closeOsFile(f)
  if base.size == 0:
    return err(unexpectedSnapAtErr(path))
  let fileLen = ?osFileSize(f)
  if fileLen != base.size or base.size < int64(SnapMinSize):
    return err(cowErr(cowCorrupt, "snapshot size changed at " & path))
  var footer: array[4, byte]
  ?osPreadExact(f, addr footer[0], footer.len, base.size - footer.len)
  if storedSnapshotCrc(footer) != base.crc:
    return err(snapChangedAtErr(path))
  var hdrBytes: array[SnapHeaderSize, byte]
  ?osPreadExact(f, addr hdrBytes[0], hdrBytes.len, 0'i64)
  var hdr: SnapshotHeader
  if checkSnapshotHeader(hdrBytes, hdr).isErr or hdr.lineageId != base.lineageId or
      hdr.lastFrameSeq != base.lastFrameSeq:
    return err(cowErr(cowCorrupt, "snapshot header changed at " & path))
  ok()

func walRecoveryErr(): CowError =
  cowErr(cowIo, "WAL needs recovery. Call compact() or reopen the volume")

type
  WalCheckTarget = object
    dir: string
    snapBase: SnapBase
    walSize: int64
    hasLastFrame: bool
    lastFrame: WalFrameIndexEntry
    verifyExternal: bool

proc walCheckTargetLocked(st: ptr VolumeState): WalCheckTarget {.inline, gcsafe.} =
  let hasLast = st.walFrameIndex.len > 0
  WalCheckTarget(
    dir: st.dir.toString(),
    snapBase: st.snapBase,
    walSize: st.walSize,
    hasLastFrame: hasLast,
    lastFrame: if hasLast: st.walFrameIndex[st.walFrameIndex.len - 1] else: default(WalFrameIndexEntry),
    verifyExternal: st.verifyExternalChanges,
  )

proc checkWalFileIo(
    walFile: var OsFile,
    walDirSynced: var bool,
    target: WalCheckTarget,
    forAppend: bool,
): Result[void, CowError] {.gcsafe.} =
  ## Pure disk verification touching only `walFile` (owned by `writeLock`) and
  ## local snapshots so callers can execute it with `st.lock` unlocked.
  ##
  ## With `forAppend = false`, an empty log (`walSize = 0`) with no `wal.cow`
  ## is not an error. Then `walFile` stays closed, and the caller has no WAL
  ## data to sync.
  if target.verifyExternal:
    ?checkSnapshotBaseIo(snapPath(target.dir), target.snapBase)
  let path = walPath(target.dir)
  if not walFile.open:
    if forAppend and target.walSize == 0 and walDirSynced:
      let fRes = openOsFile(path, omAppendExisting)
      if fRes.isOk:
        walFile = fRes.value
      elif fRes.error.kind == cowNotFound:
        walFile = ?openOsFile(path, omAppendCreate)
        walDirSynced = false
      else:
        return err(fRes.error)
    else:
      let canCreate = forAppend and target.walSize == 0
      let fRes = openOsFile(path, if canCreate: omAppendCreate else: omAppendExisting)
      if fRes.isErr:
        if not forAppend and target.walSize == 0 and fRes.error.kind == cowNotFound:
          return ok()
        return err(fRes.error)
      walFile = fRes.value
      if canCreate:
        walDirSynced = false

  if not target.verifyExternal:
    return ok()

  let curSz = ?osFileSize(walFile, path)
  if curSz != target.walSize:
    return err(cowErr(cowCorrupt, "WAL file size diverged from tracked offset"))
  if target.hasLastFrame:
    var hdrBytes: array[WalHeaderSize, byte]
    ?osPreadExact(walFile, addr hdrBytes[0], hdrBytes.len, target.lastFrame.fileOff)
    if not matchesWalHeader(hdrBytes, target.lastFrame):
      return err(cowErr(cowCorrupt, "last WAL frame changed at " & path))
    when defined(windows):
      # Reading on a synchronous Windows handle changes its file position;
      # always restore EOF so any later append lands at the tail.
      return walFile.seekAppendEnd()
  ok()

proc checkWalFileLocked(
    st: ptr VolumeState, forAppend: bool
): Result[void, CowError] {.gcsafe.} =
  ## A descriptor can still accept writes and fsync after a rename or unlink.
  ## Open existing logs without creating a replacement for a lost prefix.
  if st.walPoisoned:
    return err(walRecoveryErr())
  var dirSynced = st.walDirSynced
  let target = walCheckTargetLocked(st)
  let r = checkWalFileIo(st.walFile, dirSynced, target, forAppend = forAppend)
  st.walDirSynced = dirSynced
  r

proc poisonWalOnCheckErrLocked(st: ptr VolumeState, e: CowError) {.inline, gcsafe.} =
  ## Blocks future appends behind a missing or externally altered WAL prefix.
  ## An explicit `compact()` can still recover the live state and pending ops.
  if e.kind in {cowCorrupt, cowNotFound}:
    st.walPoisoned = true
    closeOsFile(st.walFile)

proc appendWalFrameDiskUnderWriteLock(
    st: ptr VolumeState, frame: openArray[byte], sync: bool
): Result[void, CowError] {.gcsafe.} =
  ## Executes disk WAL checks, `osWriteAll`, `osSync`, and `fsyncDir` while
  ## holding `st.writeLock` with `st.lock` unlocked so concurrent readers never
  ## stall behind disk `fsync()`.
  var target: WalCheckTarget
  var dirSynced = false
  withLock st.lock:
    if st.walPoisoned:
      return err(walRecoveryErr())
    target = walCheckTargetLocked(st)
    dirSynced = st.walDirSynced

  let dir = target.dir
  let walSize = target.walSize
  let path = walPath(dir)
  let checked = checkWalFileIo(st.walFile, dirSynced, target, forAppend = true)
  if checked.isErr:
    withLock st.lock:
      st.walDirSynced = dirSynced
      poisonWalOnCheckErrLocked(st, checked.error)
    return checked

  if sync and not dirSynced:
    # Sync directory entry before writing frame bytes so an `fsyncDir` error
    # (e.g. EROFS/EIO) leaves zero frame bytes written and needs zero rollback.
    let dr = fsyncDir(dir)
    if dr.isErr:
      withLock st.lock:
        st.walDirSynced = false
      return err(walDirFsyncFailedErr(dr.error))
    dirSynced = true

  let wRes = osWriteAll(st.walFile, frame)
  if wRes.isErr:
    var poisoned = false
    rollbackWalDiskIo(st.walFile, path, walSize, poisoned)
    withLock st.lock:
      st.walDirSynced = dirSynced
      if poisoned:
        st.walPoisoned = true
        st.walSynced = false
    return err(wRes.error)

  if sync:
    let sr = osSync(st.walFile)
    if sr.isErr:
      # fsyncgate (Linux): after an fsync error, dirty pages from earlier
      # unflushed writes may have been evicted and the fd error cleared so a
      # second fsync can falsely return 0. Always poison & close the WAL fd.
      var poisoned = true
      rollbackWalDiskIo(st.walFile, path, walSize, poisoned)
      closeOsFile(st.walFile)
      withLock st.lock:
        st.walDirSynced = dirSynced
        st.walPoisoned = true
        st.walSynced = false
      return err(walSyncFailedErr(sr.error))
    bump(st.counters.fsyncs)

  withLock st.lock:
    st.walDirSynced = dirSynced
  ok()

proc appendWalFrameDiskLocked(
    st: ptr VolumeState, frame: openArray[byte], sync: bool
): Result[void, CowError] {.gcsafe.} =
  ## Serialized WAL append fallback for quota-constrained writes and locked
  ## pre-flushes. Caller holds both `st.writeLock` and `st.lock`.
  ##
  ## Unlike `appendWalFrameDiskUnderWriteLock` (which syncs the directory before
  ## writing to avoid rollback on `fsyncDir` error), this path syncs the
  ## directory after the frame `osSync` and rolls back the frame if `fsyncDir`
  ## fails; kept distinct to preserve the locked crash/quota syscall order.
  let dir = st.dir.toString()
  let path = walPath(dir)
  let checked = checkWalFileLocked(st, forAppend = true)
  if checked.isErr:
    poisonWalOnCheckErrLocked(st, checked.error)
    return checked
  let preSize = st.walSize
  let wRes = osWriteAll(st.walFile, frame)
  if wRes.isErr:
    rollbackWalDiskLocked(st, path, preSize)
    return err(wRes.error)
  if sync:
    let sr = osSync(st.walFile)
    if sr.isErr:
      # fsyncgate (Linux): after an fsync error, dirty pages from earlier
      # unflushed writes may have been evicted and the fd error cleared so a
      # second fsync can falsely return 0. Always poison & close the WAL fd.
      rollbackWalDiskLocked(st, path, preSize)
      st.walPoisoned = true
      st.walSynced = false
      closeOsFile(st.walFile)
      return err(walSyncFailedErr(sr.error))
    bump(st.counters.fsyncs)
    if not st.walDirSynced:
      let dr = fsyncDir(dir)
      if dr.isErr:
        rollbackWalDiskLocked(st, path, preSize)
        return err(walDirFsyncFailedErr(dr.error))
      st.walDirSynced = true
  ok()

proc truncateWalZeroImpl(
    st: ptr VolumeState,
    walFilePath: string,
    sync: bool,
    acquireStateLock: static bool,
): Result[void, CowError] {.gcsafe.} =
  ## Closes any active WAL handle and truncates `wal.cow` to 0 bytes, updating
  ## `st.walSize` / `st.walFrameIndex` as soon as `osTruncate` succeeds and
  ## clearing `st.walPoisoned` / updating `st.walSynced` after optional `osSync`.
  template withStateLock(body: untyped) =
    when acquireStateLock:
      withLock st.lock:
        body
    else:
      body

  closeOsFile(st.walFile)
  var fRes = openOsFile(walFilePath, omReadWrite)
  if fRes.isErr:
    if fRes.error.kind == cowNotFound:
      var oldIndex: CVec[WalFrameIndexEntry]
      withStateLock:
        st.walSize = 0'i64
        st.walPoisoned = false
        markWalSyncedLocked(st)
        oldIndex = st.walFrameIndex
        st.walFrameIndex = default(CVec[WalFrameIndexEntry])
      oldIndex.freeVec()
      return ok()
    return err(fRes.error)
  var f = fRes.value
  let tr = osTruncate(f, 0'i64)
  if tr.isErr:
    closeOsFile(f)
    return err(tr.error)
  var oldIndex: CVec[WalFrameIndexEntry]
  withStateLock:
    st.walSize = 0'i64
    oldIndex = st.walFrameIndex
    st.walFrameIndex = default(CVec[WalFrameIndexEntry])
  oldIndex.freeVec()
  if sync:
    let sr = osSync(f)
    closeOsFile(f)
    if sr.isErr:
      withStateLock:
        st.walPoisoned = true
        st.walSynced = false
      return err(sr.error)
    withStateLock:
      st.walPoisoned = false
      markWalSyncedLocked(st)
  else:
    closeOsFile(f)
    withStateLock:
      st.walPoisoned = false
      st.walSynced = false
  ok()

proc truncateWalZeroLocked(
    st: ptr VolumeState, walFilePath: string
): Result[void, CowError] {.inline, gcsafe.} =
  ## Truncates `wal.cow` to 0 bytes with `osSync` while caller holds `st.lock`.
  truncateWalZeroImpl(st, walFilePath, sync = true, acquireStateLock = false)

proc truncateWalZeroUnderWriteLock(
    st: ptr VolumeState, walFilePath: string, sync: bool
): Result[void, CowError] {.inline, gcsafe.} =
  ## Truncates `wal.cow` to 0 bytes under `st.writeLock` with `st.lock` unlocked
  ## during disk syscalls so readers never stall on `ftruncate`/`fsync`.
  truncateWalZeroImpl(st, walFilePath, sync = sync, acquireStateLock = true)
