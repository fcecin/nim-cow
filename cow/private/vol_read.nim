# ==============================================================================
# Volume Unlocked Reads, MVCC Snapshots & Seekable Lock-Free Cursors
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility).
#
# Invariants:
# - Pure readers (`lookup`, `readView`, `readBytes`, `readString`, `get`, snapshots,
#   `VolumeCursor`) acquire only `st.lock` briefly to pin blocks/roots; CRC32C
#   verification and B-tree cursor traversal run completely unlocked.
# - `VolumeCursor` is thread-local and pins its snapshot for deterministic walks.
# ==============================================================================

# --- Lookups & O(1) MVCC Snapshots -------------------------------------------

proc exists*(v: Volume, key: CowKey): Result[bool, CowError] =
  ## Returns whether `key` currently exists in `v`. Returns `cowInvalidArg` on
  ## a nil handle and `cowClosed` on a closed volume.
  if v.raw.isNil:
    return err(volNilErr())
  let rawKey = toRawKey(key)
  withLock v.raw.lock:
    if v.raw.closed:
      return err(volClosedErr())
    return ok(rawKey in v.raw.entries)

type PinnedLiveRoot = object
  root: BTreeNode[string, LiveEntry]
  epoch: uint64
  count: int
  volId: uint32

proc pinLiveRoot(st: ptr VolumeState): Opt[PinnedLiveRoot] {.gcsafe.} =
  ## Pins the current CoW B-tree root under `st.lock`. Returns `none` if closed.
  withLock st.lock:
    if st.closed:
      return Opt.none(PinnedLiveRoot)
    let root = st.entries.rootNode
    if not root.isNil:
      retainNode(root)
      inc st.activeRootPins
    return Opt.some(
      PinnedLiveRoot(root: root, epoch: st.stateEpoch, count: st.entries.len, volId: st.id)
    )

proc unpinLiveRoot(st: ptr VolumeState, pin: PinnedLiveRoot) {.gcsafe.} =
  var releaseArena = false
  withLock st.lock:
    if not st.closed and st.stateEpoch == pin.epoch:
      dec st.activeRootPins
      releaseArena = true
  if releaseArena:
    reclaimDetachedRootUnlocked(st, pin.root, pin.epoch)
  else:
    releaseNodeCow(pin.root, nil, nil)

proc keys*(v: Volume): seq[string] =
  ## Returns all live keys in lexicographic binary byte order (lock-free during
  ## B-tree traversal over an O(1) pinned CoW root).
  if v.raw.isNil:
    return
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  let pinRes = pinLiveRoot(st)
  if pinRes.isNone or pinRes.get().root.isNil:
    return
  let pin = pinRes.get()
  defer:
    unpinLiveRoot(st, pin)
  keysNode(pin.root, capHint = pin.count)

proc scanRange*(
    v: Volume,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
    reverse = false,
    limit = 0,
): Result[seq[tuple[key: string, handle: BlockRef]], CowError] =
  ## Returns `(key, BlockRef)` pairs in half-open byte range `[startKey, stopKey)`
  ## in ascending (`reverse = false`) or descending (`reverse = true`) order
  ## (lock-free during B-tree traversal over an O(1) pinned CoW root).
  ## Omitted bounds are open-ended; pass `scanRange("a", "z")` for bounded ranges.
  if v.raw.isNil:
    return err(volNilErr())
  if limit < 0:
    return err(negativeScanLimitErr())
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  let pinRes = pinLiveRoot(st)
  if pinRes.isNone:
    return err(volClosedErr())
  let pin = pinRes.get()
  if pin.root.isNil:
    return ok(newSeq[tuple[key: string, handle: BlockRef]]())
  defer:
    unpinLiveRoot(st, pin)
  let rawItems = scanRangeNode(
    pin.root,
    hasStart = startKey.isSome,
    startKey = startKey.get(""),
    hasStop = stopKey.isSome,
    stopKey = stopKey.get(""),
    reverse = reverse,
    limit = limit,
  )
  var outItems = newSeqOfCap[tuple[key: string, handle: BlockRef]](rawItems.len)
  for item in rawItems:
    outItems.add((item[0], entryHandle(pin.volId, item[1])))
  ok(outItems)

proc scanRange*(
    v: Volume,
    startKey, stopKey: string,
    reverse = false,
    limit = 0,
): Result[seq[tuple[key: string, handle: BlockRef]], CowError] =
  ## Returns `(key, BlockRef)` pairs in bounded half-open byte range `[startKey, stopKey)`.
  v.scanRange(Opt.some(startKey), Opt.some(stopKey), reverse = reverse, limit = limit)

proc scanPrefix*(
    v: Volume, prefix: string, reverse = false, limit = 0
): Result[seq[tuple[key: string, handle: BlockRef]], CowError] =
  ## Returns all `(key, BlockRef)` pairs starting with binary `prefix` in
  ## ascending or descending byte order.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  v.scanRange(startKey = startKey, stopKey = stopKey, reverse = reverse, limit = limit)

proc countRange*(
    v: Volume,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
): Result[int, CowError] =
  ## Counts live keys in half-open byte range `[startKey, stopKey)` (O(1) when
  ## unbounded, O(log N) over a pinned CoW root via B-tree subtree counts otherwise).
  if v.raw.isNil:
    return err(volNilErr())
  if startKey.isNone and stopKey.isNone:
    withLock v.raw.lock:
      if v.raw.closed:
        return err(volClosedErr())
      return ok(v.raw.entries.len)
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  let pinRes = pinLiveRoot(st)
  if pinRes.isNone:
    return err(volClosedErr())
  let pin = pinRes.get()
  if pin.root.isNil:
    return ok(0)
  defer:
    unpinLiveRoot(st, pin)
  ok(
    countRangeNode(
      pin.root,
      hasStart = startKey.isSome,
      startKey = startKey.get(""),
      hasStop = stopKey.isSome,
      stopKey = stopKey.get(""),
    )
  )

proc countRange*(v: Volume, startKey, stopKey: string): Result[int, CowError] =
  ## Counts live keys in bounded half-open byte range `[startKey, stopKey)`.
  v.countRange(Opt.some(startKey), Opt.some(stopKey))

proc countPrefix*(v: Volume, prefix: string): Result[int, CowError] =
  ## Counts live keys starting with binary `prefix`.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  v.countRange(startKey = startKey, stopKey = stopKey)

proc stat*(v: Volume, key: CowKey): Result[EntryMeta, CowError] =
  ## Returns metadata (`BlockRef`, persisted monotonic `version`, byte size,
  ## CRC32C) for `key`. Pass `version` to `putIfVersion` for ABA-free CAS.
  if v.raw.isNil:
    return err(volNilErr())
  let rawKey = toRawKey(key)
  withLock v.raw.lock:
    if v.raw.closed:
      return err(volClosedErr())
    var ent: LiveEntry
    if not v.raw.entries.tryGet(rawKey, ent):
      return err(volKeyNotFoundErr())
    let hdr = v.raw.arena.slots[int(ent.slot)].hdr
    return ok(
      EntryMeta(
        handle: entryHandle(v.raw.id, ent),
        version: ent.version,
        size: hdr.len,
        crc: hdr.crc,
      )
    )

proc lookup*(v: Volume, key: CowKey): Result[BlockRef, CowError] =
  ## Returns the current immutable `BlockRef` handle for `key` (stateless value, never closed).
  ok((?v.stat(key)).handle)

proc snapshot*(v: Volume): Result[SnapId, CowError] =
  ## Takes a **true O(1)** Copy-on-Write MVCC snapshot of the entire live volume
  ## (one atomic root refcount increment; zero block copies, zero tree cloning).
  if v.raw.isNil:
    return err(volNilErr())
  withLock v.raw.lock:
    if v.raw.closed:
      return err(volClosedErr())
    let (snapId, slotIdx, _) = takeSnapshotLocked(v.raw)
    return ok(SnapId(fVolId: v.raw.id, fSlot: slotIdx, fSnap: snapId))

func invalidSnapErr(): CowError {.inline.} =
  cowErr(cowInvalidArg, "invalid snapshot handle")

func staleSnapErr(): CowError {.inline.} =
  cowErr(cowStaleHandle, "stale snapshot handle")

proc findLiveSnapLocked(st: ptr VolumeState, snap: SnapId): Result[SnapData, CowError] {.inline, gcsafe.} =
  ## Caller holds `st.lock`. Returns `snap`'s live `SnapData` or `cowClosed`/`cowStaleHandle`.
  if st.closed:
    return err(volClosedErr())
  let sd = findSnapLocked(st, snap.fSlot, snap.fSnap)
  if sd.isNil or sd.releasedByUser:
    return err(staleSnapErr())
  ok(sd)

proc openSnapshots*(v: Volume): seq[OpenSnapshotInfo] =
  ## Returns diagnostic metadata (snapshot ID, age in ms, frame sequence, and
  ## active cursor count) for every currently open user `SnapId` on `v`.
  ## Useful for spotting leaked snapshots that pin overwritten blocks in RAM.
  if v.raw.isNil:
    return
  withLock v.raw.lock:
    if v.raw.closed or v.raw.liveSnapshotCount == 0:
      return
    let nowNs = getMonoTime().ticks
    for i in 0 ..< v.raw.snapshots.len:
      let sl = v.raw.snapshots[i]
      let sd = sl.data
      if not sd.isNil and not sd.releasedByUser:
        let ageMs = if nowNs >= sd.openedAtNs: (nowNs - sd.openedAtNs) div 1_000_000'i64 else: 0'i64
        result.add(
          OpenSnapshotInfo(
            snapId: SnapId(fVolId: v.raw.id, fSlot: uint32(i), fSnap: sl.id),
            ageMs: ageMs,
            frameSeq: sd.frameSeq,
            activeCursors: sd.activeCursors,
          )
        )

proc releaseSnapshot*(v: Volume, snap: SnapId): Result[void, CowError] =
  ## Releases `snap` and reclaims any CoW blocks/nodes no longer referenced.
  ## If cursors opened via `openCursorAt` are still live on `snap`, reclamation
  ## is deferred automatically until the last cursor closes.
  if v.raw.isNil:
    return err(volNilErr())
  if snap.isNil or snap.volId != v.raw.id:
    return err(invalidSnapErr())
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  var deadRoot: BTreeNode[string, LiveEntry] = nil
  var deadEpoch = 0'u64
  var deadSd: SnapData = nil
  withLock st.lock:
    let sd = ?findLiveSnapLocked(st, snap)
    sd.releasedByUser = true
    detachSnapshotIfUnusedLocked(st, snap.fSlot, snap.fSnap, deadRoot, deadEpoch, deadSd)
  if not deadRoot.isNil:
    reclaimDetachedRootUnlocked(st, deadRoot, deadEpoch)
  if not deadSd.isNil:
    releaseSnapMem(deadSd)
  ok()

proc pinSnapCursor(st: ptr VolumeState, snap: SnapId): Result[SnapData, CowError] {.gcsafe.} =
  if snap.isNil or snap.volId != st.id:
    return err(invalidSnapErr())
  withLock st.lock:
    let sd = ?findLiveSnapLocked(st, snap)
    inc sd.activeCursors
    retainSnapMem(sd)
    return ok(sd)

proc lookupEntryAt(
    v: Volume, snap: SnapId, key: string, outCrc: ptr uint32 = nil
): Result[tuple[existed: bool, ent: LiveEntry], CowError] {.gcsafe.} =
  if v.raw.isNil:
    return err(volNilErr())
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  let sd = ?pinSnapCursor(st, snap)
  defer:
    unpinSnapshot(st, snap.fSlot, snap.fSnap, sd)
  var ent: LiveEntry
  if tryGetNode(sd.root, key, ent):
    if not outCrc.isNil:
      # The pinned snapshot keeps the block alive, so its header is valid.
      withLock st.lock:
        if st.closed:
          return err(volClosedErr())
        outCrc[] = (?st.arena.resolveSlot(entryHandle(st.id, ent))).crc
    return ok((true, ent))
  ok((false, LiveEntry()))

proc lookupAt*(v: Volume, snap: SnapId, key: CowKey): Result[BlockRef, CowError] =
  ## Looks up `key` as it existed inside frozen MVCC snapshot `snap` in O(log K).
  let (existed, ent) = ?lookupEntryAt(v, snap, toRawKey(key))
  if not existed:
    return err(volKeyNotFoundSnapErr())
  ok(entryHandle(v.raw.id, ent))

proc existsAt*(v: Volume, snap: SnapId, key: CowKey): Result[bool, CowError] =
  ## Returns whether `key` exists inside frozen MVCC snapshot `snap`. A stale
  ## or released `snap` returns `cowStaleHandle`, never `ok(false)`.
  ok((?lookupEntryAt(v, snap, toRawKey(key))).existed)

proc statAt*(v: Volume, snap: SnapId, key: CowKey): Result[EntryMeta, CowError] =
  ## Returns the metadata (`BlockRef`, version, size, CRC32C) that `key` had
  ## inside frozen MVCC snapshot `snap`.
  var crc = 0'u32
  let (existed, ent) = ?lookupEntryAt(v, snap, toRawKey(key), addr crc)
  if not existed:
    return err(volKeyNotFoundSnapErr())
  ok(EntryMeta(handle: entryHandle(v.raw.id, ent), version: ent.version, size: ent.size, crc: crc))

proc keysAt*(v: Volume, snap: SnapId): Result[seq[string], CowError] =
  ## Returns all keys inside frozen MVCC snapshot `snap` in sorted byte order.
  if v.raw.isNil:
    return err(volNilErr())
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  let sd = ?pinSnapCursor(st, snap)
  defer:
    unpinSnapshot(st, snap.fSlot, snap.fSnap, sd)
  ok(keysNode(sd.root, capHint = sd.count))

# --- Lazy Seekable Lock-Free Snapshot Cursors --------------------------------

type
  CursorBounds = object
    startKey: string
    stopKey: string
    hasStart: bool
    hasStop: bool
    reverse: bool

  VolumeCursorObj = object
    vol: Volume
    volId: uint32
    snapSlot: uint32
    snapId: uint64
    snapData: SnapData # Keeps immutable BTree root alive even if vol closes/crashes mid-cursor
    bounds: CursorBounds
    cur: BTreeCursor[string, LiveEntry]
    closed: bool

  VolumeCursor* = ref VolumeCursorObj
    ## Lazy, O(log N) seekable, lock-free-during-iteration cursor over a
    ## frozen O(1) MVCC snapshot of `Volume`. Call `close()` when done (also
    ## reclaimed cleanly on ARC/ORC destruction with zero leaks).

proc close*(c: VolumeCursor) =
  ## Releases the cursor's pin on its snapshot and clears its traversal stack.
  if c.isNil or c.closed:
    return
  c.closed = true
  c.cur.close()
  let sdPtr = c.snapData
  c.snapData = nil
  unpinSnapshot(c.vol.raw, c.snapSlot, c.snapId, sdPtr)

proc `=copy`(dest: var VolumeCursorObj, src: VolumeCursorObj) {.error.}
proc `=dup`(src: VolumeCursorObj): VolumeCursorObj {.error.}

proc `=destroy`(obj: VolumeCursorObj) =
  if not obj.closed:
    unpinSnapshot(obj.vol.raw, obj.snapSlot, obj.snapId, obj.snapData)
  else:
    releaseSnapMem(obj.snapData)
  `=destroy`(obj.cur)
  `=destroy`(obj.bounds.startKey)
  `=destroy`(obj.bounds.stopKey)
  # Destroy `vol` last (after releasing the lock on `obj.vol.raw`).
  `=destroy`(obj.vol)

proc checkBounds(c: VolumeCursor) {.inline.} =
  if not c.cur.valid:
    return
  if c.bounds.hasStart and c.cur.cmpKey(c.bounds.startKey) < 0:
    c.cur.valid = false
  elif c.bounds.hasStop and c.cur.cmpKey(c.bounds.stopKey) >= 0:
    c.cur.valid = false

proc initVolumeCursor(
    v: Volume,
    snapSlot: uint32,
    snapId: uint64,
    sd: SnapData,
    bounds: CursorBounds,
): VolumeCursor =
  let c = VolumeCursor(
    vol: v,
    volId: v.raw.id,
    snapSlot: snapSlot,
    snapId: snapId,
    snapData: sd,
    bounds: bounds,
    cur: initBorrowedCursor[string, LiveEntry](sd.root),
    closed: false,
  )
  if bounds.hasStart and bounds.hasStop and not (bounds.startKey < bounds.stopKey):
    c.cur.valid = false
    return c
  if not bounds.reverse:
    if bounds.hasStart:
      discard c.cur.seek(bounds.startKey)
    else:
      discard c.cur.seekFirst()
  else:
    if bounds.hasStop:
      discard c.cur.seekLt(bounds.stopKey)
    else:
      discard c.cur.seekLast()
  c.checkBounds()
  c

proc openCursorAt*(
    v: Volume,
    snap: SnapId,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
    reverse = false,
): Result[VolumeCursor, CowError] =
  ## Opens a lazy seekable cursor over `[startKey, stopKey)` inside existing
  ## MVCC snapshot `snap`. Holds no volume lock during iteration or seeks.
  if v.raw.isNil:
    return err(volNilErr())
  let sd = ?pinSnapCursor(v.raw, snap)
  ok(
    initVolumeCursor(
      v,
      snap.fSlot,
      snap.fSnap,
      sd,
      CursorBounds(
        startKey: startKey.get(""),
        stopKey: stopKey.get(""),
        hasStart: startKey.isSome,
        hasStop: stopKey.isSome,
        reverse: reverse,
      ),
    )
  )

proc openCursorAt*(
    v: Volume,
    snap: SnapId,
    startKey, stopKey: string,
    reverse = false,
): Result[VolumeCursor, CowError] =
  ## Opens a lazy cursor bounded to `[startKey, stopKey)` inside `snap`.
  v.openCursorAt(snap, Opt.some(startKey), Opt.some(stopKey), reverse = reverse)

proc openPrefixCursorAt*(
    v: Volume, snap: SnapId, prefix: string, reverse = false
): Result[VolumeCursor, CowError] =
  ## Opens a lazy cursor over all keys starting with binary `prefix` inside `snap`.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  v.openCursorAt(snap, startKey = startKey, stopKey = stopKey, reverse = reverse)

proc openCursor*(
    v: Volume,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
    reverse = false,
): Result[VolumeCursor, CowError] =
  ## Opens a lazy seekable cursor backed by an O(1) internal MVCC snapshot that
  ## is automatically released when `cursor.close()` is called or GC destroys it.
  if v.raw.isNil:
    return err(volNilErr())
  var pin: PinnedSnapshot
  withLock v.raw.lock:
    if v.raw.closed:
      return err(volClosedErr())
    pin = pinSnapshotLocked(v.raw)
  ok(
    initVolumeCursor(
      v,
      pin.snapSlot,
      pin.snapId,
      pin.sd,
      CursorBounds(
        startKey: startKey.get(""),
        stopKey: stopKey.get(""),
        hasStart: startKey.isSome,
        hasStop: stopKey.isSome,
        reverse: reverse,
      ),
    )
  )

proc openCursor*(
    v: Volume,
    startKey, stopKey: string,
    reverse = false,
): Result[VolumeCursor, CowError] =
  ## Opens a lazy snapshot cursor bounded to `[startKey, stopKey)`.
  v.openCursor(Opt.some(startKey), Opt.some(stopKey), reverse = reverse)

proc openPrefixCursor*(
    v: Volume, prefix: string, reverse = false
): Result[VolumeCursor, CowError] =
  ## Opens a lazy snapshot cursor over all keys starting with binary `prefix`.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  v.openCursor(startKey = startKey, stopKey = stopKey, reverse = reverse)

func valid*(c: VolumeCursor): bool {.inline.} =
  ## Returns `true` if `c` is open and positioned at a valid entry within bounds.
  not c.isNil and not c.closed and c.cur.valid

func key*(c: VolumeCursor): string {.inline.} =
  ## Current key under `c` (requires `c.valid()`). Zero lock overhead.
  if not c.valid():
    raise newException(IndexDefect, "VolumeCursor is closed or not positioned at a valid entry")
  c.cur.key()

func handle*(c: VolumeCursor): BlockRef {.inline.} =
  ## Current `BlockRef` handle under `c` (requires `c.valid()`). Zero lock overhead.
  if not c.valid():
    raise newException(IndexDefect, "VolumeCursor is closed or not positioned at a valid entry")
  entryHandle(c.volId, c.cur.val())

proc next*(c: VolumeCursor): bool =
  ## Advances `c` one entry in its configured direction (`O(1)` amortized, zero lock).
  if not c.valid():
    return false
  if not c.bounds.reverse:
    discard c.cur.next()
  else:
    discard c.cur.prev()
  c.checkBounds()
  c.cur.valid

proc prev*(c: VolumeCursor): bool =
  ## Steps `c` one entry against its configured direction (the previous key
  ## for a forward cursor, the next key for a reverse cursor) within its
  ## `[startKey, stopKey)` bounds (`O(1)` amortized, zero lock). Returns
  ## `false` and leaves `c` invalid when it steps past a bound. Then `seek`
  ## positions it again.
  if not c.valid():
    return false
  if not c.bounds.reverse:
    discard c.cur.prev()
  else:
    discard c.cur.next()
  c.checkBounds()
  c.cur.valid

proc seek*(c: VolumeCursor, target: string): bool =
  ## Seeks `c` in `O(log N)` within its `[startKey, stopKey)` bounds (zero lock).
  ## * Forward cursor (`reverse = false`): first key `>= max(target, startKey)`.
  ## * Reverse cursor (`reverse = true`): largest key `<= target` (and `< stopKey`).
  if c.isNil or c.closed:
    return false
  if c.bounds.hasStart and c.bounds.hasStop and not (c.bounds.startKey < c.bounds.stopKey):
    c.cur.valid = false
    return false
  if not c.bounds.reverse:
    let eff =
      if c.bounds.hasStart and target < c.bounds.startKey: c.bounds.startKey
      else: target
    discard c.cur.seek(eff)
  else:
    if c.bounds.hasStop and not (target < c.bounds.stopKey):
      discard c.cur.seekLt(c.bounds.stopKey)
    else:
      if c.cur.seek(target):
        if c.cur.cmpKey(target) != 0:
          discard c.cur.prev()
      else:
        discard c.cur.seekLast()
  c.checkBounds()
  c.cur.valid

proc scanRangeAt*(
    v: Volume,
    snap: SnapId,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
    reverse = false,
    limit = 0,
): Result[seq[tuple[key: string, handle: BlockRef]], CowError] =
  ## Returns `(key, BlockRef)` pairs in half-open byte range `[startKey, stopKey)`
  ## inside frozen MVCC snapshot `snap` (lock-free during scan).
  if limit < 0:
    return err(negativeScanLimitErr())
  let c = ?v.openCursorAt(snap, startKey = startKey, stopKey = stopKey, reverse = reverse)
  defer: c.close()
  var outItems: seq[tuple[key: string, handle: BlockRef]]
  while c.valid():
    outItems.add((c.key(), c.handle()))
    if limit > 0 and outItems.len >= limit:
      break
    discard c.next()
  ok(outItems)

proc scanRangeAt*(
    v: Volume,
    snap: SnapId,
    startKey, stopKey: string,
    reverse = false,
    limit = 0,
): Result[seq[tuple[key: string, handle: BlockRef]], CowError] =
  ## Returns `(key, BlockRef)` pairs in bounded `[startKey, stopKey)` inside `snap`.
  v.scanRangeAt(snap, Opt.some(startKey), Opt.some(stopKey), reverse = reverse, limit = limit)

proc scanPrefixAt*(
    v: Volume, snap: SnapId, prefix: string, reverse = false, limit = 0
): Result[seq[tuple[key: string, handle: BlockRef]], CowError] =
  ## Returns `(key, BlockRef)` pairs starting with `prefix` inside `snap`.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  v.scanRangeAt(snap, startKey = startKey, stopKey = stopKey, reverse = reverse, limit = limit)

proc countRangeAt*(
    v: Volume,
    snap: SnapId,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
): Result[int, CowError] =
  ## Counts keys in `[startKey, stopKey)` inside frozen MVCC snapshot `snap`.
  if v.raw.isNil:
    return err(volNilErr())
  if snap.isNil or snap.volId != v.raw.id:
    return err(invalidSnapErr())
  if startKey.isNone and stopKey.isNone:
    withLock v.raw.lock:
      let sd = ?findLiveSnapLocked(v.raw, snap)
      return ok(sd.count)
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  let sd = ?pinSnapCursor(st, snap)
  defer:
    unpinSnapshot(st, snap.fSlot, snap.fSnap, sd)
  ok(
    countRangeNode(
      sd.root,
      hasStart = startKey.isSome,
      startKey = startKey.get(""),
      hasStop = stopKey.isSome,
      stopKey = stopKey.get(""),
    )
  )

proc countRangeAt*(
    v: Volume, snap: SnapId, startKey, stopKey: string
): Result[int, CowError] =
  ## Counts keys in bounded `[startKey, stopKey)` inside `snap`.
  v.countRangeAt(snap, Opt.some(startKey), Opt.some(stopKey))

proc countPrefixAt*(v: Volume, snap: SnapId, prefix: string): Result[int, CowError] =
  ## Counts keys starting with `prefix` inside `snap`.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  v.countRangeAt(snap, startKey = startKey, stopKey = stopKey)

proc eachRange*(
    v: Volume,
    visitor: proc(key: string, handle: BlockRef): bool {.gcsafe, raises: [].},
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
    reverse = false,
): Result[int, CowError] =
  ## Streams `(key, BlockRef)` entries in `[startKey, stopKey)` over an O(1)
  ## internal lock-free MVCC snapshot cursor. Return `false` from `visitor` to stop.
  let c = ?v.openCursor(startKey = startKey, stopKey = stopKey, reverse = reverse)
  defer:
    c.close()
  var visited = 0
  while c.valid():
    inc visited
    if not visitor(c.key(), c.handle()):
      break
    discard c.next()
  ok(visited)

proc eachRange*(
    v: Volume,
    startKey, stopKey: string,
    visitor: proc(key: string, handle: BlockRef): bool {.gcsafe, raises: [].},
    reverse = false,
): Result[int, CowError] =
  ## Streams `(key, BlockRef)` entries in bounded `[startKey, stopKey)`.
  v.eachRange(visitor = visitor, startKey = Opt.some(startKey), stopKey = Opt.some(stopKey), reverse = reverse)

proc eachPrefix*(
    v: Volume,
    prefix: string,
    visitor: proc(key: string, handle: BlockRef): bool {.gcsafe, raises: [].},
    reverse = false,
): Result[int, CowError] =
  ## Streams `(key, BlockRef)` entries starting with binary `prefix`.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  v.eachRange(visitor = visitor, startKey = startKey, stopKey = stopKey, reverse = reverse)

# --- Unlocked zero-copy block reads & direct key readers ---------------------

type PinnedBlock = object
  hdr: ptr BlockHeader
  slot: uint32
  expectedCrc: uint32
  doVerify: bool

proc pinBlockLocked(
    st: ptr VolumeState, h: BlockRef
): Result[PinnedBlock, CowError] {.inline, gcsafe.} =
  ## Caller holds `st.lock`. Pins `h` for an unlocked `visitPinnedBlock` read.
  let pinRes = ?st.arena.pinReader(h)
  ok(
    PinnedBlock(
      hdr: pinRes.hdr,
      slot: pinRes.slot,
      expectedCrc: pinRes.expectedCrc,
      doVerify: st.verifyOnRead,
    )
  )

proc visitPinnedBlock(
    st: ptr VolumeState,
    pin: PinnedBlock,
    offset, len: uint32,
    visitor: proc(bytes: openArray[byte]) {.gcsafe, raises: [].},
): Result[void, CowError] {.gcsafe.} =
  ## Runs the unlocked part of a pinned read: verifies the block CRC32C (when
  ## `pin.doVerify`), calls `visitor` with `[offset, offset + len)`, and unpins.
  var corrupt = false
  var deadHdr: ptr BlockHeader = nil
  try:
    let dp = dataPtr(pin.hdr)
    if pin.doVerify:
      let actualCrc = crc32c(dp, int(pin.hdr.len))
      if actualCrc != pin.expectedCrc:
        corrupt = true
    if not corrupt:
      if len == 0'u32:
        var empty: array[0, byte]
        visitor(empty)
      else:
        visitor(toOpenArray(dp, int(offset), int(offset) + int(len) - 1))
  finally:
    withLock st.lock:
      if corrupt:
        inc st.bitRotDetected
      deadHdr = st.arena.unpinReaderDeferred(pin.slot, pin.hdr)
    if not deadHdr.isNil:
      freeHeader(deadHdr)
  if corrupt:
    return err(blockBitRotErr())
  ok()

proc readView*(
    v: Volume,
    h: BlockRef,
    visitor: proc(bytes: openArray[byte]) {.gcsafe, raises: [].},
): Result[void, CowError] =
  ## Zero-copy, lock-free-during-read borrow of `h`'s bytes.
  ## Pins the block under the volume state lock, verifies per-block CRC32C outside
  ## the lock (catching bit-rot), invokes `visitor`, and unpins in `finally`.
  if v.raw.isNil:
    return err(volNilErr())
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  var pin: PinnedBlock
  withLock st.lock:
    if st.closed:
      return err(volClosedErr())
    pin = ?pinBlockLocked(st, h)
  # Unlocked zero-copy read phase (multiple OS threads run concurrently here).
  visitPinnedBlock(st, pin, h.offset, h.len, visitor)

proc readKeyView*(
    v: Volume,
    key: CowKey,
    visitor: proc(bytes: openArray[byte]) {.gcsafe, raises: [].},
): Result[void, CowError] =
  ## Atomically looks up `key` and pins its block in ONE lock acquisition, then
  ## verifies CRC32C and invokes `visitor` zero-copy outside the volume lock
  ## (never returns `cowStaleHandle` under concurrent overwrites).
  if v.raw.isNil:
    return err(volNilErr())
  let rawKey = toRawKey(key)
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  var pin: PinnedBlock
  withLock st.lock:
    if st.closed:
      return err(volClosedErr())
    var ent: LiveEntry
    if not st.entries.tryGet(rawKey, ent):
      return err(volKeyNotFoundErr())
    let h = entryHandle(st.id, ent)
    pin = ?pinBlockLocked(st, h)
  visitPinnedBlock(st, pin, 0'u32, pin.hdr.len, visitor)

proc readBytes*(v: Volume, h: BlockRef): Result[seq[byte], CowError] =
  ## Copies the bytes of `h` into a `seq[byte]` after verifying its CRC32C.
  var outBuf: seq[byte]
  ?v.readView(
    h,
    proc(bytes: openArray[byte]) {.gcsafe, raises: [].} =
      outBuf = @bytes,
  )
  ok(outBuf)

const SmallReadInlineCap = 256
  ## Payloads up to 256 bytes are copied into a stack buffer inside the single
  ## lookup `st.lock` hold (eliminating the second mutex acquire/release for
  ## `unpinReader` while still running CRC32C strictly outside `st.lock`, and
  ## without pinning the B-tree root which would force CoW copies on concurrent
  ## writers).

proc readKeyInlineOrPin(
    st: ptr VolumeState,
    key: string,
    inlineBuf: var array[SmallReadInlineCap, byte],
    inlineLen: var int,
    expectedCrc: var uint32,
    doVerify: var bool,
    pin: var PinnedBlock,
): Result[bool, CowError] {.gcsafe.} =
  ## Returns `ok(true)` when `key`'s payload (<= 256 B) was copied into
  ## `inlineBuf` under one lock hold, or `ok(false)` with `pin` populated for
  ## larger payloads to read unlocked via `visitPinnedBlock`.
  withLock st.lock:
    if st.closed:
      return err(volClosedErr())
    var ent: LiveEntry
    if not st.entries.tryGet(key, ent):
      return err(volKeyNotFoundErr())
    let h = entryHandle(st.id, ent)
    let hdr = ?st.arena.resolveSlot(h)
    doVerify = st.verifyOnRead
    expectedCrc = hdr.crc
    if hdr.len <= uint32(SmallReadInlineCap):
      inlineLen = int(hdr.len)
      if inlineLen > 0:
        copyMem(addr inlineBuf[0], dataPtr(hdr), inlineLen)
      return ok(true)
    pin = ?pinBlockLocked(st, h)
  ok(false)

proc checkInlineCrc(
    st: ptr VolumeState,
    inlineBuf: array[SmallReadInlineCap, byte],
    inlineLen: int,
    expectedCrc: uint32,
    doVerify: bool,
): Result[void, CowError] {.inline, gcsafe.} =
  if doVerify:
    let actualCrc =
      if inlineLen > 0: crc32c(inlineBuf.toOpenArray(0, inlineLen - 1))
      else: crc32c(default(array[0, byte]))
    if actualCrc != expectedCrc:
      withLock st.lock:
        inc st.bitRotDetected
      return err(blockBitRotErr())
  ok()

proc readBytesImpl(v: Volume, key: string): Result[seq[byte], CowError] =
  if v.raw.isNil:
    return err(volNilErr())
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  var inlineBuf: array[SmallReadInlineCap, byte]
  var inlineLen = 0
  var expectedCrc = 0'u32
  var doVerify = false
  var pin: PinnedBlock
  if ?readKeyInlineOrPin(st, key, inlineBuf, inlineLen, expectedCrc, doVerify, pin):
    ?checkInlineCrc(st, inlineBuf, inlineLen, expectedCrc, doVerify)
    var outBuf = newSeq[byte](inlineLen)
    if inlineLen > 0:
      copyMem(addr outBuf[0], addr inlineBuf[0], inlineLen)
    return ok(outBuf)
  var outBuf: seq[byte]
  ?visitPinnedBlock(
    st, pin, 0'u32, pin.hdr.len,
    proc(bytes: openArray[byte]) {.gcsafe, raises: [].} =
      outBuf = @bytes,
  )
  ok(outBuf)

proc readBytes*(v: Volume, key: CowKey): Result[seq[byte], CowError] =
  ## Atomically looks up and reads `key`'s bytes after verifying its CRC32C.
  ## The lookup and the pin (or small-payload copy) are one critical section,
  ## so a concurrent overwrite never gives `cowStaleHandle`.
  readBytesImpl(v, toRawKey(key))

proc readString*(v: Volume, h: BlockRef): Result[string, CowError] =
  ## Reads `h` as raw string bytes after verifying its CRC32C (single copy).
  var outStr: string
  ?v.readView(
    h,
    proc(bytes: openArray[byte]) {.gcsafe, raises: [].} =
      outStr = cowString(bytes),
  )
  ok(outStr)

proc readStringImpl(v: Volume, key: string): Result[string, CowError] =
  if v.raw.isNil:
    return err(volNilErr())
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  var inlineBuf: array[SmallReadInlineCap, byte]
  var inlineLen = 0
  var expectedCrc = 0'u32
  var doVerify = false
  var pin: PinnedBlock
  if ?readKeyInlineOrPin(st, key, inlineBuf, inlineLen, expectedCrc, doVerify, pin):
    ?checkInlineCrc(st, inlineBuf, inlineLen, expectedCrc, doVerify)
    var outStr = newString(inlineLen)
    if inlineLen > 0:
      copyMem(addr outStr[0], addr inlineBuf[0], inlineLen)
    return ok(outStr)
  var outStr: string
  ?visitPinnedBlock(
    st, pin, 0'u32, pin.hdr.len,
    proc(bytes: openArray[byte]) {.gcsafe, raises: [].} =
      outStr = cowString(bytes),
  )
  ok(outStr)

proc readString*(v: Volume, key: CowKey): Result[string, CowError] =
  ## Atomically looks up and reads `key` as a string after verifying its CRC32C (single copy).
  readStringImpl(v, toRawKey(key))

proc get*(v: Volume, key: CowKey): Result[string, CowError] =
  ## Returns the value of `key` as a `string`: the bytes that `put(key, ...)`
  ## stored, after the CRC32C check. A missing key gives `cowNotFound`. It
  ## is `readString(key)`, the read that pairs with `put`.
  readStringImpl(v, toRawKey(key))

proc podFromSlot[T](src: ptr byte): T {.inline, gcsafe, raises: [].} =
  ## Copies POD bytes into `result` safely for both fixed-size arrays / `distinct`
  ## arrays (avoiding Nim 2.4.x C array-assignment codegen errors on closure-captured
  ## byte buffers) and `{.requiresInit.}` / `Opt`+`range` structs.
  when T is array or (T is distinct and distinctBase(T) is array):
    copyMem(addr result, src, sizeof(T))
  else:
    result = cast[ptr T](src)[]

proc readVal*[T](v: Volume, h: BlockRef): Result[T, CowError] =
  ## Reads a POD value (see `validatePodType`) directly from `h` with zero
  ## intermediate heap allocation.
  requirePodType(T)
  if uint64(h.len) != uint64(sizeof(T)):
    return cowErrResult[T](
      cowErr(
        cowCodec,
        "POD size mismatch: handle has " & $h.len & " bytes, expected " & $sizeof(T),
      )
    )
  var slot {.align: alignof(T).}: array[max(1, sizeof(T)), byte]
  let r = v.readView(
    h,
    proc(bytes: openArray[byte]) {.gcsafe, raises: [].} =
      when sizeof(T) > 0:
        copyMem(addr slot[0], unsafeAddr bytes[0], sizeof(T)),
  )
  if r.isErr:
    return cowErrResult[T](r.error)
  when sizeof(T) == 0:
    var val: T
    ok(val)
  else:
    ok(podFromSlot[T](addr slot[0]))

func podKeySizeMismatchErr(actualLen, expectedLen: int): CowError {.inline.} =
  cowErr(
    cowCodec,
    "POD size mismatch: key has " & $actualLen & " bytes, expected " & $expectedLen,
  )

template readPodViaKeyView(T: typedesc, callExpr: untyped): untyped =
  requirePodType(T)
  var sizeMismatch = false
  var gotLen = 0
  var slot {.align: alignof(T).}: array[max(1, sizeof(T)), byte]
  let r = callExpr(
    proc(bytes: openArray[byte]) {.gcsafe, raises: [].} =
      if bytes.len != sizeof(T):
        sizeMismatch = true
        gotLen = bytes.len
      else:
        when sizeof(T) > 0:
          copyMem(addr slot[0], unsafeAddr bytes[0], sizeof(T))
  )
  if r.isErr:
    return cowErrResult[T](r.error)
  if sizeMismatch:
    return cowErrResult[T](podKeySizeMismatchErr(gotLen, sizeof(T)))
  when sizeof(T) == 0:
    var val: T
    ok(val)
  else:
    ok(podFromSlot[T](addr slot[0]))

proc readVal*[T](v: Volume, key: CowKey): Result[T, CowError] =
  ## Atomically looks up `key` and reads a POD value (see `validatePodType`)
  ## without TOCTOU `cowStaleHandle` races under concurrent overwrites.
  let rawKey = toRawKey(key)
  template invoke(cb: untyped): untyped = v.readKeyView(rawKey, cb)
  readPodViaKeyView(T, invoke)

# Snapshot-pinned reads (`*At`): the snapshot stays pinned until the block is pinned.

proc readKeyViewAtImpl(
    v: Volume,
    snap: SnapId,
    key: string,
    visitor: proc(bytes: openArray[byte]) {.gcsafe, raises: [].},
): Result[void, CowError] =
  if v.raw.isNil:
    return err(volNilErr())
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  let sd = ?pinSnapCursor(st, snap)
  defer:
    unpinSnapshot(st, snap.fSlot, snap.fSnap, sd)
  var ent: LiveEntry
  if not tryGetNode(sd.root, key, ent):
    return err(volKeyNotFoundSnapErr())
  var inlineBuf: array[SmallReadInlineCap, byte]
  var inlineLen = 0
  var expectedCrc = 0'u32
  var doVerify = false
  var inlined = false
  var pin: PinnedBlock
  withLock st.lock:
    if st.closed:
      return err(volClosedErr())
    let h = entryHandle(st.id, ent)
    let hdr = ?st.arena.resolveSlot(h)
    doVerify = st.verifyOnRead
    expectedCrc = hdr.crc
    if hdr.len <= uint32(SmallReadInlineCap):
      inlineLen = int(hdr.len)
      if inlineLen > 0:
        copyMem(addr inlineBuf[0], dataPtr(hdr), inlineLen)
      inlined = true
    else:
      pin = ?pinBlockLocked(st, h)
  if inlined:
    ?checkInlineCrc(st, inlineBuf, inlineLen, expectedCrc, doVerify)
    if inlineLen == 0:
      var empty: array[0, byte]
      visitor(empty)
    else:
      visitor(inlineBuf.toOpenArray(0, inlineLen - 1))
    return ok()
  visitPinnedBlock(st, pin, 0'u32, pin.hdr.len, visitor)

proc readKeyViewAt*(
    v: Volume,
    snap: SnapId,
    key: CowKey,
    visitor: proc(bytes: openArray[byte]) {.gcsafe, raises: [].},
): Result[void, CowError] =
  ## Looks up `key` inside frozen MVCC snapshot `snap` and pins its block
  ## while the snapshot is pinned (so a concurrent `releaseSnapshot` cannot
  ## make the read fail), then verifies CRC32C and calls `visitor` zero-copy
  ## outside the volume lock.
  readKeyViewAtImpl(v, snap, toRawKey(key), visitor)

proc readBytesAt*(v: Volume, snap: SnapId, key: CowKey): Result[seq[byte], CowError] =
  ## Reads `key`'s bytes as they were inside frozen MVCC snapshot `snap`.
  var outBuf: seq[byte]
  ?v.readKeyViewAt(
    snap,
    key,
    proc(bytes: openArray[byte]) {.gcsafe, raises: [].} =
      outBuf = @bytes,
  )
  ok(outBuf)

proc readStringAt*(v: Volume, snap: SnapId, key: CowKey): Result[string, CowError] =
  ## Reads `key` as a string as it was inside frozen MVCC snapshot `snap`.
  var outStr: string
  ?v.readKeyViewAt(
    snap,
    key,
    proc(bytes: openArray[byte]) {.gcsafe, raises: [].} =
      outStr = cowString(bytes),
  )
  ok(outStr)

proc getAt*(v: Volume, snap: SnapId, key: CowKey): Result[string, CowError] =
  ## Returns the value that `key` had in the frozen MVCC snapshot `snap`, as
  ## a `string`. It is `readStringAt(snap, key)`.
  v.readStringAt(snap, key)

proc readValAt*[T](v: Volume, snap: SnapId, key: CowKey): Result[T, CowError] =
  ## Reads a POD value (see `validatePodType`) that `key` had inside frozen
  ## MVCC snapshot `snap`.
  let rawKey = toRawKey(key)
  template invoke(cb: untyped): untyped = v.readKeyViewAt(snap, rawKey, cb)
  readPodViaKeyView(T, invoke)

# Handle-only convenience reads (auto-resolve `h.volId` across OS threads)

proc readView*(
    h: BlockRef,
    visitor: proc(bytes: openArray[byte]) {.gcsafe, raises: [].},
): Result[void, CowError] =
  ## Resolves `h.volId` in the process-local registry and borrows `h` zero-copy.
  (?volumeById(h.volId)).readView(h, visitor)

proc readBytes*(h: BlockRef): Result[seq[byte], CowError] =
  ## Resolves `h.volId` in the process-local registry and copies `h`'s bytes.
  (?volumeById(h.volId)).readBytes(h)

proc readString*(h: BlockRef): Result[string, CowError] =
  ## Resolves `h.volId` in the process-local registry and reads `h` as a string.
  (?volumeById(h.volId)).readString(h)

proc readVal*[T](h: BlockRef): Result[T, CowError] =
  ## Resolves `h.volId` in the process-local registry and reads `h` as POD type `T`.
  let vr = volumeById(h.volId)
  if vr.isErr:
    return cowErrResult[T](vr.error)
  readVal[T](vr.value, h)

# Snapshot-consistent value range/prefix scans (eliminates scanRange -> cowStaleHandle TOCTOU)

proc scanRangeBytes*(
    v: Volume,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
    reverse = false,
    limit = 0,
): Result[seq[tuple[key: string, val: seq[byte]]], CowError] =
  ## Returns `(key, bytes)` pairs in half-open byte range `[startKey, stopKey)`
  ## read atomically from a single pinned MVCC snapshot, avoiding TOCTOU
  ## `cowStaleHandle` errors under concurrent overwrites or deletes.
  if v.raw.isNil:
    return err(volNilErr())
  if limit < 0:
    return err(negativeScanLimitErr())
  let cur = ?v.openCursor(startKey = startKey, stopKey = stopKey, reverse = reverse)
  defer:
    cur.close()
  var outItems: seq[tuple[key: string, val: seq[byte]]]
  while cur.valid():
    let k = cur.key()
    let data = ?v.readBytes(cur.handle())
    outItems.add((k, data))
    if limit > 0 and outItems.len >= limit:
      break
    discard cur.next()
  ok(outItems)

proc scanRangeBytes*(
    v: Volume,
    startKey, stopKey: string,
    reverse = false,
    limit = 0,
): Result[seq[tuple[key: string, val: seq[byte]]], CowError] =
  ## Snapshot-consistent bounded `[startKey, stopKey)` value scan returning bytes.
  v.scanRangeBytes(Opt.some(startKey), Opt.some(stopKey), reverse = reverse, limit = limit)

proc scanPrefixBytes*(
    v: Volume, prefix: string, reverse = false, limit = 0
): Result[seq[tuple[key: string, val: seq[byte]]], CowError] =
  ## Snapshot-consistent prefix value scan returning bytes.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  v.scanRangeBytes(startKey = startKey, stopKey = stopKey, reverse = reverse, limit = limit)

proc scanRangeStrings*(
    v: Volume,
    startKey = Opt.none(string),
    stopKey = Opt.none(string),
    reverse = false,
    limit = 0,
): Result[seq[tuple[key: string, val: string]], CowError] =
  ## Returns `(key, string)` pairs in half-open byte range `[startKey, stopKey)`
  ## read atomically from a single pinned MVCC snapshot, avoiding TOCTOU
  ## `cowStaleHandle` errors under concurrent overwrites or deletes.
  if v.raw.isNil:
    return err(volNilErr())
  if limit < 0:
    return err(negativeScanLimitErr())
  let cur = ?v.openCursor(startKey = startKey, stopKey = stopKey, reverse = reverse)
  defer:
    cur.close()
  var outItems: seq[tuple[key: string, val: string]]
  while cur.valid():
    let k = cur.key()
    let data = ?v.readString(cur.handle())
    outItems.add((k, data))
    if limit > 0 and outItems.len >= limit:
      break
    discard cur.next()
  ok(outItems)

proc scanRangeStrings*(
    v: Volume,
    startKey, stopKey: string,
    reverse = false,
    limit = 0,
): Result[seq[tuple[key: string, val: string]], CowError] =
  ## Snapshot-consistent bounded `[startKey, stopKey)` value scan returning strings.
  v.scanRangeStrings(Opt.some(startKey), Opt.some(stopKey), reverse = reverse, limit = limit)

proc scanPrefixStrings*(
    v: Volume, prefix: string, reverse = false, limit = 0
): Result[seq[tuple[key: string, val: string]], CowError] =
  ## Snapshot-consistent prefix value scan returning strings.
  let (startKey, stopKey) = prefixOptBounds(prefix)
  v.scanRangeStrings(startKey = startKey, stopKey = stopKey, reverse = reverse, limit = limit)

