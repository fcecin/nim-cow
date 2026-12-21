# ==============================================================================
# Collection Primary CRUD, Unique-Index Enforcement, Atomic Batches & Sequences
# ==============================================================================
# Included by `cow/index.nim` (module-private visibility; zero extra exports).
#
# Invariants:
# - All mutations serialize under `col.nsLock` so read-old -> diff indexes ->
#   check `unique = true` claims -> commit `WriteBatch` executes atomically.
# - Primary records, derived secondary-index keys, `nextSequence`, and `clear`
#   all commit inside `Volume` `WriteBatch` frames.
# ==============================================================================

# --- Primary CRUD & Atomic Secondary-Index Maintenance -----------------------

proc exists*[T](col: Collection[T], pk: string): bool =
  ## Returns `true` if primary key `pk` exists in `col`.
  not col.isNil and col.vol.exists(col.primaryKey(pk))

proc get*[T](col: Collection[T], pk: string): Result[T, CowError] =
  ## Atomically looks up, pins, verifies CRC32C, and decodes primary key `pk`
  ## in one lock acquisition (never returns `cowStaleHandle` under concurrent overwrites).
  if col.isNil:
    return cowErrResult[T](colNilErr())
  let rawRes = col.vol.readBytes(col.primaryKey(pk))
  if rawRes.isErr:
    return cowErrResult[T](rawRes.error)
  col.decodeRecord(rawRes.value)

proc getAt*[T](col: Collection[T], snap: SnapId, pk: string): Result[T, CowError] =
  ## Reads and decodes primary key `pk` from frozen MVCC snapshot `snap`,
  ## pinning the block before the snapshot unpins (zero copy, immune to
  ## concurrent `releaseSnapshot`).
  if col.isNil:
    return cowErrResult[T](colNilErr())
  decodeFromView(
    T,
    "codec: record was not decoded",
    cb,
    col.vol.readKeyViewAt(snap, col.primaryKey(pk), cb),
    bytes,
    col.decodeRecord(bytes),
  )

proc count*[T](col: Collection[T]): Result[int, CowError] =
  ## Counts total live primary records in `col`.
  if col.isNil:
    return err(colNilErr())
  col.vol.countTuple(col.dataPrefix)

type
  CollectionCursor*[T] = ref object
    ## Lock-free MVCC cursor over the primary records of a `Collection[T]`.
    ## `key` returns the primary key without the namespace prefix, and `read`
    ## decodes the record with the collection codec. A record key that is not
    ## a `(ns, "d", pk)` tuple stops the cursor, and `status` then returns
    ## `cowCorrupt`. It is a thread-local Nim `ref`. Close it on the thread
    ## that opened it (destruction also closes it).
    cur: VolumeCursor
    col: Collection[T]
    curPk: string
    lastErr: Opt[CowError]

proc loadPrimaryEntry[T](c: CollectionCursor[T]): bool =
  ## Decodes the primary key of the current record into `curPk`.
  if c.lastErr.isSome or not c.cur.valid():
    return false
  let r = decodeLastString(c.cur.key(), c.col.dataPrefix.len)
  if r.isErr:
    c.lastErr = Opt.some(r.error)
    c.cur.close()
    return false
  c.curPk = r.value
  true

proc close*[T](c: CollectionCursor[T]) =
  ## Releases the cursor's snapshot pin. Idempotent.
  if not c.isNil and not c.cur.isNil:
    c.cur.close()

proc valid*[T](c: CollectionCursor[T]): bool {.inline.} =
  ## Returns `true` if `c` is open and positioned at a primary record.
  not c.isNil and c.lastErr.isNone and c.cur.valid()

proc key*[T](c: CollectionCursor[T]): string =
  ## Primary key `pk` of the current record (requires `c.valid()`).
  if not c.valid():
    raise newException(IndexDefect, "CollectionCursor is closed or not positioned at a valid record")
  c.curPk

proc status*[T](c: CollectionCursor[T]): Result[void, CowError] =
  ## Returns `ok()` while the cursor has no error. Otherwise it returns the
  ## error that stopped the cursor.
  if c.isNil:
    return err(cowErr(cowInvalidArg, "collection cursor is nil"))
  if c.lastErr.isSome:
    return err(c.lastErr.get())
  ok()

proc handle*[T](c: CollectionCursor[T]): BlockRef =
  ## `BlockRef` of the current encoded record (requires `c.valid()`).
  if not c.valid():
    raise newException(IndexDefect, "CollectionCursor is closed or not positioned at a valid record")
  c.cur.handle()

proc read*[T](c: CollectionCursor[T]): Result[T, CowError] =
  ## Decodes the current record with the collection codec (and its
  ## `maxRecordBytes` budget) directly from the pinned block.
  if not c.valid():
    return cowErrResult[T](cowErr(cowInvalidArg, "collection cursor is not positioned at a record"))
  c.col.decodeFromHandle(c.cur.handle())

proc next*[T](c: CollectionCursor[T]): bool =
  ## Moves to the next record in the cursor direction.
  if c.isNil or c.lastErr.isSome:
    return false
  discard c.cur.next()
  c.loadPrimaryEntry()

proc prev*[T](c: CollectionCursor[T]): bool =
  ## Moves one record against the cursor direction.
  if c.isNil or c.lastErr.isSome:
    return false
  discard c.cur.prev()
  c.loadPrimaryEntry()

proc seek*[T](c: CollectionCursor[T], pk: string): bool =
  ## Seeks to primary key `pk`: the first `>= pk` for a forward cursor, the
  ## last `<= pk` for a reverse cursor.
  if c.isNil or c.lastErr.isSome:
    return false
  discard c.cur.seek(c.col.dataPrefix & encodeString(pk))
  c.loadPrimaryEntry()

proc newPrimaryCursor[T](
    col: Collection[T], r: Result[VolumeCursor, CowError]
): Result[CollectionCursor[T], CowError] =
  ## Wraps the record cursor `r` and decodes its first key.
  let cur = ?r
  let c = CollectionCursor[T](cur: cur, col: col)
  discard c.loadPrimaryEntry()
  if c.lastErr.isSome:
    return err(c.lastErr.get())
  ok(c)

proc openPrimaryCursor*[T](
    col: Collection[T], reverse = false
): Result[CollectionCursor[T], CowError] =
  ## Opens a lock-free O(1) MVCC cursor over all primary records in `col`.
  if col.isNil:
    return err(colNilErr())
  col.newPrimaryCursor(col.vol.openTupleCursor(col.dataPrefix, reverse = reverse))

proc openPrimaryCursorAt*[T](
    col: Collection[T], snap: SnapId, reverse = false
): Result[CollectionCursor[T], CowError] =
  ## Opens a lock-free cursor over all primary records in `col` pinned to
  ## existing snapshot `snap`.
  if col.isNil:
    return err(colNilErr())
  col.newPrimaryCursor(col.vol.openTupleCursorAt(snap, col.dataPrefix, reverse = reverse))

proc openPrimaryPrefixCursor*[T](
    col: Collection[T], pkPrefix: string, reverse = false
): Result[CollectionCursor[T], CowError] =
  ## Opens a lock-free O(1) MVCC cursor over the primary records of `col`
  ## whose primary key starts with `pkPrefix`.
  if col.isNil:
    return err(colNilErr())
  col.newPrimaryCursor(
    col.vol.openPrefixCursor(col.dataPrefix & encodeStringPrefix(pkPrefix), reverse = reverse)
  )

proc collectPrimaryKeys(cRes: Result[VolumeCursor, CowError], dataPrefix: string): Result[seq[string], CowError] =
  ## Decodes the primary keys of all records of the cursor `cRes` and closes it.
  let cur = ?cRes
  defer:
    cur.close()
  var outKeys: seq[string]
  while cur.valid():
    outKeys.add(?decodeLastString(cur.key(), dataPrefix.len))
    discard cur.next()
  ok(outKeys)

proc keys*[T](col: Collection[T]): Result[seq[string], CowError] =
  ## Lists all live primary keys in `col` in sorted binary order over an O(1) snapshot.
  if col.isNil:
    return err(colNilErr())
  collectPrimaryKeys(col.vol.openTupleCursor(col.dataPrefix), col.dataPrefix)

proc eachPrimaryImpl[T](
    col: Collection[T],
    snap: Opt[SnapId],
    visitor: RecordVisitProc[T],
    startPk: Opt[string],
    stopPk: Opt[string],
    reverse: bool,
): Result[int, CowError] =
  if col.isNil:
    return err(colNilErr())
  let effStart =
    if startPk.isSome: col.dataPrefix & encodeString(startPk.get()) else: col.dataPrefix
  let effStop = Opt.some(
    if stopPk.isSome: col.dataPrefix & encodeString(stopPk.get())
    else: tupleRange(col.dataPrefix).stopKey
  )
  let cur =
    if snap.isSome:
      ?col.vol.openCursorAt(snap.get(), startKey = Opt.some(effStart), stopKey = effStop, reverse = reverse)
    else:
      ?col.vol.openCursor(startKey = Opt.some(effStart), stopKey = effStop, reverse = reverse)
  defer:
    cur.close()
  var visited = 0
  while cur.valid():
    let pk = ?decodeLastString(cur.key(), col.dataPrefix.len)
    let recRes = col.decodeFromHandle(cur.handle())
    if recRes.isErr:
      return err(recRes.unsafeError)
    inc visited
    if not visitor(pk, recRes.value):
      break
    discard cur.next()
  ok(visited)

proc eachPrimary*[T](
    col: Collection[T],
    visitor: RecordVisitProc[T],
    startPk = Opt.none(string),
    stopPk = Opt.none(string),
    reverse = false,
): Result[int, CowError] =
  ## Streams primary `(pk, val)` records in `[startPk, stopPk)` over an O(1)
  ## MVCC snapshot cursor. Return `false` from `visitor` to stop early.
  col.eachPrimaryImpl(Opt.none(SnapId), visitor, startPk, stopPk, reverse)

proc eachPrimaryAt*[T](
    col: Collection[T],
    snap: SnapId,
    visitor: RecordVisitProc[T],
    startPk = Opt.none(string),
    stopPk = Opt.none(string),
    reverse = false,
): Result[int, CowError] =
  ## Streams primary `(pk, val)` records in `[startPk, stopPk)` as they were
  ## inside frozen MVCC snapshot `snap`.
  col.eachPrimaryImpl(Opt.some(snap), visitor, startPk, stopPk, reverse)

proc scanPrimaryImpl[T](
    col: Collection[T],
    snap: Opt[SnapId],
    startPk: Opt[string],
    stopPk: Opt[string],
    filter: RecordFilterProc[T],
    limit: int,
    reverse: bool,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  if limit < 0:
    return err(negativeScanLimitErr())
  var outItems: seq[tuple[pk: string, val: T]]
  discard ?col.eachPrimaryImpl(
    snap, makeCollectVisitor[T](outItems, filter, limit), startPk, stopPk, reverse
  )
  ok(outItems)

proc scanPrimary*[T](
    col: Collection[T],
    startPk = Opt.none(string),
    stopPk = Opt.none(string),
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    reverse = false,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  ## Scans primary `(pk, val)` records in `[startPk, stopPk)` with optional
  ## `filter` predicate and `limit`.
  col.scanPrimaryImpl(Opt.none(SnapId), startPk, stopPk, filter, limit, reverse)

proc scanPrimary*[T](
    col: Collection[T],
    startPk, stopPk: string,
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    reverse = false,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  ## Scans primary `(pk, val)` records in bounded `[startPk, stopPk)`.
  col.scanPrimaryImpl(Opt.none(SnapId), Opt.some(startPk), Opt.some(stopPk), filter, limit, reverse)

proc scanPrimaryAt*[T](
    col: Collection[T],
    snap: SnapId,
    startPk = Opt.none(string),
    stopPk = Opt.none(string),
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    reverse = false,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  ## Scans primary `(pk, val)` records in `[startPk, stopPk)` as they were
  ## inside frozen MVCC snapshot `snap`.
  col.scanPrimaryImpl(Opt.some(snap), startPk, stopPk, filter, limit, reverse)

proc scanPrimaryAt*[T](
    col: Collection[T],
    snap: SnapId,
    startPk, stopPk: string,
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    reverse = false,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  ## Scans primary `(pk, val)` records in bounded `[startPk, stopPk)` inside `snap`.
  col.scanPrimaryImpl(Opt.some(snap), Opt.some(startPk), Opt.some(stopPk), filter, limit, reverse)

proc put*[T](
    col: Collection[T],
    pk: string,
    val: T,
    flushNow = false,
    sync = true,
): Result[void, CowError] =
  ## Atomically stores `pk -> val` and diffs all derived secondary index keys
  ## inside a single `WriteBatch`, serialized by the shared namespace lock.
  ## Fails with `cowAlreadyExists` (changing nothing) if a `unique` index
  ## already maps a value of `val` to another primary key.
  ## Note: `extract` / `decode` callbacks must not re-enter mutating operations
  ## on the same `(Volume, namespace)`.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  let encoded = ?col.encodeRecord(val)

  withColWriteLock(col):
    let activePrefixes = ?col.resolveActivePrefixesLocked()
    var batch: WriteBatch
    var claims: seq[UniqueClaim]
    ?col.stageRecordLocked(activePrefixes, pk, encoded, val, batch, claims)
    ?col.checkUniqueClaimsLocked(activePrefixes, claims)
    return col.commitLocked(batch, flushNow = flushNow, sync = sync)

proc putBatch*[T](
    col: Collection[T],
    items: openArray[(string, T)],
    flushNow = false,
    sync = true,
): Result[void, CowError] =
  ## Atomically stores all `(pk, val)` pairs in `items` and diffs every derived
  ## secondary index key inside ONE atomic `WriteBatch` (and one WAL frame,
  ## synced as `Volume.commit` describes for the `Durability` of the volume).
  ##
  ## Duplicate primary keys in `items` use last-write-wins semantics while still
  ## validating every item's encoding (`maxRecordBytes`). If any item fails
  ## encoding, prior-record decoding, catalog validation, a `unique` index,
  ## quota, or WAL write, nothing is committed to RAM.
  ##
  ## Unique indexes are checked against the post-batch state: two records in
  ## the batch cannot claim the same value, but one record may take a value
  ## vacated by another record in the same batch (e.g., swapping values).
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  if items.len == 0:
    withColWriteLock(col):
      discard ?col.resolveActivePrefixesLocked()
      if flushNow:
        var empty: WriteBatch
        return col.commitLocked(empty, flushNow = true, sync = sync)
    return ok()

  var pkOrder = newSeqOfCap[string](items.len)
  var staged = initTable[string, tuple[valIdx: int, encoded: seq[byte]]](items.len)
  for i in 0 ..< items.len:
    let encoded = ?col.encodeRecord(items[i][1])
    let pk = items[i][0]
    if pk notin staged:
      pkOrder.add(pk)
    staged[pk] = (i, encoded)

  withColWriteLock(col):
    let activePrefixes = ?col.resolveActivePrefixesLocked()

    var batch: WriteBatch
    var claims: seq[UniqueClaim]
    for pk in pkOrder:
      let entry = staged.getOrDefault(pk)
      ?col.stageRecordLocked(
        activePrefixes, pk, entry.encoded, items[entry.valIdx][1], batch, claims
      )
    if claims.len > 0:
      var rewritten = default(HashSet[string])
      if pkOrder.len > 1:
        rewritten = initHashSet[string](pkOrder.len)
        for pk in pkOrder:
          rewritten.incl(pk)
      ?col.checkUniqueClaimsLocked(activePrefixes, claims, rewritten)
    return col.commitLocked(batch, flushNow = flushNow, sync = sync)

proc del*[T](
    col: Collection[T],
    pk: string,
    flushNow = false,
    sync = true,
): Result[bool, CowError] =
  ## Atomically deletes `pk` and all its secondary index entries in one `WriteBatch`.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  withColWriteLock(col):
    let activePrefixes = ?col.resolveActivePrefixesLocked()
    var batch: WriteBatch
    let existed = ?col.stageDeleteLocked(activePrefixes, pk, batch)
    if not existed:
      if flushNow:
        ?col.commitLocked(batch, flushNow = true, sync = sync)
      return ok(false)
    ?col.commitLocked(batch, flushNow = flushNow, sync = sync)
    return ok(true)

proc delBatch*[T](
    col: Collection[T],
    pks: openArray[string],
    flushNow = false,
    sync = true,
): Result[int, CowError] =
  ## Atomically deletes all existing primary keys in `pks` and their secondary
  ## index entries in ONE `WriteBatch`, returning the count of existing records
  ## removed (duplicate or missing PKs are handled cleanly without double-counting).
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  var seen = sets.initHashSet[string]()
  var uniquePks = newSeqOfCap[string](pks.len)
  for pk in pks:
    if not sets.contains(seen, pk):
      sets.incl(seen, pk)
      uniquePks.add(pk)

  withColWriteLock(col):
    let activePrefixes = ?col.resolveActivePrefixesLocked()
    var batch: WriteBatch
    var deleted = 0
    for pk in uniquePks:
      if ?col.stageDeleteLocked(activePrefixes, pk, batch):
        inc deleted

    if deleted == 0 and not flushNow:
      return ok(0)
    ?col.commitLocked(batch, flushNow = flushNow, sync = sync)
    return ok(deleted)

proc forceDelete*[T](
    col: Collection[T],
    pk: string,
    flushNow = false,
    sync = true,
): Result[bool, CowError] =
  ## Force-deletes `pk` and removes every secondary index entry pointing to
  ## `pk` across all generations, even when the stored primary record cannot
  ## be decoded (e.g., after an incompatible codec change). Like every write,
  ## requires a live catalog matching `col`'s declared indexes (otherwise
  ## returns `cowSchemaMismatch`, e.g., after `dropCollection`).
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  let pKey = col.primaryKey(pk)
  withColWriteLock(col):
    discard ?col.resolveActivePrefixesLocked()
    let hadPrimary = col.vol.exists(pKey)
    var batch: WriteBatch
    if hadPrimary:
      batch.del(pKey)
    # Scan all index entries under this collection's idxBasePrefix to remove
    # every entry pointing to `pk` (even if catalog generation changed).
    let cur = ?col.vol.openTupleCursor(col.idxBasePrefix)
    defer: cur.close()
    while cur.valid():
      let fullKey = cur.key()
      let genOpt = decodeIndexGen(fullKey, col.idxBasePrefix.len)
      if genOpt.isSome:
        let entry = decodeIndexEntry(fullKey, genOpt.get().nextPos)
        if entry.isOk and entry.value.pk == pk:
          batch.del(fullKey)
      discard cur.next()
    if batch.len == 0 and not flushNow:
      return ok(false)
    ?col.commitLocked(batch, flushNow = flushNow, sync = sync)
    return ok(hadPrimary)

proc dropIndex*[T](
    col: Collection[T],
    idxName: string,
    flushNow = false,
    sync = true,
): Result[int, CowError] =
  ## Deletes all stored index entries (across all generations) for an
  ## undeclared or orphaned index name under this collection's namespace,
  ## returning the number of entries removed. Does not require a live catalog,
  ## but refuses any index name declared on `col` or listed in the live catalog.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  if idxName.len == 0:
    return err(emptyIndexNameErr())
  if col.findIndex(idxName) >= 0:
    return err(
      cowErr(
        cowInvalidArg,
        "cannot drop active declared index `" & idxName & "`; reopen without it first",
      )
    )
  if flushNow and not col.vol.tracksWal():
    return err(walDisabledErr())
  let prefix = col.idxBasePrefix & encodeString(idxName)
  withColWriteLock(col):
    let catRes = col.readLiveCatalog()
    if catRes.isOk:
      if findCatEntry(catRes.value, idxName) >= 0:
        return err(
          cowErr(
            cowSchemaMismatch,
            "cannot drop active index `" & idxName & "` listed in live catalog; reopen without it first",
          )
        )
    elif catRes.error.kind != cowNotFound:
      return err(catRes.error)
    let removed = ?col.vol.countTuple(prefix)
    var batch: WriteBatch
    if removed > 0:
      batch.delTuple(prefix)
    ?col.commitLocked(batch, flushNow = flushNow, sync = sync)
    return ok(removed)

proc rebuildIndex*[T](
    col: Collection[T],
    idxName: string,
    flushNow = false,
    sync = true,
): Result[int, CowError] =
  ## Crash-atomically rebuilds index `idxName` into a fresh shadow generation
  ## in bounded `RebuildBatchSize` chunks, swapping the catalog and removing
  ## the previous generation in the final atomic `WriteBatch`.
  ## Failures before publication preserve the old index. If an onWrite hook
  ## fails after publication, the new index remains active.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  let idxPos = col.findIndex(idxName)
  if idxPos < 0:
    return err(unknownIndexErr(idxName))
  withColWriteLock(col):
    discard ?col.resolveActivePrefixesLocked()
    var cat = ?col.readLiveCatalog()
    return col.shadowBuildAndSwapIndexLocked(idxPos, cat, flushNow = flushNow, sync = sync)

proc rebuildAllIndexes*[T](
    col: Collection[T],
    flushNow = false,
    sync = true,
): Result[int, CowError] =
  ## Crash-atomically rebuilds every declared secondary index via shadow generations,
  ## swapping the catalog and removing all old generations in ONE final `WriteBatch`.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  if flushNow and not col.vol.tracksWal():
    return err(walDisabledErr())
  var total = 0
  withColWriteLock(col):
    discard ?col.resolveActivePrefixesLocked()
    var cat = ?col.readLiveCatalog()
    total = ?rebuildCatalogIndexesLocked(
      col,
      cat,
      mode = crmRebuildAll,
      wantMap = default(Table[string, CatalogShape]),
      flushNow = flushNow,
      sync = sync,
    )
    discard col.cleanupOrphanGenerationsLocked(cat, flushNow = flushNow, sync = sync)
  ok(total)

# --- Point reads, conditional writes and atomic read-modify-write ------------

proc stat*[T](col: Collection[T], pk: string): Result[EntryMeta, CowError] =
  ## Returns the `EntryMeta` (handle, version, size, CRC32C) of primary key `pk`.
  if col.isNil:
    return err(colNilErr())
  col.vol.stat(col.primaryKey(pk))

proc existsAt*[T](col: Collection[T], snap: SnapId, pk: string): Result[bool, CowError] =
  ## Returns whether `pk` existed inside frozen MVCC snapshot `snap` (a stale
  ## `snap` returns `cowStaleHandle`, never `ok(false)`).
  if col.isNil:
    return err(colNilErr())
  col.vol.existsAt(snap, col.primaryKey(pk))

proc countAt*[T](col: Collection[T], snap: SnapId): Result[int, CowError] =
  ## Counts the primary records inside frozen MVCC snapshot `snap`.
  if col.isNil:
    return err(colNilErr())
  col.vol.countTupleAt(snap, col.dataPrefix)

proc keysAt*[T](col: Collection[T], snap: SnapId): Result[seq[string], CowError] =
  ## Lists the primary keys inside frozen MVCC snapshot `snap`, sorted.
  if col.isNil:
    return err(colNilErr())
  collectPrimaryKeys(col.vol.openTupleCursorAt(snap, col.dataPrefix), col.dataPrefix)

proc update*[T](
    col: Collection[T],
    pk: string,
    modifier: proc(v: var T) {.gcsafe, raises: [].},
    flushNow = false,
    sync = true,
): Result[T, CowError] =
  ## Atomically reads, modifies, and writes one record under the namespace
  ## write lock, committing the updated record and secondary index diff in a
  ## single `WriteBatch`. Returns the new value, `cowNotFound` if `pk` is
  ## absent, or `cowAlreadyExists` (changing nothing) if a `unique` index
  ## already maps a value of the updated record to another primary key.
  ##
  ## Concurrent writes through any `Collection` handle on the same namespace
  ## cannot interleave while `modifier` runs. Nested `Collection` writes inside
  ## `modifier` immediately fail with `cowInvalidArg` instead of deadlocking.
  ## If a `crash` or snapshot install replaces volume state during `update`,
  ## the commit fails with `cowVersionMismatch` and changes nothing.
  if col.isNil:
    return cowErrResult[T](colNilErr())
  if col.readOnly:
    return cowErrResult[T](colReadOnlyErr(col.namespace))
  let pKey = col.primaryKey(pk)
  withColWriteLock(col):
    let prefixRes = col.resolveActivePrefixesLocked()
    if prefixRes.isErr:
      return cowErrResult[T](prefixRes.error)
    let existing = col.vol.readBytes(pKey)
    if existing.isErr:
      return cowErrResult[T](existing.error)
    let oldRec = col.decodeRecord(existing.value)
    if oldRec.isErr:
      return oldRec
    var newVal = oldRec.value
    modifier(newVal)
    let encRes = col.encodeRecord(newVal)
    if encRes.isErr:
      return cowErrResult[T](encRes.error)
    let cr = col.commitRecordDiffLocked(
      prefixRes.value,
      RecordWriteOpts(pk: pk, flushNow: flushNow, sync: sync),
      encRes.value,
      hasOld = true,
      oldRec.value,
      newVal,
    )
    if cr.isErr:
      return cowErrResult[T](cr.error)
    return ok(newVal)

proc putIfAbsent*[T](
    col: Collection[T],
    pk: string,
    val: T,
    flushNow = false,
    sync = true,
): Result[bool, CowError] =
  ## Under the namespace write lock, inserts `pk -> val` with its index
  ## entries and returns `ok(true)`, or leaves an existing record untouched
  ## and returns `ok(false)`. Fails with `cowAlreadyExists` (changing nothing)
  ## if `pk` is new but a `unique` index already maps a value of `val` to
  ## another primary key.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  let encoded = ?col.encodeRecord(val)
  let pKey = col.primaryKey(pk)
  withColWriteLock(col):
    let activePrefixes = ?col.resolveActivePrefixesLocked()
    if col.vol.exists(pKey):
      if flushNow:
        var empty: WriteBatch
        ?col.commitLocked(empty, flushNow = true, sync = sync)
      return ok(false)
    ?col.commitRecordDiffLocked(
      activePrefixes,
      RecordWriteOpts(pk: pk, flushNow: flushNow, sync: sync),
      encoded,
      hasOld = false,
      val,
      val,
    )
    return ok(true)

proc putIfVersion*[T](
    col: Collection[T],
    pk: string,
    expectedVersion: uint64,
    val: T,
    flushNow = false,
    sync = true,
): Result[void, CowError] =
  ## Under the namespace write lock, writes `pk -> val` and its index diff only
  ## if the primary entry version (`stat(pk).version`) equals `expectedVersion`.
  ## Returns `cowVersionMismatch` on conflict, `cowNotFound` if `pk` is missing
  ## (use `putIfAbsent` to insert), or `cowAlreadyExists` if a `unique` index
  ## already maps a value of `val` to another primary key — changing nothing on
  ## any failure.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  let encoded = ?col.encodeRecord(val)
  let pKey = col.primaryKey(pk)
  withColWriteLock(col):
    let activePrefixes = ?col.resolveActivePrefixesLocked()
    let meta = ?col.vol.stat(pKey)
    if meta.version != expectedVersion:
      return err(
        cowErr(
          cowVersionMismatch,
          "version conflict on `" & pk & "`: expected " & $expectedVersion & ", actual " & $meta.version,
        )
      )
    let existing = ?col.vol.readBytes(pKey)
    let oldRec = col.decodeRecord(existing)
    if oldRec.isErr:
      let e = oldRec.unsafeError
      return err(decodePrevForDiffErr(e))
    return col.commitRecordDiffLocked(
      activePrefixes,
      RecordWriteOpts(pk: pk, flushNow: flushNow, sync: sync),
      encoded,
      hasOld = true,
      oldRec.value,
      val,
    )

const SequenceBytes = 8
  ## `(ns, "q")` stores an 8-byte little-endian `uint64`.

proc nextSequence*[T](
    col: Collection[T], flushNow = false, sync = true
): Result[uint64, CowError] =
  ## Allocates and returns the next 1-based sequence number for `col`
  ## (`1`, `2`, `3`, ...). Stored as an 8-byte little-endian `uint64` under
  ## `(ns, "q")` so it never collides with records, index entries, or the
  ## catalog. Serialized by the namespace write lock and persisted under the
  ## volume's normal durability settings (`flushNow`, `sync`, `Durability`), so
  ## concurrent callers across threads and handles never receive duplicates.
  ##
  ## `clear` preserves the counter so sequence numbers are never reused;
  ## `dropCollection` resets it so a recreated collection starts at `1`.
  ## Requires a live matching catalog (`cowSchemaMismatch` after
  ## `dropCollection` until `openCollection` recreates it); returns
  ## `cowReadOnly` on a read-only handle.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  withColWriteLock(col):
    discard ?col.resolveActivePrefixesLocked()
    var cur = 0'u64
    let raw = col.vol.readBytes(col.sequenceKey)
    if raw.isOk:
      if raw.value.len != SequenceBytes:
        return err(
          cowErr(
            cowCorrupt,
            "collection `" & col.namespace & "` sequence value has " & $raw.value.len &
              " bytes, not " & $SequenceBytes,
          )
        )
      cur = loadU64LE(raw.value, 0)
    elif raw.error.kind != cowNotFound:
      return err(raw.error)
    if cur == high(uint64):
      return err(cowErr(cowFull, "collection `" & col.namespace & "` sequence is exhausted"))
    let next = cur + 1'u64
    var bytes: array[SequenceBytes, byte]
    storeU64LE(bytes, 0, next)
    var batch: WriteBatch
    batch.put(col.sequenceKey, bytes)
    ?col.commitLocked(batch, flushNow = flushNow, sync = sync)
    return ok(next)

# --- Numeric primary keys -----------------------------------------------------
#
# A `uint64` or `int64` primary key is the string primary key `cowKey(pk)`,
# as for the numeric keys of a `Volume`. Thus the records of numeric keys of
# one type sort in numeric order, every string API (queries, cursors, `keys`,
# scans) works on them, and the `pk` that such an API gives is
# `cowKey(pk)` (`cowKeyToU64` and `cowKeyToI64` give the number again).

proc put*[T](
    col: Collection[T], pk: uint64, val: T, flushNow = false, sync = true
): Result[void, CowError] =
  ## `put` under the primary key `cowKey(pk)`.
  col.put(cowKey(pk), val, flushNow = flushNow, sync = sync)

proc put*[T](
    col: Collection[T], pk: int64, val: T, flushNow = false, sync = true
): Result[void, CowError] =
  ## `put` under the primary key `cowKey(pk)`.
  col.put(cowKey(pk), val, flushNow = flushNow, sync = sync)

proc get*[T](col: Collection[T], pk: uint64): Result[T, CowError] =
  ## `get` of the primary key `cowKey(pk)`.
  col.get(cowKey(pk))

proc get*[T](col: Collection[T], pk: int64): Result[T, CowError] =
  ## `get` of the primary key `cowKey(pk)`.
  col.get(cowKey(pk))

proc getAt*[T](col: Collection[T], snap: SnapId, pk: uint64): Result[T, CowError] =
  ## `getAt` of the primary key `cowKey(pk)`.
  col.getAt(snap, cowKey(pk))

proc getAt*[T](col: Collection[T], snap: SnapId, pk: int64): Result[T, CowError] =
  ## `getAt` of the primary key `cowKey(pk)`.
  col.getAt(snap, cowKey(pk))

proc exists*[T](col: Collection[T], pk: uint64): bool =
  ## `exists` of the primary key `cowKey(pk)`.
  col.exists(cowKey(pk))

proc exists*[T](col: Collection[T], pk: int64): bool =
  ## `exists` of the primary key `cowKey(pk)`.
  col.exists(cowKey(pk))

proc existsAt*[T](col: Collection[T], snap: SnapId, pk: uint64): Result[bool, CowError] =
  ## `existsAt` of the primary key `cowKey(pk)`.
  col.existsAt(snap, cowKey(pk))

proc existsAt*[T](col: Collection[T], snap: SnapId, pk: int64): Result[bool, CowError] =
  ## `existsAt` of the primary key `cowKey(pk)`.
  col.existsAt(snap, cowKey(pk))

proc del*[T](
    col: Collection[T], pk: uint64, flushNow = false, sync = true
): Result[bool, CowError] =
  ## `del` of the primary key `cowKey(pk)`.
  col.del(cowKey(pk), flushNow = flushNow, sync = sync)

proc del*[T](
    col: Collection[T], pk: int64, flushNow = false, sync = true
): Result[bool, CowError] =
  ## `del` of the primary key `cowKey(pk)`.
  col.del(cowKey(pk), flushNow = flushNow, sync = sync)

proc update*[T](
    col: Collection[T],
    pk: uint64,
    modifier: proc(v: var T) {.gcsafe, raises: [].},
    flushNow = false,
    sync = true,
): Result[T, CowError] =
  ## `update` of the primary key `cowKey(pk)`.
  col.update(cowKey(pk), modifier, flushNow = flushNow, sync = sync)

proc update*[T](
    col: Collection[T],
    pk: int64,
    modifier: proc(v: var T) {.gcsafe, raises: [].},
    flushNow = false,
    sync = true,
): Result[T, CowError] =
  ## `update` of the primary key `cowKey(pk)`.
  col.update(cowKey(pk), modifier, flushNow = flushNow, sync = sync)

proc putIfAbsent*[T](
    col: Collection[T], pk: uint64, val: T, flushNow = false, sync = true
): Result[bool, CowError] =
  ## `putIfAbsent` under the primary key `cowKey(pk)`.
  col.putIfAbsent(cowKey(pk), val, flushNow = flushNow, sync = sync)

proc putIfAbsent*[T](
    col: Collection[T], pk: int64, val: T, flushNow = false, sync = true
): Result[bool, CowError] =
  ## `putIfAbsent` under the primary key `cowKey(pk)`.
  col.putIfAbsent(cowKey(pk), val, flushNow = flushNow, sync = sync)

proc putIfVersion*[T](
    col: Collection[T], pk: uint64, expectedVersion: uint64, val: T,
    flushNow = false, sync = true,
): Result[void, CowError] =
  ## `putIfVersion` under the primary key `cowKey(pk)`.
  col.putIfVersion(cowKey(pk), expectedVersion, val, flushNow = flushNow, sync = sync)

proc putIfVersion*[T](
    col: Collection[T], pk: int64, expectedVersion: uint64, val: T,
    flushNow = false, sync = true,
): Result[void, CowError] =
  ## `putIfVersion` under the primary key `cowKey(pk)`.
  col.putIfVersion(cowKey(pk), expectedVersion, val, flushNow = flushNow, sync = sync)

proc stat*[T](col: Collection[T], pk: uint64): Result[EntryMeta, CowError] =
  ## `stat` of the primary key `cowKey(pk)`.
  col.stat(cowKey(pk))

proc stat*[T](col: Collection[T], pk: int64): Result[EntryMeta, CowError] =
  ## `stat` of the primary key `cowKey(pk)`.
  col.stat(cowKey(pk))

# --- Bulk record wipe (`clear`) -----------------------------------------------

proc clear*[T](col: Collection[T], flushNow = false, sync = true): Result[int, CowError] =
  ## Deletes every primary record and index entry of `col` (across all
  ## generations, including orphans) in one atomic `WriteBatch` under the
  ## namespace write lock. Preserves the catalog and `nextSequence` counter so
  ## the collection stays usable and sequence numbers are never reused.
  ## Returns the number of primary records deleted.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  withColWriteLock(col):
    discard ?col.resolveActivePrefixesLocked()
    let removed = ?col.vol.countTuple(col.dataPrefix)
    var batch: WriteBatch
    batch.delTuple(col.dataPrefix)
    batch.delTuple(col.idxBasePrefix)
    ?col.commitLocked(batch, flushNow = flushNow, sync = sync)
    return ok(removed)
