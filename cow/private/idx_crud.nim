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

proc exists*[T](col: Collection[T], pk: CowKey): Result[bool, CowError] =
  ## Returns whether primary key `pk` exists in `col`. Returns `cowInvalidArg`
  ## on a nil collection and `cowClosed` on a closed volume.
  if col.isNil:
    return err(colNilErr())
  col.vol.exists(col.primaryKey(toRawKey(pk)))

proc get*[T](col: Collection[T], pk: CowKey): Result[T, CowError] =
  ## Atomically looks up, pins, verifies CRC32C, and decodes primary key `pk`
  ## in one lock acquisition (never returns `cowStaleHandle` under concurrent overwrites).
  if col.isNil:
    return cowErrResult[T](colNilErr())
  let rawRes = col.vol.readBytes(col.primaryKey(toRawKey(pk)))
  if rawRes.isErr:
    return cowErrResult[T](rawRes.error)
  col.decodeRecord(rawRes.value)

proc getAt*[T](col: Collection[T], snap: SnapId, pk: CowKey): Result[T, CowError] =
  ## Reads and decodes primary key `pk` from frozen MVCC snapshot `snap`,
  ## pinning the block before the snapshot unpins (zero copy, immune to
  ## concurrent `releaseSnapshot`).
  if col.isNil:
    return cowErrResult[T](colNilErr())
  let rawPk = toRawKey(pk)
  decodeFromView(
    T,
    "codec: record was not decoded",
    cb,
    col.vol.readKeyViewAt(snap, col.primaryKey(rawPk), cb),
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

proc resolveActivePrefixesTx[T](
    col: Collection[T], tx: VolumeTx
): Result[seq[string], CowError] =
  ## Validates `col`'s live catalog inside `tx` so concurrent DDL (`rebuildIndex`,
  ## `dropCollection`) causes an atomic `cowVersionMismatch` on commit.
  let hRes = tx.lookup(col.catalogKey)
  if hRes.isErr:
    col.catCacheValid = false
    if hRes.error.kind == cowNotFound:
      return err(catalogMissingErr())
    return err(hRes.error)
  let h = hRes.value
  if col.catCacheValid and
      h.slot == col.catCacheSlot and
      h.gen == col.catCacheGen:
    return ok(col.catCachePrefixes)
  # Another handle replaced the catalog (e.g. `dropCollection` + recreate),
  # which may also have reset the sequence counter.
  col.seqHintValid = false
  let rawRes = tx.readBytes(col.catalogKey)
  if rawRes.isErr:
    col.catCacheValid = false
    if rawRes.error.kind == cowNotFound:
      return err(catalogMissingErr())
    return err(rawRes.error)
  let cat = ?decodeCatalogBytes(rawRes.value)
  if cat.entries.len != col.indexes.len:
    col.catCacheValid = false
    return err(
      cowErr(
        cowSchemaMismatch,
        "collection `" & col.namespace & "` schema changed externally; reopen collection",
      )
    )
  var prefixes: seq[string]
  let badIdx = col.buildIndexPrefixes(cat, prefixes)
  if badIdx >= 0:
    col.catCacheValid = false
    return err(
      cowErr(
        cowSchemaMismatch,
        "collection `" & col.namespace & "` index `" & col.indexes[badIdx].name &
          "` schema changed externally; reopen collection",
      )
    )
  let stLive = col.vol.stat(col.catalogKey)
  if stLive.isOk and stLive.value.handle.slot == h.slot and stLive.value.handle.gen == h.gen:
    col.cacheCatalogPrefixes(stLive.value.version, h, prefixes)
  ok(prefixes)

const SequenceBytes = 8
  ## `(ns, "q")` stores an 8-byte little-endian `uint64`.

# --- Composable VolumeTx primitives (`exists`, `get`, `put`, `del`, `nextSequence`, `insert`) ---

proc exists*[T](col: Collection[T], tx: VolumeTx, pk: CowKey): Result[bool, CowError] =
  ## Checks whether primary key `pk` exists inside `tx` (seeing staged writes
  ## in `tx` and recording `pk` in `tx`'s serializable read-set).
  if col.isNil:
    return err(colNilErr())
  ?col.validateTxVol(tx)
  tx.exists(col.primaryKey(toRawKey(pk)))

proc get*[T](col: Collection[T], tx: VolumeTx, pk: CowKey): Result[T, CowError] =
  ## Reads and decodes primary key `pk` inside `tx` (seeing staged writes in
  ## `tx` and recording `pk` in `tx`'s serializable read-set).
  if col.isNil:
    return cowErrResult[T](colNilErr())
  let vr = col.validateTxVol(tx)
  if vr.isErr:
    return cowErrResult[T](vr.error)
  let rawRes = tx.readBytes(col.primaryKey(toRawKey(pk)))
  if rawRes.isErr:
    return cowErrResult[T](rawRes.error)
  col.decodeRecord(rawRes.value)

proc put*[T](
    col: Collection[T], tx: VolumeTx, pk: CowKey, val: T
): Result[void, CowError] =
  ## Stages `pk -> val` and its secondary-index diff into caller-owned `tx`,
  ## checking `unique` constraints via point reads in `tx`'s serializable
  ## read-set. Combine multiple collections and raw `Volume` keys in one
  ## `VolumeTx` (one WAL frame, one `fsync`). On `cowAlreadyExists` or codec
  ## error, stages nothing into `tx`.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.validateTxVol(tx)
  let rawPk = toRawKey(pk)
  let encoded = ?col.encodeRecord(val)
  let activePrefixes = ?col.resolveActivePrefixesTx(tx)
  col.stagePutRecordTx(tx, activePrefixes, rawPk, encoded, val)

proc del*[T](
    col: Collection[T], tx: VolumeTx, pk: CowKey
): Result[bool, CowError] =
  ## Stages the delete of `pk` and all its secondary-index entries into
  ## caller-owned `tx`, returning `ok(true)` if `pk` existed in `tx`.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.validateTxVol(tx)
  let activePrefixes = ?col.resolveActivePrefixesTx(tx)
  col.stageDelRecordTx(tx, activePrefixes, toRawKey(pk))

proc readSequenceTx[T](col: Collection[T], tx: VolumeTx): Result[uint64, CowError] =
  let raw = tx.readBytes(col.sequenceKey)
  if raw.isOk:
    if raw.value.len != SequenceBytes:
      return err(
        cowErr(
          cowCorrupt,
          "collection `" & col.namespace & "` sequence value has " & $raw.value.len &
            " bytes, not " & $SequenceBytes,
        )
      )
    return ok(loadU64LE(raw.value, 0))
  if raw.error.kind != cowNotFound:
    return err(raw.error)
  ok(0'u64)

proc nextSequence*[T](col: Collection[T], tx: VolumeTx): Result[uint64, CowError] =
  ## Stages the allocation of the next 1-based sequence ID for `col` inside
  ## caller-owned `tx` (seeing prior `nextSequence(tx)` / `insert(tx, ...)`
  ## calls within the same `tx` and rolling back if `tx` aborts or conflicts).
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.validateTxVol(tx)
  discard ?col.resolveActivePrefixesTx(tx)
  let cur = ?col.readSequenceTx(tx)
  if cur == high(uint64):
    return err(cowErr(cowFull, "collection `" & col.namespace & "` sequence is exhausted"))
  let next = cur + 1'u64
  var bytes: array[SequenceBytes, byte]
  storeU64LE(bytes, 0, next)
  tx.put(col.sequenceKey, bytes)
  tx.txAddNsLock(col.nsLock)
  ok(next)

proc stageInsertEncodedTx[T](
    col: Collection[T],
    tx: VolumeTx,
    encoded: openArray[byte],
    val: T,
    useSeqHint: bool,
): Result[uint64, CowError] =
  let activePrefixes = ?col.resolveActivePrefixesTx(tx)
  let cur = ?col.readSequenceTx(tx)
  if cur == high(uint64):
    return err(cowErr(cowFull, "collection `" & col.namespace & "` sequence is exhausted"))
  var next = cur + 1'u64
  if useSeqHint and col.seqHintValid and col.seqHintCur == cur and col.seqHintNext > next:
    next = col.seqHintNext
  if ?tx.exists(col.primaryKey(cowKey(next))):
    # Walk contiguous committed occupied IDs with one snapshot cursor instead of
    # O(R log N) individual `exists()` lookups.
    let run = ?col.vol.openTupleCursorAt(tx.txSnap(), col.dataPrefix)
    defer: run.close()
    var target = col.primaryKey(cowKey(next))
    var found = run.seek(target)
    while found and run.key() == target:
      if next == high(uint64):
        return err(cowErr(cowFull, "collection `" & col.namespace & "` sequence is exhausted"))
      inc next
      target = col.primaryKey(cowKey(next))
      found = run.next()
      if found and run.key() < target:
        found = run.seek(target)
    # Also skip any ID staged earlier inside `tx`'s own overlay and capture the
    # chosen free slot in `tx.readSet`.
    while ?tx.exists(col.primaryKey(cowKey(next))):
      if next == high(uint64):
        return err(cowErr(cowFull, "collection `" & col.namespace & "` sequence is exhausted"))
      inc next
  if useSeqHint:
    col.seqHintValid = true
    col.seqHintCur = cur
    col.seqHintNext = next
  ?col.stagePutRecordTx(tx, activePrefixes, cowKey(next), encoded, val)
  var seqBytes: array[SequenceBytes, byte]
  storeU64LE(seqBytes, 0, next)
  tx.put(col.sequenceKey, seqBytes)
  if useSeqHint:
    col.seqHintValid = false
  ok(next)

proc insert*[T](col: Collection[T], tx: VolumeTx, val: T): Result[uint64, CowError] =
  ## Atomically stages sequence allocation, `cowKey(id) -> val`, and all
  ## secondary-index entries into caller-owned `tx`, skipping any ID already
  ## occupied in `col` or earlier in `tx`. On `cowAlreadyExists` or codec error,
  ## stages nothing (including leaving the sequence unchanged).
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.validateTxVol(tx)
  let encoded = ?col.encodeRecord(val)
  col.stageInsertEncodedTx(tx, encoded, val, useSeqHint = false)

# --- Unified standalone Collection mutator driver (`runColTx`) ---------------

template setColTxErr(resSym, errExpr: untyped) =
  ## Safely assigns `errExpr` into a `Result[T, CowError]` even if `resSym`
  ## previously held `ok(...)` OR `T` has `{.requiresInit.}` / `Opt`+`range`.
  var tmpErr: typeof(resSym)
  tmpErr.eResultPrivate = errExpr
  resSym = move tmpErr

template runColTx(col, flushNow, sync, txSym, body: untyped) =
  ## Runs a standalone `Collection` data mutation through `VolumeTx`: tries up
  ## to 4 optimistic attempts under shared namespace locking (allowing
  ## concurrent writers to coalesce `fsync` via group commit even with unique
  ## indexes), then falls back once to exclusive `nsLock` (still via `VolumeTx`,
  ## preserving full serializability against caller-composed `VolumeTx`).
  if colWriteDepth() > 0:
    setColTxErr(result, nestedColWriteErr())
    return
  for attempt in 0 ..< 5:
    let exclusive = attempt == 4
    if exclusive:
      acquireNsExclusive(col.nsLock)
      incColWriteDepth()
    var needCompact = false
    var retryCommit = false
    try:
      let txRes = col.vol.beginTx()
      if txRes.isErr:
        setColTxErr(result, txRes.error)
        return
      let txSym = txRes.value
      var committed = false
      defer:
        if not committed:
          txSym.abort()
      body
      let cr = txSym.commitDeferCompact(
        flushNow = flushNow,
        sync = sync,
        outNeedAutoCompact = addr needCompact,
        skipNsLock = if exclusive: col.nsLock else: nil,
      )
      committed = true
      if cr.isOk:
        return
      if not txSym.committed and not exclusive and
          cr.error.kind in {cowVersionMismatch, cowStaleHandle}:
        retryCommit = true
      else:
        setColTxErr(result, cr.error)
        return
    finally:
      if exclusive:
        decColWriteDepth()
        releaseNsExclusive(col.nsLock)
      if needCompact:
        col.vol.runDeferredAutoCompact()
    if not retryCommit:
      return

proc put*[T](
    col: Collection[T],
    pk: CowKey,
    val: T,
    flushNow = false,
    sync = true,
): Result[void, CowError] =
  ## Atomically stores `pk -> val` and diffs all derived secondary index keys
  ## inside a single `VolumeTx` commit. Uses optimistic shared namespace locking
  ## (coalescing concurrent `fsync` calls via `Volume` group commit) with an
  ## automatic exclusive fallback under heavy single-key contention.
  ## Fails with `cowAlreadyExists` (changing nothing) if a `unique` index
  ## already maps a value of `val` to another primary key.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.vol.validateSyncFlag(sync)
  let rawPk = toRawKey(pk)
  let encoded = ?col.encodeRecord(val)
  runColTx(col, flushNow, sync, tx):
    let activePrefixes = ?col.resolveActivePrefixesTx(tx)
    ?col.stagePutRecordTx(tx, activePrefixes, rawPk, encoded, val)
    result = ok()

proc stagePutBatchTx[T](
    col: Collection[T],
    tx: VolumeTx,
    prefixes: openArray[string],
    pkOrder: openArray[string],
    staged: Table[string, tuple[valIdx: int, encoded: seq[byte]]],
    items: openArray[(string, T)],
): Result[void, CowError] =
  ## Stages a swap-safe batch of `(pk, val)` writes into `tx`: validates unique
  ## constraints against the post-batch state (permitting swaps/hand-overs
  ## within the batch while rejecting duplicates) before staging any writes.
  tx.txAddNsLock(col.nsLock)
  if col.indexes.len == 0 and col.codec.userDecode.isNil:
    for pk in pkOrder:
      let entry = staged.getOrDefault(pk)
      tx.put(col.primaryKey(pk), entry.encoded)
    return ok()

  type BatchRecDiff = object
    pk: string
    hasOld: bool
    oldEntries: seq[IndexEntrySpec]
    newEntries: seq[IndexEntrySpec]

  var diffs = newSeq[BatchRecDiff](pkOrder.len)
  var rewritten = default(HashSet[string])
  if pkOrder.len > 1:
    rewritten = sets.initHashSet[string](pkOrder.len)
    for pk in pkOrder:
      sets.incl(rewritten, pk)

  var claimedUnique = initTable[string, string]()
  for i, pk in pkOrder:
    let entry = staged.getOrDefault(pk)
    let val = items[entry.valIdx][1]
    let pKey = col.primaryKey(pk)
    var d = BatchRecDiff(pk: pk)
    let existing = tx.readBytes(pKey)
    if existing.isOk:
      let oldRec = col.decodeRecord(existing.value)
      if oldRec.isErr:
        return err(decodePrevForDiffErr(oldRec.unsafeError))
      d.hasOld = true
      if col.indexes.len > 0:
        col.collectIndexEntriesSeq(prefixes, pk, oldRec.value, d.oldEntries)
    elif existing.error.kind != cowNotFound:
      return err(existing.error)
    if col.indexes.len > 0:
      col.collectIndexEntriesSeq(prefixes, pk, val, d.newEntries)
      for e in d.newEntries:
        if e.unique:
          let prev = claimedUnique.getOrDefault(e.key, pk)
          if prev != pk:
            return err(col.uniqueTakenErr(e.idxPos))
          claimedUnique[e.key] = pk
    diffs[i] = move d

  # Validate external unique ownership before staging any mutation into `tx`.
  for i in 0 ..< diffs.len:
    let pk = diffs[i].pk
    for e in diffs[i].newEntries:
      if e.unique and (not diffs[i].hasOld or not containsEntryKey(diffs[i].oldEntries, e.key)):
        let ownerRes = tx.readBytes(e.key)
        if ownerRes.isOk:
          let owner = cowString(ownerRes.value)
          if owner != pk and not sets.contains(rewritten, owner):
            return err(col.uniqueTakenErr(e.idxPos))
        elif ownerRes.error.kind != cowNotFound:
          return err(ownerRes.error)

  # Stage deletes of vacated index entries, then puts of added entries + primary rows.
  for i in 0 ..< diffs.len:
    let pk = diffs[i].pk
    if diffs[i].hasOld:
      for e in diffs[i].oldEntries:
        if e.unique:
          if e.key notin claimedUnique:
            ?tx.txEnsureRead(e.key)
            tx.del(e.key)
          elif claimedUnique.getOrDefault(e.key) != pk:
            ?tx.txEnsureRead(e.key)
        elif not containsEntryKey(diffs[i].newEntries, e.key):
          tx.del(e.key)
  for i in 0 ..< diffs.len:
    let pk = diffs[i].pk
    for e in diffs[i].newEntries:
      if e.unique:
        if not (diffs[i].hasOld and containsEntryKey(diffs[i].oldEntries, e.key)):
          tx.put(e.key, pk)
      elif not (diffs[i].hasOld and containsEntryKey(diffs[i].oldEntries, e.key)):
        tx.put(e.key, newSeq[byte]())
    let entry = staged.getOrDefault(pk)
    tx.put(col.primaryKey(pk), entry.encoded)
  ok()

proc putBatch*[T](
    col: Collection[T],
    items: openArray[(string, T)],
    flushNow = false,
    sync = true,
): Result[void, CowError] =
  ## Atomically stores all `(pk, val)` pairs in `items` and diffs every derived
  ## secondary index key inside ONE atomic `VolumeTx` commit (and one WAL frame,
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
  ?col.vol.validateSyncFlag(sync)
  if items.len == 0:
    runColTx(col, flushNow, sync, tx):
      discard ?col.resolveActivePrefixesTx(tx)
      tx.txAddNsLock(col.nsLock)
      result = ok()
    return

  var pkOrder = newSeqOfCap[string](items.len)
  var staged = initTable[string, tuple[valIdx: int, encoded: seq[byte]]](items.len)
  for i in 0 ..< items.len:
    let encoded = ?col.encodeRecord(items[i][1])
    let pk = items[i][0]
    if pk notin staged:
      pkOrder.add(pk)
    staged[pk] = (i, encoded)

  runColTx(col, flushNow, sync, tx):
    let activePrefixes = ?col.resolveActivePrefixesTx(tx)
    ?col.stagePutBatchTx(tx, activePrefixes, pkOrder, staged, items)
    result = ok()

proc del*[T](
    col: Collection[T],
    pk: CowKey,
    flushNow = false,
    sync = true,
): Result[bool, CowError] =
  ## Atomically deletes `pk` and all its secondary index entries in one `VolumeTx`.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.vol.validateSyncFlag(sync)
  let rawPk = toRawKey(pk)
  runColTx(col, flushNow, sync, tx):
    let activePrefixes = ?col.resolveActivePrefixesTx(tx)
    let existed = ?col.stageDelRecordTx(tx, activePrefixes, rawPk)
    result = ok(existed)

proc delBatch*[T](
    col: Collection[T],
    pks: openArray[string],
    flushNow = false,
    sync = true,
): Result[int, CowError] =
  ## Atomically deletes all existing primary keys in `pks` and their secondary
  ## index entries in ONE `VolumeTx`, returning the count of existing records
  ## removed (duplicate or missing PKs are handled cleanly without double-counting).
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.vol.validateSyncFlag(sync)
  var seen = sets.initHashSet[string]()
  var uniquePks = newSeqOfCap[string](pks.len)
  for pk in pks:
    if not sets.contains(seen, pk):
      sets.incl(seen, pk)
      uniquePks.add(pk)

  runColTx(col, flushNow, sync, tx):
    let activePrefixes = ?col.resolveActivePrefixesTx(tx)
    tx.txAddNsLock(col.nsLock)
    var deleted = 0
    for pk in uniquePks:
      if ?col.stageDelRecordTx(tx, activePrefixes, pk):
        inc deleted
    result = ok(deleted)

proc forceDelete*[T](
    col: Collection[T],
    pk: CowKey,
    flushNow = false,
    sync = true,
): Result[bool, CowError] =
  ## Force-deletes `pk` and removes every secondary index entry pointing to
  ## `pk` across all generations, even when the stored primary record cannot
  ## be decoded (e.g., after an incompatible codec change). Scans all secondary
  ## index entries under the exclusive namespace write lock (`O(index entries)`);
  ## prefer `del` on the normal path (`O(log N)`). Like every write, requires a
  ## live catalog matching `col`'s declared indexes (otherwise returns
  ## `cowSchemaMismatch`, e.g., after `dropCollection`).
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.vol.validateSyncFlag(sync)
  let rawPk = toRawKey(pk)
  let pKey = col.primaryKey(rawPk)
  withColWriteLock(col):
    discard ?col.resolveActivePrefixesLocked()
    let hadPrimary = ?col.vol.exists(pKey)
    var batch: WriteBatch
    if hadPrimary:
      batch.del(pKey)
    # Scan all index entries under this collection's idxBasePrefix to remove
    # every entry pointing to `rawPk` (both non-unique `(val, pk)` keys and
    # unique `(val) -> pk` entries, across all generations).
    let cur = ?col.vol.openTupleCursor(col.idxBasePrefix)
    defer: cur.close()
    while cur.valid():
      let fullKey = cur.key()
      let genOpt = decodeIndexGen(fullKey, col.idxBasePrefix.len)
      if genOpt.isSome:
        let nextPos = genOpt.get().nextPos
        let entry = decodeIndexEntry(fullKey, nextPos)
        if entry.isOk:
          if entry.value.pk == rawPk:
            batch.del(fullKey)
        elif decodeLastString(fullKey, nextPos).isOk:
          let ownerRes = col.vol.readString(cur.handle())
          if ownerRes.isOk and ownerRes.value == rawPk:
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
  ?col.vol.validateSyncFlag(sync)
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
  ?col.vol.validateSyncFlag(sync)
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
  ?col.vol.validateSyncFlag(sync)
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

proc stat*[T](col: Collection[T], pk: CowKey): Result[EntryMeta, CowError] =
  ## Returns the `EntryMeta` (handle, persisted monotonic version, size,
  ## CRC32C) of primary key `pk`.
  if col.isNil:
    return err(colNilErr())
  col.vol.stat(col.primaryKey(toRawKey(pk)))

proc existsAt*[T](col: Collection[T], snap: SnapId, pk: CowKey): Result[bool, CowError] =
  ## Returns whether `pk` existed inside frozen MVCC snapshot `snap` (a stale
  ## `snap` returns `cowStaleHandle`, never `ok(false)`).
  if col.isNil:
    return err(colNilErr())
  col.vol.existsAt(snap, col.primaryKey(toRawKey(pk)))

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
    pk: CowKey,
    modifier: proc(v: var T) {.gcsafe, raises: [].},
    flushNow = false,
    sync = true,
): Result[T, CowError] =
  ## Atomically reads, modifies, and writes one record through `VolumeTx`,
  ## committing the updated record and secondary index diff in a single WAL
  ## frame. Returns the new value, `cowNotFound` if `pk` is absent, or
  ## `cowAlreadyExists` (changing nothing) if a `unique` index already maps a
  ## value of the updated record to another primary key.
  ##
  ## Nested `Collection` writes inside `modifier` immediately fail with
  ## `cowInvalidArg` instead of deadlocking.
  if col.isNil:
    return cowErrResult[T](colNilErr())
  if col.readOnly:
    return cowErrResult[T](colReadOnlyErr(col.namespace))
  let syncRes = col.vol.validateSyncFlag(sync)
  if syncRes.isErr:
    return cowErrResult[T](syncRes.error)
  let rawPk = toRawKey(pk)
  let pKey = col.primaryKey(rawPk)
  runColTx(col, flushNow, sync, tx):
    let prefixRes = col.resolveActivePrefixesTx(tx)
    if prefixRes.isErr:
      setColTxErr(result, prefixRes.error)
      return
    let existing = tx.readBytes(pKey)
    if existing.isErr:
      setColTxErr(result, existing.error)
      return
    let oldRec = col.decodeRecord(existing.value)
    if oldRec.isErr:
      setColTxErr(result, oldRec.unsafeError)
      return
    var newVal = oldRec.value
    if col.indexes.len > 0 and not col.codec.userDecode.isNil:
      # With a custom codec, `T` can be or contain a `ref`. Decode a separate
      # instance for `modifier` so mutating fields in place cannot overwrite
      # `oldRec.value` before secondary-index diffing.
      let ownRec = col.decodeRecord(existing.value)
      if ownRec.isErr:
        setColTxErr(result, ownRec.unsafeError)
        return
      newVal = ownRec.value
    incColWriteDepth()
    try:
      modifier(newVal)
    finally:
      decColWriteDepth()
    let encRes = col.encodeRecord(newVal)
    if encRes.isErr:
      setColTxErr(result, encRes.error)
      return
    let dr = col.stageDiffTx(
      tx, prefixRes.value, rawPk, hasOld = true, oldRec.value, newVal
    )
    if dr.isErr:
      setColTxErr(result, dr.error)
      return
    tx.put(pKey, encRes.value)
    tx.txAddNsLock(col.nsLock)
    result = ok(newVal)

proc putIfAbsent*[T](
    col: Collection[T],
    pk: CowKey,
    val: T,
    flushNow = false,
    sync = true,
): Result[bool, CowError] =
  ## Atomically inserts `pk -> val` with its index entries and returns
  ## `ok(true)`, or leaves an existing record untouched and returns `ok(false)`.
  ## Fails with `cowAlreadyExists` (changing nothing) if `pk` is new but a
  ## `unique` index already maps a value of `val` to another primary key.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.vol.validateSyncFlag(sync)
  let rawPk = toRawKey(pk)
  let encoded = ?col.encodeRecord(val)
  let pKey = col.primaryKey(rawPk)
  runColTx(col, flushNow, sync, tx):
    let activePrefixes = ?col.resolveActivePrefixesTx(tx)
    tx.txAddNsLock(col.nsLock)
    if ?tx.exists(pKey):
      result = ok(false)
    else:
      ?col.stageDiffTx(tx, activePrefixes, rawPk, hasOld = false, val, val)
      tx.put(pKey, encoded)
      result = ok(true)

proc putIfVersion*[T](
    col: Collection[T],
    pk: CowKey,
    expectedVersion: uint64,
    val: T,
    flushNow = false,
    sync = true,
): Result[void, CowError] =
  ## Writes `pk -> val` and its index diff only if the primary entry version
  ## (`stat(pk).version`) equals `expectedVersion`. Returns
  ## `cowVersionMismatch` on conflict, `cowNotFound` if `pk` is missing (use
  ## `putIfAbsent` to insert), or `cowAlreadyExists` if a `unique` index
  ## already maps a value of `val` to another primary key — changing nothing on
  ## any failure.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.vol.validateSyncFlag(sync)
  let rawPk = toRawKey(pk)
  let encoded = ?col.encodeRecord(val)
  let pKey = col.primaryKey(rawPk)
  runColTx(col, flushNow, sync, tx):
    let activePrefixes = ?col.resolveActivePrefixesTx(tx)
    let st = ?tx.txStat(pKey)
    if not st.existed:
      return err(cowErr(cowNotFound, "key not found"))
    if st.version != expectedVersion:
      return err(
        cowErr(
          cowVersionMismatch,
          "version conflict on `" & rawPk & "`: expected " & $expectedVersion & ", actual " & $st.version,
        )
      )
    let existing = ?tx.readBytes(pKey)
    let oldRec = col.decodeRecord(existing)
    if oldRec.isErr:
      return err(decodePrevForDiffErr(oldRec.unsafeError))
    ?col.stageDiffTx(tx, activePrefixes, rawPk, hasOld = true, oldRec.value, val)
    tx.put(pKey, encoded)
    tx.txAddNsLock(col.nsLock)
    result = ok()

proc nextSequence*[T](
    col: Collection[T], flushNow = false, sync = true
): Result[uint64, CowError] =
  ## Allocates and returns the next 1-based sequence number for `col`
  ## (`1`, `2`, `3`, ...). Stored as an 8-byte little-endian `uint64` under
  ## `(ns, "q")` so it never collides with records, index entries, or the
  ## catalog.
  ##
  ## `clear` preserves the counter so sequence numbers are never reused;
  ## `dropCollection` resets it so a recreated collection starts at `1`.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.vol.validateSyncFlag(sync)
  runColTx(col, flushNow, sync, tx):
    let next = ?col.nextSequence(tx)
    result = ok(next)

proc insert*[T](
    col: Collection[T], val: T, flushNow = false, sync = true
): Result[uint64, CowError] =
  ## Atomically allocates the next 1-based sequence ID, stores `cowKey(id) -> val`,
  ## updates all secondary indexes, and enforces `unique` constraints in ONE
  ## `VolumeTx` commit (one WAL frame / `fsync`). If any unique constraint,
  ## quota, or WAL write fails, the sequence counter is NOT incremented.
  ## Skips any ID already occupied by an explicit `put(id, ...)` so `insert`
  ## never silently overwrites an existing record.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.vol.validateSyncFlag(sync)
  let encoded = ?col.encodeRecord(val)
  runColTx(col, flushNow, sync, tx):
    let next = ?col.stageInsertEncodedTx(tx, encoded, val, useSeqHint = true)
    result = ok(next)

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
  ?col.vol.validateSyncFlag(sync)
  withColWriteLock(col):
    discard ?col.resolveActivePrefixesLocked()
    let removed = ?col.vol.countTuple(col.dataPrefix)
    var batch: WriteBatch
    batch.delTuple(col.dataPrefix)
    batch.delTuple(col.idxBasePrefix)
    ?col.commitLocked(batch, flushNow = flushNow, sync = sync)
    return ok(removed)
