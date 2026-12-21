# ==============================================================================
# Collection Secondary-Index Queries, ZigZag Intersection, Counts & Cursors
# ==============================================================================
# Included by `cow/index.nim` (module-private visibility; zero extra exports).
#
# Invariants:
# - Queries (`queryExact`, `queryPrefix`, `queryRange`, `intersect`, `count*`) pin
#   an O(1) `SnapId` (or use caller-supplied `*At` snapshot) so secondary-index
#   scans and primary-record decodes observe one consistent point in time.
# - `intersect` performs O(min * log max) leapfrog seeks without materializing lists.
# ==============================================================================

# --- Snapshot-Consistent Secondary Index Queries -----------------------------

template withQuerySnapshot(col: untyped, snapName: untyped, body: untyped) =
  ## Takes an O(1) snapshot for one query and releases it on every exit path.
  let snapName = ?col.vol.snapshot()
  defer:
    discard col.vol.releaseSnapshot(snapName)
  body

func negativeQueryLimitErr(): CowError {.inline.} =
  cowErr(cowInvalidArg, "negative query limit")

proc resolveNamedIndexPrefixAt[T](
    col: Collection[T], snap: SnapId, idxName: string
): Result[string, CowError] =
  let idxPos = col.findIndex(idxName)
  if idxPos < 0:
    return err(unknownIndexErr(idxName))
  col.resolveIndexPrefixAt(snap, idxPos)

func indexRangeBounds(
    prefix: string, startVal, stopVal: Opt[string]
): tuple[startKey, stopKey: string] =
  result.startKey = if startVal.isSome: prefix & encodeString(startVal.get()) else: prefix
  result.stopKey =
    if stopVal.isSome: prefix & encodeString(stopVal.get())
    else: tupleRange(prefix).stopKey

type
  IndexScanSpec = object
    idxName: string
    startVal: Opt[string]
    stopVal: Opt[string]
    reverse: bool
    dedup: bool

  IndexExactSpec = object
    idxName: string
    val: string
    reverse: bool
    afterPk: string
    hasAfterPk: bool

  IndexCursorSpec = object
    idxName: string
    startVal: Opt[string]
    stopVal: Opt[string]
    ownsSnap: bool
    reverse: bool
    afterValue: string
    afterPk: string
    hasAfter: bool

proc eachByIndexImpl[T](
    col: Collection[T],
    snap: SnapId,
    spec: IndexScanSpec,
    visitor: RecordVisitProc[T],
): Result[int, CowError] =
  if col.isNil:
    return err(colNilErr())
  let prefix = ?col.resolveNamedIndexPrefixAt(snap, spec.idxName)
  let bounds = indexRangeBounds(prefix, spec.startVal, spec.stopVal)

  let cur = ?col.vol.openCursorAt(
    snap,
    startKey = Opt.some(bounds.startKey),
    stopKey = Opt.some(bounds.stopKey),
    reverse = spec.reverse,
  )
  defer:
    cur.close()

  var seenPks = initHashSet[string]()
  var visited = 0
  while cur.valid():
    let pk = (?decodeIndexEntry(cur.key(), prefix.len)).pk
    if not spec.dedup or not sets.contains(seenPks, pk):
      if spec.dedup:
        sets.incl(seenPks, pk)
      let recRes = col.getAt(snap, pk)
      if recRes.isErr:
        return err(mapRecordReadErr(pk, recRes.unsafeError))
      inc visited
      if not visitor(pk, recRes.value):
        break
    discard cur.next()
  ok(visited)

proc eachByIndex*[T](
    col: Collection[T],
    idxName: string,
    visitor: RecordVisitProc[T],
    startVal = Opt.none(string),
    stopVal = Opt.none(string),
    reverse = false,
    dedup = false,
): Result[int, CowError] =
  ## Streams records matching index `idxName` in `[startVal, stopVal)` over an
  ## O(1) consistent MVCC snapshot cursor. Omitted bounds are open-ended.
  ## Return `false` from `visitor` to stop early.
  if col.isNil:
    return err(colNilErr())
  let spec = IndexScanSpec(
    idxName: idxName, startVal: startVal, stopVal: stopVal, reverse: reverse, dedup: dedup
  )
  withQuerySnapshot(col, snap):
    return col.eachByIndexImpl(snap, spec, visitor)

proc eachByIndexAt*[T](
    col: Collection[T],
    snap: SnapId,
    idxName: string,
    visitor: RecordVisitProc[T],
    startVal = Opt.none(string),
    stopVal = Opt.none(string),
    reverse = false,
    dedup = false,
): Result[int, CowError] =
  ## Streams records matching index `idxName` in `[startVal, stopVal)` inside
  ## frozen MVCC snapshot `snap`.
  let spec = IndexScanSpec(
    idxName: idxName, startVal: startVal, stopVal: stopVal, reverse: reverse, dedup: dedup
  )
  col.eachByIndexImpl(snap, spec, visitor)

proc eachByIndex*[T](
    col: Collection[T],
    idxName: string,
    startVal, stopVal: string,
    visitor: RecordVisitProc[T],
    reverse = false,
    dedup = false,
): Result[int, CowError] =
  ## Streams records matching index `idxName` in bounded `[startVal, stopVal)`.
  col.eachByIndex(
    idxName = idxName,
    visitor = visitor,
    startVal = Opt.some(startVal),
    stopVal = Opt.some(stopVal),
    reverse = reverse,
    dedup = dedup,
  )

proc queryRangeImpl[T](
    col: Collection[T],
    snap: SnapId,
    spec: IndexScanSpec,
    filter: RecordFilterProc[T],
    limit: int,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  if limit < 0:
    return err(negativeQueryLimitErr())
  var outItems: seq[tuple[pk: string, val: T]]
  discard ?col.eachByIndexImpl(snap, spec, makeCollectVisitor[T](outItems, filter, limit))
  ok(outItems)

proc queryRange*[T](
    col: Collection[T],
    idxName: string,
    startVal = Opt.none(string),
    stopVal = Opt.none(string),
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    reverse = false,
    dedup = false,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  ## Queries index `idxName` over `[startVal, stopVal)` with optional streaming
  ## Nim `filter` predicate and early `limit` stop.
  if col.isNil:
    return err(colNilErr())
  let spec = IndexScanSpec(
    idxName: idxName, startVal: startVal, stopVal: stopVal, reverse: reverse, dedup: dedup
  )
  withQuerySnapshot(col, snap):
    return col.queryRangeImpl(snap, spec, filter, limit)

proc queryRange*[T](
    col: Collection[T],
    idxName: string,
    startVal, stopVal: string,
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    reverse = false,
    dedup = false,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  ## Queries index `idxName` over bounded `[startVal, stopVal)`.
  col.queryRange(
    idxName = idxName,
    startVal = Opt.some(startVal),
    stopVal = Opt.some(stopVal),
    filter = filter,
    limit = limit,
    reverse = reverse,
    dedup = dedup,
  )

proc queryRangeAt*[T](
    col: Collection[T],
    snap: SnapId,
    idxName: string,
    lo, hi: string,
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    reverse = false,
    dedup = false,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  ## Queries index `idxName` over bounded `[lo, hi)` inside frozen MVCC
  ## snapshot `snap`.
  if col.isNil:
    return err(colNilErr())
  let spec = IndexScanSpec(
    idxName: idxName, startVal: Opt.some(lo), stopVal: Opt.some(hi), reverse: reverse, dedup: dedup
  )
  col.queryRangeImpl(snap, spec, filter, limit)

proc queryPrefix*[T](
    col: Collection[T],
    idxName: string,
    valPrefix: string,
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    reverse = false,
    dedup = false,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  ## Queries index `idxName` for all indexed values starting with the raw bytes
  ## of `valPrefix`. For composite tuple keys where you want complete leading
  ## elements of a `KeyEncoder` prefix `p`, pass `tupleRange(p)` to
  ## `queryRange` instead — a raw byte prefix like `encodeString("eu")` will
  ## also match values whose first element is `"eu\x00..."`.
  let (startVal, stopVal) = prefixOptBounds(valPrefix)
  col.queryRange(
    idxName = idxName,
    startVal = startVal,
    stopVal = stopVal,
    filter = filter,
    limit = limit,
    reverse = reverse,
    dedup = dedup,
  )

proc queryPrefixAt*[T](
    col: Collection[T],
    snap: SnapId,
    idxName: string,
    valPrefix: string,
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    reverse = false,
    dedup = false,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  ## Queries index `idxName` for all values starting with `valPrefix` inside
  ## frozen MVCC snapshot `snap`.
  if col.isNil:
    return err(colNilErr())
  let (startVal, stopVal) = prefixOptBounds(valPrefix)
  let spec = IndexScanSpec(
    idxName: idxName, startVal: startVal, stopVal: stopVal, reverse: reverse, dedup: dedup
  )
  col.queryRangeImpl(snap, spec, filter, limit)

proc seekPastAfterPk(cur: VolumeCursor, exactPrefix, afterPk: string) =
  ## Keyset pagination: positions `cur` strictly past `afterPk` in its
  ## direction (`O(log N)`).
  let target = exactPrefix & encodeString(afterPk)
  if cur.seek(target) and cur.key() == target:
    discard cur.next()

proc queryExactImpl[T](
    col: Collection[T],
    snap: SnapId,
    spec: IndexExactSpec,
    filter: RecordFilterProc[T],
    limit: int,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  if col.isNil:
    return err(colNilErr())
  if limit < 0:
    return err(negativeQueryLimitErr())
  let exactPrefix = ?col.resolveNamedIndexPrefixAt(snap, spec.idxName) & encodeString(spec.val)

  let cur = ?col.vol.openTupleCursorAt(snap, exactPrefix, reverse = spec.reverse)
  defer:
    cur.close()
  if spec.hasAfterPk or spec.afterPk.len > 0:
    cur.seekPastAfterPk(exactPrefix, spec.afterPk)

  var outItems: seq[tuple[pk: string, val: T]]
  while cur.valid():
    let pk = ?decodeLastString(cur.key(), exactPrefix.len)
    let recRes = col.getAt(snap, pk)
    if recRes.isErr:
      return err(mapRecordReadErr(pk, recRes.unsafeError))
    if filter.isNil or filter(pk, recRes.value):
      outItems.add((pk, recRes.value))
      if limit > 0 and outItems.len >= limit:
        break
    discard cur.next()
  ok(outItems)

proc queryExact*[T](
    col: Collection[T],
    idxName: string,
    val: string,
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    reverse = false,
    afterPk = "",
    hasAfterPk = false,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  ## Queries all records where index `idxName == val`, sorted by `pk`.
  ## `afterPk` (keyset pagination) starts strictly after that primary key in
  ## the query direction, with one `O(log N)` seek. An empty `afterPk` means
  ## "no start key" unless `hasAfterPk = true`, which starts after the empty
  ## primary key `""` (to page past a record with `pk == ""`).
  if col.isNil:
    return err(colNilErr())
  let spec = IndexExactSpec(
    idxName: idxName, val: val, reverse: reverse, afterPk: afterPk, hasAfterPk: hasAfterPk
  )
  withQuerySnapshot(col, snap):
    return col.queryExactImpl(snap, spec, filter, limit)

proc queryExactAt*[T](
    col: Collection[T],
    snap: SnapId,
    idxName: string,
    val: string,
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    reverse = false,
    afterPk = "",
    hasAfterPk = false,
): Result[seq[tuple[pk: string, val: T]], CowError] =
  ## Queries all records where index `idxName == val` inside frozen MVCC
  ## snapshot `snap`, with the same `afterPk` / `hasAfterPk` pagination as
  ## `queryExact`.
  let spec = IndexExactSpec(
    idxName: idxName, val: val, reverse: reverse, afterPk: afterPk, hasAfterPk: hasAfterPk
  )
  col.queryExactImpl(snap, spec, filter, limit)

# --- ZigZag / Leapfrog Multi-Index Cursor Intersection -----------------------

proc eachIntersectImpl[T](
    col: Collection[T],
    snap: SnapId,
    terms: openArray[IndexTerm],
    visitor: RecordVisitProc[T],
    afterPk: string,
    hasAfterPk: bool,
): Result[IntersectStats, CowError] =
  if col.isNil:
    return err(colNilErr())
  if terms.len == 0:
    return err(cowErr(cowInvalidArg, "intersect requires at least one IndexTerm"))

  var idxPositions = newSeqOfCap[int](terms.len)
  for t in terms:
    let pos = col.findIndex(t.index)
    if pos < 0:
      return err(unknownIndexErr(t.index))
    idxPositions.add(pos)

  var prefixes = newSeqOfCap[string](terms.len)
  for i, t in terms:
    prefixes.add(?col.resolveIndexPrefixAt(snap, idxPositions[i]) & encodeString(t.value))

  var cursors = newSeqOfCap[VolumeCursor](terms.len)
  defer:
    for c in cursors:
      c.close()

  for prefix in prefixes:
    cursors.add(?col.vol.openTupleCursorAt(snap, prefix, reverse = false))
  if hasAfterPk or afterPk.len > 0:
    for i in 0 ..< cursors.len:
      cursors[i].seekPastAfterPk(prefixes[i], afterPk)

  # The cursors compare the encoded `pk` elements after their prefixes. The
  # encoding keeps the order and the equality of the primary keys, so a step
  # decodes a primary key only for a match.
  var stats = IntersectStats()
  while true:
    var maxTail = ""
    var allEqual = true
    for i in 0 ..< cursors.len:
      if not cursors[i].valid():
        return ok(stats)
      let tail = cursors[i].key()[prefixes[i].len .. ^1]
      if i == 0:
        maxTail = tail
      elif tail != maxTail:
        allEqual = false
        if tail > maxTail:
          maxTail = tail

    if allEqual:
      inc stats.matches
      let maxPkRes = decodeString(maxTail)
      if maxPkRes.isErr:
        return err(corruptKeyErr(maxPkRes.error))
      let maxPk = maxPkRes.value
      let recRes = col.getAt(snap, maxPk)
      if recRes.isErr:
        return err(mapRecordReadErr(maxPk, recRes.unsafeError))
      inc stats.returned
      if not visitor(maxPk, recRes.value):
        return ok(stats)
      for i in 0 ..< cursors.len:
        inc stats.steps
        if not cursors[i].next():
          return ok(stats)
    else:
      for i in 0 ..< cursors.len:
        let tail = cursors[i].key()[prefixes[i].len .. ^1]
        if tail < maxTail:
          inc stats.seeks
          if not cursors[i].seek(prefixes[i] & maxTail):
            return ok(stats)

proc eachIntersect*[T](
    col: Collection[T],
    terms: openArray[IndexTerm],
    visitor: RecordVisitProc[T],
    afterPk = "",
    hasAfterPk = false,
): Result[IntersectStats, CowError] =
  ## Intersects `terms` (`index_1 == val_1 AND index_2 == val_2 AND ...`) under
  ## one O(1) MVCC snapshot using ZigZag / leapfrog `seek(prefix & maxPk)` cursor
  ## advancement. Return `false` from `visitor` to stop early. `afterPk`
  ## starts strictly after that primary key (keyset pagination). Set
  ## `hasAfterPk = true` to start after the empty primary key `""`.
  if col.isNil:
    return err(colNilErr())
  withQuerySnapshot(col, snap):
    return col.eachIntersectImpl(snap, terms, visitor, afterPk, hasAfterPk)

proc eachIntersectAt*[T](
    col: Collection[T],
    snap: SnapId,
    terms: openArray[IndexTerm],
    visitor: RecordVisitProc[T],
    afterPk = "",
    hasAfterPk = false,
): Result[IntersectStats, CowError] =
  ## `eachIntersect` inside frozen MVCC snapshot `snap`.
  col.eachIntersectImpl(snap, terms, visitor, afterPk, hasAfterPk)

proc intersectImpl[T](
    col: Collection[T],
    snap: SnapId,
    terms: openArray[IndexTerm],
    filter: RecordFilterProc[T],
    limit: int,
    afterPk: string,
    hasAfterPk: bool,
): Result[tuple[items: seq[tuple[pk: string, val: T]], stats: IntersectStats], CowError] =
  if limit < 0:
    return err(cowErr(cowInvalidArg, "negative intersect limit"))
  var outItems: seq[tuple[pk: string, val: T]]
  var stats = ?col.eachIntersectImpl(
    snap, terms, makeCollectVisitor[T](outItems, filter, limit), afterPk, hasAfterPk
  )
  stats.returned = outItems.len
  ok((outItems, stats))

proc intersect*[T](
    col: Collection[T],
    terms: openArray[IndexTerm],
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    afterPk = "",
    hasAfterPk = false,
): Result[tuple[items: seq[tuple[pk: string, val: T]], stats: IntersectStats], CowError] =
  ## Intersects `terms` via ZigZag leapfrog cursor seeking, returning matching
  ## `(pk, val)` pairs and `IntersectStats` (seeks, steps, matches, returned).
  ## `afterPk` starts strictly after that primary key (keyset pagination).
  ## Set `hasAfterPk = true` to start after the empty primary key `""`.
  if col.isNil:
    return err(colNilErr())
  withQuerySnapshot(col, snap):
    return col.intersectImpl(snap, terms, filter, limit, afterPk, hasAfterPk)

proc intersectAt*[T](
    col: Collection[T],
    snap: SnapId,
    terms: openArray[IndexTerm],
    filter: RecordFilterProc[T] = nil,
    limit = 0,
    afterPk = "",
    hasAfterPk = false,
): Result[tuple[items: seq[tuple[pk: string, val: T]], stats: IntersectStats], CowError] =
  ## `intersect` inside frozen MVCC snapshot `snap`.
  if col.isNil:
    return err(colNilErr())
  col.intersectImpl(snap, terms, filter, limit, afterPk, hasAfterPk)

# --- Snapshot-isolated collection integrity check ----------------------------

proc verifyCollection*[T](col: Collection[T]): Result[int, CowError] =
  ## Snapshot-isolated MVCC integrity check over a consistent snapshot of `col`.
  ## Verifies that:
  ## 1. The live index catalog decodes cleanly and matches `col`'s declared indexes.
  ## 2. Every primary record under `col`'s namespace decodes cleanly.
  ## 3. Every active secondary index contains the exact set of entries implied by
  ##    the primary records (zero missing entries and zero orphan/stale entries).
  ## 4. No value of a `unique` index belongs to two primary keys.
  ##
  ## Returns the verified primary record count on success, or `cowCorrupt`/`cowCodec`
  ## on any drift or corruption.
  if col.isNil:
    return err(colNilErr())
  withQuerySnapshot(col, snap):
    let cat = ?col.readCatalogAt(snap)
    if cat.entries.len != col.indexes.len:
      return err(
        cowErr(
          cowSchemaMismatch,
          "index catalog count mismatch during verifyCollection (catalog=" &
            $cat.entries.len & ", declared=" & $col.indexes.len & ")",
        )
      )
    var prefixes: seq[string]
    let badIdx = col.buildIndexPrefixes(cat, prefixes)
    if badIdx >= 0:
      return err(
        cowErr(
          cowSchemaMismatch,
          "index `" & col.indexes[badIdx].name & "` catalog mismatch during verifyCollection",
        )
      )

    var expectedKeys = default(HashSet[string])
    var primaryCount = 0
    let pCur = ?col.vol.openTupleCursorAt(snap, col.dataPrefix)
    defer:
      pCur.close()
    while pCur.valid():
      let pk = ?decodeLastString(pCur.key(), col.dataPrefix.len)
      let decRes = col.decodeFromHandle(pCur.handle())
      if decRes.isErr:
        return err(mapRecordReadErr(pk, decRes.unsafeError))
      inc primaryCount
      for i, d in col.indexes:
        for iv in d.extract(decRes.value):
          expectedKeys.incl(buildIndexKey(prefixes[i], iv, pk))
      discard pCur.next()

    for i, d in col.indexes:
      let iCur = ?col.vol.openTupleCursorAt(snap, prefixes[i])
      defer:
        iCur.close()
      var uniqueTracker: UniqueValueTracker
      while iCur.valid():
        let ik = iCur.key()
        if ik notin expectedKeys:
          return err(
            cowErr(cowCorrupt, "orphan or stale secondary index entry in `" & d.name & "`")
          )
        expectedKeys.excl(ik)
        if d.unique:
          let entry = ?decodeIndexEntry(ik, prefixes[i].len)
          if uniqueTracker.seenDuplicate(entry.value):
            return err(
              cowErr(cowCorrupt, "unique index `" & d.name & "` holds one value for two primary keys")
            )
        discard iCur.next()

    if expectedKeys.len > 0:
      return err(
        cowErr(
          cowCorrupt,
          "missing " & $expectedKeys.len & " secondary index entries (index drift detected)",
        )
      )
    return ok(primaryCount)

# --- Zero-decode secondary index counts ---------------------------------------

proc countIndexRangeImpl[T](
    col: Collection[T], snap: SnapId, idxName: string, startVal, stopVal: Opt[string]
): Result[int, CowError] =
  ## Counts index entries in `[startVal, stopVal)` without reading or
  ## decoding any record.
  if col.isNil:
    return err(colNilErr())
  let prefix = ?col.resolveNamedIndexPrefixAt(snap, idxName)
  let bounds = indexRangeBounds(prefix, startVal, stopVal)
  col.vol.countRangeAt(snap, bounds.startKey, bounds.stopKey)

proc countExactAt*[T](
    col: Collection[T], snap: SnapId, idxName, value: string
): Result[int, CowError] =
  ## Counts the records whose index `idxName` holds `value` inside frozen MVCC
  ## snapshot `snap` (zero record reads, zero decoding).
  if col.isNil:
    return err(colNilErr())
  let prefix = ?col.resolveNamedIndexPrefixAt(snap, idxName)
  col.vol.countTupleAt(snap, prefix & encodeString(value))

proc countExact*[T](col: Collection[T], idxName, value: string): Result[int, CowError] =
  ## Counts the records whose index `idxName` holds `value` (zero record
  ## reads, zero decoding).
  if col.isNil:
    return err(colNilErr())
  withQuerySnapshot(col, snap):
    return col.countExactAt(snap, idxName, value)

proc countPrefixAt*[T](
    col: Collection[T], snap: SnapId, idxName, prefix: string
): Result[int, CowError] =
  ## Counts the index entries of `idxName` whose value starts with `prefix`
  ## inside `snap`. A record with several matching values counts once per value.
  let (startVal, stopVal) = prefixOptBounds(prefix)
  col.countIndexRangeImpl(snap, idxName, startVal, stopVal)

proc countPrefix*[T](col: Collection[T], idxName, prefix: string): Result[int, CowError] =
  ## Counts the index entries of `idxName` whose value starts with `prefix`
  ## (zero record reads, zero decoding).
  if col.isNil:
    return err(colNilErr())
  withQuerySnapshot(col, snap):
    return col.countPrefixAt(snap, idxName, prefix)

proc countRangeAt*[T](
    col: Collection[T], snap: SnapId, idxName, lo, hi: string
): Result[int, CowError] =
  ## Counts the index entries of `idxName` with a value in `[lo, hi)` inside
  ## `snap`. A record with several values in the range counts once per value.
  col.countIndexRangeImpl(snap, idxName, Opt.some(lo), Opt.some(hi))

proc countRange*[T](col: Collection[T], idxName, lo, hi: string): Result[int, CowError] =
  ## Counts the index entries of `idxName` with a value in `[lo, hi)` (zero
  ## record reads, zero decoding).
  if col.isNil:
    return err(colNilErr())
  withQuerySnapshot(col, snap):
    return col.countRangeAt(snap, idxName, lo, hi)

# --- Secondary-index cursor ---------------------------------------------------

type
  CollectionIndexCursorObj[T] = object
    col: Collection[T]
    cur: VolumeCursor
    snap: SnapId
    owned: OwnedSnapshot
    prefix: string
    curValue: string
    curPk: string
    closed: bool
    lastErr: Opt[CowError]

  CollectionIndexCursor*[T] = ref CollectionIndexCursorObj[T]
    ## Lock-free MVCC cursor over the `(indexValue, pk)` entries of one
    ## secondary index, in value order then `pk` order. `read` decodes the
    ## primary record from the same snapshot. It is a thread-local Nim `ref`.
    ## Close it on the thread that opened it. Destruction also closes it and
    ## releases the snapshot that `openIndexCursor` took.

proc close*[T](c: CollectionIndexCursor[T]) =
  ## Closes the cursor and releases the snapshot that `openIndexCursor` took.
  ## Idempotent.
  if c.isNil or c.closed:
    return
  c.closed = true
  c.cur.close()
  c.owned.release()
  c.snap = SnapId()

proc loadIndexEntry[T](c: CollectionIndexCursor[T]): bool =
  ## Parses the current index key into `value` and `pk`.
  if c.closed or not c.cur.valid():
    return false
  let entry = decodeIndexEntry(c.cur.key(), c.prefix.len)
  if entry.isErr:
    c.lastErr = Opt.some(entry.error)
    c.cur.close()
    return false
  c.curValue = entry.value.value
  c.curPk = entry.value.pk
  true

proc valid*[T](c: CollectionIndexCursor[T]): bool {.inline.} =
  ## Returns `true` if `c` is open and positioned at an index entry.
  not c.isNil and not c.closed and c.lastErr.isNone and c.cur.valid()

proc indexValue*[T](c: CollectionIndexCursor[T]): string =
  ## Indexed value of the current entry (requires `c.valid()`).
  if not c.valid():
    raise newException(IndexDefect, "CollectionIndexCursor is closed or not positioned at a valid entry")
  c.curValue

proc pk*[T](c: CollectionIndexCursor[T]): string =
  ## Primary key of the current entry (requires `c.valid()`).
  if not c.valid():
    raise newException(IndexDefect, "CollectionIndexCursor is closed or not positioned at a valid entry")
  c.curPk

proc status*[T](c: CollectionIndexCursor[T]): Result[void, CowError] =
  ## Returns `ok()` while the cursor has no error. Otherwise it returns the
  ## error that stopped the cursor.
  if c.isNil:
    return err(cowErr(cowInvalidArg, "index cursor is nil"))
  if c.lastErr.isSome:
    return err(c.lastErr.get())
  ok()

proc read*[T](c: CollectionIndexCursor[T]): Result[T, CowError] =
  ## Reads and decodes the primary record of the current entry from the
  ## cursor snapshot. A missing record (index drift) returns `cowCorrupt`.
  if not c.valid():
    return cowErrResult[T](cowErr(cowInvalidArg, "index cursor is not positioned at an entry"))
  let r = c.col.getAt(c.snap, c.curPk)
  if r.isErr:
    return cowErrResult[T](mapRecordReadErr(c.curPk, r.unsafeError))
  r

proc next*[T](c: CollectionIndexCursor[T]): bool =
  ## Moves to the next entry in the cursor direction.
  if c.isNil or c.closed or c.lastErr.isSome:
    return false
  discard c.cur.next()
  c.loadIndexEntry()

proc prev*[T](c: CollectionIndexCursor[T]): bool =
  ## Moves one entry against the cursor direction.
  if c.isNil or c.closed or c.lastErr.isSome:
    return false
  discard c.cur.prev()
  c.loadIndexEntry()

proc seek*[T](c: CollectionIndexCursor[T], value: string, pk = ""): bool =
  ## Seeks to entry `(value, pk)`: the first entry `>=` it for a forward
  ## cursor, the last entry `<=` it for a reverse cursor, within the bounds.
  if c.isNil or c.closed or c.lastErr.isSome:
    return false
  discard c.cur.seek(buildIndexKey(c.prefix, value, pk))
  c.loadIndexEntry()

proc openIndexCursorImpl[T](
    col: Collection[T],
    snap: SnapId,
    spec: IndexCursorSpec,
): Result[CollectionIndexCursor[T], CowError] =
  let prefix = ?col.resolveNamedIndexPrefixAt(snap, spec.idxName)
  let bounds = indexRangeBounds(prefix, spec.startVal, spec.stopVal)
  let cur = ?col.vol.openCursorAt(
    snap, Opt.some(bounds.startKey), Opt.some(bounds.stopKey), reverse = spec.reverse
  )
  let c = CollectionIndexCursor[T](
    col: col,
    cur: cur,
    snap: snap,
    owned: OwnedSnapshot(vol: col.vol, snap: snap, active: spec.ownsSnap),
    prefix: prefix,
  )
  if spec.hasAfter or spec.afterValue.len > 0 or spec.afterPk.len > 0:
    let target = buildIndexKey(prefix, spec.afterValue, spec.afterPk)
    if c.cur.seek(target) and c.cur.key() == target:
      discard c.cur.next()
  discard c.loadIndexEntry()
  if c.lastErr.isSome:
    let e = c.lastErr.get()
    c.owned.active = false # The caller still owns the snapshot on an error.
    c.close()
    return err(e)
  ok(c)

proc openIndexCursor*[T](
    col: Collection[T],
    idxName: string,
    lo = "",
    hi = "",
    reverse = false,
    afterValue = "",
    afterPk = "",
    hasAfter = false,
): Result[CollectionIndexCursor[T], CowError] =
  ## Opens a cursor over index `idxName` on a new O(1) snapshot (which
  ## `close` releases). The values lie in `[lo, hi)`. An empty `lo` or `hi`
  ## leaves that side open. With `afterValue` or `afterPk` set, or with
  ## `hasAfter = true`, the cursor starts strictly after entry
  ## `(afterValue, afterPk)` in its direction (keyset pagination: pass the
  ## last `indexValue` and `pk` of a page). Set `hasAfter = true` when both
  ## are empty, to start after the entry `("", "")`.
  if col.isNil:
    return err(colNilErr())
  let snap = ?col.vol.snapshot()
  # If an error occurs before the cursor exists, this guard releases the
  # snapshot. After the cursor exists, its `OwnedSnapshot` releases it.
  var guard = OwnedSnapshot(vol: col.vol, snap: snap, active: true)
  let spec = IndexCursorSpec(
    idxName: idxName,
    startVal: if lo.len > 0: Opt.some(lo) else: Opt.none(string),
    stopVal: if hi.len > 0: Opt.some(hi) else: Opt.none(string),
    ownsSnap: true,
    reverse: reverse,
    afterValue: afterValue,
    afterPk: afterPk,
    hasAfter: hasAfter,
  )
  let r = col.openIndexCursorImpl(snap, spec)
  if r.isOk:
    guard.active = false
  r

proc openIndexCursorAt*[T](
    col: Collection[T],
    snap: SnapId,
    idxName: string,
    lo = "",
    hi = "",
    reverse = false,
    afterValue = "",
    afterPk = "",
    hasAfter = false,
): Result[CollectionIndexCursor[T], CowError] =
  ## `openIndexCursor` on existing snapshot `snap` (which the caller keeps
  ## and releases).
  if col.isNil:
    return err(colNilErr())
  let spec = IndexCursorSpec(
    idxName: idxName,
    startVal: if lo.len > 0: Opt.some(lo) else: Opt.none(string),
    stopVal: if hi.len > 0: Opt.some(hi) else: Opt.none(string),
    ownsSnap: false,
    reverse: reverse,
    afterValue: afterValue,
    afterPk: afterPk,
    hasAfter: hasAfter,
  )
  col.openIndexCursorImpl(snap, spec)
