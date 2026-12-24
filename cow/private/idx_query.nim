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
  let idxPos = col.findIndex(spec.idxName)
  if idxPos < 0:
    return err(unknownIndexErr(spec.idxName))
  let prefix = ?col.resolveIndexPrefixAt(snap, idxPos)
  let bounds = indexRangeBounds(prefix, spec.startVal, spec.stopVal)

  let cur = ?col.vol.openCursorAt(
    snap,
    startKey = Opt.some(bounds.startKey),
    stopKey = Opt.some(bounds.stopKey),
    reverse = spec.reverse,
  )
  defer:
    cur.close()

  let extract = col.indexes[idxPos].extract
  let isUnique = col.indexes[idxPos].unique
  var visited = 0
  while cur.valid():
    var entryVal, pk: string
    if isUnique:
      entryVal = ?decodeLastString(cur.key(), prefix.len)
      pk = ?col.vol.readString(cur.handle())
    else:
      let entry = ?decodeIndexEntry(cur.key(), prefix.len)
      entryVal = entry.value
      pk = entry.pk
    let recRes = col.getAt(snap, pk)
    if recRes.isErr:
      return err(mapRecordReadErr(pk, recRes.unsafeError))
    var emit = true
    if spec.dedup:
      # O(1)-RAM deduplication: emit each multi-value record only at its
      # canonical first matching value in scan order (min forward, max reverse).
      var hasCanonical = false
      var canonical = ""
      var matchedCur = false
      for v in extract(recRes.value):
        if (spec.startVal.isNone or v >= spec.startVal.get()) and
            (spec.stopVal.isNone or v < spec.stopVal.get()):
          if v == entryVal:
            matchedCur = true
          if not hasCanonical or
              (if spec.reverse: v > canonical else: v < canonical):
            canonical = v
            hasCanonical = true
      if not matchedCur:
        return err(
          cowErr(
            cowCorrupt,
            "secondary index `" & spec.idxName & "` drifted for primary key `" & pk & "`",
          )
        )
      emit = entryVal == canonical
    if emit:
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
  let idxPos = col.findIndex(spec.idxName)
  if idxPos < 0:
    return err(unknownIndexErr(spec.idxName))
  let prefix = ?col.resolveIndexPrefixAt(snap, idxPos)
  let exactPrefix = prefix & encodeString(spec.val)

  var outItems: seq[tuple[pk: string, val: T]]
  if col.indexes[idxPos].unique:
    let pkRes = col.vol.readStringAt(snap, exactPrefix)
    if pkRes.isErr:
      if pkRes.error.kind == cowNotFound:
        return ok(outItems)
      return err(pkRes.error)
    let pk = pkRes.value
    if spec.hasAfterPk or spec.afterPk.len > 0:
      if (not spec.reverse and pk <= spec.afterPk) or
          (spec.reverse and pk >= spec.afterPk):
        return ok(outItems)
    let recRes = col.getAt(snap, pk)
    if recRes.isErr:
      return err(mapRecordReadErr(pk, recRes.unsafeError))
    if filter.isNil or filter(pk, recRes.value):
      outItems.add((pk, recRes.value))
    return ok(outItems)

  let cur = ?col.vol.openTupleCursorAt(snap, exactPrefix, reverse = spec.reverse)
  defer:
    cur.close()
  if spec.hasAfterPk or spec.afterPk.len > 0:
    cur.seekPastAfterPk(exactPrefix, spec.afterPk)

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
  var uniqueTermIdx = -1
  for i, t in terms:
    prefixes.add(?col.resolveIndexPrefixAt(snap, idxPositions[i]) & encodeString(t.value))
    if uniqueTermIdx < 0 and col.indexes[idxPositions[i]].unique:
      uniqueTermIdx = i

  # Fast O(T log N) point-lookup path when at least one term is a unique index:
  # a unique index maps `(prefix, val)` directly to at most one `pk`.
  if uniqueTermIdx >= 0:
    var stats = IntersectStats()
    let pkRes = col.vol.readStringAt(snap, prefixes[uniqueTermIdx])
    if pkRes.isErr:
      if pkRes.error.kind == cowNotFound:
        return ok(stats)
      return err(pkRes.error)
    let candPk = pkRes.value
    if (hasAfterPk or afterPk.len > 0) and candPk <= afterPk:
      return ok(stats)
    for i in 0 ..< terms.len:
      if i == uniqueTermIdx:
        continue
      if col.indexes[idxPositions[i]].unique:
        let otherRes = col.vol.readStringAt(snap, prefixes[i])
        if otherRes.isErr:
          if otherRes.error.kind == cowNotFound:
            return ok(stats)
          return err(otherRes.error)
        if otherRes.value != candPk:
          return ok(stats)
      else:
        if not (?col.vol.existsAt(snap, prefixes[i] & encodeString(candPk))):
          return ok(stats)
    inc stats.matches
    let recRes = col.getAt(snap, candPk)
    if recRes.isErr:
      return err(mapRecordReadErr(candPk, recRes.unsafeError))
    inc stats.returned
    discard visitor(candPk, recRes.value)
    return ok(stats)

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
  # decodes a primary key only for a match. Cache each cursor's current tail
  # and advance `maxTail` greedily when a seek overshoots (avoids redundant
  # seeks to stale `maxTail` when intersecting >= 3 terms).
  var tails = newSeq[string](cursors.len)
  var stats = IntersectStats()
  for i in 0 ..< cursors.len:
    if not cursors[i].valid():
      return ok(stats)
    tails[i] = cursors[i].key()[prefixes[i].len .. ^1]

  while true:
    var maxTail = tails[0]
    var allEqual = true
    for i in 1 ..< cursors.len:
      let tail = tails[i]
      if tail != maxTail:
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
        tails[i] = cursors[i].key()[prefixes[i].len .. ^1]
    else:
      for i in 0 ..< cursors.len:
        if tails[i] < maxTail:
          inc stats.seeks
          if not cursors[i].seek(prefixes[i] & maxTail):
            return ok(stats)
          let landed = cursors[i].key()[prefixes[i].len .. ^1]
          tails[i] = landed
          if landed > maxTail:
            maxTail = landed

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

    # O(1)-extra-RAM exact verification over the frozen snapshot `snap`:
    # 1. Walk primary records once: for each record, dedup only its own
    #    extracted index keys, prove every implied entry exists in `snap`
    #    (zero-alloc `existsAt`), and tally per-index expected counts. Since
    #    primary keys are distinct and tuple encoding is injective, per-record
    #    secondary key sets are pairwise disjoint, so sum(expected) equals the
    #    exact cardinality of all valid entries in each index.
    # 2. Walk each secondary index once: validate key decoding, check `unique`
    #    duplicates in O(1) RAM via adjacent `UniqueValueTracker`, and verify
    #    `actualCount == expectedCounts[i]` (Pigeonhole Principle: with every
    #    expected entry proven present in Pass 1, any excess proves an orphan).
    var expectedCounts = newSeq[int](col.indexes.len)
    var recKeys = newSeqOfCap[string](16)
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
        recKeys.setLen(0)
        var overflow: HashSet[string]
        var useSet = false
        for iv in d.extract(decRes.value):
          let ik =
            if d.unique: buildUniqueIndexKey(prefixes[i], iv)
            else: buildIndexKey(prefixes[i], iv, pk)
          var isNew = true
          if useSet:
            isNew = not sets.containsOrIncl(overflow, ik)
          else:
            for existing in recKeys:
              if existing == ik:
                isNew = false
                break
            if isNew and recKeys.len >= 16:
              overflow = sets.initHashSet[string](32)
              for existing in recKeys:
                sets.incl(overflow, existing)
              sets.incl(overflow, ik)
              useSet = true
          if isNew:
            recKeys.add(ik)
            if d.unique:
              let ownerRes = col.vol.readStringAt(snap, ik)
              if ownerRes.isErr:
                if ownerRes.error.kind == cowNotFound:
                  return err(
                    cowErr(
                      cowCorrupt,
                      "missing secondary index entry in `" & d.name & "` (index drift detected)",
                    )
                  )
                return err(ownerRes.error)
              if ownerRes.value != pk:
                return err(
                  cowErr(
                    cowCorrupt,
                    "unique index `" & d.name & "` holds one value for two primary keys",
                  )
                )
            elif not (?col.vol.existsAt(snap, ik)):
              return err(
                cowErr(
                  cowCorrupt,
                  "missing secondary index entry in `" & d.name & "` (index drift detected)",
                )
              )
            inc expectedCounts[i]
      discard pCur.next()

    for i, d in col.indexes:
      let iCur = ?col.vol.openTupleCursorAt(snap, prefixes[i])
      defer:
        iCur.close()
      var actualCount = 0
      while iCur.valid():
        if d.unique:
          discard ?decodeLastString(iCur.key(), prefixes[i].len)
        else:
          discard ?decodeIndexEntry(iCur.key(), prefixes[i].len)
        inc actualCount
        discard iCur.next()
      if actualCount != expectedCounts[i]:
        return err(
          cowErr(cowCorrupt, "orphan or stale secondary index entry in `" & d.name & "`")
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
  let idxPos = col.findIndex(idxName)
  if idxPos < 0:
    return err(unknownIndexErr(idxName))
  let prefix = ?col.resolveIndexPrefixAt(snap, idxPos)
  if col.indexes[idxPos].unique:
    return ok(if ?col.vol.existsAt(snap, buildUniqueIndexKey(prefix, value)): 1 else: 0)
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
    isUnique: bool
    reverse: bool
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
  if c.isUnique:
    let valRes = decodeLastString(c.cur.key(), c.prefix.len)
    if valRes.isErr:
      c.lastErr = Opt.some(valRes.error)
      c.cur.close()
      return false
    let pkRes = c.col.vol.readString(c.cur.handle())
    if pkRes.isErr:
      c.lastErr = Opt.some(pkRes.error)
      c.cur.close()
      return false
    c.curValue = valRes.value
    c.curPk = pkRes.value
    return true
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
  if c.isUnique:
    let target = buildUniqueIndexKey(c.prefix, value)
    if not c.cur.seek(target):
      return false
    if not c.loadIndexEntry():
      return false
    if c.curValue == value and pk.len > 0:
      if (not c.reverse and c.curPk < pk) or (c.reverse and c.curPk > pk):
        discard c.cur.next()
        return c.loadIndexEntry()
    return true
  discard c.cur.seek(buildIndexKey(c.prefix, value, pk))
  c.loadIndexEntry()

proc openIndexCursorImpl[T](
    col: Collection[T],
    snap: SnapId,
    spec: IndexCursorSpec,
): Result[CollectionIndexCursor[T], CowError] =
  let idxPos = col.findIndex(spec.idxName)
  if idxPos < 0:
    return err(unknownIndexErr(spec.idxName))
  let isUnique = col.indexes[idxPos].unique
  let prefix = ?col.resolveIndexPrefixAt(snap, idxPos)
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
    isUnique: isUnique,
    reverse: spec.reverse,
  )
  if spec.hasAfter or spec.afterValue.len > 0 or spec.afterPk.len > 0:
    if isUnique:
      let target = buildUniqueIndexKey(prefix, spec.afterValue)
      if c.cur.seek(target) and c.cur.key() == target:
        let pkRes = col.vol.readString(c.cur.handle())
        if pkRes.isErr:
          c.owned.active = false
          c.close()
          return err(pkRes.error)
        if (not spec.reverse and pkRes.value <= spec.afterPk) or
            (spec.reverse and pkRes.value >= spec.afterPk):
          discard c.cur.next()
    else:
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
