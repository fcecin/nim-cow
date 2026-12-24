# ==============================================================================
# Collection Key Encoding, Index Catalog, Shadow Migrations & Lifecycle
# ==============================================================================
# Included by `cow/index.nim` (module-private visibility; zero extra exports).
#
# Invariants:
# - All catalog mutations and shadow-generation rebuilds run under `col.nsLock`
#   and commit via `commitAtEpoch` so snapshot installs/crashes never race opens.
# - `readOnly = true` opens issue zero writes (no catalog creation or cleanup).
# ==============================================================================

# --- Key encoding, decoding & tuple range helpers ----------------------------

func primaryKey[T](col: Collection[T], pk: string): string {.inline.} =
  col.dataPrefix & encodeString(pk)

func findIndex[T](col: Collection[T], idxName: string): int =
  for i, d in col.indexes:
    if d.name == idxName:
      return i
  -1

func indexGenPrefix(idxBasePrefix, idxName: string, gen: uint64): string {.inline.} =
  idxBasePrefix & encodeString(idxName) & encodeU64(gen)

func buildIndexKey(idxPrefix, val, pk: string): string {.inline.} =
  idxPrefix & encodeString(val) & encodeString(pk)

func buildUniqueIndexKey(idxPrefix, val: string): string {.inline.} =
  idxPrefix & encodeString(val)

func corruptKeyErr(e: CowError): CowError {.inline.} =
  cowErr(cowCorrupt, "corrupt collection key: " & e.msg)

func unknownIndexErr(idxName: string): CowError {.inline.} =
  cowErr(cowNotFound, "unknown index: `" & idxName & "`")

func emptyIndexNameErr(): CowError {.inline.} =
  cowErr(cowInvalidArg, "index name must not be empty")

func catalogMissingErr(): CowError {.inline.} =
  cowErr(cowSchemaMismatch, "collection index catalog missing")

func catalogMissingSnapErr(): CowError {.inline.} =
  cowErr(cowSchemaMismatch, "collection index catalog missing in snapshot")

func decodePrevForDiffErr(e: CowError): CowError {.inline.} =
  wrapErr(e, "failed to decode previous record for index diff")

func decodeLastString(key: string, offset: int): Result[string, CowError] =
  ## Decodes `key == key[0 ..< offset] & encodeString(s)` and returns `s`.
  ## Another key returns `cowCorrupt`.
  var dec = newKeyDecoder(key, offset = offset)
  let r = dec.readString()
  if r.isErr:
    return err(corruptKeyErr(r.error))
  if not dec.atEnd():
    return err(cowErr(cowCorrupt, "corrupt collection key: trailing bytes after the last element"))
  ok(r.value)

func decodeIndexGen(
    key: string, offset: int
): Opt[tuple[name: string, gen: uint64, nextPos: int]] =
  ## Decodes the `(indexName, gen)` prefix after `idxBasePrefix`, returning
  ## `nextPos` pointing at `(value, pk)` or `none` if the key does not match.
  var dec = newKeyDecoder(key, offset = offset)
  let nameRes = dec.readString()
  if nameRes.isErr:
    return Opt.none(tuple[name: string, gen: uint64, nextPos: int])
  let genRes = dec.readU64()
  if genRes.isErr:
    return Opt.none(tuple[name: string, gen: uint64, nextPos: int])
  Opt.some((nameRes.value, genRes.value, dec.pos))

func decodeIndexEntry(key: string, offset: int): Result[tuple[value, pk: string], CowError] =
  ## Decodes the index key `key[0 ..< offset] & encodeString(value) &
  ## encodeString(pk)`. Another key returns `cowCorrupt`.
  var dec = newKeyDecoder(key, offset = offset)
  let vr = dec.readString()
  if vr.isErr:
    return err(corruptKeyErr(vr.error))
  let pk = ?decodeLastString(key, dec.pos)
  ok((vr.value, pk))

proc openTupleCursor(vol: Volume, prefix: string, reverse = false): Result[VolumeCursor, CowError] =
  ## Opens a snapshot cursor over the keys whose tuple starts with the
  ## elements of `prefix` (see `tupleRange`).
  let r = tupleRange(prefix)
  vol.openCursor(r.startKey, r.stopKey, reverse = reverse)

proc openTupleCursorAt(
    vol: Volume, snap: SnapId, prefix: string, reverse = false
): Result[VolumeCursor, CowError] =
  ## Opens a cursor in `snap` over the keys whose tuple starts with the
  ## elements of `prefix`.
  let r = tupleRange(prefix)
  vol.openCursorAt(snap, r.startKey, r.stopKey, reverse = reverse)

proc countTuple(vol: Volume, prefix: string): Result[int, CowError] =
  let r = tupleRange(prefix)
  vol.countRange(r.startKey, r.stopKey)

proc countTupleAt(vol: Volume, snap: SnapId, prefix: string): Result[int, CowError] =
  let r = tupleRange(prefix)
  vol.countRangeAt(snap, r.startKey, r.stopKey)

proc delTuple(batch: var WriteBatch, prefix: string) =
  ## Stages the delete of the keys whose tuple starts with the elements of `prefix`.
  let r = tupleRange(prefix)
  batch.delRange(r.startKey, r.stopKey)

func inTupleRange(key, prefix: string): bool =
  ## Returns `true` if `key` is in `tupleRange(prefix)`.
  if key.len < prefix.len:
    return false
  for i in 0 ..< prefix.len:
    if key[i] != prefix[i]:
      return false
  key.len == prefix.len or key[prefix.len] != '\xFF'

# --- Index catalog codec, cache & prefix resolution --------------------------

func findCatEntry(cat: IndexCatalog, name: string): int =
  for i, e in cat.entries:
    if e.name == name:
      return i
  -1

type CatalogShape = tuple[version: uint32, unique: bool]
  ## The fields of an index that the catalog must match.

func shape(e: CatalogEntry): CatalogShape {.inline.} =
  (e.version, e.unique)

func shape[T](d: IndexDef[T]): CatalogShape {.inline.} =
  (d.version, d.unique)

func catEntryMatches[T](e: CatalogEntry, d: IndexDef[T]): bool {.inline.} =
  ## `true` if the catalog entry `e` stores the `version` and the `unique`
  ## flag of the declared index `d`.
  e.shape() == d.shape()

func newCatEntry[T](d: IndexDef[T], gen: uint64): CatalogEntry {.inline.} =
  CatalogEntry(name: d.name, version: d.version, gen: gen, unique: d.unique)

func catalogMatchesMap(cat: IndexCatalog, wantMap: Table[string, CatalogShape]): bool =
  if cat.entries.len != wantMap.len:
    return false
  for e in cat.entries:
    if e.name notin wantMap or e.shape() != wantMap.getOrDefault(e.name):
      return false
  true

proc sortCatalogEntries(entries: var seq[CatalogEntry]) =
  entries.sort(proc(a, b: CatalogEntry): int = cmp(a.name, b.name))

proc decodeCatalogBytes(raw: openArray[byte]): Result[IndexCatalog, CowError] =
  let res = cowDecode[IndexCatalog](raw)
  if res.isErr:
    return err(cowErr(cowCorrupt, "corrupted collection index catalog: " & $res.error))
  let cat = res.value
  if cat.formatVer != CatalogFormatVersion:
    return err(cowErr(cowUnsupportedFormat, "unsupported collection index catalog version: " & $cat.formatVer))
  ok(cat)

proc readLiveCatalog[T](col: Collection[T]): Result[IndexCatalog, CowError] =
  decodeCatalogBytes(?col.vol.readBytes(col.catalogKey))

proc readCatalogAt[T](col: Collection[T], snap: SnapId): Result[IndexCatalog, CowError] =
  let rawRes = col.vol.readBytesAt(snap, col.catalogKey)
  if rawRes.isErr:
    if rawRes.error.kind == cowNotFound:
      return err(catalogMissingSnapErr())
    return err(rawRes.error)
  decodeCatalogBytes(rawRes.value)

proc buildIndexPrefixes[T](
    col: Collection[T], cat: IndexCatalog, outPrefixes: var seq[string]
): int =
  ## Populates `outPrefixes` with each declared index's active catalog prefix.
  ## Returns `-1` if every declared index matched, or the index of the first
  ## mismatched `col.indexes[i]`.
  outPrefixes = newSeqOfCap[string](col.indexes.len)
  for i, d in col.indexes:
    let pos = findCatEntry(cat, d.name)
    if pos < 0 or not catEntryMatches(cat.entries[pos], d):
      return i
    outPrefixes.add(indexGenPrefix(col.idxBasePrefix, d.name, cat.entries[pos].gen))
  -1

proc cacheCatalogPrefixes[T](
    col: Collection[T], version: uint64, h: BlockRef, prefixes: seq[string]
) {.inline.} =
  if col.catCacheValid and (h.slot != col.catCacheSlot or h.gen != col.catCacheGen):
    col.seqHintValid = false
  col.catCacheValid = true
  col.catCacheVer = version
  col.catCacheSlot = h.slot
  col.catCacheGen = h.gen
  col.catCachePrefixes = prefixes

template makeCollectVisitor[T](
    outItems: var seq[tuple[pk: string, val: T]],
    filter: RecordFilterProc[T],
    limit: int,
): RecordVisitProc[T] =
  proc(pk: string, val: T): bool {.gcsafe, raises: [].} =
    if filter.isNil or filter(pk, val):
      outItems.add((pk, val))
      if limit > 0 and outItems.len >= limit:
        return false
    true

proc resolveActivePrefixesLocked[T](
    col: Collection[T]
): Result[seq[string], CowError] =
  ## Reads the live catalog under `col.nsLock[]` (using an ABA-free
  ## `(version, slot, gen)` cache via O(log N) `vol.stat` on steady-state writes),
  ## verifies every declared index matches its stored `(name, version)`, and
  ## returns their active generation-scoped key prefixes.
  let stRes = col.vol.stat(col.catalogKey)
  if stRes.isErr:
    col.catCacheValid = false
    if stRes.error.kind == cowNotFound:
      return err(catalogMissingErr())
    return err(stRes.error)
  let meta = stRes.value
  if col.catCacheValid and
      meta.version == col.catCacheVer and
      meta.handle.slot == col.catCacheSlot and
      meta.handle.gen == col.catCacheGen:
    return ok(col.catCachePrefixes)
  let catRes = col.readLiveCatalog()
  if catRes.isErr:
    col.catCacheValid = false
    if catRes.error.kind == cowNotFound:
      return err(catalogMissingErr())
    return err(catRes.error)
  let cat = catRes.value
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
  let stAfter = col.vol.stat(col.catalogKey)
  if stAfter.isOk and
      stAfter.value.version == meta.version and
      stAfter.value.handle.slot == meta.handle.slot and
      stAfter.value.handle.gen == meta.handle.gen:
    col.cacheCatalogPrefixes(meta.version, meta.handle, prefixes)
  else:
    col.catCacheValid = false
  ok(prefixes)

proc resolveIndexPrefixAt[T](
    col: Collection[T], snap: SnapId, idxPos: int
): Result[string, CowError] =
  ## Resolves the active generation prefix for `col.indexes[idxPos]` inside
  ## frozen MVCC snapshot `snap` so queries remain atomic across concurrent
  ## shadow-generation `rebuildIndex` swaps and detect external drops/migrations.
  let hRes = col.vol.lookupAt(snap, col.catalogKey)
  if hRes.isErr:
    if hRes.error.kind == cowNotFound:
      return err(catalogMissingSnapErr())
    return err(hRes.error)
  let h = hRes.value
  if col.catCacheValid and
      h.slot == col.catCacheSlot and
      h.gen == col.catCacheGen and
      idxPos < col.catCachePrefixes.len:
    return ok(col.catCachePrefixes[idxPos])
  let def = col.indexes[idxPos]
  let cat = ?decodeCatalogBytes(?col.vol.readBytes(h))
  let pos = findCatEntry(cat, def.name)
  if pos < 0 or not catEntryMatches(cat.entries[pos], def):
    return err(
      cowErr(
        cowSchemaMismatch,
        "index `" & def.name & "` was dropped or migrated by another handle; reopen collection",
      )
    )
  if cat.entries.len == col.indexes.len:
    var prefixes: seq[string]
    if col.buildIndexPrefixes(cat, prefixes) < 0:
      let stLive = col.vol.stat(col.catalogKey)
      if stLive.isOk and stLive.value.handle.slot == h.slot and stLive.value.handle.gen == h.gen:
        col.cacheCatalogPrefixes(stLive.value.version, h, prefixes)
  ok(indexGenPrefix(col.idxBasePrefix, def.name, cat.entries[pos].gen))

# --- Secondary index key extraction & unified VolumeTx staging ---------------

type IndexEntrySpec = tuple[idxPos: int, key: string, unique: bool]

proc collectIndexEntriesSeq[T](
    col: Collection[T], prefixes: openArray[string], pk: string, val: T,
    outEntries: var seq[IndexEntrySpec],
) =
  ## Collects deduplicated index entries for `pk -> val` into `outEntries`
  ## without allocating a 64-slot `HashSet` for small key sets (`<= 16`).
  ## Unique indexes use point key `(prefix, val)` (storing `pk` as the value);
  ## non-unique indexes use `(prefix, val, pk)` with an empty value.
  outEntries.setLen(0)
  var overflow: HashSet[string]
  var useSet = false
  for i, d in col.indexes:
    let prefix = prefixes[i]
    for rawVal in d.extract(val):
      let ik =
        if d.unique: buildUniqueIndexKey(prefix, rawVal)
        else: buildIndexKey(prefix, rawVal, pk)
      var isNew = true
      if useSet:
        isNew = not sets.containsOrIncl(overflow, ik)
      else:
        for existing in outEntries:
          if existing.key == ik:
            isNew = false
            break
        if isNew and outEntries.len >= 16:
          overflow = sets.initHashSet[string](32)
          for existing in outEntries:
            sets.incl(overflow, existing.key)
          sets.incl(overflow, ik)
          useSet = true
      if isNew:
        outEntries.add((i, ik, d.unique))

func uniqueTakenErr[T](col: Collection[T], idxPos: int): CowError =
  cowErr(
    cowAlreadyExists,
    "unique index `" & col.indexes[idxPos].name & "` of collection `" & col.namespace &
      "` already holds the value for another primary key",
  )

# --- Namespace write-lock guard & record codec dispatch ----------------------

func nestedColWriteErr(): CowError =
  cowErr(
    cowInvalidArg,
    "cannot perform nested Collection writes inside Collection.update (or inside any hook of a Collection write)",
  )

template withColWriteLock(col: untyped, body: untyped) =
  ## Holds the exclusive namespace write lock of `col` for DDL (`openCollection`
  ## migration, `rebuildIndex`, `dropCollection`, `clear`, `forceDelete`) and
  ## for the contention fallback of standalone data writes. A thread that
  ## already holds a Collection write scope gets `cowInvalidArg` at once.
  if colWriteDepth() > 0:
    # Set only the error field, as `cowErrResult` does. `typeof(result).err`
    # does not compile if the value type of `result` needs initialization
    # (`{.requiresInit.}`, or `Opt` with a `range` that excludes 0).
    result.eResultPrivate = nestedColWriteErr()
    return
  acquireNsExclusive(col.nsLock)
  incColWriteDepth()
  col.needAutoCompact = false
  var runDeferredCompact = false
  try:
    col.lockEpoch = col.vol.replaceEpoch()
    body
  finally:
    runDeferredCompact = col.needAutoCompact
    col.needAutoCompact = false
    decColWriteDepth()
    releaseNsExclusive(col.nsLock)
    if runDeferredCompact:
      col.vol.runDeferredAutoCompact()

proc commitLocked[T](
    col: Collection[T], batch: WriteBatch, flushNow = false, sync = true
): Result[void, CowError] {.inline.} =
  ## Commits a DDL `WriteBatch` only if no `crash` or snapshot install replaced
  ## the volume state after this handle took `col.nsLock[]` (else
  ## `cowVersionMismatch`). Defers inline auto-compaction until
  ## `withColWriteLock` releases `nsLock`.
  col.vol.commitAtEpoch(
    batch, col.lockEpoch, flushNow = flushNow, sync = sync,
    outNeedAutoCompact = addr col.needAutoCompact,
  )

func colReadOnlyErr(ns: string): CowError {.inline.} =
  cowErr(cowReadOnly, "collection `" & ns & "` is open read-only")

template rejectReadOnly(col: untyped) =
  if col.readOnly:
    return err(colReadOnlyErr(col.namespace))

proc encodeRecord[T](col: Collection[T], val: T): Result[seq[byte], CowError] {.inline.} =
  col.codec.encodeRec(col, val)

proc decodeRecord[T](col: Collection[T], raw: openArray[byte]): Result[T, CowError] {.inline.} =
  col.codec.decodeRec(col, raw)

proc customEncodeRec[T](col: Collection[T], val: T): Result[seq[byte], CowError] {.nimcall, gcsafe, raises: [].} =
  ok(col.codec.userEncode(val))

proc customDecodeRec[T](col: Collection[T], data: openArray[byte]): Result[T, CowError] {.nimcall, gcsafe, raises: [].} =
  col.codec.userDecode(data)

proc defaultEncodeRec[T](col: Collection[T], val: T): Result[seq[byte], CowError] {.nimcall, gcsafe, raises: [].} =
  cowEncodeResult(val, maxBytes = col.codec.maxRecordBytes)

proc defaultDecodeRec[T](col: Collection[T], data: openArray[byte]): Result[T, CowError] {.nimcall, gcsafe, raises: [].} =
  cowDecode[T](data, maxBytes = col.codec.maxRecordBytes)

proc decodeFromHandle[T](col: Collection[T], h: BlockRef): Result[T, CowError] =
  ## Decodes the record at `h` directly from the pinned block (CRC32C checked),
  ## without an intermediate `seq[byte]` copy.
  decodeFromView(
    T, "codec: record was not decoded", cb, col.vol.readView(h, cb), bytes, col.decodeRecord(bytes)
  )

# --- Unified VolumeTx record & secondary-index staging -----------------------

proc validateTxVol[T](col: Collection[T], tx: VolumeTx): Result[void, CowError] {.inline.} =
  if tx.isNil:
    return err(cowErr(cowClosed, "transaction is closed"))
  if tx.txVolId() != col.vol.id():
    return err(cowErr(cowInvalidArg, "transaction belongs to a different volume"))
  ok()

func containsEntryKey(entries: openArray[IndexEntrySpec], key: string): bool {.inline.} =
  for e in entries:
    if e.key == key:
      return true
  false

proc stageDiffTx[T](
    col: Collection[T],
    tx: VolumeTx,
    prefixes: openArray[string],
    pk: string,
    hasOld: bool,
    oldVal, newVal: T,
): Result[void, CowError] =
  ## Validates unique constraints first (before staging any writes into `tx`,
  ## so a `cowAlreadyExists` leaves `tx` clean), then stages the secondary
  ## index diff directly into `tx`.
  if col.indexes.len == 0:
    return ok()
  var newEntries = newSeqOfCap[IndexEntrySpec](col.indexes.len)
  var oldEntries = newSeqOfCap[IndexEntrySpec](if hasOld: col.indexes.len else: 0)
  col.collectIndexEntriesSeq(prefixes, pk, newVal, newEntries)
  if hasOld:
    col.collectIndexEntriesSeq(prefixes, pk, oldVal, oldEntries)

  let useSets = newEntries.len > 16 or oldEntries.len > 16
  var oldSet, newSet: HashSet[string]
  if useSets:
    if hasOld:
      oldSet = sets.initHashSet[string](oldEntries.len)
      for e in oldEntries: sets.incl(oldSet, e.key)
    newSet = sets.initHashSet[string](newEntries.len)
    for e in newEntries: sets.incl(newSet, e.key)

  template inOld(k: string): bool =
    if not hasOld: false
    elif useSets: sets.contains(oldSet, k)
    else: containsEntryKey(oldEntries, k)

  template inNew(k: string): bool =
    if useSets: sets.contains(newSet, k)
    else: containsEntryKey(newEntries, k)

  # 1. Check every newly claimed unique key BEFORE staging any mutation.
  for e in newEntries:
    if e.unique and not inOld(e.key):
      let ownerRes = tx.readBytes(e.key)
      if ownerRes.isOk:
        if cowString(ownerRes.value) != pk:
          return err(col.uniqueTakenErr(e.idxPos))
      elif ownerRes.error.kind != cowNotFound:
        return err(ownerRes.error)

  # 2. Delete removed index keys (recording unique keys in `tx.readSet` first).
  if hasOld:
    for e in oldEntries:
      if not inNew(e.key):
        if e.unique:
          ?tx.txEnsureRead(e.key)
        tx.del(e.key)

  # 3. Insert newly added index keys (unique stores `pk` bytes; non-unique stores empty).
  for e in newEntries:
    if not inOld(e.key):
      if e.unique:
        tx.put(e.key, pk)
      else:
        tx.put(e.key, newSeq[byte]())
  ok()

proc stagePutRecordTx[T](
    col: Collection[T],
    tx: VolumeTx,
    prefixes: openArray[string],
    pk: string,
    encoded: openArray[byte],
    val: T,
): Result[void, CowError] =
  ## Stages `pk -> val` and its secondary-index diff into `tx`. Checks unique
  ## constraints before mutating `tx`.
  let pKey = col.primaryKey(pk)
  if col.indexes.len > 0 or not col.codec.userDecode.isNil:
    let existing = tx.readBytes(pKey)
    if existing.isOk:
      let oldRec = col.decodeRecord(existing.value)
      if oldRec.isErr:
        return err(decodePrevForDiffErr(oldRec.unsafeError))
      ?col.stageDiffTx(tx, prefixes, pk, hasOld = true, oldRec.value, val)
    elif existing.error.kind == cowNotFound:
      ?col.stageDiffTx(tx, prefixes, pk, hasOld = false, val, val)
    else:
      return err(existing.error)
  tx.put(pKey, encoded)
  tx.txAddNsLock(col.nsLock)
  ok()

proc stageDelRecordTx[T](
    col: Collection[T],
    tx: VolumeTx,
    prefixes: openArray[string],
    pk: string,
): Result[bool, CowError] =
  ## If `pk` exists in `tx`, stages the delete of `pk` and all its secondary
  ## index entries into `tx` and returns `ok(true)`.
  let pKey = col.primaryKey(pk)
  tx.txAddNsLock(col.nsLock)
  if col.indexes.len == 0 and col.codec.userDecode.isNil:
    if not ?tx.exists(pKey):
      return ok(false)
    tx.del(pKey)
    return ok(true)
  let existing = tx.readBytes(pKey)
  if existing.isErr:
    if existing.error.kind == cowNotFound:
      return ok(false)
    return err(existing.error)
  let oldRec = col.decodeRecord(existing.value)
  if oldRec.isErr:
    return err(wrapErr(oldRec.unsafeError, "failed to decode record for index cleanup"))
  if col.indexes.len > 0:
    var oldEntries = newSeqOfCap[IndexEntrySpec](col.indexes.len)
    col.collectIndexEntriesSeq(prefixes, pk, oldRec.value, oldEntries)
    for e in oldEntries:
      if e.unique:
        ?tx.txEnsureRead(e.key)
      tx.del(e.key)
  tx.del(pKey)
  ok(true)

proc mapRecordReadErr(pk: string, e: CowError): CowError {.inline.} =
  ## Preserves codec, bit-rot, stale-snapshot, closed, and I/O errors; maps only
  ## missing primary rows (`cowNotFound`) to `cowCorrupt` dangling index entry.
  if e.kind == cowNotFound:
    cowErr(cowCorrupt, "dangling index entry for `" & pk & "`: " & $e)
  else:
    e

# --- Shadow-generation index rebuild & orphan cleanup ------------------------

func uniqueBuildErr[T](col: Collection[T], idxPos: int): CowError =
  cowErr(
    cowAlreadyExists,
    "cannot build unique index `" & col.indexes[idxPos].name & "` of collection `" &
      col.namespace & "`: two primary keys hold one value",
  )

proc maxExistingIndexGenLocked[T](col: Collection[T]): uint64 =
  ## Scans index prefixes under `col.idxBasePrefix` in O(K log N) (skipping
  ## each `(name, gen)` subtree via `tupleRange`) and returns the highest
  ## observed generation number, or `0` if none exist.
  let cRes = col.vol.openTupleCursor(col.idxBasePrefix)
  if cRes.isErr:
    return 0'u64
  let cur = cRes.value
  defer:
    cur.close()
  var maxGen = 0'u64
  while cur.valid():
    let k = cur.key()
    let genOpt = decodeIndexGen(k, col.idxBasePrefix.len)
    if genOpt.isSome:
      let g = genOpt.get()
      if g.gen > maxGen:
        maxGen = g.gen
      let prefix = indexGenPrefix(col.idxBasePrefix, g.name, g.gen)
      # A stray raw key `prefix & '\xFF'` lies outside `tupleRange(prefix)`,
      # so seeking to `stopKey` would land on the same key forever.
      if k.inTupleRange(prefix):
        if not cur.seek(tupleRange(prefix).stopKey):
          break
        continue
    discard cur.next()
  maxGen

proc deletePrefixesBestEffortLocked[T](
    col: Collection[T],
    prefixes: openArray[string],
    flushNow: bool,
    sync: bool,
) =
  ## Best-effort cleanup of partially written shadow-generation prefixes on
  ## rebuild/migration failure. Falls back to RAM-only delete if `flushNow`
  ## fails (e.g. disk full) so memory/quota is still reclaimed immediately.
  if prefixes.len == 0:
    return
  # A failing onWrite hook can report an error after the catalog swap has
  # committed. Never scrub a generation the live catalog now points to. A
  # missing catalog, or one that does not decode (`cowCorrupt`), points to no
  # generation.
  let catalog = col.readLiveCatalog()
  var active = initHashSet[string]()
  if catalog.isOk:
    for e in catalog.value.entries:
      active.incl(indexGenPrefix(col.idxBasePrefix, e.name, e.gen))
  elif catalog.error.kind notin {cowNotFound, cowCorrupt}:
    return
  var batch: WriteBatch
  for p in prefixes:
    if p.len > 0 and p notin active:
      batch.delTuple(p)
  if batch.len > 0:
    let cr = col.commitLocked(batch, flushNow = flushNow, sync = sync)
    if cr.isErr and flushNow:
      discard col.commitLocked(batch, flushNow = false, sync = true)

const RebuildBatchBytes = 4 * 1024 * 1024
  ## Byte cap per shadow-rebuild batch so multi-value extractors stay bounded.

type ShadowBuildTarget = tuple[idxPos: int, newGen: uint64]

proc buildShadowIndexesLocked[T](
    col: Collection[T],
    targets: openArray[ShadowBuildTarget],
    flushNow: bool,
    sync: bool,
): Result[int, CowError] =
  ## Streams all primary records ONCE into fresh shadow generations for all
  ## `targets` in record- and byte-bounded chunks (`RebuildBatchSize` or 4 MiB),
  ## decoding each record only once regardless of index count. On error, scrubs
  ## all partial shadow prefixes so no orphan entries or quota usage remain.
  if targets.len == 0:
    return ok(0)
  if flushNow and not col.vol.tracksWal():
    return err(walDisabledErr())

  var shadowPrefixes = newSeqOfCap[string](targets.len)
  var scrubBatch: WriteBatch
  for t in targets:
    let p = indexGenPrefix(col.idxBasePrefix, col.indexes[t.idxPos].name, t.newGen)
    shadowPrefixes.add(p)
    scrubBatch.delTuple(p)
  ?col.commitLocked(scrubBatch, flushNow = false, sync = sync)

  var countWritten = 0
  let cur = ?col.vol.openTupleCursor(col.dataPrefix)
  var builtOk = false
  defer:
    cur.close()
    if not builtOk:
      col.deletePrefixesBestEffortLocked(shadowPrefixes, flushNow = flushNow, sync = sync)

  var batch: WriteBatch
  var pendingRecs = 0
  var pendingBytes = 0
  var batchUniqueKeys = newSeq[HashSet[string]](targets.len)
  var committedChunks = 0
  while cur.valid():
    let pk = ?decodeLastString(cur.key(), col.dataPrefix.len)
    let recRes = col.decodeFromHandle(cur.handle())
    if recRes.isErr:
      return err(wrapErr(recRes.unsafeError, "rebuildIndex failed decoding `" & pk & "`"))
    for ti, t in targets:
      let def = col.indexes[t.idxPos]
      let prefix = shadowPrefixes[ti]
      var seen = sets.initHashSet[string]()
      for rawVal in def.extract(recRes.value):
        if def.unique:
          let ik = buildUniqueIndexKey(prefix, rawVal)
          if not sets.containsOrIncl(seen, ik):
            if sets.containsOrIncl(batchUniqueKeys[ti], ik):
              return err(col.uniqueBuildErr(t.idxPos))
            if committedChunks > 0 and ?col.vol.exists(ik):
              return err(col.uniqueBuildErr(t.idxPos))
            batch.put(ik, pk)
            inc countWritten
            pendingBytes += ik.len + pk.len + 16
        else:
          let ik = buildIndexKey(prefix, rawVal, pk)
          if not sets.containsOrIncl(seen, ik):
            batch.put(ik, newSeq[byte]())
            inc countWritten
            pendingBytes += ik.len + 16
    inc pendingRecs
    if pendingRecs >= RebuildBatchSize or pendingBytes >= RebuildBatchBytes:
      ?col.commitLocked(batch, flushNow = flushNow, sync = sync)
      batch.clear()
      for ti in 0 ..< batchUniqueKeys.len:
        batchUniqueKeys[ti].clear()
      inc committedChunks
      pendingRecs = 0
      pendingBytes = 0
      # Keep `pendingOps` RAM strictly bounded on `durManual` disk volumes even
      # when `flushNow = false` (matches `RebuildBatchSize` RAM bound).
      if not flushNow and col.vol.tracksWal() and col.vol.dir().len > 0 and
          col.vol.stats().pendingBytes >= 16'i64 * 1024 * 1024:
        discard ?col.vol.flush(sync = false)
    discard cur.next()

  if batch.len > 0:
    ?col.commitLocked(batch, flushNow = flushNow, sync = sync)
  cur.close()
  builtOk = true
  ok(countWritten)

proc buildShadowIndexLocked[T](
    col: Collection[T],
    idxPos: int,
    newGen: uint64,
    flushNow: bool,
    sync: bool,
): Result[int, CowError] {.inline.} =
  col.buildShadowIndexesLocked([(idxPos, newGen)], flushNow = flushNow, sync = sync)

proc shadowBuildAndSwapIndexLocked[T](
    col: Collection[T],
    idxPos: int,
    cat: var IndexCatalog,
    flushNow: bool,
    sync: bool,
): Result[int, CowError] =
  ## Crash-atomic shadow-generation rebuild for one index while holding `col.nsLock[]`:
  ## builds `newGen` completely before swapping `catalogKey` and deleting `oldGen`
  ## in one final atomic `WriteBatch`.
  let def = col.indexes[idxPos]
  let existingPos = findCatEntry(cat, def.name)
  let hasOld = existingPos >= 0
  let oldGen = if hasOld: cat.entries[existingPos].gen else: 0'u64

  var maxUsedGen = cat.nextGen
  if oldGen > maxUsedGen:
    maxUsedGen = oldGen
  let newGen = maxUsedGen + 1'u64

  let builtCount = ?col.buildShadowIndexLocked(idxPos, newGen, flushNow = flushNow, sync = sync)

  var nextCat = cat
  nextCat.formatVer = CatalogFormatVersion
  nextCat.nextGen = newGen
  if hasOld:
    nextCat.entries[existingPos] = newCatEntry(def, newGen)
  else:
    nextCat.entries.add(newCatEntry(def, newGen))
    sortCatalogEntries(nextCat.entries)

  var swapBatch: WriteBatch
  swapBatch.put(col.catalogKey, cowEncode(nextCat))
  if hasOld and oldGen != newGen:
    swapBatch.delTuple(indexGenPrefix(col.idxBasePrefix, def.name, oldGen))
  let finRes = col.commitLocked(swapBatch, flushNow = flushNow, sync = sync)
  if finRes.isErr:
    col.deletePrefixesBestEffortLocked(
      [indexGenPrefix(col.idxBasePrefix, def.name, newGen)],
      flushNow = flushNow,
      sync = sync,
    )
    return err(finRes.error)
  cat = nextCat
  ok(builtCount)

proc cleanupOrphanGenerationsLocked[T](
    col: Collection[T], cat: IndexCatalog, flushNow = false, sync = true
): Result[int, CowError] =
  ## O(K log N) removal of stale shadow-generation subtrees and stray keys
  ## under `col.idxBasePrefix` that do not match the active generations in
  ## `cat`. Returns the number of index entries removed. With `flushNow`, a
  ## failed durable commit falls back to a RAM-only commit (and reports the
  ## durable error).
  var activePrefixes = newSeqOfCap[string](cat.entries.len)
  for e in cat.entries:
    activePrefixes.add(indexGenPrefix(col.idxBasePrefix, e.name, e.gen))
  let cur = ?col.vol.openTupleCursor(col.idxBasePrefix)
  defer:
    cur.close()
  var orphanPrefixes = sets.initHashSet[string]()
  var orphanKeys: seq[string]
  while cur.valid():
    let k = cur.key()
    var matchedPrefix = ""
    for p in activePrefixes:
      if k.inTupleRange(p):
        matchedPrefix = p
        break
    if matchedPrefix.len > 0:
      if not cur.seek(tupleRange(matchedPrefix).stopKey):
        break
      continue
    let genOpt = decodeIndexGen(k, col.idxBasePrefix.len)
    if genOpt.isSome:
      let g = genOpt.get()
      let prefix = indexGenPrefix(col.idxBasePrefix, g.name, g.gen)
      # A stray raw key `prefix & '\xFF'` lies outside `tupleRange(prefix)` and
      # `prefix` may be an active generation; delete only this stray key.
      if k.inTupleRange(prefix):
        sets.incl(orphanPrefixes, prefix)
        if not cur.seek(tupleRange(prefix).stopKey):
          break
        continue
    orphanKeys.add(k)
    discard cur.next()
  if orphanPrefixes.len == 0 and orphanKeys.len == 0:
    return ok(0)
  var removed = orphanKeys.len
  for p in sets.items(orphanPrefixes):
    let c = col.vol.countTuple(p)
    if c.isOk:
      removed += c.value
  var batch: WriteBatch
  for p in sets.items(orphanPrefixes):
    batch.delTuple(p)
  for k in orphanKeys:
    batch.del(k)
  let cr = col.commitLocked(batch, flushNow = flushNow, sync = sync)
  if cr.isErr:
    if flushNow:
      discard col.commitLocked(batch, flushNow = false, sync = true)
    return err(cr.error)
  ok(removed)

# --- Open-time catalog verification, migration & reconciliation --------------

proc verifyReadOnlyCatalog[T](
    col: Collection[T], wantMap: Table[string, CatalogShape], autoSyncIndexes: bool
): Result[void, CowError] =
  ## Never writes: validates an existing catalog matches declared indexes.
  let rawCatRes = col.vol.readBytes(col.catalogKey)
  if rawCatRes.isErr:
    if rawCatRes.error.kind == cowNotFound:
      return err(
        cowErr(
          cowNotFound,
          "collection `" & col.namespace & "` has no index catalog (open it read-write once to create it)",
        )
      )
    return err(rawCatRes.error)
  let cat = ?decodeCatalogBytes(rawCatRes.value)
  if not catalogMatchesMap(cat, wantMap):
    if autoSyncIndexes:
      return err(
        cowErr(
          cowReadOnly,
          "collection `" & col.namespace & "` declared indexes do not match the stored catalog; " &
          "a read-only collection cannot migrate them",
        )
      )
    return err(
      cowErr(
        cowSchemaMismatch,
        "collection `" & col.namespace & "` declared indexes (name, version, unique) do not match stored catalog",
      )
    )
  ok()

proc hasAnyRecordsLocked[T](col: Collection[T]): Result[bool, CowError] =
  ## O(log N) emptiness check for `col`'s primary record range.
  let cur = ?col.vol.openTupleCursor(col.dataPrefix)
  defer: cur.close()
  ok(cur.valid())

proc initMissingCatalogLocked[T](
    col: Collection[T], autoSyncIndexes: bool
): Result[void, CowError] =
  let hasRecs = ?col.hasAnyRecordsLocked()
  if hasRecs and col.indexes.len > 0 and not autoSyncIndexes:
    return err(
      cowErr(
        cowSchemaMismatch,
        "collection `" & col.namespace & "` has existing records without an index catalog; " &
        "pass autoSyncIndexes = true to build declared indexes",
      )
    )
  var cat = IndexCatalog(
    formatVer: CatalogFormatVersion,
    nextGen: col.maxExistingIndexGenLocked(),
  )
  var createdShadowPrefixes: seq[string]
  if not hasRecs:
    for d in col.indexes:
      inc cat.nextGen
      cat.entries.add(newCatEntry(d, cat.nextGen))
  else:
    # Build all shadow generations in one primary scan; only write catalog once all succeed.
    var targets = newSeqOfCap[ShadowBuildTarget](col.indexes.len)
    for i, d in col.indexes:
      inc cat.nextGen
      let newGen = cat.nextGen
      targets.add((i, newGen))
      createdShadowPrefixes.add(indexGenPrefix(col.idxBasePrefix, d.name, newGen))
      cat.entries.add(newCatEntry(d, newGen))
    let rr = col.buildShadowIndexesLocked(targets, flushNow = false, sync = true)
    if rr.isErr:
      return err(rr.error)
  sortCatalogEntries(cat.entries)
  # Commit at the epoch of the lock, as every other catalog write does.
  var catBatch: WriteBatch
  catBatch.put(col.catalogKey, cowEncode(cat))
  let pr = col.commitLocked(catBatch, flushNow = false, sync = true)
  if pr.isErr:
    if createdShadowPrefixes.len > 0:
      col.deletePrefixesBestEffortLocked(createdShadowPrefixes, flushNow = false, sync = true)
    return err(pr.error)
  # This open created the catalog, so it already wrote: remove index
  # generations that a lost catalog left behind.
  discard col.cleanupOrphanGenerationsLocked(cat)
  ok()

type CatalogRebuildMode = enum
  crmMigrate      ## Keep matching entries; rebuild missing/changed; drop removed.
  crmMigrateFull  ## Corrupt catalog: rebuild all declared indexes without reusing entries.
  crmRebuildAll   ## Rebuild all declared indexes into fresh generations; drop prior generations.

proc rebuildCatalogIndexesLocked[T](
    col: Collection[T],
    cat: var IndexCatalog,
    mode: CatalogRebuildMode,
    wantMap: Table[string, CatalogShape],
    flushNow: bool,
    sync: bool,
): Result[int, CowError] =
  ## Crash-atomic multi-index shadow-generation rebuild + catalog swap:
  ## 1. Builds every required shadow generation in ONE primary record scan.
  ## 2. Publishes `finalCat` and removes replaced/dropped prefixes in ONE `WriteBatch`.
  var nextGen = max(cat.nextGen, col.maxExistingIndexGenLocked())
  var finalCat = IndexCatalog(formatVer: CatalogFormatVersion, nextGen: nextGen)
  var oldPrefixesToDrop: seq[string]
  var createdShadowPrefixes: seq[string]
  var targets: seq[ShadowBuildTarget]
  for i, d in col.indexes:
    let pos = if mode == crmMigrateFull: -1 else: findCatEntry(cat, d.name)
    if mode == crmMigrate and pos >= 0 and catEntryMatches(cat.entries[pos], d):
      finalCat.entries.add(cat.entries[pos])
    else:
      inc nextGen
      targets.add((i, nextGen))
      createdShadowPrefixes.add(indexGenPrefix(col.idxBasePrefix, d.name, nextGen))
      finalCat.entries.add(newCatEntry(d, nextGen))
      if pos >= 0:
        oldPrefixesToDrop.add(indexGenPrefix(col.idxBasePrefix, d.name, cat.entries[pos].gen))
  let total = ?col.buildShadowIndexesLocked(targets, flushNow = flushNow, sync = sync)
  finalCat.nextGen = nextGen
  sortCatalogEntries(finalCat.entries)

  # Atomically publish `finalCat` AND drop all removed/replaced indexes in one WriteBatch.
  var swapBatch: WriteBatch
  swapBatch.put(col.catalogKey, cowEncode(finalCat))
  if mode != crmRebuildAll:
    for e in cat.entries:
      if e.name notin wantMap:
        swapBatch.delTuple(col.idxBasePrefix & encodeString(e.name))
  for p in oldPrefixesToDrop:
    swapBatch.delTuple(p)
  let dr = col.commitLocked(swapBatch, flushNow = flushNow, sync = sync)
  if dr.isErr:
    col.deletePrefixesBestEffortLocked(createdShadowPrefixes, flushNow = flushNow, sync = sync)
    return err(dr.error)
  cat = finalCat
  ok(total)

proc reconcileExistingCatalogLocked[T](
    col: Collection[T],
    rawCatBytes: openArray[byte],
    wantMap: Table[string, CatalogShape],
    autoSyncIndexes: bool,
): Result[void, CowError] =
  ## Verifies an existing catalog against `wantMap`, running a shadow migration
  ## (or full rebuild on corrupt catalog bytes) when `autoSyncIndexes = true`,
  ## and pruning orphan generations when permitted.
  let catRes = decodeCatalogBytes(rawCatBytes)
  var cat: IndexCatalog
  var needsFullRebuild = false
  if catRes.isErr:
    # Do not auto-rebuild across an unsupported newer catalog format version.
    if not autoSyncIndexes or catRes.error.kind == cowUnsupportedFormat:
      return err(catRes.error)
    needsFullRebuild = true
    cat = IndexCatalog(
      formatVer: CatalogFormatVersion,
      nextGen: col.maxExistingIndexGenLocked(),
    )
  else:
    cat = catRes.value

  let matches = not needsFullRebuild and catalogMatchesMap(cat, wantMap)
  if not matches:
    if not autoSyncIndexes:
      return err(
        cowErr(
          cowSchemaMismatch,
          "collection `" & col.namespace & "` declared indexes (name, version, unique) do not match stored catalog " &
          "(pass autoSyncIndexes = true to migrate)",
        )
      )
    discard ?rebuildCatalogIndexesLocked(
      col,
      cat,
      mode = if needsFullRebuild: crmMigrateFull else: crmMigrate,
      wantMap = wantMap,
      flushNow = false,
      sync = true,
    )
  # A plain open of a matching catalog never writes (a standby follower
  # must not grow its WAL). Cleanup runs on an explicit opt-in or after a
  # migration.
  if autoSyncIndexes or not matches:
    discard col.cleanupOrphanGenerationsLocked(cat)
  ok()

# --- Public Collection lifecycle (`openCollection`, `dropCollection`, `cleanup`) -

proc openCollectionImpl[T](
    vol: Volume,
    namespace: string,
    codec: CollectionCodec[T],
    indexes: openArray[IndexDef[T]],
    autoSyncIndexes: bool,
    readOnly: bool,
): Result[Collection[T], CowError] =
  ## Shared open path. It uses only `codec.encodeRec` and `codec.decodeRec` for
  ## records, so it never instantiates the default codec for `T`.
  if vol.isNil:
    return err(volNilErr())
  if namespace.len == 0:
    return err(cowErr(cowInvalidArg, "collection namespace must not be empty"))

  var seen = sets.initHashSet[string]()
  let nsEnc = encodeString(namespace)
  let dataPrefix = nsEnc & encodeString(ColDataTag)
  let idxBase = nsEnc & encodeString(ColIndexTag)
  let catalogKey = nsEnc & encodeString(ColCatalogTag)

  var defs = newSeqOfCap[IndexDef[T]](indexes.len)
  var wantMap = initTable[string, CatalogShape]()
  for d in indexes:
    if d.name.len == 0:
      return err(emptyIndexNameErr())
    if d.extract.isNil:
      return err(cowErr(cowInvalidArg, "index `" & d.name & "` extractor is nil"))
    if sets.contains(seen, d.name):
      return err(cowErr(cowInvalidArg, "duplicate index name: `" & d.name & "`"))
    sets.incl(seen, d.name)
    defs.add(d)
    wantMap[d.name] = d.shape()

  let nsLock = ?vol.getOrCreateNsLock(namespace)

  var normCodec = codec
  normCodec.maxRecordBytes = max(0, codec.maxRecordBytes)
  var hasUnique = false
  for d in defs:
    if d.unique:
      hasUnique = true
      break
  let col = Collection[T](
    vol: vol,
    namespace: namespace,
    dataPrefix: dataPrefix,
    idxBasePrefix: idxBase,
    catalogKey: catalogKey,
    sequenceKey: nsEnc & encodeString(ColSequenceTag),
    codec: normCodec,
    indexes: defs,
    hasUnique: hasUnique,
    nsLock: nsLock,
    readOnly: readOnly or vol.isReadOnly(),
  )

  if col.readOnly:
    ?verifyReadOnlyCatalog(col, wantMap, autoSyncIndexes)
    return ok(col)

  withColWriteLock(col):
    let rawCatRes = vol.readBytes(catalogKey)
    if rawCatRes.isErr:
      if rawCatRes.error.kind != cowNotFound:
        return err(rawCatRes.error)
      ?initMissingCatalogLocked(col, autoSyncIndexes)
    else:
      ?reconcileExistingCatalogLocked(col, rawCatRes.value, wantMap, autoSyncIndexes)
  ok(col)

proc openCollection*[T](
    vol: Volume,
    namespace: string,
    encode: EncodeProc[T],
    decode: DecodeProc[T],
    indexes: openArray[IndexDef[T]] = [],
    autoSyncIndexes = false,
    readOnly = false,
): Result[Collection[T], CowError] =
  ## Opens a typed secondary-indexed collection stored under `namespace` in `vol`
  ## using caller-supplied `encode` and `decode` procs.
  ## Validates declared `(name, version)` pairs against the persisted catalog:
  ## * If the namespace is empty, initializes the catalog automatically.
  ## * If declared indexes or versions differ from the stored catalog and
  ##   `autoSyncIndexes` is `false` (default), returns `cowSchemaMismatch`.
  ## * If `autoSyncIndexes = true`, builds all added/version-bumped indexes into
  ##   shadow generations in bounded batches first, then atomically publishes the
  ##   new catalog and drops all removed/replaced indexes in one final `WriteBatch`
  ##   (all-or-nothing, recovering safely from corrupt catalogs as well).
  ## * An open with a matching catalog never writes. Orphan index generations
  ##   (from an interrupted rebuild) are removed only with
  ##   `autoSyncIndexes = true`, after a migration, by `rebuildAllIndexes`, or
  ##   by `cleanupOrphanGenerations`.
  ## * `readOnly = true` (implied by a read-only `vol`): the open never writes.
  ##   A missing catalog gives `cowNotFound`. A catalog that does not match
  ##   gives `cowSchemaMismatch` (`cowReadOnly` with `autoSyncIndexes = true`).
  ##   Every write of the handle returns `cowReadOnly`. Use it for a standby
  ##   follower that receives `applyFrames`.
  ##
  ## This overload never instantiates `cowEncode[T]` or `cowDecode[T]`, so
  ## `T` can be a type that the default codec does not support (for example a
  ## `ref object`).
  if encode.isNil or decode.isNil:
    return err(cowErr(cowInvalidArg, "collection requires non-nil encode and decode procs"))
  openCollectionImpl[T](
    vol,
    namespace,
    CollectionCodec[T](
      encodeRec: customEncodeRec[T],
      decodeRec: customDecodeRec[T],
      userEncode: encode,
      userDecode: decode,
      maxRecordBytes: 0,
    ),
    indexes = indexes,
    autoSyncIndexes = autoSyncIndexes,
    readOnly = readOnly,
  )

proc openCollection*[T](
    vol: Volume,
    namespace: string,
    indexes: openArray[IndexDef[T]] = [],
    autoSyncIndexes = false,
    maxRecordBytes = DefaultMaxCodecBytes,
    readOnly = false,
): Result[Collection[T], CowError] =
  ## Opens a typed secondary-indexed collection using `cow/codec`'s automatic
  ## portable binary serializer with symmetric `maxRecordBytes` encode & decode
  ## budget enforcement (so `put` never writes a record that `get` refuses to
  ## decode). The catalog rules and `readOnly` behave as in the `encode` /
  ## `decode` overload.
  openCollectionImpl[T](
    vol,
    namespace,
    CollectionCodec[T](
      encodeRec: defaultEncodeRec[T],
      decodeRec: defaultDecodeRec[T],
      userEncode: nil,
      userDecode: nil,
      maxRecordBytes: maxRecordBytes,
    ),
    indexes = indexes,
    autoSyncIndexes = autoSyncIndexes,
    readOnly = readOnly,
  )

func isReadOnly*[T](col: Collection[T]): bool {.inline.} =
  ## Returns `true` if every write of `col` returns `cowReadOnly`.
  not col.isNil and col.readOnly

proc dropCollection*[T](col: Collection[T], flushNow = false, sync = true): Result[void, CowError] =
  ## Deletes the entire namespace of `col` (records, index entries, catalog,
  ## and `nextSequence` counter) in one atomic `WriteBatch` under the namespace
  ## write lock. Subsequent writes through any handle on this namespace
  ## (including a second `dropCollection`) return `cowSchemaMismatch` until
  ## `openCollection` recreates the catalog.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.vol.validateSyncFlag(sync)
  withColWriteLock(col):
    discard ?col.resolveActivePrefixesLocked()
    var batch: WriteBatch
    batch.delTuple(encodeString(col.namespace))
    let cr = col.commitLocked(batch, flushNow = flushNow, sync = sync)
    col.catCacheValid = false
    col.catCachePrefixes.setLen(0)
    col.seqHintValid = false
    if cr.isErr:
      return err(cr.error)
    return ok()

proc cleanupOrphanGenerations*[T](
    col: Collection[T], flushNow = false, sync = true
): Result[int, CowError] =
  ## Removes index generations and stray index keys not referenced by the live
  ## catalog (e.g., left by an interrupted rebuild), returning the number of
  ## index entries removed. A plain `openCollection` never runs orphan cleanup;
  ## invoke this explicitly or open with `autoSyncIndexes = true`.
  if col.isNil:
    return err(colNilErr())
  rejectReadOnly(col)
  ?col.vol.validateSyncFlag(sync)
  withColWriteLock(col):
    discard ?col.resolveActivePrefixesLocked()
    let cat = ?col.readLiveCatalog()
    return col.cleanupOrphanGenerationsLocked(cat, flushNow = flushNow, sync = sync)
