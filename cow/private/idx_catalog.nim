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

# --- Secondary index key extraction & unique constraint checks ---------------

proc collectIndexKeys[T](
    col: Collection[T], prefixes: openArray[string], pk: string, val: T,
    claims: ptr seq[UniqueClaim] = nil,
): HashSet[string] =
  ## Returns the index keys of record `pk -> val`. With `claims`, it also adds
  ## each value of a unique index once (an extractor can give a value twice).
  result = sets.initHashSet[string]()
  for i, d in col.indexes:
    let prefix = prefixes[i]
    for rawVal in d.extract(val):
      let isNew = not sets.containsOrIncl(result, buildIndexKey(prefix, rawVal, pk))
      if isNew and d.unique and not claims.isNil:
        claims[].add((i, rawVal, pk))

func uniqueTakenErr[T](col: Collection[T], idxPos: int): CowError =
  cowErr(
    cowAlreadyExists,
    "unique index `" & col.indexes[idxPos].name & "` of collection `" & col.namespace &
      "` already holds the value for another primary key",
  )

proc checkUniqueClaimsLocked[T](
    col: Collection[T],
    prefixes: openArray[string],
    claims: openArray[UniqueClaim],
    rewritten = default(HashSet[string]),
): Result[void, CowError] =
  ## Caller holds `col.nsLock[]`. Rejects the write with `cowAlreadyExists`
  ## if any claimed value would belong to two primary keys after commit:
  ## 1. Two distinct primary keys in the same batch claim the same value.
  ## 2. An existing index entry assigns the value to another primary key not
  ##    being rewritten in this batch (`rewritten` plus each `claims[i].pk` have
  ##    their old entries replaced atomically, permitting swaps within a batch).
  if claims.len == 0:
    return ok()
  if rewritten.len > 1 and claims.len > 1:
    var owner = initTable[(int, string), string]()
    for c in claims:
      let k = (c.idxPos, c.value)
      let prev = owner.getOrDefault(k, c.pk)
      if prev != c.pk:
        return err(col.uniqueTakenErr(c.idxPos))
      owner[k] = c.pk
  for c in claims:
    let valuePrefix = prefixes[c.idxPos] & encodeString(c.value)
    let cnt = ?col.vol.countTuple(valuePrefix)
    if cnt == 0:
      continue
    if cnt == 1 and col.vol.exists(valuePrefix & encodeString(c.pk)):
      continue
    let cur = ?col.vol.openTupleCursor(valuePrefix)
    try:
      while cur.valid():
        let other = ?decodeLastString(cur.key(), valuePrefix.len)
        if other != c.pk and not sets.contains(rewritten, other):
          return err(col.uniqueTakenErr(c.idxPos))
        discard cur.next()
    finally:
      cur.close()
  ok()

# --- Namespace write-lock guard & record codec dispatch ----------------------

var gColWriteDepth {.threadvar.}: int
  ## Collection write locks that this thread holds.

func nestedColWriteErr(): CowError =
  cowErr(
    cowInvalidArg,
    "cannot perform nested Collection writes inside Collection.update (or inside any hook of a Collection write)",
  )

template withColWriteLock(col: untyped, body: untyped) =
  ## Holds the namespace write lock of `col` for `body`, and records the
  ## `replaceEpoch` of the volume for `commitLocked`. A thread that already
  ## holds a Collection write lock (in the `modifier` of `update`, or in a
  ## volume hook of a Collection write) gets `cowInvalidArg` at once. A wait
  ## there deadlocks on the same namespace, and can deadlock (AB-BA) with
  ## another thread on two namespaces.
  if gColWriteDepth > 0:
    # Set only the error field, as `cowErrResult` does. `typeof(result).err`
    # does not compile if the value type of `result` needs initialization
    # (`{.requiresInit.}`, or `Opt` with a `range` that excludes 0).
    result.eResultPrivate = nestedColWriteErr()
    return
  locks.acquire(col.nsLock[])
  inc gColWriteDepth
  try:
    col.lockEpoch = col.vol.replaceEpoch()
    body
  finally:
    dec gColWriteDepth
    locks.release(col.nsLock[])

proc commitLocked[T](
    col: Collection[T], batch: WriteBatch, flushNow = false, sync = true
): Result[void, CowError] {.inline.} =
  ## Commits `batch` only if no `crash` or snapshot install replaced the volume
  ## state after this handle took `col.nsLock[]` (else `cowVersionMismatch`).
  ## Every batch of a Collection write comes from values read under the lock,
  ## so a batch for a replaced state would damage the secondary indexes.
  col.vol.commitAtEpoch(batch, col.lockEpoch, flushNow = flushNow, sync = sync)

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

# --- Per-record index diff & commit helpers ----------------------------------

proc diffIndexBatch[T](
    col: Collection[T], prefixes: openArray[string], pk: string, hasOld: bool, oldVal, newVal: T,
    batch: var WriteBatch, claims: var seq[UniqueClaim],
) =
  ## Adds the index deletes and puts that turn the entries of `oldVal` (if
  ## `hasOld`) into the entries of `newVal`, and adds the values that
  ## `newVal` gives to `pk` in each unique index to `claims`.
  let newIdxKeys = col.collectIndexKeys(prefixes, pk, newVal, addr claims)
  var oldIdxKeys = initHashSet[string]()
  if hasOld:
    oldIdxKeys = col.collectIndexKeys(prefixes, pk, oldVal)
  for k in sets.items(oldIdxKeys):
    if not sets.contains(newIdxKeys, k):
      batch.del(k)
  for k in sets.items(newIdxKeys):
    if not sets.contains(oldIdxKeys, k):
      batch.put(k, newSeq[byte]())

proc stageRecordLocked[T](
    col: Collection[T], prefixes: openArray[string], pk: string, encoded: seq[byte], val: T,
    batch: var WriteBatch, claims: var seq[UniqueClaim],
): Result[void, CowError] =
  ## Caller holds `col.nsLock[]`. Adds the write of `pk -> val` and its
  ## index diff against the live record to `batch`.
  let pKey = col.primaryKey(pk)
  let existing = col.vol.readBytes(pKey)
  batch.put(pKey, encoded)
  if existing.isOk:
    let oldRec = col.decodeRecord(existing.value)
    if oldRec.isErr:
      let e = oldRec.unsafeError
      return err(decodePrevForDiffErr(e))
    col.diffIndexBatch(prefixes, pk, hasOld = true, oldRec.value, val, batch, claims)
  elif existing.error.kind == cowNotFound:
    col.diffIndexBatch(prefixes, pk, hasOld = false, val, val, batch, claims)
  else:
    return err(existing.error)
  ok()

proc stageDeleteLocked[T](
    col: Collection[T], prefixes: openArray[string], pk: string, batch: var WriteBatch
): Result[bool, CowError] =
  ## Caller holds `col.nsLock[]`. If `pk` exists, decodes it and stages its
  ## primary and secondary-index deletes into `batch`, returning `ok(true)`.
  ## Returns `ok(false)` when `pk` is absent.
  let pKey = col.primaryKey(pk)
  let existing = col.vol.readBytes(pKey)
  if existing.isErr:
    if existing.error.kind == cowNotFound:
      return ok(false)
    return err(existing.error)
  let oldRec = col.decodeRecord(existing.value)
  if oldRec.isErr:
    return err(wrapErr(oldRec.unsafeError, "failed to decode record for index cleanup"))
  let oldIdxKeys = col.collectIndexKeys(prefixes, pk, oldRec.value)
  batch.del(pKey)
  for k in sets.items(oldIdxKeys):
    batch.del(k)
  ok(true)

type
  RecordWriteOpts = object
    pk: string
    flushNow: bool
    sync: bool

proc commitRecordDiffLocked[T](
    col: Collection[T],
    prefixes: openArray[string],
    opts: RecordWriteOpts,
    encoded: openArray[byte],
    hasOld: bool,
    oldVal, newVal: T,
): Result[void, CowError] =
  ## Caller holds `col.nsLock[]`. Stages `opts.pk -> encoded` and its
  ## secondary index diff, enforces unique constraints, and commits at `col.lockEpoch`.
  var batch: WriteBatch
  var claims: seq[UniqueClaim]
  batch.put(col.primaryKey(opts.pk), encoded)
  col.diffIndexBatch(prefixes, opts.pk, hasOld, oldVal, newVal, batch, claims)
  ?col.checkUniqueClaimsLocked(prefixes, claims)
  col.commitLocked(batch, flushNow = opts.flushNow, sync = opts.sync)

proc mapRecordReadErr(pk: string, e: CowError): CowError {.inline.} =
  ## Preserves codec, bit-rot, stale-snapshot, closed, and I/O errors; maps only
  ## missing primary rows (`cowNotFound`) to `cowCorrupt` dangling index entry.
  if e.kind == cowNotFound:
    cowErr(cowCorrupt, "dangling index entry for `" & pk & "`: " & $e)
  else:
    e

# --- Shadow-generation index rebuild & orphan cleanup ------------------------

type UniqueValueTracker = object
  prev: string
  hasPrev: bool

proc seenDuplicate(t: var UniqueValueTracker, value: string): bool {.inline.} =
  if t.hasPrev and value == t.prev:
    return true
  t.prev = value
  t.hasPrev = true
  false

proc firstDuplicateValue(cur: VolumeCursor, prefix: string): Result[bool, CowError] =
  ## Walks the index entries of `cur` (all under the index prefix `prefix`, in
  ## key order) and returns `true` at the first value that two entries hold.
  ## The order of the keys puts the entries of one value next to each other.
  var tracker: UniqueValueTracker
  while cur.valid():
    let e = ?decodeIndexEntry(cur.key(), prefix.len)
    if tracker.seenDuplicate(e.value):
      return ok(true)
    discard cur.next()
  ok(false)

proc hasDuplicateIndexValue[T](col: Collection[T], prefix: string): Result[bool, CowError] =
  let cur = ?col.vol.openTupleCursor(prefix)
  defer:
    cur.close()
  firstDuplicateValue(cur, prefix)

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
  # committed. Never scrub a generation the live catalog now points to.
  let catalog = col.readLiveCatalog()
  var active = initHashSet[string]()
  if catalog.isOk:
    for e in catalog.value.entries:
      active.incl(indexGenPrefix(col.idxBasePrefix, e.name, e.gen))
  elif catalog.error.kind != cowNotFound:
    return
  var batch: WriteBatch
  for p in prefixes:
    if p.len > 0 and p notin active:
      batch.delTuple(p)
  if batch.len > 0:
    let cr = col.commitLocked(batch, flushNow = flushNow, sync = sync)
    if cr.isErr and flushNow:
      discard col.commitLocked(batch, flushNow = false, sync = false)

proc buildShadowIndexLocked[T](
    col: Collection[T],
    idxPos: int,
    newGen: uint64,
    flushNow: bool,
    sync: bool,
): Result[int, CowError] =
  ## Streams all primary records into a fresh shadow generation `newGen` in
  ## bounded `RebuildBatchSize` chunks without modifying `catalogKey` or any
  ## active index generation. On error, scrubs partial shadow keys so no orphan
  ## entries or quota usage remain behind; on power loss, existing indexes stay intact.
  if flushNow and not col.vol.tracksWal():
    return err(walDisabledErr())

  let def = col.indexes[idxPos]
  let shadowPrefix = indexGenPrefix(col.idxBasePrefix, def.name, newGen)

  # Scrub any orphan keys left at `shadowPrefix` from a previously crashed build
  # (never touches any active generation prefix).
  var scrubBatch: WriteBatch
  scrubBatch.delTuple(shadowPrefix)
  ?col.commitLocked(scrubBatch, flushNow = false, sync = sync)

  var countWritten = 0
  let cur = ?col.vol.openTupleCursor(col.dataPrefix)
  var builtOk = false
  defer:
    cur.close()
    if not builtOk:
      col.deletePrefixesBestEffortLocked([shadowPrefix], flushNow = flushNow, sync = sync)

  var batch: WriteBatch
  var pendingRecs = 0
  while cur.valid():
    let pk = ?decodeLastString(cur.key(), col.dataPrefix.len)
    let recRes = col.decodeFromHandle(cur.handle())
    if recRes.isErr:
      return err(wrapErr(recRes.unsafeError, "rebuildIndex failed decoding `" & pk & "`"))
    var seen = sets.initHashSet[string]()
    for rawVal in def.extract(recRes.value):
      let ik = buildIndexKey(shadowPrefix, rawVal, pk)
      if not sets.contains(seen, ik):
        sets.incl(seen, ik)
        batch.put(ik, newSeq[byte]())
        inc countWritten
    inc pendingRecs
    if pendingRecs >= RebuildBatchSize:
      ?col.commitLocked(batch, flushNow = flushNow, sync = sync)
      batch.clear()
      pendingRecs = 0
    discard cur.next()

  if batch.len > 0:
    ?col.commitLocked(batch, flushNow = flushNow, sync = sync)
  # Unpin the primary cursor before scanning the shadow index for duplicates.
  cur.close()
  if def.unique:
    # Shadow generation is unpublished, so a duplicate leaves the active index
    # and catalog untouched.
    let dup = ?col.hasDuplicateIndexValue(shadowPrefix)
    if dup:
      return err(col.uniqueBuildErr(idxPos))
  builtOk = true
  ok(countWritten)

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
    col: Collection[T], cat: IndexCatalog, flushNow = false, sync = false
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
      discard col.commitLocked(batch, flushNow = false, sync = false)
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

proc initMissingCatalogLocked[T](
    col: Collection[T], autoSyncIndexes: bool
): Result[void, CowError] =
  let recCount = ?col.vol.countTuple(col.dataPrefix)
  if recCount > 0 and col.indexes.len > 0 and not autoSyncIndexes:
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
  if recCount == 0:
    for d in col.indexes:
      inc cat.nextGen
      cat.entries.add(newCatEntry(d, cat.nextGen))
  else:
    # Build all shadow generations first; only write catalog once all succeed.
    for i, d in col.indexes:
      inc cat.nextGen
      let newGen = cat.nextGen
      let rr = col.buildShadowIndexLocked(i, newGen, flushNow = false, sync = true)
      if rr.isErr:
        col.deletePrefixesBestEffortLocked(createdShadowPrefixes, flushNow = false, sync = false)
        return err(rr.error)
      createdShadowPrefixes.add(indexGenPrefix(col.idxBasePrefix, d.name, newGen))
      cat.entries.add(newCatEntry(d, newGen))
  sortCatalogEntries(cat.entries)
  # Commit at the epoch of the lock, as every other catalog write does.
  var catBatch: WriteBatch
  catBatch.put(col.catalogKey, cowEncode(cat))
  let pr = col.commitLocked(catBatch, flushNow = false, sync = true)
  if pr.isErr:
    if createdShadowPrefixes.len > 0:
      col.deletePrefixesBestEffortLocked(createdShadowPrefixes, flushNow = false, sync = false)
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
  ## 1. Builds every required shadow generation without touching `catalogKey` or old indexes.
  ## 2. Publishes `finalCat` and removes replaced/dropped prefixes in ONE `WriteBatch`.
  var nextGen = max(cat.nextGen, col.maxExistingIndexGenLocked())
  var finalCat = IndexCatalog(formatVer: CatalogFormatVersion, nextGen: nextGen)
  var oldPrefixesToDrop: seq[string]
  var createdShadowPrefixes: seq[string]
  var total = 0
  for i, d in col.indexes:
    let pos = if mode == crmMigrateFull: -1 else: findCatEntry(cat, d.name)
    if mode == crmMigrate and pos >= 0 and catEntryMatches(cat.entries[pos], d):
      finalCat.entries.add(cat.entries[pos])
    else:
      inc nextGen
      let rr = col.buildShadowIndexLocked(i, nextGen, flushNow = flushNow, sync = sync)
      if rr.isErr:
        # Catalog and all old indexes remain untouched; scrub prior shadow builds too.
        col.deletePrefixesBestEffortLocked(createdShadowPrefixes, flushNow = flushNow, sync = sync)
        return err(rr.error)
      createdShadowPrefixes.add(indexGenPrefix(col.idxBasePrefix, d.name, nextGen))
      total += rr.value
      finalCat.entries.add(newCatEntry(d, nextGen))
      if pos >= 0:
        oldPrefixesToDrop.add(indexGenPrefix(col.idxBasePrefix, d.name, cat.entries[pos].gen))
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
  let col = Collection[T](
    vol: vol,
    namespace: namespace,
    dataPrefix: dataPrefix,
    idxBasePrefix: idxBase,
    catalogKey: catalogKey,
    sequenceKey: nsEnc & encodeString(ColSequenceTag),
    codec: normCodec,
    indexes: defs,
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
  withColWriteLock(col):
    discard ?col.resolveActivePrefixesLocked()
    var batch: WriteBatch
    batch.delTuple(encodeString(col.namespace))
    let cr = col.commitLocked(batch, flushNow = flushNow, sync = sync)
    col.catCacheValid = false
    col.catCachePrefixes.setLen(0)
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
  withColWriteLock(col):
    discard ?col.resolveActivePrefixesLocked()
    let cat = ?col.readLiveCatalog()
    return col.cleanupOrphanGenerationsLocked(cat, flushNow = flushNow, sync = sync)
