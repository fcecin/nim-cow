## Atomic secondary-index `Collection[T]` & ZigZag multi-index intersection (`cow/index.nim`).
##
## Thin, zero-SQL layer on top of `cow.Volume` + `WriteBatch` + O(1) `SnapId` +
## `VolumeCursor` + `cow/keyenc`:
## * Primary records and all derived secondary index entries commit in ONE
##   atomic `WriteBatch`, serialized by a per-`(Volume, namespace)` shared lock
##   so multiple `Collection` handles across threads never corrupt indexes.
## * Keys are FoundationDB tuples (`cow/keyenc`), inspectable via `formatTuple`
##   without a schema: records live under `(ns, "d", pk)`, non-unique index
##   entries under `(ns, "i", index, gen, value, pk)` (empty value), unique
##   index entries under `(ns, "i", index, gen, value)` (storing raw `pk` bytes
##   as value so uniqueness is a single point read in `VolumeTx`), and the
##   catalog under `(ns, "m")`.
##   Namespace scans use `tupleRange` so a prefix scan of `(ns)` never bleeds
##   into a sibling namespace like `ns & "\x00..."`.
## * Every data write stages through `VolumeTx`: standalone verbs (`put`,
##   `putBatch`, `del`, `delBatch`, `update`, `putIfAbsent`, `putIfVersion`,
##   `nextSequence`, `insert`) and caller-composed transactions (`get(tx, pk)`,
##   `exists(tx, pk)`, `put(tx, pk, val)`, `del(tx, pk)`, `nextSequence(tx)`,
##   `insert(tx, val)`) share the same serializable read-set path, so
##   multi-collection updates and raw `Volume` keys commit atomically in one WAL
##   frame and one `fsync`.
## * Persists a versioned, generation-tracked index catalog (`(ns, "m")`)
##   recording each index's `(name, version, gen, unique)`. On open, mismatches
##   return `cowSchemaMismatch` unless `autoSyncIndexes = true` is passed.
## * A `unique = true` index rejects any write that assigns an existing value
##   to a second primary key (`cowAlreadyExists`, leaving state unchanged). The
##   check runs under the namespace write lock so concurrent writers cannot
##   claim the same value.
## * `nextSequence` provides a durable 1-based counter stored under `(ns, "q")`.
## * `rebuildIndex` and `autoSyncIndexes` build new index entries into a shadow
##   generation prefix in bounded `RebuildBatchSize = 4096` chunks and swap the
##   catalog + drop the previous generation atomically in the final `WriteBatch`.
##   A mid-rebuild error, `cowFull`, or abrupt power loss leaves the prior active
##   index 100% intact with zero partial visibility to concurrent readers.
## * All reads (`get`, `scanPrimary`, `queryExact`, `queryRange`, `queryPrefix`,
##   `eachByIndex`, `intersect`, `eachIntersect`) run over consistent O(1) MVCC
##   snapshots (lock-free `VolumeCursor` B-tree traversal with brief atomic
##   block pins; `get` uses `Volume.readBytes` so concurrent overwrites never
##   surface `cowStaleHandle`).
## * Re-entrancy contract: user `extract`, `encode`, and `decode` callbacks run
##   while the namespace write lock is held during `put`/`del`/`rebuildIndex`
##   and must not invoke mutating methods on the same `(Volume, namespace)`.

{.push raises: [].}

import std/[algorithm, locks, sets, tables]
import results
import ./[codec, keyenc, types, volume]
import ./private/[cmem, endian, errors, layout, prefix]

export results

const
  RebuildBatchSize = 4096
    ## Number of primary records processed per atomic batch during `rebuildIndex`
    ## to keep RAM bounded and well below the 4 GiB WAL frame limit.
  CatalogFormatVersion = 2'u32

type
  EncodeProc*[T] = proc(val: T): seq[byte] {.gcsafe, raises: [].}
  DecodeProc*[T] = proc(data: openArray[byte]): Result[T, CowError] {.gcsafe, raises: [].}
  RecordEncodeProc[T] = proc(col: Collection[T], val: T): Result[seq[byte], CowError] {.nimcall, gcsafe, raises: [].}
    ## The record encoder of a collection. Only the `openCollection` overload
    ## with the default codec sets one that calls `cowEncode[T]`, so a custom
    ## codec type never needs the default codec. A plain `nimcall` proc has no
    ## closure environment, so a handle on a worker thread starts no cycle
    ## collector state.
  RecordDecodeProc[T] = proc(col: Collection[T], data: openArray[byte]): Result[T, CowError] {.nimcall, gcsafe, raises: [].}
    ## The record decoder of a collection (see `RecordEncodeProc`).
  IndexExtractProc*[T] = proc(val: T): seq[string] {.gcsafe, raises: [].}
  RecordFilterProc*[T] = proc(pk: string, val: T): bool {.gcsafe, raises: [].}
  RecordVisitProc*[T] = proc(pk: string, val: T): bool {.gcsafe, raises: [].}

  IndexDef*[T] = object
    ## Secondary index declaration. Bump `version` whenever `extract` logic
    ## changes so `openCollection` detects the schema change automatically.
    name*: string
    extract*: IndexExtractProc[T]
    version*: uint32
    unique*: bool
      ## Enforces that each indexed value belongs to at most one primary key.
      ## Any write assigning an existing value to a different primary key fails
      ## with `cowAlreadyExists` and changes nothing. Stored in the catalog, so
      ## toggling `unique` counts as a schema change just like bumping `version`.

  IndexTerm* = object
    ## Equality constraint `index == value` for ZigZag `intersect` queries.
    index*: string
    value*: string

  IntersectStats* = object
    seeks*: int    ## Number of O(log N) leapfrog `seek` jumps performed.
    steps*: int    ## Number of cursor `next` steps performed.
    matches*: int  ## Total primary keys matching every index term (before `filter`).
    returned*: int ## Records emitted after `filter` and `limit`.

  CatalogEntry = object
    name: string
    version: uint32
    gen: uint64
    unique: bool

  IndexCatalog = object
    formatVer: uint32
    nextGen: uint64
    entries: seq[CatalogEntry]

  CollectionCodec[T] = object
    encodeRec: RecordEncodeProc[T]
    decodeRec: RecordDecodeProc[T]
    userEncode: EncodeProc[T] ## Custom codec only.
    userDecode: DecodeProc[T] ## Custom codec only.
    maxRecordBytes: int       ## Default codec only.

  CollectionObj[T] = object
    vol: Volume
    namespace: string
    dataPrefix: string
    idxBasePrefix: string
    catalogKey: string
    sequenceKey: string ## `(ns, "q")`: the counter of `nextSequence`.
    codec: CollectionCodec[T]
    indexes: seq[IndexDef[T]]
    hasUnique: bool
    nsLock: ptr NsLockBox ## Owned by `VolumeState.nsLocks` (shared across handles and threads).
    lockEpoch: uint64 ## `replaceEpoch` of the volume when this handle took `nsLock`.
    needAutoCompact: bool ## Set by `commitLocked`; drained after releasing `nsLock`.
    readOnly: bool ## Opened read-only (or on a read-only `Volume`): every write returns `cowReadOnly`.
    catCacheValid: bool
    catCacheVer: uint64
    catCacheSlot: uint32
    catCacheGen: uint64
    catCachePrefixes: seq[string]
    seqHintValid: bool
    seqHintCur: uint64
    seqHintNext: uint64

  Collection*[T] = ref CollectionObj[T]
    ## Typed secondary-indexed collection stored under a namespace in a `Volume`.
    ## Each `Collection[T]` ref is a thread-local handle (open one per worker
    ## thread on the shared `Volume`); multiple handles on the same
    ## `(Volume, namespace)` serialize writes safely via `VolumeState.nsLocks`.

func indexDef*[T](
    name: string, extract: IndexExtractProc[T], version: uint32 = 1'u32, unique = false
): IndexDef[T] =
  ## Declares a secondary index on a `Collection[T]`.
  ## `extract` returns 0 keys (sparse), 1 key (standard), or N keys (multi-value/tags).
  ## Bump `version` whenever `extract` semantics change so `openCollection`
  ## detects the schema drift (`cowSchemaMismatch` or `autoSyncIndexes` rebuild).
  ## With `unique = true`, each value belongs to at most one primary key (see
  ## `IndexDef.unique`).
  IndexDef[T](name: name, extract: extract, version: version, unique: unique)

func eqTerm*(index, value: string): IndexTerm {.inline.} =
  ## Constructs an exact-match term (`index == value`) for `intersect`.
  IndexTerm(index: index, value: value)

func colNilErr(): CowError {.inline.} =
  cowErr(cowInvalidArg, "collection is nil")

# --- Internal implementation chapters (ordered include spine) ----------------

include ./private/idx_catalog
include ./private/idx_crud
include ./private/owned_snap
include ./private/idx_query
