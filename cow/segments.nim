## Append-only CRC32C-framed segmented blob store (`cow/segments.nim`).
##
## Explicit cold-data storage primitive for `nim-cow`:
## * Stores large cold payloads in sequential CRC32C-framed segment files
##   (`seg_<016x>.dat`) without loading payloads into RAM.
## * All shared store metadata, FD LRU entries, and RAM buffers live directly in
##   libc `malloc`/`calloc`/`free` memory (`cow/private/cmem`) — zero Nim GC
##   heap ownership across ephemeral OS threads, even without `-d:useMalloc`.
## * Uses checked raw OS file descriptors (`OsFile`: `write`/`pread`/`fsync`/
##   `ftruncate` with `O_CLOEXEC` and `EINTR` retry loops) with automatic
##   rollback and write-poisoning protection on failed syncs or rollbacks.
## * Each record carries a 24-byte header (`"CREC"` magic + flags + length +
##   truncGen + headerCrc + payloadCrc) for deterministic O(1) torn-tail vs
##   mid-segment corruption detection without false truncations.
## * Every checksum is CRC32C (Castagnoli; see `cow/crc32`). Readers check the
##   magic and header checksum before version and flags; a valid checksum with
##   an unknown version or non-zero flags returns `cowUnsupportedFormat`
##   without modifying files on disk.
## * Supports atomic immutable per-segment sidecar indexes (`seg_<016x>.idx`),
##   targeted `preadIndexBody`, crash-atomic `dropSegment`, and atomic CRC32C-
##   framed manifest metadata (`meta_<name>.meta`) with strict name validation.
## * Runs identically on a real directory (`openSegmentStore`) or a virtual
##   in-RAM disk (`openMemorySegmentStore`), with deterministic
##   `crash(corruptTail = true)` fault injection in `cow/testing`.

{.push raises: [].}

import std/[algorithm, atomics, locks, os, sets, strutils, typetraits]
import results
import ./[crc32, types]
import ./private/[cmem, endian, errors, fsops, ids, layout]

export results

const
  SegDataMagic* = [byte('C'), byte('S'), byte('E'), byte('G')]
  SegRecMagic* = [byte('C'), byte('R'), byte('E'), byte('C')]
  SegIdxMagic* = [byte('C'), byte('I'), byte('D'), byte('X')]
  SegMetaMagic* = [byte('C'), byte('M'), byte('E'), byte('T')]
  SegFormatVersion* = 1'u32
  SegHeaderSlotSize* = 28
    ## One `.dat` header slot is `[4B "CSEG"][4B version][4B flags]
    ## [8B unique incarnation][4B tailTruncCount][4B headerCrc of slot bytes 0..23]`.
  SegHeaderSize* = 2 * SegHeaderSlotSize
    ## The `.dat` file header has two header slots (slot 0 at bytes 0..27,
    ## slot 1 at bytes 28..55). A new file has the same identity in both slots. A tail
    ## repair keeps the incarnation and writes `tailTruncCount + 1` into slot
    ## `(tailTruncCount + 1) and 1` only, and syncs it, before it cuts the file.
    ## Thus a torn header write always leaves the other slot intact. A reader
    ## takes the valid slot with the higher `tailTruncCount`.
  SegTaggedHeaderSize* = 12
    ## The `.meta` frame header is `[4B "CMET"][4B version][4B flags]`. The
    ## body and a 4-byte CRC of all preceding bytes follow it.
  SegIdxHeaderSize* = 32
    ## The `.idx` frame header is `[4B "CIDX"][4B version][4B flags]
    ## [8B datIncarnation][8B datSize][4B datTailTruncCount]`. The body and a
    ## 4-byte CRC of all preceding bytes follow it. The three `.dat` fields
    ## bind the sidecar to the exact sealed `.dat` file.
  SegRecordHeaderSize* = 24
    ## The record header is `[4B "CREC"][4B flags][4B payloadLen][4B truncGen]
    ## [4B headerCrc(0..15)][4B payloadCrc]`. `truncGen` is the `tailTruncCount`
    ## of the segment when `append` wrote the record. `payloadCrc` covers
    ## `payloadLen` and the payload.
  SegSlotVersionPos = 4
  SegSlotFlagsPos = 8
  SegSlotIncarnationPos = 12
  SegSlotTruncCountPos = 20
  SegSlotCrcPos = 24
  RecFlagsPos = 4
  RecPayloadLenPos = 8
  RecTruncGenPos = 12
  RecHeaderCrcPos = 16
  RecPayloadCrcPos = 20
  TaggedVersionPos = 4
  TaggedFlagsPos = 8
  IdxIncarnationPos = 12
  IdxDatSizePos = 20
  IdxTruncCountPos = 28

type
  SegmentLoc* = object
    ## 32-byte binary POD locator to a single CRC32C-framed record inside a
    ## segment file (`supportsCopyMem == true`).
    ##
    ## `append`, `iterRecords` and `SegmentCursor` fill every field. A read
    ## checks `incarnation`, `payloadCrc` and the `truncGen` of the record
    ## header against the locator. A record that `append` wrote after the
    ## locator was made has a `truncGen` above `tailTruncCount`, because only
    ## a tail repair (which adds 1 to the segment `tailTruncCount`) can free
    ## the offset again. Thus a locator stays valid across a tail repair while
    ## its record survives, and a locator of a cut record that now points at a
    ## new record returns `cowStaleHandle`, also if the two payloads have the
    ## same CRC32C. A locator with `incarnation == 0` is a wildcard: a read
    ## checks only the bounds and the record checksums.
    ##
    ## The fields are private. Read them with `segId`, `offset`, `len`,
    ## `incarnation`, `payloadCrc` and `tailTruncCount`. `initSegmentLoc`
    ## makes a locator again from saved fields.
    fSegId: uint64
    fOffset: uint32         ## Byte offset of the record header inside `seg_<id>.dat`.
    fLen: uint32            ## Payload byte length (excluding `SegRecordHeaderSize`).
    fIncarnation: uint64    ## Unique 64-bit segment incarnation stamped in `.dat` header.
    fPayloadCrc: uint32     ## Stored record CRC32C (bytes 20..23 of the `CREC` header).
    fTailTruncCount: uint32 ## `tailTruncCount` of the segment when the locator was made.

  SegmentStoreStats* = object
    ## Point-in-time counters of a `SegmentStore`, read from memory under one lock.
    totalSegments*: int    ## Segments with a `.dat` file.
    sealedSegments*: int   ## Segments with an `.idx` sidecar.
    unsealedSegments*: int ## Segments without an `.idx` sidecar.
    unsyncedSegments*: int ## Segments with bytes that `fsync` did not make durable.
    poisonedSegments*: int ## Segments that refuse writes until recovery.
    datBytes*: uint64      ## Bytes in all `.dat` files.
    idxBytes*: uint64      ## Bytes in all `.idx` files.
    metaBytes*: uint64     ## Bytes in all `meta_*.meta` files.
    openReadFds*: int      ## Read descriptors in the read-FD cache.
    readOnly*: bool        ## The store was opened with `readOnly = true`.
    closed*: bool          ## The store is closed.

  SegmentVerifyReport* = object
    ## Result of a `SegmentStore.verify` scrub, or of a `scrubSegmentStoreDir`
    ## scrub of a directory. It counts what the scrub checked.
    segmentsChecked*: int    ## `.dat` files whose header and records were checked.
    recordsChecked*: uint64  ## Records whose header CRC and payload CRC were checked.
    indexesChecked*: int     ## `.idx` files whose CRC and `.dat` binding were checked.
    metasChecked*: int       ## `meta_*.meta` files whose CRC was checked.
    totalBytesChecked*: uint64 ## Bytes read from `.dat`, `.idx` and `.meta` data.
    tornTailBytes*: uint64
      ## `scrubSegmentStoreDir` only. The bytes after the last intact record
      ## of unsealed segments that no intact record follows. A crash can
      ## leave them, and a writable open cuts them. They are not an issue.
    issues*: seq[CowError]
      ## `scrubSegmentStoreDir` only. Each defect that the scrub found.
      ## `verify` returns its first defect as an error.

  SegmentBackupReport* = object
    ## Result of `SegmentStore.backupTo`. It counts the files in the backup.
    segmentsBackedUp*: int ## `.dat` files.
    indexesBackedUp*: int  ## `.idx` files.
    metasBackedUp*: int    ## `meta_*.meta` files.
    totalBytes*: uint64    ## Bytes written to the files of the backup.

  SegIdentity = object
    incarnation: uint64
    tailTruncCount: uint32

  SegHeaderParse = object
    ## Result of a check of both `.dat` header slots.
    segIdent: SegIdentity
    tornSlot: int ## Index of a slot that failed its checks (`-1` if both are valid).

  MetaSizeEntry = object
    name: CBytes
    size: uint64

  ReadFdBox = object
    segId: uint64
    isIdx: bool    # false = `.dat`, true = `.idx`
    cachedSize: int64
    file: OsFile
    refs: int      # 1 while cached in `readFds`, +1 per concurrent unlocked reader
    detached: bool # true once evicted, dropped, or closed

  SegSizeEntry = object
    segId: uint64
    size: uint64
    diskSize: uint64 ## File size on disk. Above `size` only on a read-only store with a torn tail.
    incarnation: uint64
    tailTruncCount: uint32
    datEpoch: uint64 ## In-memory metadata epoch bumped on tail repair or directory refresh.
    syncedBytes: uint64
    synced: bool
    dirSynced: bool

  RamSegEntry = object
    segId: uint64
    buf: CBuf

  RamMetaEntry = object
    name: CBytes
    buf: CBuf

  SegmentAppendEvent* = object
    ## Stack-allocated snapshot of segment store metrics captured atomically
    ## right after `append()` commits a record (and before `SegmentHooks.onAppend`
    ## runs outside the store lock).
    segId*: uint64
    loc*: SegmentLoc
    segDataBytes*: uint64
    totalBytes*: uint64
    segmentCount*: int
    synced*: bool

  SegmentStore* = object
    ## Copyable, thread-safe handle to a segmented append-only blob store.
    ## Each copy holds an atomic reference, so pass a `SegmentStore` directly
    ## to `createThread` in the thread argument.
    raw: ptr SegmentStoreState

  SegmentHooks* = object
    ## Bare-metal Layer 0 POD callback table (`supportsCopyMem == true`, zero
    ## Nim GC references) attached once at `openSegmentStore`.
    ##
    ## Every callback runs **outside** the store's internal lock, so hooks may
    ## freely invoke `s.syncSegment()`, `s.dropSegment()`, `s.sealIndex()`,
    ## `s.totalBytes()`, `s.listSegments()`, etc. without deadlocking. Compose
    ## multiple hooks with `chainSegmentHooks` (`cow/hooks.nim`).
    ##
    ## Threading contract: if `onClose` joins a background worker thread owned
    ## by the hook, that worker thread must exit by dropping its handle copy
    ## without calling `s.close()` / `s.closeChecked()`.
    ctx*: pointer
    onAttach*: proc(ctx: pointer, s: SegmentStore): Result[void, CowError] {.nimcall, gcsafe, raises: [].}
    onBeforeAppend*: proc(ctx: pointer, s: SegmentStore, segId: uint64): Result[void, CowError] {.nimcall, gcsafe, raises: [].}
      ## Runs before `append` writes a record to `segId`. An error stops the
      ## append before it writes any byte, so the caller can retry safely.
    onAppend*: proc(ctx: pointer, s: SegmentStore, ev: SegmentAppendEvent): Result[void, CowError] {.nimcall, gcsafe, raises: [].}
      ## Runs after `append` wrote the record. An error does not undo the write.
    onSync*: proc(ctx: pointer, s: SegmentStore, segId: uint64) {.nimcall, gcsafe, raises: [].}
    onSealIndex*: proc(ctx: pointer, s: SegmentStore, segId: uint64, indexBytes: uint64) {.nimcall, gcsafe, raises: [].}
    onDrop*: proc(ctx: pointer, s: SegmentStore, segId: uint64, totalBytes: uint64) {.nimcall, gcsafe, raises: [].}
    onCrash*: proc(ctx: pointer, s: SegmentStore) {.nimcall, gcsafe, raises: [].}
    onClose*: proc(ctx: pointer, s: SegmentStore): Result[void, CowError] {.nimcall, gcsafe, raises: [].}
    onDestroy*: proc(ctx: pointer) {.nimcall, gcsafe, raises: [].}

  SegmentStoreState = object
    id: uint32
    dir: CBytes
    dirLock: DirLock
    writeLock: Lock ## Outer lock serializing writers, disk sync/seal/meta/drop I/O, crash, and close teardown.
    lock: Lock      ## Inner state lock protecting in-memory sizes, read-FD LRU, and lifecycle state.
    closeCond: Cond
    closeState: CloseState ## Lifecycle phase (`csOpen` -> `csClosing` -> `csClosed`); external writers reject once `!= csOpen`.
    closingTid: int ## Thread ID executing `closeChecked` (allowed to flush/sync/drop during `csClosing`).
    activeHookCalls: int ## Count of in-flight hook callbacks drained on `closeCond` before teardown.
    hooksClosingDone: bool ## True once `onClose` finishes; blocks any further hook reservations during final teardown.
    closeErr: CError ## First `onClose` error cached for idempotent return to concurrent/repeat closers.
    handleRefs: Atomic[int] ## Atomic refcount of live `SegmentStore` handles; final drop triggers `closeSegRawFromDestroy`/`destroySegState`.
    closed: bool ## True only in `csClosed` after `onClose` finishes; read paths test `closed` so `onClose` hooks can still read.
    # Disk mode handles (write* fields owned exclusively by `writeLock`)
    writeSegId: uint64
    writeFile: OsFile
    writeSize: uint64
    writeIdent: SegIdentity
    writeDirSynced: bool
    hasUnsyncedDropUnlink: bool
    inFlightAppendSegId: uint64
    inFlightAppendTargetSize: uint64
    repairPrevIdent: SegIdentity
      ## Identity the `.dat` header of `inFlightAppendSegId` may still show
      ## while a POSIX tail repair writes the incremented header slot.
    poisonedSegs: CVec[uint64]
    pendingDrops: CVec[uint64]
    metaDirSynced: bool ## `false` after an open, a `writeMeta` rename, or a `deleteMeta` unlink until a directory sync succeeds.
    syncEachAppend: bool ## `true` when opened with `durSync`. Set once at open.
    readOnly: bool ## Set once at open; never changes.
    verifyExternalChanges: bool
    verifyIndexesOnOpen: bool
    targetSegmentBytes: uint64 ## `appendAuto` rotation size. Set once at open (never `0`).
    sealOnRotate: bool ## `appendAuto` seals a full segment. Set once at open.
    readFds: CVec[ptr ReadFdBox] # Tiny LRU capped at maxOpenReadFds
    readFdEpoch: uint64 ## Bumped when a drop, re-seal, or scan detaches cached read descriptors.
    maxOpenReadFds: int
    activeReads: int
    activeIters: int
    when defined(windows):
      winReadDrainWaiters: int
    # Sorted O(log S) size & incarnation accounting across disk and RAM modes
    datSizes: CVec[SegSizeEntry]
    idxSizes: CVec[SegSizeEntry]
    trackedBytes: uint64
    metaSizes: CVec[MetaSizeEntry] # Disk mode: `meta_<name>.meta` sizes (`listMeta`, `stats`)
    # RAM virtual-disk mode buffers (`dir.len == 0`, 100% libc storage, sorted by segId)
    ramData: CVec[RamSegEntry]
    ramIdx: CVec[RamSegEntry]
    ramMeta: CVec[RamMetaEntry]
    # Monotonic in-memory metadata epochs
    nextDatEpoch: uint64
    segChangeEpoch: Atomic[uint64] ## Bumped on drop, shrink, tail repair, refresh, or close (fast cursor check).
    hooks: SegmentHooks

static:
  doAssert supportsCopyMem(SegmentLoc)
  doAssert sizeof(SegmentLoc) == 32
  doAssert supportsCopyMem(SegmentHooks)

func segNilErr(): CowError {.inline.} =
  cowErr(cowInvalidArg, "segment store is nil")

func segClosedErr(): CowError {.inline.} =
  cowErr(cowClosed, "segment store is closed")

func segReadOnlyErr(): CowError {.inline.} =
  cowErr(cowReadOnly, "segment store is open read-only")

# --- Read-only `SegmentLoc` getters ---------------------------------------------

func segId*(loc: SegmentLoc): uint64 {.inline.} =
  ## Segment ID of the record.
  loc.fSegId

func offset*(loc: SegmentLoc): uint32 {.inline.} =
  ## Byte offset of the record header inside `seg_<id>.dat`.
  loc.fOffset

func len*(loc: SegmentLoc): uint32 {.inline.} =
  ## Payload byte length (excluding `SegRecordHeaderSize`).
  loc.fLen

func incarnation*(loc: SegmentLoc): uint64 {.inline.} =
  ## Unique 64-bit segment incarnation stamped in the `.dat` header (`0` for
  ## a wildcard locator).
  loc.fIncarnation

func payloadCrc*(loc: SegmentLoc): uint32 {.inline.} =
  ## Stored record CRC32C (bytes 20..23 of the `CREC` header).
  loc.fPayloadCrc

func tailTruncCount*(loc: SegmentLoc): uint32 {.inline.} =
  ## `tailTruncCount` of the segment when the locator was made.
  loc.fTailTruncCount

func initSegmentLoc*(
    segId: uint64,
    offset, len: uint32,
    incarnation = 0'u64,
    payloadCrc = 0'u32,
    tailTruncCount = 0'u32,
): SegmentLoc {.inline.} =
  ## Reconstructs a `SegmentLoc` from persisted fields (e.g., stored in an
  ## external index or log). Supply every field of the original locator: reads
  ## verify them against the segment and return `cowStaleHandle`,
  ## `cowInvalidArg`, or `cowNotFound` on any mismatch rather than returning
  ## another record's bytes. Passing `incarnation == 0` creates a wildcard
  ## locator that checks only bounds and record checksums.
  SegmentLoc(
    fSegId: segId,
    fOffset: offset,
    fLen: len,
    fIncarnation: incarnation,
    fPayloadCrc: payloadCrc,
    fTailTruncCount: tailTruncCount,
  )

func isEmpty*(h: SegmentHooks): bool {.inline.} =
  ## Returns `true` if `h` has no callbacks and a nil `ctx`.
  h.ctx.isNil and h.onAttach.isNil and h.onBeforeAppend.isNil and h.onAppend.isNil and h.onSync.isNil and
    h.onSealIndex.isNil and h.onDrop.isNil and h.onCrash.isNil and
    h.onClose.isNil and h.onDestroy.isNil

proc destroy*(h: var SegmentHooks) {.inline, gcsafe.} =
  ## Idempotently destroys an unconsumed `SegmentHooks` (e.g. a
  ## `chainSegmentHooks(...)` value aborted before calling `openSegmentStore`).
  let d = h.onDestroy
  let c = h.ctx
  h = default(SegmentHooks)
  if not d.isNil:
    d(c)

# --- Internal implementation chapters (ordered include spine) ----------------

include ./private/seg_wire
include ./private/seg_state
include ./private/seg_meta
include ./private/seg_open
include ./private/seg_append
include ./private/seg_read
include ./private/seg_drop
include ./private/seg_cursor
include ./private/seg_ops
