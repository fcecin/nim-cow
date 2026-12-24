# ==============================================================================
# SegmentStore Internal State, Registry, Sorted Accounting & FD Teardown
# ==============================================================================
# Included by `cow/segments.nim` (module-private visibility; zero extra exports).
#
# Invariants:
# - Symmetric two-tier lock hierarchy: `writeLock` (outer, appends/seals/drops/
#   syncs) -> `st.lock` (brief RAM metadata, FD LRU pin/unpin, activeReads).
# - Suffix convention: `*Locked` requires `st.lock`; `*UnderWriteLock` requires
#   `st.writeLock` with `st.lock` released (exceptions: `closeWriteUnderWriteLock`
#   is safe with or without `st.lock`, and `beginWinReadDrainUnderWriteLock`
#   acquires and returns holding `st.lock`); `*Io` performs pure OS I/O without
#   acquiring `st.lock`.
# - All state lives in off-GC libc memory (`cmem`); concurrent `pread` readers pin
#   refcounted read FDs under `st.lock` and execute disk I/O + CRC32C unlocked.
# ==============================================================================

# --- Process-global segment store registry (100% libc memory, gcsafe) --------

var gSegRegistry: HandleRegistry[SegmentStoreState]
initRegistry(gSegRegistry)

proc allocAndRegisterSegStore(st: ptr SegmentStoreState): uint32 {.gcsafe.} =
  result = gSegRegistry.register(st, addr st.handleRefs)
  st.id = result

proc unregisterSegStore(storeId: uint32) {.gcsafe.} =
  gSegRegistry.unregister(storeId)

# --- Segment fingerprints, size limits & file-name grammar -------------------

func mixSegmentFingerprint*(
    incarnation, dataBytes: uint64, tailTruncCount = 0'u32
): uint64 {.inline.} =
  ## Deterministic non-zero 64-bit segment fingerprint combining a segment's
  ## unique creation `incarnation`, its current `.dat` byte length, and its
  ## `tailTruncCount` (`0` if uninitialized or empty). A drop and rewrite, or a
  ## tail repair followed by regrowth to the same length, gives a different
  ## fingerprint.
  if incarnation == 0'u64 or dataBytes <= uint64(SegHeaderSize):
    return 0'u64
  var h = splitMix64(incarnation xor splitMix64(dataBytes * 0x9E3779B97F4A7C15'u64))
  if tailTruncCount != 0'u32:
    h = splitMix64(h xor (uint64(tailTruncCount) * 0xD6E8FEB86659FD93'u64))
  if h == 0'u64: 1'u64 else: h

const
  MaxSegmentBytes = uint64(high(uint32))
    ## A segment file, header included, is at most `4 GiB - 1` bytes.
  MaxRecordPayloadBytes =
    MaxSegmentBytes - uint64(SegHeaderSize) - uint64(SegRecordHeaderSize)
    ## Largest single record payload that can fit in a segment file.

func segHex(segId: uint64): string {.inline.} =
  toHex(segId, SegHexLen).toLowerAscii()

func datPath(dir: string, segId: uint64): string {.inline.} =
  dir / (SegFilePrefix & segHex(segId) & SegDatExt)

func idxPath(dir: string, segId: uint64): string {.inline.} =
  dir / (SegFilePrefix & segHex(segId) & SegIdxExt)

func idxTmpPath(dir: string, segId: uint64): string {.inline.} =
  dir / (SegFilePrefix & segHex(segId) & SegIdxTmpExt)

func dropMarkerPath(dir: string, segId: uint64): string {.inline.} =
  dir / (SegFilePrefix & segHex(segId) & SegDropExt)

func isWindowsReservedStem(stemLower: string): bool =
  case stemLower
  of "con", "prn", "aux", "nul",
     "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
     "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9":
    true
  else:
    false

func validateAndNormMetaName(name: string): Result[string, CowError] =
  ## Validates metadata name (1..128 safe ASCII characters, no traversal,
  ## no leading/trailing dot, no Windows reserved device names) and normalizes
  ## to lowercase for case-consistent disk & RAM behavior.
  if name.len == 0 or name.len > 128:
    return err(cowErr(cowInvalidArg, "metadata name must be 1..128 safe ASCII characters"))
  if name == "." or name == ".." or ".." in name or name[0] == '.' or name[^1] == '.':
    return err(cowErr(cowInvalidArg, "invalid metadata name (path traversal or dot edge rejected)"))
  for ch in name:
    if ch notin {'a' .. 'z', 'A' .. 'Z', '0' .. '9', '_', '-', '.'}:
      return err(cowErr(cowInvalidArg, "invalid character in metadata name: `" & name & "`"))
  let norm = name.toLowerAscii()
  let dotPos = norm.find('.')
  let stem = if dotPos >= 0: norm[0 ..< dotPos] else: norm
  if isWindowsReservedStem(stem):
    return err(cowErr(cowInvalidArg, "reserved device name rejected as metadata name: `" & name & "`"))
  ok(norm)

func metaPath(dir, normName: string): string {.inline.} =
  dir / (SegMetaPrefix & normName & SegMetaExt)

func metaTmpPath(dir, normName: string): string {.inline.} =
  dir / (SegMetaPrefix & normName & SegMetaTmpExt)

func parseSegFilename(name, ext: string, segId: var uint64): bool =
  if not name.startsWith(SegFilePrefix) or not name.endsWith(ext):
    return false
  let mid = name[SegFilePrefix.len ..< (name.len - ext.len)]
  if mid.len != SegHexLen:
    return false
  for ch in mid:
    if ch notin {'0' .. '9', 'a' .. 'f', 'A' .. 'F'}:
      return false
  try:
    segId = fromHex[uint64](mid)
    true
  except CatchableError:
    false

func isCowMetaFilename(name, ext: string): bool =
  if not name.startsWith(SegMetaPrefix) or not name.endsWith(ext):
    return false
  let inner = name[SegMetaPrefix.len ..< (name.len - ext.len)]
  validateAndNormMetaName(inner).isOk

func isCowTombFile(name: string): bool =
  let idx = name.find(SegTombInfix)
  if idx < 0:
    return false
  let base = name[0 ..< idx]
  var segId: uint64
  parseSegFilename(base, SegDatExt, segId) or parseSegFilename(base, SegIdxExt, segId)

func isCowStoreFile(name: string): bool =
  var segId: uint64
  parseSegFilename(name, SegDatExt, segId) or
    parseSegFilename(name, SegIdxExt, segId) or
    parseSegFilename(name, SegIdxTmpExt, segId) or
    parseSegFilename(name, SegDropExt, segId) or
    isCowTombFile(name) or
    isCowMetaFilename(name, SegMetaExt) or
    isCowMetaFilename(name, SegMetaTmpExt)

func isCowTempFile(name: string): bool =
  var segId: uint64
  parseSegFilename(name, SegIdxTmpExt, segId) or
    isCowTombFile(name) or
    isCowMetaFilename(name, SegMetaTmpExt)

# --- Libc sorted CVec O(log S) lookup helpers (zero Nim GC heap) -------------

proc lowerBoundBySegId[T](v: CVec[T], segId: uint64): int {.inline, gcsafe.} =
  var lo = 0
  var hi = v.len
  while lo < hi:
    let mid = lo + ((hi - lo) shr 1)
    if v[mid].segId < segId:
      lo = mid + 1
    else:
      hi = mid
  lo

proc findBySegId[T](v: CVec[T], segId: uint64): int {.inline, gcsafe.} =
  let lo = lowerBoundBySegId(v, segId)
  if lo < v.len and v[lo].segId == segId: lo else: -1

proc getSize(v: CVec[SegSizeEntry], segId: uint64): uint64 {.inline, gcsafe.} =
  let idx = findBySegId(v, segId)
  if idx >= 0: v[idx].size else: 0'u64

proc insertRamSegLocked(v: var CVec[RamSegEntry], entry: RamSegEntry): int {.gcsafe.} =
  let lo = lowerBoundBySegId(v, entry.segId)
  if lo < v.len and v[lo].segId == entry.segId:
    v[lo].buf.freeBuf()
    v[lo] = entry
    return lo
  v.insertAt(lo, entry)
  lo

proc findRamMetaIdx(v: CVec[RamMetaEntry], normName: string): int {.inline, gcsafe.} =
  for i in 0 ..< v.len:
    if eqCBytesStr(v[i].name, normName):
      return i
  -1

proc deleteRamSegLocked(v: var CVec[RamSegEntry], segId: uint64) {.gcsafe.} =
  let idx = findBySegId(v, segId)
  if idx >= 0:
    v[idx].buf.freeBuf()
    v.delAt(idx)

proc clearRamSegsLocked(v: var CVec[RamSegEntry]) {.gcsafe.} =
  for i in 0 ..< v.len:
    v[i].buf.freeBuf()
  v.clear()

proc clearRamMetaLocked(v: var CVec[RamMetaEntry]) {.gcsafe.} =
  for i in 0 ..< v.len:
    freeCBytes(v[i].name)
    v[i].buf.freeBuf()
  v.clear()

proc isSegPoisonedLocked(st: ptr SegmentStoreState, segId: uint64): bool {.inline, gcsafe.} =
  st.poisonedSegs.contains(segId)

proc markSegPoisonedLocked(st: ptr SegmentStoreState, segId: uint64) {.inline, gcsafe.} =
  st.poisonedSegs.inclUniq(segId)

proc clearSegPoisonedLocked(st: ptr SegmentStoreState, segId: uint64) {.inline, gcsafe.} =
  discard st.poisonedSegs.exclSwap(segId)

proc lowerBoundU64(vec: CVec[uint64], val: uint64): int {.inline, gcsafe.} =
  var lo = 0
  var hi = vec.len
  while lo < hi:
    let mid = (lo + hi) shr 1
    if vec[mid] < val:
      lo = mid + 1
    else:
      hi = mid
  lo

proc isSegPendingDropLocked(st: ptr SegmentStoreState, segId: uint64): bool {.inline, gcsafe.} =
  let lo = lowerBoundU64(st.pendingDrops, segId)
  lo < st.pendingDrops.len and st.pendingDrops[lo] == segId

proc markSegPendingDropLocked(st: ptr SegmentStoreState, segId: uint64) {.inline, gcsafe.} =
  let lo = lowerBoundU64(st.pendingDrops, segId)
  if lo >= st.pendingDrops.len or st.pendingDrops[lo] != segId:
    st.pendingDrops.insertAt(lo, segId)

proc clearSegPendingDropLocked(st: ptr SegmentStoreState, segId: uint64) {.inline, gcsafe.} =
  let lo = lowerBoundU64(st.pendingDrops, segId)
  if lo < st.pendingDrops.len and st.pendingDrops[lo] == segId:
    st.pendingDrops.delAt(lo)

proc removeSizeEntriesBatchLocked(
    vec: var CVec[SegSizeEntry], trackedBytes: var uint64, sortedDropIds: openArray[uint64]
) {.gcsafe.} =
  ## Removes every entry whose `segId` is in ascending `sortedDropIds` in ONE
  ## O(S + K) linear merge pass instead of K O(S) shifts.
  if vec.len == 0 or sortedDropIds.len == 0:
    return
  var dst = 0
  var dIdx = 0
  for i in 0 ..< vec.len:
    let sid = vec[i].segId
    while dIdx < sortedDropIds.len and sortedDropIds[dIdx] < sid:
      inc dIdx
    if dIdx < sortedDropIds.len and sortedDropIds[dIdx] == sid:
      let sz = vec[i].size
      trackedBytes = if trackedBytes >= sz: trackedBytes - sz else: 0'u64
    else:
      if dst != i:
        vec[dst] = vec[i]
      inc dst
  vec.len = dst

proc releaseActiveRead(st: ptr SegmentStoreState) {.inline, gcsafe.} =
  withLock st.lock:
    dec st.activeReads
    if st.activeReads == 0:
      broadcast(st.closeCond)

proc enterActiveIterLocked(st: ptr SegmentStoreState) {.inline, gcsafe.} =
  ## Registers an active unlocked scan/backup callback under `st.lock`.
  inc st.activeIters
  tlsPushIterRaw(st)

proc leaveActiveIter(st: ptr SegmentStoreState) {.inline, gcsafe.} =
  ## Unregisters an active unlocked scan/backup callback and wakes `closeChecked`.
  tlsPopIterRaw()
  withLock st.lock:
    dec st.activeIters
    broadcast(st.closeCond)

# --- O(log S) sorted byte & incarnation accounting (caller holds `st.lock`) --

proc setSizeEntryLocked(
    vec: var CVec[SegSizeEntry],
    trackedBytes: var uint64,
    segId, newSize: uint64,
    incarnation = 0'u64,
    synced = false,
) {.inline, gcsafe.} =
  let lo = lowerBoundBySegId(vec, segId)
  let found = lo < vec.len and vec[lo].segId == segId
  let oldSize = if found: vec[lo].size else: 0'u64
  if newSize >= oldSize:
    trackedBytes += (newSize - oldSize)
  else:
    let diff = oldSize - newSize
    trackedBytes = if trackedBytes >= diff: trackedBytes - diff else: 0'u64
  if newSize == 0'u64:
    if found:
      vec.delAt(lo)
  else:
    if found:
      vec[lo].size = newSize
      vec[lo].diskSize = newSize
      vec[lo].synced = synced
      if incarnation != 0'u64:
        if vec[lo].incarnation != incarnation:
          vec[lo].datEpoch = 0'u64
          vec[lo].syncedBytes = 0'u64
          vec[lo].dirSynced = synced
          vec[lo].tailTruncCount = 0'u32
        vec[lo].incarnation = incarnation
      if synced:
        vec[lo].syncedBytes = newSize
        vec[lo].dirSynced = true
      elif vec[lo].syncedBytes > newSize:
        vec[lo].syncedBytes = newSize
    else:
      vec.insertAt(
        lo,
        SegSizeEntry(
          segId: segId,
          size: newSize,
          diskSize: newSize,
          incarnation: incarnation,
          syncedBytes: if synced: newSize else: 0'u64,
          synced: synced,
          dirSynced: synced,
        ),
      )

proc markAllDatDirSyncedLocked(st: ptr SegmentStoreState) {.inline, gcsafe.} =
  for i in 0 ..< st.datSizes.len:
    st.datSizes[i].dirSynced = true

proc markDirSyncedUnderWriteLock(st: ptr SegmentStoreState) {.inline, gcsafe.} =
  st.hasUnsyncedDropUnlink = false
  withLock st.lock:
    markAllDatDirSyncedLocked(st)

proc restoreSizeEntryLocked(
    vec: var CVec[SegSizeEntry], trackedBytes: var uint64, entry: SegSizeEntry
) {.inline, gcsafe.} =
  if entry.size == 0'u64:
    return
  let lo = lowerBoundBySegId(vec, entry.segId)
  if lo < vec.len and vec[lo].segId == entry.segId:
    return
  vec.insertAt(lo, entry)
  trackedBytes += entry.size

proc bumpDatEpochLocked(st: ptr SegmentStoreState, segId: uint64) {.inline, gcsafe.} =
  inc st.nextDatEpoch
  let datIdx = findBySegId(st.datSizes, segId)
  if datIdx >= 0:
    st.datSizes[datIdx].datEpoch = st.nextDatEpoch

proc bumpSegChangeEpochLocked(st: ptr SegmentStoreState) {.inline, gcsafe.} =
  discard st.segChangeEpoch.fetchAdd(1'u64, moRelease)

proc setDatSizeLocked(
    st: ptr SegmentStoreState, segId, newSize: uint64, incarnation = 0'u64, synced = false
) {.inline, gcsafe.} =
  let prevIdx = findBySegId(st.datSizes, segId)
  let shrinkOrChange =
    prevIdx >= 0 and (
      newSize == 0'u64 or
      newSize < st.datSizes[prevIdx].size or
      (incarnation != 0'u64 and st.datSizes[prevIdx].incarnation != incarnation)
    )
  setSizeEntryLocked(st.datSizes, st.trackedBytes, segId, newSize, incarnation, synced)
  if shrinkOrChange:
    bumpSegChangeEpochLocked(st)

proc setIdxSizeLocked(st: ptr SegmentStoreState, segId, newSize: uint64) {.inline, gcsafe.} =
  setSizeEntryLocked(st.idxSizes, st.trackedBytes, segId, newSize, 0'u64)

proc setDatTailTruncLocked(
    st: ptr SegmentStoreState, segId: uint64, tailTruncCount: uint32
) {.inline, gcsafe.} =
  let datIdx = findBySegId(st.datSizes, segId)
  if datIdx >= 0:
    if st.datSizes[datIdx].tailTruncCount != tailTruncCount:
      st.datSizes[datIdx].tailTruncCount = tailTruncCount
      bumpSegChangeEpochLocked(st)

proc setDatIdentityLocked(
    st: ptr SegmentStoreState, segId, newSize: uint64, segIdent: SegIdentity, synced = false
) {.inline, gcsafe.} =
  setDatSizeLocked(st, segId, newSize, segIdent.incarnation, synced)
  setDatTailTruncLocked(st, segId, segIdent.tailTruncCount)

proc nextRepairIdentity(segIdent: SegIdentity): SegIdentity {.gcsafe.} =
  ## Returns the identity that a tail repair writes. The incarnation stays, so
  ## locators of the records that survive stay valid, and `tailTruncCount`
  ## grows by 1. At the `uint32` limit the repair takes a new incarnation.
  if segIdent.tailTruncCount == high(uint32):
    SegIdentity(incarnation: newRandomId64(), tailTruncCount: 0'u32)
  else:
    SegIdentity(incarnation: segIdent.incarnation, tailTruncCount: segIdent.tailTruncCount + 1'u32)

func entryIdentity(entry: SegSizeEntry): SegIdentity {.inline.} =
  SegIdentity(incarnation: entry.incarnation, tailTruncCount: entry.tailTruncCount)

func locIdentity(loc: SegmentLoc): SegIdentity {.inline.} =
  SegIdentity(incarnation: loc.incarnation, tailTruncCount: loc.tailTruncCount)

func entryFingerprint(entry: SegSizeEntry): uint64 {.inline.} =
  mixSegmentFingerprint(entry.incarnation, entry.size, entry.tailTruncCount)

# --- Disk-mode metadata size tracking (caller holds `st.lock`) ---------------

proc snapshotMetaNamesLocked(st: ptr SegmentStoreState): seq[string] {.gcsafe.} =
  if st.dir.len == 0:
    result.setLen(st.ramMeta.len)
    for i in 0 ..< st.ramMeta.len:
      result[i] = st.ramMeta[i].name.toString()
  else:
    result.setLen(st.metaSizes.len)
    for i in 0 ..< st.metaSizes.len:
      result[i] = st.metaSizes[i].name.toString()

proc findMetaSizeLocked(st: ptr SegmentStoreState, normName: string): int {.inline, gcsafe.} =
  for i in 0 ..< st.metaSizes.len:
    if eqCBytesStr(st.metaSizes[i].name, normName):
      return i
  -1

proc setMetaSizeLocked(st: ptr SegmentStoreState, normName: string, size: uint64) {.gcsafe.} =
  let i = findMetaSizeLocked(st, normName)
  if i >= 0:
    st.metaSizes[i].size = size
  else:
    st.metaSizes.add(MetaSizeEntry(name: initCBytes(normName), size: size))

proc deleteMetaSizeLocked(st: ptr SegmentStoreState, normName: string) {.gcsafe.} =
  let i = findMetaSizeLocked(st, normName)
  if i >= 0:
    freeCBytes(st.metaSizes[i].name)
    st.metaSizes.delSwapAt(i)

proc clearMetaSizesLocked(st: ptr SegmentStoreState) {.gcsafe.} =
  for i in 0 ..< st.metaSizes.len:
    freeCBytes(st.metaSizes[i].name)
  st.metaSizes.clear()

# --- Directory refresh & disk verification -----------------------------------

proc sealedOnDiskLocked(
    st: ptr SegmentStoreState, dir: string, segId: uint64
): Result[bool, CowError] =
  # Loss of a known sidecar must never enable writes or tail repair.
  if findBySegId(st.idxSizes, segId) >= 0:
    return ok(true)
  fileExistsStrict(idxPath(dir, segId))

func trackedDataErr(e: CowError, path: string): CowError =
  if e.kind == cowNotFound:
    cowErr(cowCorrupt, "missing data file for tracked segment " & path)
  else:
    e

func segSizeChangedErr(path: string): CowError {.inline.} =
  cowErr(cowCorrupt, "segment size changed in " & path)

func isRepairPrevIdent(segIdent, prevIdent: SegIdentity): bool {.inline.} =
  prevIdent.incarnation != 0'u64 and segIdent == prevIdent

proc repairPrevIdentLocked(st: ptr SegmentStoreState, segId: uint64): SegIdentity {.inline, gcsafe.} =
  if st.inFlightAppendSegId == segId: st.repairPrevIdent else: SegIdentity()

proc verifyDataFile(
    f: OsFile, path: string, entry: SegSizeEntry, allowExtraTail = false,
    prevIdent = SegIdentity(),
): Result[int64, CowError] =
  ## Return the physical size so recovery can detect changes during callbacks.
  let size = osFileSize(f, path)
  if size.isErr:
    return err(trackedDataErr(size.error, path))
  if size.value < SegHeaderSize or uint64(size.value) < entry.size or
      (not allowExtraTail and uint64(size.value) != entry.size):
    return err(segSizeChangedErr(path))
  var hdrBytes: array[SegHeaderSize, byte]
  ?osPreadExact(f, addr hdrBytes[0], SegHeaderSize, 0'i64)
  let segIdent = ?parseDataHeader(hdrBytes, path)
  if segIdent != entryIdentity(entry) and not isRepairPrevIdent(segIdent, prevIdent):
    return err(cowErr(cowCorrupt, "segment incarnation changed in " & path))
  ok(size.value)

proc closeWriteUnderWriteLock(st: ptr SegmentStoreState) {.gcsafe.}

proc checkSegmentDiskUnderWriteLock(
    st: ptr SegmentStoreState,
    path: string,
    entry: SegSizeEntry,
    sync: bool,
    verifyExternal = true,
): Result[void, CowError] {.gcsafe.} =
  ## Verifies and optionally `osSync`s `path` while holding `st.writeLock` with
  ## `st.lock` unlocked so concurrent `SegmentStore.read()` calls never stall on
  ## `fsync()`. Acquires `st.lock` only on fsyncgate poisoning.
  let active = st.writeFile.open and st.writeSegId == entry.segId
  var f = st.writeFile
  if not active:
    let mode = when defined(windows): (if sync: omReadWrite else: omRead) else: omRead
    let opened = openOsFile(path, mode)
    if opened.isErr:
      return err(trackedDataErr(opened.error, path))
    f = opened.value
  defer:
    if not active: closeOsFile(f)
  if verifyExternal:
    let verified = verifyDataFile(f, path, entry)
    if verified.isErr:
      if active:
        closeWriteUnderWriteLock(st)
      return err(verified.error)
    when defined(windows):
      if active:
        if st.writeFile.seekAppendEnd().isErr:
          closeWriteUnderWriteLock(st)
  if sync:
    let sr = osSync(f)
    if sr.isErr:
      # fsyncgate: a failed fsync on Linux drops dirty-page errors on the fd
      # so a blind retry can falsely return 0. Poison this segment and close
      # its active write handle so recovery/reopen or dropSegment is required.
      if active:
        closeWriteUnderWriteLock(st)
      withLock st.lock:
        markSegPoisonedLocked(st, entry.segId)
      return err(sr.error)
  ok()

proc refreshSizesFromRamLocked(
    st: ptr SegmentStoreState, refreshDatEpoch: uint64
) {.gcsafe.} =
  for i in 0 ..< st.ramData.len:
    let sz = uint64(st.ramData[i].buf.len)
    if sz == 0'u64:
      continue
    var segIdent = SegIdentity()
    if st.ramData[i].buf.len >= SegHeaderSize:
      let pr = parseDataHeader(
        st.ramData[i].buf.data.toOpenArray(0, SegHeaderSize - 1),
        "segment " & $st.ramData[i].segId,
      )
      if pr.isOk:
        segIdent = pr.value
    setDatIdentityLocked(st, st.ramData[i].segId, sz, segIdent)
  for i in 0 ..< st.datSizes.len:
    st.datSizes[i].datEpoch = refreshDatEpoch
  for i in 0 ..< st.ramIdx.len:
    let sz = uint64(st.ramIdx[i].buf.len)
    if sz > 0'u64:
      setIdxSizeLocked(st, st.ramIdx[i].segId, sz)

proc filterDroppedSegFiles(
    files: var seq[tuple[segId: uint64, path: string]], dropIds: openArray[uint64]
) {.gcsafe.} =
  var w = 0
  for r in 0 ..< files.len:
    if files[r].segId notin dropIds:
      if w != r:
        files[w] = files[r]
      inc w
  files.setLen(w)

proc statDiskFileSizeOpt(path: string): Result[Opt[uint64], CowError] {.gcsafe.} =
  let fOpt = ?openOsFileIfExists(path, omRead)
  if fOpt.isNone:
    return ok(Opt.none(uint64))
  var f = fOpt.get()
  let szRes = osFileSize(f)
  closeOsFile(f)
  if szRes.isErr:
    return err(szRes.error)
  ok(Opt.some(uint64(max(0'i64, szRes.value))))

type SegDirListing = object
  datFiles: seq[tuple[segId: uint64, path: string]]
  idxFiles: seq[tuple[segId: uint64, path: string]]
  metaFiles: seq[tuple[name, normName, path: string]]
  dropIds: seq[uint64]

proc scanSegmentDirFiles(dir: string): Result[SegDirListing, CowError] {.gcsafe.} =
  ## Classifies `seg_*.dat`, `seg_*.idx`, `seg_*.drop`, and `meta_*.meta` files in `dir`.
  var listing: SegDirListing
  try:
    # `checkDir = true` ensures failed `opendir` (`EMFILE`, `EACCES`) raises an
    # error instead of silently returning an empty store listing.
    for kind, path in walkDir(dir, checkDir = true):
      if kind != pcFile:
        continue
      let name = extractFilename(path)
      var segId: uint64
      if parseSegFilename(name, SegDatExt, segId):
        listing.datFiles.add((segId, path))
      elif parseSegFilename(name, SegIdxExt, segId):
        listing.idxFiles.add((segId, path))
      elif parseSegFilename(name, SegDropExt, segId):
        listing.dropIds.add(segId)
      elif isCowMetaFilename(name, SegMetaExt):
        listing.metaFiles.add(
          (name, name[SegMetaPrefix.len ..< name.len - SegMetaExt.len].toLowerAscii(), path)
        )
  except CatchableError as e:
    return err(osExcErr("cannot scan segment directory `" & dir & "`", e))
  ok(listing)

proc probeDiskDataFile(
    path: string,
    outSize: var uint64,
    outIdent: var SegIdentity,
    outTornHdr: var bool,
): Result[bool, CowError] {.gcsafe.} =
  ## Opens `path`, reads its size and dual-slot `CSEG` header. Returns `ok(false)`
  ## if the file disappeared (`cowNotFound`).
  outSize = 0'u64
  outIdent = SegIdentity()
  outTornHdr = false
  let fOpt = ?openOsFileIfExists(path, omRead)
  if fOpt.isNone:
    return ok(false)
  var f = fOpt.get()
  defer: closeOsFile(f)
  let szRes = ?osFileSize(f)
  outSize = uint64(max(0'i64, szRes))
  if outSize >= uint64(SegHeaderSize):
    var hdrBytes: array[SegHeaderSize, byte]
    ?osPreadExact(f, addr hdrBytes[0], SegHeaderSize, 0'i64)
    let parsed = parseDataHeaderSlots(hdrBytes, path)
    if parsed.isOk:
      outIdent = parsed.value.segIdent
      outTornHdr = parsed.value.tornSlot >= 0
    elif parsed.error.kind == cowUnsupportedFormat:
      return err(parsed.error)
  ok(true)

proc refreshSizesFromDiskLocked(
    st: ptr SegmentStoreState,
    outAllIdxIds: ptr seq[uint64] = nil,
    outTornHdrIds: ptr seq[uint64] = nil,
    outDamagedIds: ptr seq[uint64] = nil,
): Result[void, CowError] {.gcsafe.} =
  ## Rebuilds the in-memory sizes, identities and metadata sizes from disk (or
  ## from the RAM buffers). A read-only store leaves out every segment with a
  ## `.drop` marker, because it cannot finish the drop. `outTornHdrIds` gets
  ## each disk segment with one bad header slot.
  inc st.nextDatEpoch
  bumpSegChangeEpochLocked(st)
  let refreshDatEpoch = st.nextDatEpoch
  st.datSizes.clear()
  st.idxSizes.clear()
  st.pendingDrops.clear()
  clearMetaSizesLocked(st)
  st.trackedBytes = 0'u64
  if st.dir.len == 0:
    refreshSizesFromRamLocked(st, refreshDatEpoch)
    return ok()
  var listing = ?scanSegmentDirFiles(st.dir.toString())
  for segId in listing.dropIds:
    markSegPendingDropLocked(st, segId)
  if st.readOnly and listing.dropIds.len > 0:
    # Filter in place: a read-only store treats a dropped segment as absent.
    filterDroppedSegFiles(listing.datFiles, listing.dropIds)
    filterDroppedSegFiles(listing.idxFiles, listing.dropIds)

  # Sort ascending by segId / normName so insertions append at the end of
  # sorted CVecs in O(1) each (O(S log S) total instead of O(S^2) memmoves).
  listing.datFiles.sort(proc(a, b: tuple[segId: uint64, path: string]): int = cmp(a.segId, b.segId))
  listing.idxFiles.sort(proc(a, b: tuple[segId: uint64, path: string]): int = cmp(a.segId, b.segId))
  listing.metaFiles.sort(proc(a, b: tuple[name, normName, path: string]): int = cmp(a.normName, b.normName))

  for item in listing.datFiles:
    var sz: uint64
    var segIdent: SegIdentity
    var tornHdr: bool
    if not ?probeDiskDataFile(item.path, sz, segIdent, tornHdr):
      continue
    if tornHdr and not outTornHdrIds.isNil:
      outTornHdrIds[].add(item.segId)
    if sz > 0'u64:
      setDatIdentityLocked(st, item.segId, sz, segIdent)
  # `dirSynced` stays `false`: a killed process can leave a `.dat` name that no
  # directory sync made durable, so the first seal after an open must sync it.
  for i in 0 ..< st.datSizes.len:
    st.datSizes[i].datEpoch = refreshDatEpoch

  for item in listing.idxFiles:
    if not outAllIdxIds.isNil:
      outAllIdxIds[].add(item.segId)
    let szOpt = ?statDiskFileSizeOpt(item.path)
    if szOpt.isSome and szOpt.get() > 0'u64:
      setIdxSizeLocked(st, item.segId, szOpt.get())

  for item in listing.metaFiles:
    let szOpt = ?statDiskFileSizeOpt(item.path)
    if szOpt.isSome:
      setMetaSizeLocked(st, item.normName, szOpt.get())
  # Sealed data skips the full recovery scan. Its header must still exist
  # and have passed parseDataHeader above to establish the segment identity.
  for i in 0 ..< st.idxSizes.len:
    let segId = st.idxSizes[i].segId
    let datIdx = findBySegId(st.datSizes, segId)
    if datIdx < 0 or st.datSizes[datIdx].incarnation == 0'u64:
      if not outDamagedIds.isNil:
        outDamagedIds[].add(segId)
      else:
        return err(cowErr(cowCorrupt, "missing or invalid data header for sealed segment " & $segId))
  ok()

# --- FD management & lifecycle -----------------------------------------------

proc closeWriteUnderWriteLock(st: ptr SegmentStoreState) {.gcsafe.} =
  if st.writeFile.open:
    closeOsFile(st.writeFile)
    st.writeSegId = 0'u64
    st.writeSize = 0'u64
    st.writeIdent = SegIdentity()
    st.writeDirSynced = true

proc destroyReadFdBoxUnlocked(box: ptr ReadFdBox) {.inline, gcsafe.} =
  ## Closes and frees a detached `ReadFdBox` strictly outside `st.lock`.
  if not box.isNil:
    closeOsFile(box.file)
    cFree(box)

proc detachReadFdBoxRefLocked(box: ptr ReadFdBox): ptr ReadFdBox {.inline, gcsafe.} =
  ## Decrements `box.refs` under `st.lock`. If the last reference dropped,
  ## returns `box` so the caller can close its OS FD outside `st.lock`.
  if box.isNil:
    return nil
  dec box.refs
  if box.refs <= 0:
    return box
  nil

proc dropReadFdBoxRefLocked(box: ptr ReadFdBox) {.inline, gcsafe.} =
  let dead = detachReadFdBoxRefLocked(box)
  if not dead.isNil:
    destroyReadFdBoxUnlocked(dead)

proc closeIdxReadForSegLocked(st: ptr SegmentStoreState, segId: uint64) {.gcsafe.} =
  ## Detaches any cached `.idx` read descriptors for `segId` (e.g., on re-seal).
  inc st.readFdEpoch
  var i = 0
  while i < st.readFds.len:
    if st.readFds[i].segId == segId and st.readFds[i].isIdx:
      let box = st.readFds[i]
      st.readFds.delAt(i)
      box.detached = true
      dropReadFdBoxRefLocked(box)
    else:
      inc i

proc closeReadForSegLocked(st: ptr SegmentStoreState, segId: uint64): bool {.discardable, gcsafe.} =
  ## Detaches any cached read descriptors for `segId`. Returns `true` if any
  ## detached descriptor still has in-flight unlocked readers.
  inc st.readFdEpoch
  var i = 0
  while i < st.readFds.len:
    if st.readFds[i].segId == segId:
      let box = st.readFds[i]
      st.readFds.delAt(i)
      box.detached = true
      if box.refs > 1:
        result = true
      dropReadFdBoxRefLocked(box)
    else:
      inc i

proc closeAllFdsLocked(st: ptr SegmentStoreState) {.gcsafe.} =
  closeWriteUnderWriteLock(st)
  for i in 0 ..< st.readFds.len:
    let box = st.readFds[i]
    box.detached = true
    dropReadFdBoxRefLocked(box)
  st.readFds.clear()

proc destroySegState(st: ptr SegmentStoreState) {.gcsafe.} =
  if st.isNil:
    return
  unregisterSegStore(st.id)
  var hooksToDestroy: SegmentHooks
  withLock st.lock:
    st.closed = true
    bumpSegChangeEpochLocked(st)
    st.closeState = csClosed
    st.hooksClosingDone = true
    hooksToDestroy = st.hooks
    st.hooks = default(SegmentHooks)
    closeAllFdsLocked(st)
    releaseDirLock(st.dirLock)
    clearRamSegsLocked(st.ramData)
    clearRamSegsLocked(st.ramIdx)
    clearRamMetaLocked(st.ramMeta)
    st.ramData.freeVec()
    st.ramIdx.freeVec()
    st.ramMeta.freeVec()
    st.datSizes.freeVec()
    st.idxSizes.freeVec()
    st.readFds.freeVec()
    st.poisonedSegs.freeVec()
    st.pendingDrops.freeVec()
    clearMetaSizesLocked(st)
    st.metaSizes.freeVec()
    st.closeErr.freeError()
    freeCBytes(st.dir)
  deinitCond(st.closeCond)
  deinitLock(st.lock)
  deinitLock(st.writeLock)
  cFree(st)
  destroy(hooksToDestroy)

proc closeSegRawFromDestroy(st: ptr SegmentStoreState) {.gcsafe.}

proc retainSegRef(st: ptr SegmentStoreState) {.inline, gcsafe.} =
  retainHandleRef(st)

proc dropSegRef(st: ptr SegmentStoreState) {.gcsafe.} =
  dropHandleRef(st, unregisterSegStore, closeSegRawFromDestroy, destroySegState)

proc `=destroy`*(s: SegmentStore) =
  dropSegRef(s.raw)

proc `=copy`*(dest: var SegmentStore, src: SegmentStore) =
  if dest.raw == src.raw:
    return
  retainSegRef(src.raw)
  dropSegRef(dest.raw)
  dest.raw = src.raw

proc `=dup`*(src: SegmentStore): SegmentStore =
  retainSegRef(src.raw)
  result.raw = src.raw

template withReservedSegHook(stExpr: typed, body: untyped): untyped =
  withReservedHook(stExpr, dropSegRef, body)

when defined(windows):
  proc waitWinReadDrainLocked(st: ptr SegmentStoreState) {.inline, gcsafe.} =
    while not st.closed and st.winReadDrainWaiters > 0:
      wait(st.closeCond, st.lock)

  proc beginWinReadDrainUnderWriteLock(st: ptr SegmentStoreState) {.inline, gcsafe.} =
    ## Caller holds `st.writeLock` and not `st.lock`. Blocks new Windows readers
    ## and waits for all in-flight `activeReads` to finish without yielding
    ## `writeLock` (safe because readers never acquire `writeLock` or run hooks).
    ## Returns with `st.lock` HELD.
    acquire(st.lock)
    inc st.winReadDrainWaiters
    while not st.closed and st.activeReads > 0:
      wait(st.closeCond, st.lock)

  proc endWinReadDrainLocked(st: ptr SegmentStoreState) {.inline, gcsafe.} =
    ## Pairs with `beginWinReadDrainUnderWriteLock` and releases `st.lock`.
    dec st.winReadDrainWaiters
    if st.winReadDrainWaiters == 0:
      broadcast(st.closeCond)
    release(st.lock)

# --- Handle getters & registry lookup ----------------------------------------

func isNil*(s: SegmentStore): bool {.inline.} =
  ## Returns `true` if `s` is an uninitialized `SegmentStore` handle.
  s.raw.isNil

func id*(s: SegmentStore): uint32 {.inline.} =
  ## Returns the process-local numeric store identifier (`0` if nil).
  if s.raw.isNil: 0'u32 else: s.raw.id

proc isClosed*(s: SegmentStore): bool =
  ## Returns `true` if `s` is nil or closed (or closing).
  if s.raw.isNil:
    return true
  withLock s.raw.lock:
    return s.raw.closed or s.raw.closeState != csOpen

proc dir*(s: SegmentStore): string =
  ## Returns the absolute store directory (`""` for a RAM store or a nil handle).
  if s.raw.isNil:
    return ""
  s.raw.dir.toString()

func isReadOnly*(s: SegmentStore): bool {.inline.} =
  ## Returns `true` if `s` was opened with `readOnly = true`.
  not s.raw.isNil and s.raw.readOnly

proc segmentStoreById*(storeId: uint32): Result[SegmentStore, CowError] {.gcsafe.} =
  ## Looks up an open `SegmentStore` by its numeric `storeId` (thread-safe &
  ## gcsafe) and returns a new handle. It is a weak reference for hook
  ## contexts and registries. To give a store to a thread, pass the
  ## `SegmentStore` itself in the thread argument. Uses a CAS loop on
  ## `handleRefs > 0` so a closing store can never be resurrected into a
  ## use-after-free.
  if storeId == 0'u32:
    return err(cowErr(cowInvalidArg, "invalid segment store id 0"))
  var st: ptr SegmentStoreState = nil
  case gSegRegistry.retainById(storeId, st)
  of rlsOk:
    ok(SegmentStore(raw: st))
  of rlsClosing:
    err(cowErr(cowClosed, "segment store #" & $storeId & " is closing"))
  of rlsNotFound:
    err(cowErr(cowNotFound, "segment store #" & $storeId & " is not open"))

# --- Segment error constructors ----------------------------------------------

func segEmptyDirErr(): CowError {.inline.} =
  cowErr(cowInvalidArg, "segment directory is empty")

func segNotFoundErr(segId: uint64): CowError =
  cowErr(cowNotFound, "segment not found: " & $segId)

func segIdxNotFoundErr(segId: uint64, dropped = false): CowError =
  if dropped:
    cowErr(cowNotFound, "segment index not found: " & $segId & " (segment is dropped)")
  else:
    cowErr(cowNotFound, "segment index not found: " & $segId)

func segMetaNotFoundErr(name: string): CowError =
  cowErr(cowNotFound, "metadata not found: " & name)

func segMissingSealedDatErr(segId: uint64): CowError =
  cowErr(cowCorrupt, "missing data file for sealed segment " & $segId)

func segInvalidHeaderErr(segId: uint64): CowError =
  cowErr(cowCorrupt, "invalid segment header for segment " & $segId)

func segCorruptSealedErr(segId: uint64, pos: int64): CowError =
  cowErr(cowCorrupt, "corrupted record in sealed segment " & $segId & " at byte " & $pos)

func segFullErr(): CowError {.inline.} =
  cowErr(cowFull, "segment exceeds 4 GiB limit; rotate to a new segment")

func segSealedAppendErr(segId: uint64): CowError =
  cowErr(cowInvalidArg, "cannot append to sealed segment " & $segId)

func segCorruptMiddleErr(segId: uint64, pos: int64): CowError =
  cowErr(cowCorrupt, "corrupted record in middle of segment " & $segId & " at byte " & $pos)

func segIncarnationMismatchErr(segId: uint64): CowError =
  cowErr(
    cowStaleHandle,
    "segment " & $segId & " incarnation mismatch (segment was dropped and recreated)",
  )

func startOffsetOutsideErr(segId: uint64, startOffset: uint32): CowError =
  cowErr(cowInvalidArg, "startOffset " & $startOffset & " is outside segment " & $segId)

func startOffsetNotRecordErr(segId: uint64, startOffset: uint32): CowError =
  cowErr(cowInvalidArg, "startOffset " & $startOffset & " is not a record of segment " & $segId)

func segRecoveryErr(segId: uint64, action: static[string]): CowError =
  cowErr(
    cowIo,
    "segment " & $segId & " needs recovery before " & action &
      "; run recoverSegment(), dropSegment(), or reopen the store",
  )

