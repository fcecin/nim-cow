# ==============================================================================
# SegmentStore Crash-Atomic O(1) Segment Drop (`dropSegment`)
# ==============================================================================
# Included by `cow/segments.nim` (module-private visibility).
#
# Invariants:
# - `dropSegment` uses crash-atomic `.drop` markers + `fsyncDir` barriers and
#   Windows NTFS tombstone handling so drops never leave orphaned `.idx`/`.dat`.
# - Executes under `writeLock`; drains active readers before unlinking on Windows.
# ==============================================================================

type
  DropOutcome = object
    didDrop: bool
    totalAfter: uint64
    reservedDropHook: bool

  DropPaths = object
    dir: string
    datFilePath: string
    idxFilePath: string
    markerFilePath: string

  BatchDropEntry = object
    segId: uint64
    paths: DropPaths
    hasFiles: bool
    hadMarker: bool
    wroteMarker: bool

proc rollbackBatchMarkersUnderWriteLock(
    st: ptr SegmentStoreState, dir: string, entries: openArray[BatchDropEntry]
) {.gcsafe.} =
  ## Unlinks `.drop` markers written by a failed batch and clears `pendingDrops`
  ## strictly after `fsyncDir` makes the removal durable (matching `dropSegment`).
  var removed: seq[uint64]
  for e in entries:
    if e.wroteMarker and unlinkFileSafe(e.paths.markerFilePath, syncDir = false).isOk:
      removed.add(e.segId)
  if removed.len > 0 and fsyncDir(dir).isOk:
    withLock st.lock:
      for id in removed:
        clearSegPendingDropLocked(st, id)

proc dropSegmentRamLocked(
    st: ptr SegmentStoreState, segId: uint64, reserveHook = true
): DropOutcome {.gcsafe.} =
  let existed =
    findBySegId(st.ramData, segId) >= 0 or
    findBySegId(st.ramIdx, segId) >= 0
  deleteRamSegLocked(st.ramIdx, segId)
  deleteRamSegLocked(st.ramData, segId)
  setIdxSizeLocked(st, segId, 0'u64)
  setDatSizeLocked(st, segId, 0'u64)
  clearSegPoisonedLocked(st, segId)
  result.didDrop = existed
  result.totalAfter = st.trackedBytes
  if reserveHook and result.didDrop and not st.hooks.onDrop.isNil:
    result.reservedDropHook = reserveHookLocked(st, allowDuringClosing = true)

proc finishDropMarkerBarrierUnderWriteLock(
    st: ptr SegmentStoreState, dir, markerFilePath: string, segId: uint64
): Result[void, CowError] {.gcsafe.} =
  # Barrier: ensure `.idx`/`.dat` unlinks are durably synced before unlinking
  # `.drop`, so a power cut (or segment-ID reuse) can never commit `unlink(.drop)`
  # while old `.idx`/`.dat` still exist on disk.
  ?fsyncDir(dir)
  markDirSyncedUnderWriteLock(st)
  ?unlinkFileSafe(markerFilePath, syncDir = false)
  withLock st.lock:
    clearSegPendingDropLocked(st, segId)
  ok()

when defined(windows):
  proc dropSegmentFilesWinUnderWriteLock(
      st: ptr SegmentStoreState,
      paths: DropPaths,
      segId: uint64,
      hasFiles, hadMarker: bool,
      outcome: var DropOutcome,
  ): Result[void, CowError] {.gcsafe.} =
    # Renaming `.idx`/`.dat` to unique `.tomb.<seq>` names under reader drain
    # frees the live filenames immediately even while `iterRecords` handles stay
    # open (`FILE_SHARE_DELETE`), eliminating NTFS delete-pending reuse conflicts.
    let tombSuffix = SegTombInfix & $newRandomId64()
    let idxTombPath = paths.idxFilePath & tombSuffix
    let datTombPath = paths.datFilePath & tombSuffix
    var movedIdx = false
    var movedDat = false
    var renameErr = Opt.none(CowError)
    block dropStepB1Win:
      beginWinReadDrainUnderWriteLock(st)
      defer:
        endWinReadDrainLocked(st)
      if st.writeFile.open and st.writeSegId == segId:
        closeWriteUnderWriteLock(st)
      discard closeReadForSegLocked(st, segId)
      let idxMoved = winRenameToTombstone(paths.idxFilePath, idxTombPath)
      if idxMoved.isErr:
        if not hadMarker and unlinkFileSafe(paths.markerFilePath, syncDir = true).isOk:
          clearSegPendingDropLocked(st, segId)
        renameErr = Opt.some(idxMoved.error)
        break dropStepB1Win
      movedIdx = idxMoved.value
      setIdxSizeLocked(st, segId, 0'u64)
      let datMoved = winRenameToTombstone(paths.datFilePath, datTombPath)
      if datMoved.isErr:
        renameErr = Opt.some(datMoved.error)
        break dropStepB1Win
      movedDat = datMoved.value
      setDatSizeLocked(st, segId, 0'u64)
      clearSegPoisonedLocked(st, segId)
      outcome.didDrop = hasFiles
      outcome.totalAfter = st.trackedBytes
    if renameErr.isSome:
      if movedIdx:
        discard unlinkFileSafe(idxTombPath, syncDir = false)
      return err(renameErr.get())
    if movedIdx:
      discard unlinkFileSafe(idxTombPath, syncDir = false)
    if movedDat:
      discard unlinkFileSafe(datTombPath, syncDir = false)
    ?unlinkFileSafe(idxTmpPath(paths.dir, segId), syncDir = false)
    if hasFiles or hadMarker:
      return finishDropMarkerBarrierUnderWriteLock(st, paths.dir, paths.markerFilePath, segId)
    ok()
else:
  proc restorePosixDatUnderWriteLock(
      st: ptr SegmentStoreState, segId: uint64,
      savedDat: Opt[SegSizeEntry], savedWasPoisoned: bool,
  ) {.inline, gcsafe.} =
    withLock st.lock:
      if savedDat.isSome:
        restoreSizeEntryLocked(st.datSizes, st.trackedBytes, savedDat.get())
      if savedWasPoisoned:
        markSegPoisonedLocked(st, segId)

  proc dropSegmentFilesPosixUnderWriteLock(
      st: ptr SegmentStoreState,
      paths: DropPaths,
      segId: uint64,
      hasFiles, hadMarker: bool,
      outcome: var DropOutcome,
  ): Result[void, CowError] {.gcsafe.} =
    var savedDat = Opt.none(SegSizeEntry)
    var savedIdx = Opt.none(SegSizeEntry)
    var savedWasPoisoned = false
    var droppedTotal = 0'u64
    withLock st.lock:
      let datIdx = findBySegId(st.datSizes, segId)
      if datIdx >= 0:
        savedDat = Opt.some(st.datSizes[datIdx])
      let iIdx = findBySegId(st.idxSizes, segId)
      if iIdx >= 0:
        savedIdx = Opt.some(st.idxSizes[iIdx])
      savedWasPoisoned = isSegPoisonedLocked(st, segId)
      if st.writeFile.open and st.writeSegId == segId:
        closeWriteUnderWriteLock(st)
      discard closeReadForSegLocked(st, segId)
      setIdxSizeLocked(st, segId, 0'u64)
      setDatSizeLocked(st, segId, 0'u64)
      clearSegPoisonedLocked(st, segId)
      droppedTotal = st.trackedBytes
    let unlinkIdx = unlinkFileSafe(paths.idxFilePath, syncDir = false)
    if unlinkIdx.isErr:
      var clearedMarker = false
      if not hadMarker:
        clearedMarker = unlinkFileSafe(paths.markerFilePath, syncDir = true).isOk
      withLock st.lock:
        if clearedMarker:
          clearSegPendingDropLocked(st, segId)
        if savedIdx.isSome:
          restoreSizeEntryLocked(st.idxSizes, st.trackedBytes, savedIdx.get())
        if savedDat.isSome:
          restoreSizeEntryLocked(st.datSizes, st.trackedBytes, savedDat.get())
        if savedWasPoisoned:
          markSegPoisonedLocked(st, segId)
      return unlinkIdx
    let unlinkIdxTmp = unlinkFileSafe(idxTmpPath(paths.dir, segId), syncDir = false)
    if unlinkIdxTmp.isErr:
      restorePosixDatUnderWriteLock(st, segId, savedDat, savedWasPoisoned)
      return unlinkIdxTmp
    let unlinkDat = unlinkFileSafe(paths.datFilePath, syncDir = false)
    if unlinkDat.isErr:
      restorePosixDatUnderWriteLock(st, segId, savedDat, savedWasPoisoned)
      return unlinkDat
    outcome.didDrop = hasFiles
    outcome.totalAfter = droppedTotal
    if hasFiles or hadMarker:
      return finishDropMarkerBarrierUnderWriteLock(st, paths.dir, paths.markerFilePath, segId)
    ok()

proc dropSegmentDiskUnderWriteLock(
    st: ptr SegmentStoreState, dir: string, segId: uint64, syncDir: bool,
    outcome: var DropOutcome,
): Result[void, CowError] {.gcsafe.} =
  let paths = DropPaths(
    dir: dir,
    datFilePath: datPath(dir, segId),
    idxFilePath: idxPath(dir, segId),
    markerFilePath: dropMarkerPath(dir, segId),
  )
  # Step A (`writeLock` only; `lock` unlocked): check files & persist `.drop` marker.
  let hasDat = ?fileExistsStrict(paths.datFilePath)
  let hasIdx = ?fileExistsStrict(paths.idxFilePath)
  let hadMarker = ?fileExistsStrict(paths.markerFilePath)
  let hasFiles = hasDat or hasIdx
  if hadMarker:
    withLock st.lock:
      markSegPendingDropLocked(st, segId)
  if hasFiles and not hadMarker:
    var empty: array[0, byte]
    ?writeAllBytes(paths.markerFilePath, empty, sync = false)
    withLock st.lock:
      markSegPendingDropLocked(st, segId)
    # Always sync the `.drop` marker to the directory before unlinking `.idx`
    # or `.dat` so a power cut can never leave an orphan `.idx` without `.dat`.
    let markerDirSync = fsyncDir(dir)
    if markerDirSync.isErr:
      # Even if `fsyncDir` failed, `create(.drop)` may still be in the dir
      # journal: must sync the rollback unlink before clearing `pendingDrops`,
      # otherwise power loss between create and unlink resurrects `.drop` and
      # wipes the live segment.
      if unlinkFileSafe(paths.markerFilePath, syncDir = true).isOk:
        withLock st.lock:
          clearSegPendingDropLocked(st, segId)
      return markerDirSync
    markDirSyncedUnderWriteLock(st)

  # Step B1 + B2: untrack handles/sizes under brief `st.lock`, then unlink outside `st.lock`.
  var dropRes: Result[void, CowError]
  when defined(windows):
    dropRes = dropSegmentFilesWinUnderWriteLock(st, paths, segId, hasFiles, hadMarker, outcome)
  else:
    dropRes = dropSegmentFilesPosixUnderWriteLock(st, paths, segId, hasFiles, hadMarker, outcome)
  if dropRes.isErr and not outcome.didDrop:
    return dropRes

  # Step C (`writeLock` only; `lock` unlocked): optional final `fsyncDir`.
  if dropRes.isOk and (hasFiles or hadMarker):
    if syncDir:
      dropRes = fsyncDir(dir)
      if dropRes.isOk:
        markDirSyncedUnderWriteLock(st)
      else:
        st.hasUnsyncedDropUnlink = true
    else:
      st.hasUnsyncedDropUnlink = true
  if outcome.didDrop and not st.hooks.onDrop.isNil:
    withLock st.lock:
      outcome.reservedDropHook = reserveHookLocked(st, allowDuringClosing = true)
  dropRes

proc dropSegment*(
    s: SegmentStore, segId: uint64, syncDir = false
): Result[void, CowError] =
  ## Crash-atomic segment deletion: closes any open handles on `segId`, writes
  ## a `seg_<id>.drop` marker before removing `.idx` and `.dat` (so a crash
  ## mid-drop completes deletion on reopen instead of exposing a sealed segment
  ## as unsealed writable), removes the marker (propagating any unlink error so
  ## a stale marker can never silently delete a reused segment ID), and
  ## optionally syncs the directory. All unlinks and `fsyncDir` execute outside
  ## the inner state lock (`lock`), so unrelated concurrent `read()` calls never
  ## stall even when deleting multi-gigabyte segments.
  if s.raw.isNil:
    return err(segNilErr())
  if s.raw.readOnly:
    return err(segReadOnlyErr())
  var outcome: DropOutcome
  var dropRes: Result[void, CowError] = ok()

  # Release `writeLock` strictly before firing `onDrop` so re-entrant hooks
  # (writeMeta, cascading dropSegment, syncSegment, append, etc.) never deadlock.
  withLock s.raw.writeLock:
    var dir = ""
    var isRam = false
    withLock s.raw.lock:
      if isClosedForCallerLocked(s.raw):
        return err(segClosedErr())
      dir = s.raw.dir.toString()
      isRam = dir.len == 0
    if isRam:
      withLock s.raw.lock:
        outcome = dropSegmentRamLocked(s.raw, segId)
    else:
      dropRes = dropSegmentDiskUnderWriteLock(s.raw, dir, segId, syncDir, outcome)
  if outcome.reservedDropHook:
    withReservedSegHook(s.raw):
      s.raw.hooks.onDrop(s.raw.hooks.ctx, s, segId, outcome.totalAfter)
  dropRes

proc dropSegments*(
    s: SegmentStore, segIds: openArray[uint64], syncDir = true
): Result[void, CowError] =
  ## Crash-atomic batched deletion of multiple segments using O(1) directory
  ## sync barriers (at most 2 `fsyncDir` calls, or 3 with `syncDir = true`)
  ## instead of 2-3 `fsyncDir` calls per segment.
  ##
  ## Writes all `seg_<id>.drop` markers -> 1 `fsyncDir` (commit point) ->
  ## unlinks all `.idx`/`.idx.tmp`/`.dat` -> 1 `fsyncDir` -> unlinks all
  ## `.drop` markers -> optional trailing `fsyncDir`. Fires `onDrop` hooks
  ## outside `writeLock` for each segment that actually existed.
  if s.raw.isNil:
    return err(segNilErr())
  if s.raw.readOnly:
    return err(segReadOnlyErr())
  if segIds.len == 0:
    return ok()

  var uniqueIds = newSeqOfCap[uint64](segIds.len)
  var seen = initHashSet[uint64](segIds.len)
  for id in segIds:
    if not seen.containsOrIncl(id):
      uniqueIds.add(id)
  if uniqueIds.len == 1:
    return s.dropSegment(uniqueIds[0], syncDir = syncDir)

  var droppedEvents: seq[tuple[segId: uint64, totalAfter: uint64]]
  var reservedDropHook = false
  var batchRes: Result[void, CowError] = ok()

  withLock s.raw.writeLock:
    let st = s.raw
    var dir = ""
    var isRam = false
    withLock st.lock:
      if isClosedForCallerLocked(st):
        return err(segClosedErr())
      dir = st.dir.toString()
      isRam = dir.len == 0

    if isRam:
      withLock st.lock:
        for id in uniqueIds:
          let outc = dropSegmentRamLocked(st, id, reserveHook = false)
          if outc.didDrop:
            droppedEvents.add((id, outc.totalAfter))
    else:
      # Step A: probe files and write all missing `.drop` markers before ONE `fsyncDir`.
      var entries = newSeqOfCap[BatchDropEntry](uniqueIds.len)
      var anyNewMarker = false
      var anyWork = false
      template probeOrRollback(path: string): bool =
        let probed = fileExistsStrict(path)
        if probed.isErr:
          rollbackBatchMarkersUnderWriteLock(st, dir, entries)
          return err(probed.error)
        probed.value

      for id in uniqueIds:
        let p = DropPaths(
          dir: dir,
          datFilePath: datPath(dir, id),
          idxFilePath: idxPath(dir, id),
          markerFilePath: dropMarkerPath(dir, id),
        )
        let hasDat = probeOrRollback(p.datFilePath)
        let hasIdx = probeOrRollback(p.idxFilePath)
        let hadMarker = probeOrRollback(p.markerFilePath)
        let hasFiles = hasDat or hasIdx
        if not hasFiles and not hadMarker:
          continue
        anyWork = true
        var wroteMarker = false
        if hadMarker:
          withLock st.lock:
            markSegPendingDropLocked(st, id)
        elif hasFiles:
          var empty: array[0, byte]
          let wr = writeAllBytes(p.markerFilePath, empty, sync = false)
          if wr.isErr:
            rollbackBatchMarkersUnderWriteLock(st, dir, entries)
            return wr
          withLock st.lock:
            markSegPendingDropLocked(st, id)
          wroteMarker = true
          anyNewMarker = true
        entries.add(BatchDropEntry(
          segId: id, paths: p, hasFiles: hasFiles, hadMarker: hadMarker, wroteMarker: wroteMarker
        ))

      if anyNewMarker:
        let markerSync = fsyncDir(dir)
        if markerSync.isErr:
          rollbackBatchMarkersUnderWriteLock(st, dir, entries)
          return markerSync
        markDirSyncedUnderWriteLock(st)

      if anyWork:
        # Step B: untrack sizes/FDs and unlink `.idx`/`.idx.tmp`/`.dat` for every entry.
        var unlinkedEntries = newSeqOfCap[BatchDropEntry](entries.len)
        when not defined(windows):
          # On POSIX, untrack all K entries from `datSizes`/`idxSizes` in ONE
          # O(S + K) lock hold (saving per-entry rollback snapshots) instead of
          # K O(S) vector shifts.
          var savedDats = newSeq[Opt[SegSizeEntry]](entries.len)
          var savedIdxs = newSeq[Opt[SegSizeEntry]](entries.len)
          var savedPoisoned = newSeq[bool](entries.len)
          var batchDropIds = newSeqOfCap[uint64](entries.len)
          for e in entries:
            batchDropIds.add(e.segId)
          # `removeSizeEntriesBatchLocked` requires strictly ascending IDs.
          batchDropIds.sort()
          var totalAfterBatch = 0'u64
          withLock st.lock:
            for idx, e in entries:
              let dPos = findBySegId(st.datSizes, e.segId)
              if dPos >= 0:
                savedDats[idx] = Opt.some(st.datSizes[dPos])
              let iPos = findBySegId(st.idxSizes, e.segId)
              if iPos >= 0:
                savedIdxs[idx] = Opt.some(st.idxSizes[iPos])
              savedPoisoned[idx] = isSegPoisonedLocked(st, e.segId)
              if st.writeFile.open and st.writeSegId == e.segId:
                closeWriteUnderWriteLock(st)
              discard closeReadForSegLocked(st, e.segId)
              clearSegPoisonedLocked(st, e.segId)
            removeSizeEntriesBatchLocked(st.idxSizes, st.trackedBytes, batchDropIds)
            removeSizeEntriesBatchLocked(st.datSizes, st.trackedBytes, batchDropIds)
            bumpSegChangeEpochLocked(st)
            totalAfterBatch = st.trackedBytes

          template restoreRemainingFrom(failIdx: int, restoreFailedIdx: bool) =
            for rIdx in failIdx ..< entries.len:
              let re = entries[rIdx]
              restorePosixDatUnderWriteLock(st, re.segId, savedDats[rIdx], savedPoisoned[rIdx])
              if (rIdx > failIdx or restoreFailedIdx) and savedIdxs[rIdx].isSome:
                withLock st.lock:
                  restoreSizeEntryLocked(st.idxSizes, st.trackedBytes, savedIdxs[rIdx].get())

          for idx, e in entries:
            let ui = unlinkFileSafe(e.paths.idxFilePath, syncDir = false)
            if ui.isErr:
              restoreRemainingFrom(idx, restoreFailedIdx = true)
              batchRes = ui
              break
            let uit = unlinkFileSafe(idxTmpPath(dir, e.segId), syncDir = false)
            if uit.isErr:
              restoreRemainingFrom(idx, restoreFailedIdx = false)
              batchRes = uit
              break
            let ud = unlinkFileSafe(e.paths.datFilePath, syncDir = false)
            if ud.isErr:
              restoreRemainingFrom(idx, restoreFailedIdx = false)
              batchRes = ud
              break
            unlinkedEntries.add(e)
            if e.hasFiles:
              droppedEvents.add((e.segId, totalAfterBatch))
        else:
          for e in entries:
            var didDrop = false
            var totalAfter = 0'u64
            let tombSuffix = SegTombInfix & $newRandomId64()
            let idxTomb = e.paths.idxFilePath & tombSuffix
            let datTomb = e.paths.datFilePath & tombSuffix
            var movedIdx = false
            var movedDat = false
            var winErr = Opt.none(CowError)
            block winBatchDrop:
              beginWinReadDrainUnderWriteLock(st)
              defer: endWinReadDrainLocked(st)
              if st.writeFile.open and st.writeSegId == e.segId:
                closeWriteUnderWriteLock(st)
              discard closeReadForSegLocked(st, e.segId)
              let idxMoved = winRenameToTombstone(e.paths.idxFilePath, idxTomb)
              if idxMoved.isErr:
                winErr = Opt.some(idxMoved.error)
                break winBatchDrop
              movedIdx = idxMoved.value
              setIdxSizeLocked(st, e.segId, 0'u64)
              let datMoved = winRenameToTombstone(e.paths.datFilePath, datTomb)
              if datMoved.isErr:
                winErr = Opt.some(datMoved.error)
                break winBatchDrop
              movedDat = datMoved.value
              setDatSizeLocked(st, e.segId, 0'u64)
              clearSegPoisonedLocked(st, e.segId)
              didDrop = e.hasFiles
              totalAfter = st.trackedBytes
            if movedIdx: discard unlinkFileSafe(idxTomb, syncDir = false)
            if movedDat: discard unlinkFileSafe(datTomb, syncDir = false)
            if winErr.isSome:
              batchRes = err(winErr.get())
              break
            let ut = unlinkFileSafe(idxTmpPath(dir, e.segId), syncDir = false)
            if ut.isErr:
              batchRes = ut
              break
            unlinkedEntries.add(e)
            if didDrop:
              droppedEvents.add((e.segId, totalAfter))

        # Step C: ONE `fsyncDir` barrier for all unlinked entries, then unlink their `.drop` markers.
        if unlinkedEntries.len > 0:
          let barrierRes = fsyncDir(dir)
          if barrierRes.isErr:
            if batchRes.isOk:
              batchRes = barrierRes
          else:
            markDirSyncedUnderWriteLock(st)
            for e in unlinkedEntries:
              let um = unlinkFileSafe(e.paths.markerFilePath, syncDir = false)
              if um.isErr:
                if batchRes.isOk:
                  batchRes = um
                break
              withLock st.lock:
                clearSegPendingDropLocked(st, e.segId)
            if batchRes.isOk:
              if syncDir:
                let finalSync = fsyncDir(dir)
                if finalSync.isOk:
                  markDirSyncedUnderWriteLock(st)
                else:
                  st.hasUnsyncedDropUnlink = true
                  batchRes = finalSync
              else:
                st.hasUnsyncedDropUnlink = true

    # Reserve ONE hook slot covering all `onDrop` calls of this batch so an
    # `onDrop` callback that calls `closeChecked()` never deadlocks waiting on
    # subsequent unentered reservations on its own thread.
    if droppedEvents.len > 0 and not st.hooks.onDrop.isNil:
      withLock st.lock:
        reservedDropHook = reserveHookLocked(st, allowDuringClosing = true)

  if reservedDropHook:
    withReservedSegHook(s.raw):
      for ev in droppedEvents:
        var closedByCallback = false
        withLock s.raw.lock:
          closedByCallback = s.raw.closeState == csClosed
        if closedByCallback:
          break
        s.raw.hooks.onDrop(s.raw.hooks.ctx, s, ev.segId, ev.totalAfter)
  batchRes
