# ==============================================================================
# Volume Open/Close Lifecycle, Directory Wipe & Telemetry (`stats`)
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility).
#
# Invariants:
# - `openVolumeImpl` acquires exclusive `.lock` before touching any volume file;
#   `readOnly = true` issues zero mutating syscalls.
# - `closeChecked` flushes buffered writes (when `flushFirst = true`; skipped by
#   `closeDiscard*` and `=destroy`), drains in-flight hooks and disk scrubs, and
#   releases OS handles idempotently.
# - Close state protocol (all transitions under `st.lock`):
#   - `csOpen`    (`closed = false`): reads and writes proceed normally.
#   - `csClosing` (`closed = false`): writers reject (`closeState != csOpen`);
#     reads stay live so `onClose` hooks can read/flush (`closingTid` + hook TLS).
#   - `csClosed`  (`closed = true`): all reads and writes return `cowClosed`;
#     arena, snapshots, WAL fd, and `.lock` are released.
# ==============================================================================

# --- Public constructors & lifecycle -----------------------------------------

type VolumeConfig* = object
  ## Options of `openVolume`, `openMemoryVolume` and `recoverCorruptWal`.
  ##
  ## Make a value with `defaultVolumeConfig()`, `defaultMemoryVolumeConfig()`
  ## or an object constructor such as `VolumeConfig(durability: durManual)`.
  ## They give each field that you do not name the default below. A
  ## declaration without a value (`var cfg: VolumeConfig`) sets each field to
  ## zero, which turns off `createDir`, `verifyOnRead`, auto-compaction and
  ## the group-commit wait.
  durability*: Durability = durSync
    ## When a write becomes durable (see `Durability`). `openVolume` refuses
    ## `durMemory`, and `openMemoryVolume` refuses `durSync` and `durBuffered`.
  createDir*: bool = true
    ## Creates a missing directory and its missing ancestors, and syncs their
    ## parents. If a sync fails, the open removes the empty directories that it
    ## made. While the volume holds no data, each open syncs the parent of the
    ## directory again, so a retry after a failed sync is durable.
  readOnly*: bool = false
    ## Opens an existing directory without any change on disk, so it works on
    ## a read-only mount (see `openVolumeReadOnly`). The open never creates
    ## `<dir>/.lock`. It takes a shared lock on an existing `.lock`, so a
    ## running writer gives `cowAlreadyLocked`. Without `.lock` it takes no
    ## lock, so do not open a writer on the directory while a read-only handle
    ## reads it. It removes no `*.tmp` file, loads a committed `rollback.cow`
    ## in memory, and stops at a torn WAL tail in memory. Each mutating call
    ## returns `cowReadOnly`, and `durability` has no effect. The directory
    ## must exist (else `cowNotFound`), and `createDir` has no effect.
  verifyOnRead*: bool = true
    ## Checks the CRC32C of a block on each read (`cowBitRot` on a mismatch).
  verifyExternalChanges*: bool = false
    ## Checks on each flush that no other process changed `snapshot.cow` or
    ## the size and the last frame header of `wal.cow`. The default relies on
    ## the exclusive `<dir>/.lock`, the frame checksums and the checks at open
    ## and export.
  maxBytes*: uint64 = 0'u64
    ## Hard RAM quota enforced against `CowStats.estimatedRamBytes` (`cowFull`
    ## when a write, batch, transaction, or recovery would exceed it). Includes
    ## block payloads, block headers, arena slot tables, heap keys, B-tree
    ## nodes, and pending/RAM-WAL buffers. `0` means no limit.
  maxKeys*: uint64 = 0'u64
    ## Limit of live keys, also for 0-byte values and `Collection[T]` index
    ## entries (`cowFull`). `0` means no limit.
  autoCompactWalBytes*: int64 = 16 * 1024 * 1024
    ## After a flush, runs a non-blocking `compact()` when `walBytes` reaches
    ## `max(autoCompactWalBytes, estimatedSnapshotBytes * autoCompactRatio)`.
    ## The compaction runs on the thread whose write reached the limit, and that
    ## call returns after the snapshot is on disk; other threads continue
    ## unblocked. On a single-threaded event loop, set `0`, poll
    ## `needsCompact()`, and call `compact()` on a worker thread. A read-only
    ## open ignores it.
  autoCompactRatio*: int = 2
    ## See `autoCompactWalBytes`. `0` makes `autoCompactWalBytes` the only
    ## threshold.
  coalesceYieldUs*: int = 150
    ## Microseconds that a new group-commit leader waits before it takes its
    ## batch, when the last batch had more than one writer and the queue has
    ## only the leader. Woken writers can then join the next `fsync`. `0`
    ## turns the wait off.
  hooks*: VolumeHooks
    ## Layer 0 callback table (or `chainVolumeHooks(...)`). The open takes
    ## ownership at the call. If the open or `onAttach` fails, it runs
    ## `hooks.onDestroy(hooks.ctx)`. Thus do not give one hook table to two
    ## opens.

func defaultVolumeConfig*(): VolumeConfig =
  ## Returns the defaults of a disk volume. They set `durSync`, `createDir`,
  ## `verifyOnRead`, auto-compaction at `max(16 MiB, 2 * estimated snapshot size)`,
  ## and no hooks.
  VolumeConfig()

func defaultMemoryVolumeConfig*(): VolumeConfig =
  ## Returns the defaults of a RAM volume. They are the defaults of
  ## `defaultVolumeConfig` with `durMemory`, so the volume keeps no WAL. Set
  ## `durability = durManual` for a WAL in RAM, which `crash()`,
  ## `exportFrames` and `applyFrames` use. Auto-compaction at
  ## `max(16 MiB, 2 * estimated snapshot size)` then moves the WAL into a
  ## snapshot in RAM, so the WAL does not grow without limit.
  VolumeConfig(durability: durMemory)

proc volumeConfigError(dir: string, cfg: VolumeConfig, recovering: bool): string =
  ## Returns why `cfg` cannot open the volume at `dir` (`""` is a RAM
  ## volume), or `""` if it can.
  if dir.len == 0:
    if cfg.durability in {durSync, durBuffered}:
      return $cfg.durability & " needs a volume directory (use durMemory or durManual)"
    if cfg.readOnly:
      return "readOnly = true needs a volume directory"
  else:
    if cfg.durability == durMemory:
      return "durMemory is only valid for openMemoryVolume"
    if cfg.readOnly and recovering:
      return "recoverCorruptWal cannot open a volume read-only"
  ""

proc destroyVolumeResourcesLocked(st: ptr VolumeState) {.gcsafe.} =
  ## Caller holds `writeLock` and `st.lock`. Drains disk scrubs, closes OS
  ## handles, and resets all in-memory B-tree, snapshot, WAL, and arena state.
  drainDiskScrubsLocked(st)
  closeOsFile(st.walFile)
  releaseDirLock(st.dirLock)
  st.entries.clear()
  clearSnapshotsLocked(st)
  st.pendingOps.clear()
  st.walFrameIndex.clear()
  st.arena.resetAll()

proc abortFailedVolumeAttach(st: ptr VolumeState) {.gcsafe.} =
  ## Tears down a newly opened volume whose `onAttach` hook failed without
  ## invoking `onClose`. Drains any reserved hooks spawned during `onAttach`
  ## before releasing arena/dir-lock resources.
  unregisterVolume(st.id)
  acquireWriteLockWaitCompact(st)
  withLock st.lock:
    st.closed = true
    if st.closeState == csOpen:
      st.closeState = csClosing
      when compileOption("threads"):
        st.closingTid = getThreadId()
    st.closingOrClosed.store(true, moRelease)
    st.hooksClosingDone = true
    broadcast(st.closeCond)
  release(st.writeLock)
  withLock st.lock:
    drainOtherHooksLocked(st)
  acquireWriteLockWaitCompact(st)
  defer:
    release(st.writeLock)
  withLock st.lock:
    destroyVolumeResourcesLocked(st)
    st.closeState = csClosed
    broadcast(st.closeCond)

proc openVolumeImpl(
    dir: string, cfg: VolumeConfig, allowMidWalTruncate: bool
): Result[Volume, CowError] =
  ## Opens a disk volume, or a RAM volume when `dir == ""`. It owns
  ## `cfg.hooks` from the start.
  var ownedHooks = cfg.hooks
  var hooksTransferred = false
  defer:
    if not hooksTransferred:
      destroy(ownedHooks)
  let bad = volumeConfigError(dir, cfg, allowMidWalTruncate)
  if bad.len > 0:
    return err(cowErr(cowInvalidArg, bad))
  let readOnly = cfg.readOnly
  let absDir = ?resolveAbsPath(dir)
  let dirLock = ?acquireStoreDir(absDir, readOnly, cfg.createDir, "volume")

  let st = cast[ptr VolumeState](cCalloc(1, sizeof(VolumeState)))
  st.dir = initCBytes(absDir)
  st.dirLock = dirLock
  st.verifyOnRead = cfg.verifyOnRead
  st.verifyExternalChanges = cfg.verifyExternalChanges
  st.durability = cfg.durability
  st.trackWal = cfg.durability != durMemory
  st.readOnly = readOnly
  st.walSynced = true
  st.autoCompactWalBytes = if readOnly: 0'i64 else: max(0'i64, cfg.autoCompactWalBytes)
  st.autoCompactRatio = max(0, cfg.autoCompactRatio)
  st.maxKeys = cfg.maxKeys
  st.hooks = ownedHooks
  ownedHooks = default(VolumeHooks)
  hooksTransferred = true
  st.arena = initArena(0'u32, maxBytes = cfg.maxBytes)
  st.entries = initBTree[string, LiveEntry]()
  # Keep handleRefs = 0 until file reads and WAL recovery succeed so `volumeById`
  # can never hand out a handle to a half-opened or failing volume.
  st.handleRefs.store(0, moRelaxed)
  initLock(st.writeLock)
  initLock(st.lock)
  initCond(st.closeCond)
  initCond(st.compactCond)
  initCond(st.scrubCond)
  when compileOption("threads"):
    initLock(st.groupLock)
    initCond(st.groupCond)
    st.groupYieldUs = max(0, cfg.coalesceYieldUs)
  discard allocAndRegisterVolume(st)

  if absDir.len > 0:
    if not readOnly:
      discard unlinkFileSafe(snapTmpPath(absDir), syncDir = false)
      discard unlinkFileSafe(walTmpPath(absDir), syncDir = false)
    st.walDirSynced = false
    var recErr = Opt.none(CowError)
    withLock st.lock:
      let rec = recoverFromDiskLocked(st, absDir, allowMidWalTruncate)
      if rec.isErr:
        recErr = Opt.some(rec.error)
    if recErr.isSome:
      destroyVolumeState(st)
      return err(recErr.get())
    if cfg.createDir and not readOnly and st.snapBase.size == 0'i64 and st.walSize == 0'i64:
      let dr = syncEmptyStoreParentDir(absDir, "volume")
      if dr.isErr:
        destroyVolumeState(st)
        return err(dr.error)
  else:
    st.lineageId = newRandomId64()

  st.handleRefs.store(1, moRelease)
  let vol = Volume(raw: st)
  if not st.hooks.onAttach.isNil:
    let ar = st.hooks.onAttach(st.hooks.ctx, vol)
    if ar.isErr:
      # Dropping `vol` after teardown runs `destroyVolumeState` -> `onDestroy(ctx)` at ref 0.
      abortFailedVolumeAttach(st)
      return err(ar.error)
    var closedInAttach = false
    withLock st.lock:
      closedInAttach = st.closed or st.closeState != csOpen
    if closedInAttach:
      return err(cowErr(cowClosed, "volume was closed during onAttach"))
  ok(vol)

proc openVolume*(dir: string, cfg = defaultVolumeConfig()): Result[Volume, CowError] =
  ## Opens or creates the durable volume in directory `dir`. The volume keeps
  ## `snapshot.cow` and `wal.cow` there, under an exclusive OS lock on
  ## `<dir>/.lock` (`cowAlreadyLocked` if another handle holds it). `dir` is
  ## made absolute (`absolutePath`, or `GetFullPathNameW` on Windows) before
  ## any use.
  ##
  ## With the default `cfg`, each write is durable when it returns (`durSync`),
  ## the WAL auto-compacts into `snapshot.cow` at
  ## `max(16 MiB, 2 * estimated snapshot size)` (set `autoCompactRatio = 0` for
  ## a strict 16 MiB limit), and `close()` flushes and syncs. See `VolumeConfig`
  ## for each option.
  ##
  ## An empty `dir` gives `cowInvalidArg`. Use `openMemoryVolume` for a RAM
  ## volume. A damaged WAL frame with an intact frame after it gives
  ## `cowCorrupt` and changes nothing (see `recoverCorruptWal`).
  if dir.len == 0:
    var hooks = cfg.hooks
    destroy(hooks)
    return err(cowErr(cowInvalidArg, "volume directory is empty (use openMemoryVolume for a RAM volume)"))
  openVolumeImpl(dir, cfg, allowMidWalTruncate = false)

proc openMemoryVolume*(cfg = defaultMemoryVolumeConfig()): Result[Volume, CowError] =
  ## Opens a volume that lives only in RAM. It is gone after `close()`.
  ##
  ## The default `durMemory` keeps no WAL, so writes cost no WAL memory.
  ## `durManual` keeps CRC32C WAL frames and a snapshot in RAM, with the same
  ## framing as on disk, for `crash()`, `exportFrames`, `applyFrames` and
  ## replication tests. `durSync`, `durBuffered` and `readOnly = true` give
  ## `cowInvalidArg`.
  openVolumeImpl("", cfg, allowMidWalTruncate = false)

proc openVolumeReadOnly*(dir: string): Result[Volume, CowError] =
  ## Opens the existing volume in `dir` with
  ## `VolumeConfig(readOnly: true)`. Nothing on disk changes.
  openVolume(dir, VolumeConfig(readOnly: true))

proc recoverCorruptWal*(dir: string, cfg = defaultVolumeConfig()): Result[Volume, CowError] =
  ## Opens the volume in `dir` like `openVolume`, but when a WAL frame is
  ## damaged and an intact frame follows it, cuts `wal.cow` at the damaged
  ## frame. The writes of that frame and of every later frame are lost.
  ##
  ## Use it only after `openVolume` returned `cowCorrupt` for damage in the
  ## middle of the WAL, when this directory is the only copy and the loss is
  ## acceptable. The cut applies to this open only. `readOnly = true` and an
  ## empty `dir` give `cowInvalidArg`.
  if dir.len == 0:
    var hooks = cfg.hooks
    destroy(hooks)
    return err(volEmptyDirErr())
  openVolumeImpl(dir, cfg, allowMidWalTruncate = true)

proc wipeVolumeDir*(dir: string): Result[void, CowError] =
  ## Deletes all volume files in `dir`: `wal.cow`, `snapshot.cow`,
  ## `rollback.cow`, and their `*.tmp` files. Acquires the exclusive lock on
  ## `<dir>/.lock` first so an open volume returns `cowAlreadyLocked` without
  ## deleting anything. Preserves unrelated files and `.lock`; a missing
  ## directory or one with no volume files and no `.lock` returns `ok()`
  ## untouched. The next `openVolume` starts a fresh history with a new
  ## `lineageId`.
  ##
  ## Unlinks `wal.cow` and syncs `dir` before removing snapshots, so an
  ## interrupted wipe leaves a consistent older state.
  if dir.len == 0:
    return err(volEmptyDirErr())
  let absDir = ?resolveAbsPath(dir)
  if not ?dirExistsStrict(absDir):
    return ok()
  let walFiles = [walPath(absDir), walTmpPath(absDir), snapTmpPath(absDir), rollbackTmpPath(absDir)]
  let snapFiles = [snapPath(absDir), rollbackPath(absDir)]
  var found = ?fileExistsStrict(absDir / LockFileName)
  if not found:
    for path in walFiles:
      if ?fileExistsStrict(path):
        found = true
        break
  if not found:
    for path in snapFiles:
      if ?fileExistsStrict(path):
        found = true
        break
  if not found:
    return ok()
  var lk = ?acquireDirLock(absDir)
  defer: releaseDirLock(lk)
  for path in walFiles:
    ?unlinkFileSafe(path, syncDir = false)
  ?fsyncDir(absDir)
  for path in snapFiles:
    ?unlinkFileSafe(path, syncDir = false)
  ?fsyncDir(absDir)
  ok()

func needsCloseFlushLocked(st: ptr VolumeState): bool {.inline.} =
  not st.readOnly and st.trackWal and (st.pendingOps.count > 0 or st.walPoisoned or
    (st.dir.len > 0 and (not st.walSynced or
      (not st.walDirSynced and (st.snapBase.size > 0 or st.walSize > 0)))))

proc claimVolumeCloseSlot(
    st: ptr VolumeState, flushFirst: bool
): Result[bool, CowError] {.gcsafe.} =
  ## Transitions `st` from `csOpen` -> `csClosing` and returns `ok(true)` for
  ## the winning thread. Concurrent callers wait for `csClosed` and return the
  ## recorded close result (`ok(false)` on clean close, `err(...)` on error).
  while true:
    withLock st.lock:
      if st.closeState == csClosed:
        if st.closeErr.active:
          return err(st.closeErr.toCowError())
        return ok(false)
      if st.closeState == csClosing:
        if flushFirst:
          st.closeFlushRequested = true
        when compileOption("threads"):
          if getThreadId() == st.closingTid or tlsInHookRaw(st):
            return ok(false)
          while st.closeState != csClosed:
            wait(st.closeCond, st.lock)
        if st.closeErr.active:
          return err(st.closeErr.toCowError())
        return ok(false)
    # Transition csOpen -> csClosing under writeLock -> lock so any in-flight
    # writer holding writeLock (including unlocked osSync writers) finishes its
    # RAM commit and reserves its post-mutation hooks before csClosing is set
    # or onClose runs. Never wait on condvars while holding writeLock.
    withLock st.writeLock:
      withLock st.lock:
        if st.closeState == csOpen:
          st.closeState = csClosing
          st.closingOrClosed.store(true, moRelease)
          st.closeFlushRequested = flushFirst
          when compileOption("threads"):
            st.closingTid = getThreadId()
          return ok(true)

proc finalizeVolumeClose(
    st: ptr VolumeState,
    flushFirst: bool,
    flushErrIn: Opt[CowError],
    closeErr: Opt[CowError],
): Result[void, CowError] {.gcsafe.} =
  ## Drains remaining hooks, runs any final requested flush, records the winning
  ## close error (preferring WAL flush errors over `onClose`), releases all
  ## arena/file resources, unregisters `st.id`, and wakes waiting callers.
  var flushErr = flushErrIn
  var finalErr = Opt.none(CowError)
  withLock st.lock:
    st.hooksClosingDone = true
    drainOtherHooksLocked(st)
  acquireWriteLockWaitCompact(st)
  block finalCloseBlock:
    defer:
      release(st.writeLock)
    var doFinalFlush = false
    withLock st.lock:
      let needsFlush = needsCloseFlushLocked(st)
      doFinalFlush = (flushFirst or st.closeFlushRequested) and needsFlush
      if not needsFlush:
        # An `onClose` hook made every write durable (`flush` or `compact`),
        # repairing any earlier flush error of this close.
        flushErr = Opt.none(CowError)
    if doFinalFlush:
      let fr = sealForCloseUnderWriteLock(st)
      if fr.isOk:
        # Every write is now durable on disk, repairing any earlier flush error.
        flushErr = Opt.none(CowError)
      elif flushErr.isNone:
        flushErr = Opt.some(fr.error)
    withLock st.lock:
      # Never let a hook close error mask a real WAL durability flushFirst error.
      finalErr = if flushErr.isSome: flushErr else: closeErr
      if finalErr.isSome:
        st.closeErr.setError(finalErr.get())
      if not st.readOnly and st.dir.len > 0 and st.trackWal and finalErr.isNone and
          not st.walPoisoned and st.walSynced and st.walDirSynced and
          st.pendingOps.count == 0 and st.durableFrameSeq == st.writtenFrameSeq:
        # Proven clean, synced close: record `(walSize, writtenFrameSeq)` in
        # `.lock` so the next exclusive open can skip the full WAL rewrite.
        writeDirLockCleanMarker(st.dirLock, st.walSize, st.writtenFrameSeq)
      st.closed = true
      # A `verify` disk scrub sees `closed` and closes its files, so no handle
      # of this volume stays open on disk (including Windows).
      destroyVolumeResourcesLocked(st)

  unregisterVolume(st.id)
  withLock st.lock:
    st.closeState = csClosed
    broadcast(st.closeCond)

  if finalErr.isSome:
    return err(finalErr.get())
  ok()

proc closeImpl(v: Volume, flushFirst: bool): Result[void, CowError] {.gcsafe.} =
  ## Closes `v`, flushing buffered writes before `onClose` when `flushFirst = true`
  ## (so durability/replication hooks observe the final `onFlush`/`onCompact`),
  ## waiting for in-flight hook callbacks to drain, invoking `VolumeHooks.onClose`
  ## while `v` is still live, unregistering `v.id`, and releasing all arena blocks,
  ## snapshots, and the directory lock.
  ## Safe to call concurrently or more than once.
  if v.raw.isNil:
    return ok()
  let st = v.raw
  retainVolumeRef(st)
  defer:
    dropVolumeRef(st)
  if not ?claimVolumeCloseSlot(st, flushFirst):
    return ok()

  var runOnClose = false
  var preFlushEvents: VolumeHookEvents
  var reservedPreHooks = false
  var flushErr = Opt.none(CowError)
  if flushFirst:
    # Flush buffered writes before waiting for any in-flight compaction or hook
    # drain so a shutdown under a tight SIGTERM grace period never drops data.
    withLock st.writeLock:
      var early = false
      withLock st.lock:
        early = not st.readOnly and st.trackWal and st.dir.len > 0 and
          not st.walPoisoned and st.pendingOps.count > 0 and canPreFlushLocked(st)
      if early:
        let fr = flushUnderWriteLock(
          st, sync = true, allowAutoCompact = false, outEvents = addr preFlushEvents
        )
        if fr.isErr:
          flushErr = Opt.some(fr.error)
  withLock st.lock:
    drainOtherHooksLocked(st)

  if flushFirst:
    acquireWriteLockWaitCompact(st)
    block preFlushBlock:
      defer:
        release(st.writeLock)
      var doPreFlush = false
      withLock st.lock:
        doPreFlush = needsCloseFlushLocked(st)
      if doPreFlush:
        let fr = sealForCloseUnderWriteLock(st, addr preFlushEvents)
        if fr.isOk:
          # Every write is now durable on disk, repairing any early flush error.
          flushErr = Opt.none(CowError)
        elif flushErr.isNone:
          flushErr = Opt.some(fr.error)
      withLock st.lock:
        if (preFlushEvents.flush.isSome and not st.hooks.onFlush.isNil) or
            (preFlushEvents.compact.isSome and not st.hooks.onCompact.isNil):
          reservedPreHooks = reserveHookLocked(st, allowDuringClosing = true)
        runOnClose = not st.hooks.onClose.isNil
  else:
    withLock st.lock:
      while st.compactInProgress:
        wait(st.compactCond, st.lock)
      runOnClose = not st.hooks.onClose.isNil

  if reservedPreHooks:
    withReservedVolHook(st):
      if preFlushEvents.flush.isSome and not st.hooks.onFlush.isNil:
        st.hooks.onFlush(st.hooks.ctx, v, preFlushEvents.flush.get())
      if preFlushEvents.compact.isSome and not st.hooks.onCompact.isNil:
        st.hooks.onCompact(st.hooks.ctx, v, preFlushEvents.compact.get())

  var closeErr = Opt.none(CowError)
  if runOnClose:
    let cr = st.hooks.onClose(st.hooks.ctx, v)
    if cr.isErr:
      closeErr = Opt.some(cr.error)

  finalizeVolumeClose(st, flushFirst, flushErr, closeErr)

proc isDiscardClosing*(v: Volume): bool {.gcsafe.} =
  ## Internal for `cow/hooks`: returns `true` when `v` is executing a discard
  ## close (`closeDiscard`, `closeDiscardChecked`, or handle destruction with
  ## `flushFirst = false`) so built-in flush policies do not persist writes the
  ## caller explicitly discarded.
  if v.raw.isNil:
    return true
  withLock v.raw.lock:
    result = v.raw.closeState == csClosed or
      (v.raw.closeState == csClosing and not v.raw.closeFlushRequested)

proc closeChecked*(v: Volume, flushFirst = true): Result[void, CowError] {.gcsafe.} =
  ## Closes `v` and returns the first flush or `onClose` error (a flush error
  ## takes precedence because it may indicate unpersisted writes). A transient
  ## early-flush error is cleared if a later flush or compaction during the
  ## same close makes every write durable.
  ##
  ## With `flushFirst = true`, writes any buffered `durManual` mutations into a
  ## WAL frame and syncs any unsynced frames (`durBuffered` or
  ## `flush(sync = false)`), delivering `onFlush` and `onCompact` hooks before
  ## `onClose` runs. No-op for read-only, `durMemory`, or already-synced
  ## volumes. Waits for in-flight hooks, invokes `VolumeHooks.onClose`, and
  ## releases RAM, snapshots, and the directory lock even after an error.
  ## `flushFirst = false` is equivalent to `closeDiscardChecked`.
  ##
  ## Safe to call concurrently or multiple times; subsequent calls return the
  ## first close's result.
  closeImpl(v, flushFirst = flushFirst)

proc close*(v: Volume) =
  ## Closes `v` like `closeChecked(v)` (flush, sync, `onClose`, release) while
  ## discarding any error, so `defer: vol.close()` never silently drops clean
  ## exit writes. Use `closeChecked` to inspect flush errors and `closeDiscard`
  ## on abort paths. When the last handle is destroyed without an explicit
  ## close, the destructor runs `closeDiscard` so exception unwinding never
  ## flushes partial mutations.
  discard closeImpl(v, flushFirst = true)

proc closeDiscardChecked*(v: Volume): Result[void, CowError] {.gcsafe.} =
  ## Closes `v` without flushing buffered `durManual` writes (dropping them as
  ## in a crash) and returns any `onClose` error. Frames already written to
  ## `wal.cow` remain on disk even if unsynced; `onClose` hooks still run.
  closeImpl(v, flushFirst = false)

proc closeDiscard*(v: Volume) =
  ## Closes `v` like `closeDiscardChecked(v)` and ignores errors. Use on abort
  ## paths where buffered writes must not reach the WAL.
  discard closeImpl(v, flushFirst = false)

proc closeVolumeRawFromDestroy(st: ptr VolumeState) {.gcsafe.} =
  discard closeImpl(Volume(raw: st), flushFirst = false)

# --- Telemetry & memory estimation (`stats`) ---------------------------------

proc stats*(v: Volume): CowStats =
  ## Returns the metrics and the counters of `v` (see `CowStats`), read
  ## under one lock.
  if v.raw.isNil:
    return
  withLock v.raw.lock:
    let isDisk = v.raw.dir.len > 0
    var oldestAgeMs = 0'i64
    var oldestSeq = 0'u64
    if v.raw.liveSnapshotCount > 0:
      let nowNs = getMonoTime().ticks
      var foundOldest = false
      var minTicks = 0'i64
      for i in 0 ..< v.raw.snapshots.len:
        let sd = v.raw.snapshots[i].data
        if not sd.isNil and not sd.releasedByUser:
          if not foundOldest or sd.openedAtNs < minTicks:
            foundOldest = true
            minTicks = sd.openedAtNs
            oldestSeq = sd.frameSeq
      if foundOldest and nowNs >= minTicks:
        oldestAgeMs = (nowNs - minTicks) div 1_000_000'i64
    result = CowStats(
      liveKeys: v.raw.entries.len,
      liveBlocks: v.raw.arena.liveBlocks,
      liveBytes: v.raw.arena.liveBytes,
      maxBytes: v.raw.arena.maxBytes,
      maxKeys: v.raw.maxKeys,
      liveSnapshots: v.raw.liveSnapshotCount,
      oldestSnapshotAgeMs: oldestAgeMs,
      oldestSnapshotSeq: oldestSeq,
      pendingOps: v.raw.pendingOps.count,
      pendingBytes: int64(v.raw.pendingOps.buf.len),
      writtenFrameSeq: v.raw.writtenFrameSeq,
      durableFrameSeq: v.raw.durableFrameSeq,
      walBaseSeq: v.raw.snapBase.lastFrameSeq,
      walBytes: v.raw.walSize,
      snapshotBytes: v.raw.snapBase.size,
      walSynced: v.raw.walSynced,
      walPoisoned: v.raw.walPoisoned,
      lineageId: v.raw.lineageId,
      cowCopies: v.raw.arena.cowCopies,
      inPlacePatches: v.raw.arena.inPlacePatches,
      reclaimedBlocks: v.raw.arena.reclaimedBlocks,
      bitRotDetected: v.raw.bitRotDetected,
      estimatedRamBytes: estimatedRamBytesLocked(v.raw),
      diskBytes:
        if isDisk: uint64(max(0'i64, v.raw.snapBase.size)) + uint64(max(0'i64, v.raw.walSize))
        else: 0'u64,
    )
  let c = addr v.raw.counters
  result.flushCount = c.flushes.load(moRelaxed)
  result.fsyncCount = c.fsyncs.load(moRelaxed)
  result.compactCount = c.compactions.load(moRelaxed)
  result.autoCompactFailures = c.autoCompactFailures.load(moRelaxed)
  result.txCommits = c.txCommits.load(moRelaxed)
  result.txConflicts = c.txConflicts.load(moRelaxed)
  result.groupCommitBatches = c.groupCommitBatches.load(moRelaxed)

