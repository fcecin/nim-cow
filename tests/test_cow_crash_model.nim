## Syscall-level fault injection & mini-ALICE POSIX crash-reordering model checker.
##
## Compiled with `-d:cowFaultHooks` (zero runtime cost in normal builds) to test:
## 1. fsyncgate immunity (PostgreSQL 2018): a failed `osSync` on buffered WAL or
##    segment bytes poisons the writer so a subsequent retry (which on Linux can
##    falsely return 0 after dirty pages are evicted) NEVER certifies lost writes.
## 2. EROFS / `fsyncDir` failure propagation: directory fsync errors are surfaced,
##    never swallowed, and retried cleanly on subsequent `flush(sync = true)`.
## 3. Systematic k-th syscall fault sweep (`ENOSPC` / `EIO`) across `flush`,
##    `commit(flushNow = true)`, `save`, `applySnapshot`, `append`, `sealIndex`,
##    and `dropSegment`, asserting RAM rollback / disk prefix integrity.
## 4. Mini-ALICE POSIX crash-reordering model checker (OSDI '14 Pillai et al.):
##    traces every `create`/`write`/`truncate`/`rename`/`unlink`/`fsync`/`fsyncDir`,
##    synthesizes legal power-cut crash images (un-fsynced drops, half-written torn
##    tails, and out-of-order un-fsynced subsets), and proves every crash image
##    reopens cleanly to a valid atomic prefix with zero corruption.

import std/[os, strutils, tables, unittest]
when compileOption("threads"):
  import std/[atomics, typedthreads]
import ../cow
import ../cow/[hooks, testing]
import ../cow/private/fsops
from ../cow/private/arena import
  setArenaAllocFaultHook, resetAllocUnfilledBytes, lastAllocUnfilledBytes,
  resetLockedLargeFreeBytes, lastLockedLargeFreeBytes
from ../cow/segments import SegHeaderSize, SegRecordHeaderSize

type
  TraceEvent = object
    op: FsFaultOp
    relPath: string
    relExtra: string
    data: seq[byte]
    arg: int64

var
  gTargetDir = ""
  gTrace: seq[TraceEvent]
  gFailOp = ffSync
  gFailSuffix = ""
  gFailAfter = 0
  gFailSeen = 0
  gFailKind = cowIo
  gFailActive = false
  gFailTriggered = false

proc relOf(targetDir, p: string): string {.gcsafe.} =
  if targetDir.len > 0 and p.len > targetDir.len and
      p[0 ..< targetDir.len] == targetDir:
    var s = p[targetDir.len .. ^1]
    while s.len > 0 and s[0] in {'/', '\\'}:
      s = s[1 .. ^1]
    return s
  extractFilename(p)

proc testFaultHook(
    op: FsFaultOp, path: string, extra: string, arg: int64
): Result[void, CowError] {.gcsafe, raises: [].} =
  {.cast(gcsafe).}:
    if not gFailActive:
      return ok()
    if gTargetDir.len > 0 and not (path.len >= gTargetDir.len and path[0 ..< gTargetDir.len] == gTargetDir):
      return ok()
    if op != gFailOp:
      return ok()
    if gFailSuffix.len > 0 and relOf(gTargetDir, path) != gFailSuffix:
      return ok()
    inc gFailSeen
    if gFailSeen == gFailAfter:
      gFailTriggered = true
      return err(cowErr(gFailKind, "injected " & $op & " failure on " & relOf(gTargetDir, path)))
  ok()

proc testTraceHook(
    op: FsFaultOp, path: string, data: openArray[byte], extra: string, arg: int64
) {.gcsafe, raises: [].} =
  {.cast(gcsafe).}:
    if gTargetDir.len == 0:
      return
    if not (path.len >= gTargetDir.len and path[0 ..< gTargetDir.len] == gTargetDir):
      return
    gTrace.add(TraceEvent(
      op: op,
      relPath: relOf(gTargetDir, path),
      relExtra: if extra.len > 0: relOf(gTargetDir, extra) else: "",
      data: @data,
      arg: arg,
    ))

proc resetHooks() =
  setFsFaultHook(nil)
  setFsTraceHook(nil)
  setFsReadHook(nil)
  gFailActive = false
  gFailTriggered = false
  gFailSeen = 0
  gTrace.setLen(0)

proc armFault(dir: string, op: FsFaultOp, after = 1, kind = cowIo, suffix = "") =
  gTargetDir = dir
  gFailOp = op
  gFailSuffix = suffix
  gFailAfter = after
  gFailSeen = 0
  gFailKind = kind
  gFailActive = true
  gFailTriggered = false
  setFsFaultHook(testFaultHook)

proc materializeDir(dir: string, files: Table[string, seq[byte]]) =
  if dirExists(dir):
    removeDir(dir)
  createDir(dir)
  for name, bytes in files.pairs:
    if name.len == 0 or name == ".lock":
      continue
    let p = dir / name
    var s = newString(bytes.len)
    if bytes.len > 0:
      copyMem(addr s[0], unsafeAddr bytes[0], bytes.len)
    writeFile(p, s)

proc applyTraceEvent(
    files: var Table[string, seq[byte]],
    ev: TraceEvent,
    partialWrite = false,
) =
  case ev.op
  of ffCreate:
    if ev.arg == ord(omWriteTruncCreate).int64 or ev.relPath notin files:
      files[ev.relPath] = @[]
  of ffWrite:
    if ev.relPath notin files:
      files[ev.relPath] = @[]
    let n = if partialWrite and ev.data.len > 1: ev.data.len div 2 else: ev.data.len
    if n > 0:
      if ev.relExtra == "pwrite":
        # A positional write (for example a `.dat` header slot) lands at its offset.
        let off = int(ev.arg)
        if files[ev.relPath].len < off + n:
          files[ev.relPath].setLen(off + n)
        for i in 0 ..< n:
          files[ev.relPath][off + i] = ev.data[i]
      else:
        files[ev.relPath].add(ev.data[0 ..< n])
  of ffTruncate:
    if ev.relPath in files:
      let sz = int(max(0'i64, ev.arg))
      if sz < files[ev.relPath].len:
        files[ev.relPath].setLen(sz)
  of ffRename:
    if ev.relPath in files:
      files[ev.relExtra] = files[ev.relPath]
      files.del(ev.relPath)
  of ffUnlink:
    files.del(ev.relPath)
  of ffSync, ffFsyncDir:
    discard

proc synthesizeCrashImages(
    trace: seq[TraceEvent],
    initial = initTable[string, seq[byte]](),
): seq[Table[string, seq[byte]]] =
  ## Mini-ALICE POSIX crash-image generator. `initial` holds the durable files
  ## that existed before the trace started:
  ## Tracks durable file data (committed by `ffSync`) and durable directory entries
  ## (committed by `ffFsyncDir`). At every barrier and intermediate step, emits:
  ## - durable baseline (all un-fsynced writes/dir-ops dropped),
  ## - each prefix of un-fsynced ops,
  ## - torn half-writes of each un-fsynced `ffWrite`, and
  ## - out-of-order single-op subsets (e.g. un-fsynced rename/create landing ahead
  ##   of another un-fsynced write, modeling ext4/xfs page-cache reordering).
  var durable = initial
  var live = initial
  var pending: seq[TraceEvent]

  result.add(durable)
  for ev in trace:
    case ev.op
    of ffSync:
      # Data for ev.relPath becomes durable if its dir entry is durable or later synced.
      if ev.relPath in live and ev.relPath in durable:
        durable[ev.relPath] = live[ev.relPath]
      # Emit crash image where this file synced but directory wasn't synced yet.
      result.add(durable)
      # Remove data-only pending writes on ev.relPath if already durable in dir.
      var nextPending: seq[TraceEvent]
      for pe in pending:
        if pe.op in {ffWrite, ffTruncate} and pe.relPath == ev.relPath and ev.relPath in durable:
          continue
        nextPending.add(pe)
      pending = nextPending
    of ffFsyncDir:
      # Directory metadata becomes durable; commit all pending dir ops (and any synced data).
      # First emit crash images from the un-fsynced window right BEFORE this fsyncDir!
      result.add(durable)
      for k in 0 ..< pending.len:
        # Prefix 0..k
        var imgPrefix = durable
        for j in 0 .. k:
          applyTraceEvent(imgPrefix, pending[j])
        result.add(imgPrefix)
        # Torn write at k
        if pending[k].op == ffWrite and pending[k].data.len > 1:
          var imgTorn = durable
          for j in 0 ..< k:
            applyTraceEvent(imgTorn, pending[j])
          applyTraceEvent(imgTorn, pending[k], partialWrite = true)
          result.add(imgTorn)
        # Out-of-order: only pending[k] lands before crash (e.g., rename/unlink/create reordering)
        var imgSingle = durable
        applyTraceEvent(imgSingle, pending[k])
        result.add(imgSingle)
      # Advance durable state through all pending dir ops + already-synced files
      durable = live
      pending.setLen(0)
      result.add(durable)
    else:
      applyTraceEvent(live, ev)
      pending.add(ev)
      # Also sample an immediate crash mid-write (torn write before any sync)
      if ev.op == ffWrite and ev.data.len > 1:
        var imgTorn = durable
        for j in 0 ..< pending.len - 1:
          applyTraceEvent(imgTorn, pending[j])
        applyTraceEvent(imgTorn, ev, partialWrite = true)
        result.add(imgTorn)
  # Final trailing un-fsynced window
  result.add(live)

suite "nim-cow syscall fault injection & POSIX crash-reordering model checker":
  test "fsyncgate immunity: failed osSync poisons Volume WAL and SegmentStore so blind retries never certify lost writes":
    let baseDir = getTempDir() / ("nim_cow_fsyncgate_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)

    # 1. Volume fsyncgate: buffered flush(sync=false) followed by failed osSync(wal.cow).
    #    On Linux, retrying fsync() after EIO can return 0 even though dirty pages were dropped.
    #    Volume MUST poison WAL so retry flush() and closeChecked(flushFirst=true) still fail,
    #    and only compact() (writing fresh snapshot.cow.tmp) heals cleanly.
    block:
      let vdir = baseDir / "vol"
      wipeVolumeDir(vdir).get()
      let v = openVolume(vdir, VolumeConfig(durability: durManual)).get()
      defer: v.close()
      v.put("acct", "100").get()
      check v.flush(sync = false).get() == 1'u64

      armFault(vdir, ffSync, after = 1, kind = cowIo, suffix = "wal.cow")
      let f1 = v.flush(sync = true)
      check f1.isErr and f1.error.kind == cowIo and gFailTriggered

      # Disarm fault hook (simulating Linux returning 0 on second fsync!).
      resetHooks()
      let f2 = v.flush(sync = true)
      check f2.isErr and f2.error.kind == cowIo
      let f3 = v.flush(sync = false)
      check f3.isErr and f3.error.kind == cowIo
      # Explicit compact() writes fresh snapshot.cow.tmp -> fsync -> rename -> truncate and heals!
      check v.compact().get() == 1'u64
      check v.flush(sync = true).get() == 1'u64
      discard v.crash().get()
      check v.readString("acct").get() == "100"

    # 2. SegmentStore fsyncgate: buffered append(sync=false) followed by failed syncSegment().
    #    Segment MUST be poisoned so retrying syncSegment() or sealIndex() fails loudly even
    #    after fault hook is cleared (simulating Linux returning 0 on second fsync!).
    block:
      let sdir = baseDir / "seg"
      wipeSegmentStoreDir(sdir).get()
      let s = openSegmentStore(sdir).get()
      defer: s.close()
      discard s.append(1'u64, "record-1").get()

      armFault(sdir, ffSync, after = 1, kind = cowIo, suffix = "seg_0000000000000001.dat")
      let sr1 = s.syncSegment(1'u64)
      check sr1.isErr and sr1.error.kind == cowIo and gFailTriggered

      # Disarm fault hook: retry MUST NOT return ok()!
      resetHooks()
      let sr2 = s.syncSegment(1'u64)
      check sr2.isErr and sr2.error.kind == cowIo
      var emptyIdx: array[0, byte]
      let sealRes = s.sealIndex(1'u64, emptyIdx)
      check sealRes.isErr and sealRes.error.kind == cowIo

    # 3. Regression (fsyncgate on appendWalFrameDiskLocked): buffered flush(sync=false)
    #    followed by frame 2 flush(sync=true) hitting osSync EIO MUST unconditionally
    #    poison WAL even if rollbackWalDiskLocked's second fsync returns 0.
    block:
      let vdir = baseDir / "vol_append_sync"
      wipeVolumeDir(vdir).get()
      let v = openVolume(vdir, VolumeConfig(durability: durManual)).get()
      defer: v.close()
      v.put("f1", "100").get()
      check v.flush(sync = false).get() == 1'u64
      v.put("f2", "200").get()
      armFault(vdir, ffSync, after = 1, kind = cowIo, suffix = "wal.cow")
      let f2 = v.flush(sync = true)
      check f2.isErr and f2.error.kind == cowIo and gFailTriggered
      resetHooks()
      # Blind retry must fail (poisoned), and explicit compact() heals cleanly!
      check v.flush(sync = true).error.kind == cowIo
      check v.flush(sync = false).error.kind == cowIo
      check v.compact().get() == 2'u64
      check v.flush(sync = true).get() == 2'u64

    # 4. Regression (fsyncgate on SegmentStore.append sync=true): failed osSync on
    #    both brand-new segment (un-synced 20B header) and after sync=false MUST poison.
    block:
      let sdir = baseDir / "seg_append_sync"
      wipeSegmentStoreDir(sdir).get()
      let s = openSegmentStore(sdir, SegmentStoreConfig(durability: durSync)).get()
      defer: s.close()
      # 4a. First append under durSync on new segment 1
      armFault(sdir, ffSync, after = 1, kind = cowIo, suffix = "seg_0000000000000001.dat")
      let a1 = s.append(1'u64, "first")
      check a1.isErr and a1.error.kind == cowIo and gFailTriggered
      resetHooks()
      check s.append(1'u64, "retry").error.kind == cowIo
      check s.syncSegment(1'u64).error.kind == cowIo
      # 4b. Append followed by failed durSync append on segment 2
      discard s.append(2'u64, "r1").get()
      armFault(sdir, ffSync, after = 1, kind = cowIo, suffix = "seg_0000000000000002.dat")
      let a2 = s.append(2'u64, "r2")
      check a2.isErr and a2.error.kind == cowIo and gFailTriggered
      resetHooks()
      check s.append(2'u64, "r3").error.kind == cowIo
      check s.syncSegment(2'u64).error.kind == cowIo

    # 5. Regression (truncateWalLocked osSync error): failed osSync during WAL
    #    truncation must keep WAL poisoned and walSynced=false until next compact().
    block:
      let vdir = baseDir / "vol_trunc_sync"
      wipeVolumeDir(vdir).get()
      let v = openVolume(vdir, VolumeConfig(durability: durManual)).get()
      defer: v.close()
      v.put("k", "v1").get()
      check v.flush(sync = true).get() == 1'u64
      # In compact(), snapshot.cow.tmp syncs first (does not match suffix="wal.cow"),
      # then truncateWalToZeroLocked syncs wal.cow -> inject failure there!
      armFault(vdir, ffSync, after = 1, kind = cowIo, suffix = "wal.cow")
      let sr = v.compact()
      check sr.isErr and sr.error.kind == cowIo and gFailTriggered
      resetHooks()
      check v.flush(sync = true).error.kind == cowIo
      check v.compact().get() == 1'u64
      check v.flush(sync = true).get() == 1'u64

    # 6. Regression (compactNonBlocking mid-compaction WAL poison): if a concurrent writer
    #    advances durableFrameSeq and poisons wal.cow while saveNonBlocking streams
    #    snapshot.cow.tmp, compact() must NOT compact or unpoison the damaged WAL tail.
    block:
      let vdir = baseDir / "vol_midsave_poison"
      wipeVolumeDir(vdir).get()
      let v = openVolume(vdir, VolumeConfig(durability: durManual)).get()
      defer: v.close()
      v.put("base", "1").get()
      check v.flush(sync = true).get() == 1'u64

      var injectedDuringSave = false
      let hookVol = v
      proc midSavePoisonHook(
          op: FsFaultOp, path: string, extra: string, arg: int64
      ): Result[void, CowError] {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          if op == ffWrite and relOf(vdir, path) == "snapshot.cow.tmp" and not injectedDuringSave:
            injectedDuringSave = true
            # While saveNonBlocking is unlocked, flush frame 2 (sync=false), then
            # fail osSync on frame 3 so wal.cow becomes poisoned with tail > snapSeq!
            discard hookVol.put("tail", "2")
            discard hookVol.flush(sync = false)
            discard hookVol.put("tail2", "3")
            armFault(vdir, ffSync, after = 1, kind = cowIo, suffix = "wal.cow")
            discard hookVol.flush(sync = true)
            setFsFaultHook(nil)
        ok()

      setFsFaultHook(midSavePoisonHook)
      let sr = v.compact()
      resetHooks()
      check injectedDuringSave
      check sr.isErr and sr.error.kind == cowIo
      # WAL must STILL be poisoned (NOT silently unpoisoned by tail compaction!)
      check v.flush(sync = true).error.kind == cowIo
      # A fresh compact() snapshots latest state and heals cleanly!
      check v.compact().get() >= 2'u64
      check v.flush(sync = true).isOk

    # 7. Regression (rollbackWalDiskLocked / rollbackSegAppendLocked fsyncgate):
    #    if osWriteAll fails and rollback's osSync fails once, must immediately
    #    poison without falling through to a fresh-fd truncateFileInPlace retry.
    block:
      let vdir = baseDir / "vol_rb_fsyncgate"
      wipeVolumeDir(vdir).get()
      let v = openVolume(vdir, VolumeConfig(durability: durManual)).get()
      defer: v.close()
      v.put("a", "1").get()
      check v.flush(sync = false).get() == 1'u64
      v.put("b", "2").get()
      var writeFired = false
      var syncFired = false
      setFsFaultHook(proc(
          op: FsFaultOp, path: string, extra: string, arg: int64
      ): Result[void, CowError] {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          if relOf(vdir, path) == "wal.cow":
            if op == ffWrite and not writeFired:
              writeFired = true
              return err(cowErr(cowFull, "injected write ENOSPC"))
            if op == ffSync and not syncFired:
              syncFired = true
              return err(cowErr(cowIo, "injected rollback fsync EIO"))
        ok()
      )
      let fr = v.flush(sync = true)
      resetHooks()
      check fr.isErr and writeFired and syncFired
      check v.flush(sync = true).error.kind == cowIo

      let sdir = baseDir / "seg_rb_fsyncgate"
      wipeSegmentStoreDir(sdir).get()
      let s = openSegmentStore(sdir, SegmentStoreConfig(durability: durSync)).get()
      defer: s.close()
      discard s.append(1'u64, "r1").get()
      var sWriteFired = false
      var sSyncFired = false
      setFsFaultHook(proc(
          op: FsFaultOp, path: string, extra: string, arg: int64
      ): Result[void, CowError] {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          if relOf(sdir, path) == "seg_0000000000000001.dat":
            if op == ffWrite and not sWriteFired:
              sWriteFired = true
              return err(cowErr(cowFull, "injected seg write ENOSPC"))
            if op == ffSync and not sSyncFired:
              sSyncFired = true
              return err(cowErr(cowIo, "injected seg rollback fsync EIO"))
        ok()
      )
      let ar = s.append(1'u64, "r2")
      resetHooks()
      check ar.isErr and sWriteFired and sSyncFired
      check s.syncSegment(1'u64).error.kind == cowIo

  test "EROFS / fsyncDir failure is surfaced on compact() and retried cleanly on subsequent flush(sync=true)":
    let dir = getTempDir() / ("nim_cow_fsyncdir_fail_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)

    wipeVolumeDir(dir).get()
    let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: v.close()
    v.put("k", "v1").get()
    discard v.flush(sync = true).get()
    v.put("k", "v2").get()

    # Fail fsyncDir right after snapshot.cow rename (pre-flush already synced wal.cow
    # with walDirSynced=true, so the next fsyncDir is saveLocked's post-rename fsyncDir).
    armFault(dir, ffFsyncDir, after = 1, kind = cowIo)
    let sr = v.compact()
    check sr.isErr and sr.error.kind == cowIo and gFailTriggered

    # Clear fault: flush(sync=true) must now see walDirSynced=false and sync dir cleanly!
    resetHooks()
    check v.flush(sync = true).get() == 2'u64
    v.closeChecked().get()
    let v2 = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: v2.close()
    check v2.readString("k").get() == "v2"

  test "systematic k-th syscall ENOSPC/EIO injection preserves atomic rollback and reopen integrity":
    let baseDir = getTempDir() / ("nim_cow_kth_fault_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)

    # Sweep failing k-th ffWrite and ffSync during commit(flushNow = true):
    # RAM must stay completely rolled back (zero RAM/disk split-brain!) and disk must reopen cleanly.
    for op in [ffWrite, ffSync]:
      for kind in [cowFull, cowIo]:
        let d = baseDir / ("commit_" & $op & "_" & $kind)
        wipeVolumeDir(d).get()
        let v = openVolume(d, VolumeConfig(durability: durManual)).get()
        v.put("base", "v0").get()
        check v.flush(sync = true).get() == 1'u64

        var batch: WriteBatch
        batch.put("base", "v1")
        batch.put("added", "never")
        armFault(d, op, after = 1, kind = kind, suffix = "wal.cow")
        let cr = v.commit(batch, flushNow = true, sync = true)
        check cr.isErr and gFailTriggered
        resetHooks()

        # RAM must remain untouched ("base" == "v0", "added" absent)!
        check:
          v.readString("base").get() == "v0"
          not v.exists("added").get()
          v.stats().durableFrameSeq == 1'u64
        v.close()

        let v2 = openVolume(d, VolumeConfig(durability: durManual)).get()
        check:
          v2.readString("base").get() == "v0"
          not v2.exists("added").get()
        v2.close()

    # Sweep failing k-th ffWrite, ffSync, ffRename, ffFsyncDir, ffTruncate during compact():
    for op in [ffWrite, ffSync, ffRename, ffFsyncDir, ffTruncate]:
      let d = baseDir / ("save_" & $op)
      wipeVolumeDir(d).get()
      let v = openVolume(d, VolumeConfig(durability: durManual)).get()
      v.put("a", "1").get()
      check v.flush(sync = true).get() == 1'u64
      v.put("b", "2").get()
      check v.flush(sync = true).get() == 2'u64

      armFault(d, op, after = 1, kind = cowIo)
      let sr = v.compact()
      check sr.isErr and gFailTriggered
      resetHooks()
      v.close()

      # Reopen must always succeed and preserve all committed writes (a=1, b=2)!
      let v2 = openVolume(d, VolumeConfig(durability: durManual)).get()
      check:
        v2.readString("a").get() == "1"
        v2.readString("b").get() == "2"
      v2.close()

  test "mini-ALICE POSIX crash-reordering model checker verifies every crash image of Volume and SegmentStore":
    let baseDir = getTempDir() / ("nim_cow_alice_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)

    # --- 1. Volume lifecycle trace: flush1 -> flush2 -> compact() -> flush3 -> applySnapshot(rollback) ---
    block:
      let srcDir = baseDir / "vol_trace"
      wipeVolumeDir(srcDir).get()
      let v = openVolume(srcDir, VolumeConfig(durability: durManual)).get()
      gTargetDir = srcDir
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)

      # State 0: empty
      # State 1: a=1 (seq 1)
      v.put("a", "1").get()
      check v.flush(sync = true).get() == 1'u64
      let snap1 = v.exportSnapshot().get().bytes # empty (no snapshot yet)
      discard snap1
      # State 2: a=1, b=2 (seq 2)
      v.put("b", "2").get()
      check v.flush(sync = true).get() == 2'u64
      # Compact to snapshot at seq 2 (still a=1, b=2)
      check v.compact().get() == 2'u64
      let snap2 = v.exportSnapshot().get().bytes
      # State 3: a=1, b=2, c=3 (seq 3)
      v.put("c", "3").get()
      check v.flush(sync = true).get() == 3'u64
      # Rollback via applySnapshot(snap2) back to seq 2 (a=1, b=2)
      check v.applySnapshot(snap2, allowRollback = true, sync = true).get() == 2'u64

      setFsTraceHook(nil)
      v.close()

      let images = synthesizeCrashImages(gTrace)
      check images.len >= 20
      let crashDir = baseDir / "vol_crash_probe"
      for idx, img in images:
        materializeDir(crashDir, img)
        let rv = openVolume(crashDir, VolumeConfig(durability: durManual))
        check rv.isOk
        if rv.isOk:
          let recovered = rv.value
          let hasA = recovered.exists("a").get()
          let hasB = recovered.exists("b").get()
          let hasC = recovered.exists("c").get()
          # Every crash image must equal one of the 4 exact atomic states:
          # {} | {a=1} | {a=1, b=2} | {a=1, b=2, c=3}
          let validState =
            (not hasA and not hasB and not hasC) or
            (hasA and not hasB and not hasC and recovered.readString("a").get() == "1") or
            (hasA and hasB and not hasC and recovered.readString("a").get() == "1" and
              recovered.readString("b").get() == "2") or
            (hasA and hasB and hasC and recovered.readString("a").get() == "1" and
              recovered.readString("b").get() == "2" and recovered.readString("c").get() == "3")
          check validState
          recovered.close()

    # --- 2. SegmentStore lifecycle trace: append(1) -> sealIndex(1) -> append(2) -> dropSegment(1, syncDir=true) ---
    block:
      let srcDir = baseDir / "seg_trace"
      wipeSegmentStoreDir(srcDir).get()
      let s = openSegmentStore(srcDir, SegmentStoreConfig(durability: durSync)).get()
      gTargetDir = srcDir
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)

      let loc1 = s.append(1'u64, "seg1-rec1").get()
      s.sealIndex(1'u64, cowBytes("idx1"), sync = true).get()
      let loc2 = s.append(2'u64, "seg2-rec1").get()
      s.dropSegment(1'u64, syncDir = true).get()

      setFsTraceHook(nil)
      s.close()

      let images = synthesizeCrashImages(gTrace)
      check images.len >= 15
      let crashDir = baseDir / "seg_crash_probe"
      for idx, img in images:
        materializeDir(crashDir, img)
        let rs = openSegmentStore(crashDir)
        check rs.isOk
        if rs.isOk:
          let rec = rs.value
          let segs = rec.listSegments()
          # Valid atomic segment sets across lifecycle: @[], @[1], @[1, 2], @[2]
          check segs in [@[], @[1'u64], @[1'u64, 2'u64], @[2'u64]]
          if 1'u64 in segs and rec.segmentDataBytes(1'u64) > uint64(SegHeaderSize):
            let r1 = rec.readString(loc1)
            if r1.isOk:
              check r1.value == "seg1-rec1"
          if 2'u64 in segs and rec.segmentDataBytes(2'u64) > uint64(SegHeaderSize):
            let r2 = rec.readString(loc2)
            if r2.isOk:
              check r2.value == "seg2-rec1"
          rec.close()

  test "durSync enforces true WAL-before-RAM with zero ghost writes on ENOSPC/EIO":
    let dir = getTempDir() / ("nim_cow_sync_on_write_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)

    block:
      let v = openVolume(dir).get()
      defer: v.close()

      # Single-op writes persist immediately without explicit flush()!
      v.put("k1", "val1").get()
      check v.stats().pendingOps == 0
      check v.stats().durableFrameSeq == 1'u64
      discard v.patch("k1", 0, "VAL").get()
      check v.readString("k1").get() == "VAL1"
      discard v.clone("k1", "k2").get()
      discard v.putIfVersion("k3", 0'u64, "v3").get()
      check v.stats().pendingOps == 0

      # Inject ENOSPC on WAL write -> RAM MUST remain 100% untouched (no ghost writes!)
      gTargetDir = dir
      gFailSuffix = "wal.cow"
      gFailAfter = 1
      gFailSeen = 0
      gFailOp = ffWrite
      gFailKind = cowFull
      gFailActive = true
      gFailTriggered = false
      setFsFaultHook(testFaultHook)

      let badPut = v.put("ghost", "never-persisted")
      check badPut.isErr and badPut.error.kind == cowFull and gFailTriggered
      check not v.exists("ghost").get()
      check v.stats().pendingOps == 0

      # Inject ENOSPC on del -> existing key MUST stay in RAM!
      gFailSeen = 0
      gFailTriggered = false
      let badDel = v.del("k1")
      check badDel.isErr and badDel.error.kind == cowFull and gFailTriggered
      check v.exists("k1").get() and v.readString("k1").get() == "VAL1"

      # Inject ENOSPC on patch -> existing bytes MUST stay unchanged!
      gFailSeen = 0
      gFailTriggered = false
      let badPatch = v.patch("k1", 0, "XXX")
      check badPatch.isErr and badPatch.error.kind == cowFull and gFailTriggered
      check v.readString("k1").get() == "VAL1"

      # P01-07: sync = false on a durSync volume is rejected explicitly with cowInvalidArg
      # rather than silently upgrading or silently downgrading.
      resetHooks()
      var bNoSync: WriteBatch
      bNoSync.put("nosync_batch", "never")
      let bRes = v.commit(bNoSync, flushNow = true, sync = false)
      check bRes.isErr and bRes.error.kind == cowInvalidArg
      check not v.exists("nosync_batch").get()
      let flRes = v.flush(sync = false)
      check flRes.isErr and flRes.error.kind == cowInvalidArg
      let tx = v.beginTx().get()
      tx.put("nosync_tx", "never")
      let txRes = tx.commit(flushNow = true, sync = false)
      check txRes.isErr and txRes.error.kind == cowInvalidArg
      tx.abort()
      check not v.exists("nosync_tx").get()
      let trRes = v.transact(
        proc(t: VolumeTx): Result[void, CowError] {.gcsafe, raises: [].} =
          t.put("nosync_tr", "never")
          ok(),
        sync = false,
      )
      check trRes.isErr and trRes.error.kind == cowInvalidArg
      check not v.exists("nosync_tr").get()
      # Still verify that durSync flush/commit DOES fsync when sync = true.
      armFault(dir, ffSync, after = 1, kind = cowIo, suffix = "wal.cow")
      let bSyncRes = v.commit(bNoSync, flushNow = true, sync = true)
      check bSyncRes.isErr and bSyncRes.error.kind == cowIo and gFailTriggered
      check not v.exists("nosync_batch").get()
      resetHooks()
      discard v.compact().get()

      # Subsequent healthy delete persists immediately
      check v.del("k3").get() == true
      check v.stats().pendingOps == 0

    # Abrupt reopen (without flushFirst=true) recovers every succeeded op and zero failed ops!
    let v2 = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: v2.close()
    check:
      v2.readString("k1").get() == "VAL1"
      v2.readString("k2").get() == "VAL1"
      not v2.exists("k3").get()
      not v2.exists("ghost").get()

  test "iterRecords recovers brand-new segment poisoned on first append when rollback truncate fails":
    proc runTest() =
      let dir = getTempDir() / ("nim_cow_poison_first_seg_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        resetHooks()
        if dirExists(dir): removeDir(dir)

      proc failSyncAndTrunc(
          op: FsFaultOp, path: string, extra: string, arg: int64
      ): Result[void, CowError] {.gcsafe, raises: [].} =
        if (op == ffSync or op == ffTruncate) and
            path.len >= 4 and path[path.len - 4 .. ^1] == ".dat":
          return err(cowErr(cowIo, "injected " & $op & " failure on new segment"))
        ok()

      block:
        let s = openSegmentStore(dir, SegmentStoreConfig(durability: durSync)).get()
        defer: s.close()
        setFsFaultHook(failSyncAndTrunc)
        let bad = s.append(1'u64, "hello")
        setFsFaultHook(nil)
        check bad.isErr and bad.error.kind == cowIo
        # Segment 1 is poisoned with 0 committed bytes (not in datSizes) yet >= 20B on disk.
        check s.append(1'u64, "blocked").error.kind == cowIo
        check s.syncSegment(1'u64).error.kind == cowIo

        # Live recovery via recoverSegment MUST truncate the uncommitted file to 0 and clear poison!
        var seen = 0
        let rec = s.recoverSegment(
          1'u64,
          proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
            inc seen
            true
        ).get()
        check seen == 0 and rec.count == 0 and rec.validBytes == 0'i64 and rec.truncatedTail

        # Subsequent append to segment 1 succeeds cleanly!
        let loc = s.append(1'u64, "recovered-ok").get()
        check s.readString(loc).get() == "recovered-ok"

      let s2 = openSegmentStore(dir).get()
      defer: s2.close()
      var seenReopen: seq[string]
      discard s2.iterRecords(
        1'u64,
        proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
          seenReopen.add(cowString(data))
          true
      ).get()
      check seenReopen == @["recovered-ok"]
    runTest()

when compileOption("threads"):
  type
    SyncBarrierArg = object
      volId: uint32
      doFlush: bool
      linkHandle: BlockRef
      doLink: bool
      doneOk: ptr Atomic[bool]

    SegBarrierOp = enum
      sboAppendSync
      sboSyncSegment
      sboSealIndex
      sboWriteMeta
      sboDropSegment
      sboIterRepair

    SegBarrierArg = object
      storeId: uint32
      op: SegBarrierOp
      segId: uint64
      doneOk: ptr Atomic[bool]

    SegIterRaceCtx = object
      storeId: uint32
      inCb: Atomic[bool]
      allowExitCb: Atomic[bool]
      appendDone: Atomic[bool]

    GcWorkerOp = enum
      gwoPut
      gwoPutBig4M
      gwoDel
      gwoBatch
      gwoTxDisjoint
      gwoTxConflict
      gwoFlush
      gwoInc        ## `inc("gc_ctr_" & idx div 100, delta)`, result in `incOut`.
      gwoPutCounter ## `putVal("gc_ctr_" & idx div 100, 1000'i64)`.
      gwoDelPrefix  ## commits a `WriteBatch` with `delPrefix("gone:")`.
      gwoBigBatch   ## commits a `WriteBatch` with 300 puts (`>= 256` unlocked-tree threshold).
      gwoBigTx      ## commits a `VolumeTx` with 300 puts (`>= 256` unlocked-tree threshold).
      gwoMidBatch   ## commits a `WriteBatch` with 100 puts (below 256 individually, >=256 in group).
      gwoMidPatch   ## commits a `WriteBatch` with 100 puts + 1 patch (forces non-tree group path).
      gwoPut777     ## puts `"pk"` with 777 bytes (`F01-01` / `F02-01` / `U03-01`).
      gwoPatch777   ## commits a `WriteBatch` with `patch("pk", 0, "Z")` + 254 small puts.
      gwoReadTx     ## commits a `VolumeTx` reading 200 keys and writing 1 (`V03-01`).

    GcWorkerArg = object
      volId: uint32
      op: GcWorkerOp
      idx: int
      okFlag: ptr Atomic[bool]
      errKind: ptr Atomic[int]
      delExisted: ptr Atomic[bool]
      flushSeq: ptr Atomic[uint64]
      incDelta: int64
      incOut: ptr Atomic[int64]

    CloseFlushCtx = object
      flushesBeforeCloseDone: Atomic[int]
      flushesSeen: Atomic[int]
      closeFlushOk: Atomic[bool]
      closeDone: Atomic[bool]

    DropReenterCtx = object
      dropsSeen: Atomic[int]
      writeMetaOk: Atomic[bool]
      appendOk: Atomic[bool]
      cascadeOk: Atomic[bool]

    CloseHookOrderCtx = object
      writesSeen: Atomic[int]
      flushesSeen: Atomic[int]
      closeSeen: Atomic[bool]
      sawWriteAfterClose: Atomic[bool]
      sawFlushAfterClose: Atomic[bool]

  var
    gBarrierActive: Atomic[bool]
    gBarrierEntered: Atomic[bool]
    gBarrierRelease: Atomic[bool]
    gGcSyncCount: Atomic[int]
    gGcFailOnSyncNum: Atomic[int]
    gSegBarrierActive: Atomic[bool]
    gSegBarrierEntered: Atomic[bool]
    gSegBarrierRelease: Atomic[bool]
    gSegBarrierFailAfter: Atomic[bool]
    gSegBarrierMatchExt: Atomic[int] # 0=.dat sync, 1=.idx.tmp sync, 2=.meta.tmp sync, 3=.dat/.tomb unlink, 4=.dat truncate

  proc barrierFaultHook(
      op: FsFaultOp, path: string, extra: string, arg: int64
  ): Result[void, CowError] {.gcsafe, raises: [].} =
    if op == ffSync and path.len >= 7 and path[path.len - 7 .. ^1] == "wal.cow":
      let n = gGcSyncCount.fetchAdd(1, moAcquireRelease) + 1
      if gBarrierActive.exchange(false, moAcquireRelease):
        gBarrierEntered.store(true, moRelease)
        while not gBarrierRelease.load(moAcquire):
          sleep(1)
      let failAt = gGcFailOnSyncNum.load(moAcquire)
      if failAt > 0 and n == failAt:
        return err(cowErr(cowIo, "injected group-commit wal fsync error"))
    ok()

  proc gcWorker(a: GcWorkerArg) {.thread, gcsafe.} =
    let vr = volumeById(a.volId)
    if vr.isErr:
      return
    let v = vr.value
    case a.op
    of gwoPut:
      let r = v.put("gc_k_" & $a.idx, "gc_v_" & $a.idx)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoPutBig4M:
      const BigLen = 4 * 1024 * 1024
      var bigVal = newString(BigLen)
      let fillCh = char(ord('A') + (a.idx mod 26))
      for i in 0 ..< BigLen:
        bigVal[i] = fillCh
      let r = v.put("gc_big_" & $a.idx, bigVal)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoDel:
      let k = if a.idx == 0: "del_me" else: "never_existed"
      let r = v.del(k)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
        if not a.delExisted.isNil:
          a.delExisted[].store(r.value, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoBatch:
      var b: WriteBatch
      b.put("gc_b1", "vb1")
      b.clone("gc_b1", "gc_b2")
      let r = v.commit(b, flushNow = true, sync = true)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoDelPrefix:
      var b: WriteBatch
      b.delPrefix("gone:")
      let r = v.commit(b, flushNow = true, sync = true)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoBigBatch:
      var b: WriteBatch
      for i in 0 ..< 300:
        b.put("bigb:" & $i, "bv-" & $i)
      let r = v.commit(b, flushNow = true, sync = true)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoBigTx:
      let txRes = v.beginTx()
      if txRes.isErr:
        if not a.errKind.isNil:
          a.errKind[].store(ord(txRes.error.kind), moRelease)
        return
      let tx = txRes.value
      for i in 0 ..< 300:
        tx.put("bigtx:" & $i, "tv-" & $i)
      let r = tx.commit(flushNow = true, sync = true)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoMidBatch:
      var b: WriteBatch
      for i in 0 ..< 100:
        b.put("mid:" & $a.idx & ":" & $i, "mv-" & $i)
      let r = v.commit(b, flushNow = true, sync = true)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoMidPatch:
      var b: WriteBatch
      for i in 0 ..< 100:
        b.put("midp:" & $a.idx & ":" & $i, "mp-" & $i)
      b.patch("patch_seed", 0, "X")
      let r = v.commit(b, flushNow = true, sync = true)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoPut777:
      let r = v.put("pk", repeat('P', 777))
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoPatch777:
      var b: WriteBatch
      b.patch("pk", 0, "Z")
      for i in 0 ..< 254:
        b.put("p777:" & $i, "x")
      let r = v.commit(b, flushNow = true, sync = true)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoReadTx:
      let txRes = v.beginTx()
      if txRes.isErr:
        return
      let tx = txRes.value
      for i in 0 ..< 200:
        if tx.readString("rs:" & $i).isErr:
          tx.abort()
          return
      tx.put("rs_total", "200")
      let r = tx.commit(flushNow = true, sync = true)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoTxDisjoint:
      # Thread-local VolumeTx created and committed strictly on this worker thread.
      let txRes = v.beginTx()
      if txRes.isErr:
        if not a.errKind.isNil:
          a.errKind[].store(ord(txRes.error.kind), moRelease)
        return
      let tx = txRes.value
      let rd = tx.readString("tx_src")
      if rd.isErr or rd.value != "tx-ok":
        tx.abort()
        return
      tx.put("gc_tx_key", "tx-committed")
      let r = tx.commit(flushNow = true, sync = true)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoTxConflict:
      # Thread-local VolumeTx reading and mutating "shared" to test intra-group OCC conflicts.
      let txRes = v.beginTx()
      if txRes.isErr:
        if not a.errKind.isNil:
          a.errKind[].store(ord(txRes.error.kind), moRelease)
        return
      let tx = txRes.value
      let rd = tx.readString("shared")
      if rd.isErr or rd.value != "v1":
        tx.abort()
        return
      tx.put("shared", "from-tx" & $a.idx)
      let r = tx.commit(flushNow = true, sync = true)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoFlush:
      let r = v.flush(sync = true)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
        if not a.flushSeq.isNil:
          a.flushSeq[].store(r.value, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoInc:
      let r = v.inc("gc_ctr_" & $(a.idx div 100), a.incDelta)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
        if not a.incOut.isNil:
          a.incOut[].store(r.value, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)
    of gwoPutCounter:
      let r = v.putVal("gc_ctr_" & $(a.idx div 100), 1000'i64)
      if r.isOk:
        a.okFlag[].store(true, moRelease)
      elif not a.errKind.isNil:
        a.errKind[].store(ord(r.error.kind), moRelease)

  proc closeFlushOnFlush(
      ctx: pointer, v: Volume, ev: VolumeFlushEvent
  ) {.nimcall, gcsafe, raises: [].} =
    let c = cast[ptr CloseFlushCtx](ctx)
    discard c.flushesSeen.fetchAdd(1, moAcquireRelease)
    if not c.closeDone.load(moAcquire):
      discard c.flushesBeforeCloseDone.fetchAdd(1, moAcquireRelease)

  proc closeFlushOnClose(
      ctx: pointer, v: Volume
  ): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
    let c = cast[ptr CloseFlushCtx](ctx)
    let fr = v.flush(sync = true)
    c.closeFlushOk.store(fr.isOk, moRelease)
    c.closeDone.store(true, moRelease)
    ok()

  proc reenterOnDrop(
      ctx: pointer, s: SegmentStore, segId: uint64, totalBytes: uint64
  ) {.nimcall, gcsafe, raises: [].} =
    let c = cast[ptr DropReenterCtx](ctx)
    discard c.dropsSeen.fetchAdd(1, moAcquireRelease)
    if segId == 1'u64:
      let mr = s.writeMeta("after_drop", @[byte(42)], sync = true)
      c.writeMetaOk.store(mr.isOk, moRelease)
      let ar = s.append(3'u64, "from-ondrop")
      c.appendOk.store(ar.isOk, moRelease)
      let dr = s.dropSegment(2'u64)
      c.cascadeOk.store(dr.isOk, moRelease)

  proc segBarrierFaultHook(
      op: FsFaultOp, path: string, extra: string, arg: int64
  ): Result[void, CowError] {.gcsafe, raises: [].} =
    let extMode = gSegBarrierMatchExt.load(moAcquire)
    let matched =
      if extMode == 0:
        op == ffSync and path.len >= 4 and path[path.len - 4 .. ^1] == ".dat"
      elif extMode == 1:
        op == ffSync and path.len >= 8 and path[path.len - 8 .. ^1] == ".idx.tmp"
      elif extMode == 2:
        op == ffSync and path.len >= 9 and path[path.len - 9 .. ^1] == ".meta.tmp"
      elif extMode == 3:
        op == ffUnlink and (
          (path.len >= 4 and path[path.len - 4 .. ^1] == ".dat") or
          path.contains(".dat.tomb.")
        )
      else:
        op == ffTruncate and path.len >= 4 and path[path.len - 4 .. ^1] == ".dat"
    if matched and gSegBarrierActive.exchange(false, moAcquireRelease):
      gSegBarrierEntered.store(true, moRelease)
      while not gSegBarrierRelease.load(moAcquire):
        sleep(1)
      if gSegBarrierFailAfter.load(moAcquire):
        return err(cowErr(cowIo, "injected segment barrier sync error"))
    ok()

  proc segBarrierWriter(a: SegBarrierArg) {.thread, gcsafe.} =
    let sr = segmentStoreById(a.storeId)
    if sr.isErr:
      return
    let s = sr.value
    case a.op
    of sboAppendSync:
      let r = s.append(a.segId, "stalled-append-payload")
      if r.isOk:
        a.doneOk[].store(true, moRelease)
    of sboSyncSegment:
      let r = s.syncSegment(a.segId)
      if r.isOk:
        a.doneOk[].store(true, moRelease)
    of sboSealIndex:
      var idxPayload = @[byte(1), byte(2), byte(3), byte(4)]
      let r = s.sealIndex(a.segId, idxPayload, sync = true)
      if r.isOk:
        a.doneOk[].store(true, moRelease)
    of sboWriteMeta:
      var metaPayload = @[byte(9), byte(8), byte(7), byte(6)]
      let r = s.writeMeta("manifest", metaPayload, sync = true)
      if r.isOk:
        a.doneOk[].store(true, moRelease)
    of sboDropSegment:
      let r = s.dropSegment(a.segId, syncDir = false)
      if r.isOk:
        a.doneOk[].store(true, moRelease)
    of sboIterRepair:
      let r = s.recoverSegment(a.segId)
      if r.isOk:
        a.doneOk[].store(true, moRelease)

  proc segIterReenterWorker(ctx: ptr SegIterRaceCtx) {.thread, gcsafe.} =
    let sr = segmentStoreById(ctx.storeId)
    if sr.isErr:
      return
    let s = sr.value
    discard s.iterRecords(
      1'u64,
      proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
        ctx.inCb.store(true, moRelease)
        while not ctx.allowExitCb.load(moAcquire):
          sleep(1)
        # Re-enter writer path (`append`) while concurrent `crash()` / `closeChecked()`
        # is draining `activeIters`: MUST NOT AB-BA deadlock on `writeLock`!
        discard s.append(2'u64, "from-iter-cb")
        ctx.appendDone.store(true, moRelease)
        false
    )

  proc segCrashWorker(storeId: uint32) {.thread, gcsafe.} =
    let sr = segmentStoreById(storeId)
    if sr.isOk:
      discard sr.value.crash()

  proc segCloseWorker(storeId: uint32) {.thread, gcsafe.} =
    let sr = segmentStoreById(storeId)
    if sr.isOk:
      discard sr.value.closeChecked()

  proc syncBarrierWriter(a: SyncBarrierArg) {.thread, gcsafe.} =
    let vr = volumeById(a.volId)
    if vr.isErr:
      return
    let v = vr.value
    if a.doFlush:
      let r = v.flush(sync = true)
      if r.isOk:
        a.doneOk[].store(true, moRelease)
    else:
      let r = v.put("k3", "v3")
      if r.isOk:
        a.doneOk[].store(true, moRelease)

  proc syncBarrierCloser(volId: uint32) {.thread, gcsafe.} =
    let vr = volumeById(volId)
    if vr.isOk:
      vr.value.close()

  proc orderOnWrite(
      ctx: pointer, v: Volume, ev: VolumeWriteEvent
  ): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
    let c = cast[ptr CloseHookOrderCtx](ctx)
    if c.closeSeen.load(moAcquire):
      c.sawWriteAfterClose.store(true, moRelease)
    discard c.writesSeen.fetchAdd(1, moRelaxed)
    ok()

  proc orderOnFlush(
      ctx: pointer, v: Volume, ev: VolumeFlushEvent
  ) {.nimcall, gcsafe, raises: [].} =
    let c = cast[ptr CloseHookOrderCtx](ctx)
    if c.closeSeen.load(moAcquire):
      c.sawFlushAfterClose.store(true, moRelease)
    discard c.flushesSeen.fetchAdd(1, moRelaxed)

  proc orderOnClose(
      ctx: pointer, v: Volume
  ): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
    cast[ptr CloseHookOrderCtx](ctx).closeSeen.store(true, moRelease)
    ok()

  suite "nim-cow lock-split concurrency under stalled fsync":
    test "readers complete without blocking while writer is stalled inside ffSync":
      let dir1 = getTempDir() / ("nim_cow_locksplit_flush_" & $getCurrentProcessId())
      let dir2 = getTempDir() / ("nim_cow_locksplit_sow_" & $getCurrentProcessId())
      if dirExists(dir1): removeDir(dir1)
      if dirExists(dir2): removeDir(dir2)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        resetHooks()
        if dirExists(dir1): removeDir(dir1)
        if dirExists(dir2): removeDir(dir2)

      # Part A: buffered flush(sync = true) paused in ffSync MUST NOT block pure readers
      block:
        let v = openVolume(dir1, VolumeConfig(durability: durManual)).get()
        defer: v.close()
        v.put("k1", "v1").get()
        discard v.flush(sync = true).get()
        v.put("k2", "v2").get()

        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)

        var doneOk: Atomic[bool]
        doneOk.store(false, moRelease)
        var thr: Thread[SyncBarrierArg]
        var joined = false
        createThread(thr, syncBarrierWriter, SyncBarrierArg(
          volId: v.id, doFlush: true, doneOk: addr doneOk
        ))
        defer:
          gBarrierRelease.store(true, moRelease)
          if not joined:
            joined = true
            joinThread(thr)
          setFsFaultHook(nil)

        while not gBarrierEntered.load(moAcquire):
          sleep(1)

        # Writer is now parked inside osSync("wal.cow"): every pure reader completes immediately!
        check v.readString("k1").get() == "v1"
        check v.readString("k2").get() == "v2"
        check v.exists("k1").get()
        check v.stat("k1").get().size == 2'u64
        let snap = v.snapshot().get()
        check v.readString(v.lookupAt(snap, "k1").get()).get() == "v1"
        v.releaseSnapshot(snap).get()
        let cur = v.openCursor().get()
        check cur.valid() and cur.key() == "k1"
        cur.close()
        check v.stats().liveKeys == 2

        gBarrierRelease.store(true, moRelease)
        joined = true
        joinThread(thr)
        setFsFaultHook(nil)
        check doneOk.load(moAcquire)
        check v.stats().pendingOps == 0

      # Part B: durSync put paused in ffSync MUST NOT block pure readers
      # AND MUST NOT expose the uncommitted key before fsync finishes (WAL-before-RAM)!
      block:
        let v2 = openVolume(dir2).get()
        defer: v2.close()
        v2.put("seed", "ok").get()

        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)

        var doneOk: Atomic[bool]
        doneOk.store(false, moRelease)
        var thr: Thread[SyncBarrierArg]
        var joined = false
        createThread(thr, syncBarrierWriter, SyncBarrierArg(
          volId: v2.id, doFlush: false, doneOk: addr doneOk
        ))
        defer:
          gBarrierRelease.store(true, moRelease)
          if not joined:
            joined = true
            joinThread(thr)
          setFsFaultHook(nil)

        while not gBarrierEntered.load(moAcquire):
          sleep(1)

        check v2.readString("seed").get() == "ok"
        check not v2.exists("k3").get()
        check v2.stats().liveKeys == 1

        gBarrierRelease.store(true, moRelease)
        joined = true
        joinThread(thr)
        setFsFaultHook(nil)
        check doneOk.load(moAcquire)
        check v2.readString("k3").get() == "v3"
        check v2.stats().pendingOps == 0

    test "closeDiscard synchronizes on writeLock so in-flight durSync hooks run before onClose":
      let dir = getTempDir() / ("nim_cow_close_sync_race_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      var hctx: CloseHookOrderCtx
      let v = openVolume(
        dir,
        VolumeConfig(
          hooks: VolumeHooks(
            ctx: addr hctx,
            onWrite: orderOnWrite,
            onFlush: orderOnFlush,
            onClose: orderOnClose,
          ),
        ),
      ).get()

      gBarrierEntered.store(false, moRelease)
      gBarrierRelease.store(false, moRelease)
      gBarrierActive.store(true, moRelease)
      setFsFaultHook(barrierFaultHook)

      var doneOk: Atomic[bool]
      doneOk.store(false, moRelease)
      var writerThr: Thread[SyncBarrierArg]
      var closerThr: Thread[uint32]
      var wJoined = false
      var cJoined = false
      createThread(writerThr, syncBarrierWriter, SyncBarrierArg(
        volId: v.id, doFlush: false, doneOk: addr doneOk
      ))
      defer:
        gBarrierRelease.store(true, moRelease)
        if not wJoined:
          wJoined = true
          joinThread(writerThr)
        if not cJoined:
          cJoined = true
          joinThread(closerThr)
        setFsFaultHook(nil)

      while not gBarrierEntered.load(moAcquire):
        sleep(1)

      createThread(closerThr, syncBarrierCloser, v.id)
      sleep(20)
      # Closer MUST NOT fire onClose while writer is still finishing its unlocked sync!
      check not hctx.closeSeen.load(moAcquire)

      gBarrierRelease.store(true, moRelease)
      wJoined = true
      joinThread(writerThr)
      cJoined = true
      joinThread(closerThr)
      setFsFaultHook(nil)

      check doneOk.load(moAcquire)
      check hctx.writesSeen.load(moAcquire) == 1
      check hctx.flushesSeen.load(moAcquire) == 1
      check hctx.closeSeen.load(moAcquire)
      check not hctx.sawWriteAfterClose.load(moAcquire)
      check not hctx.sawFlushAfterClose.load(moAcquire)

    test "maxBytes > 0 unlocks readers, keys, scanRange, and countRange during stalled durSync ffSync":
      let dir = getTempDir() / ("nim_cow_maxbytes_unlock_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      # Generous quota (64 KiB) so single-op durSync unlocks stateLock across ffSync!
      let v = openVolume(dir, VolumeConfig(maxBytes: 65536'u64)).get()
      defer: v.close()
      v.put("seed", "initial-value").get()

      gBarrierEntered.store(false, moRelease)
      gBarrierRelease.store(false, moRelease)
      gBarrierActive.store(true, moRelease)
      setFsFaultHook(barrierFaultHook)

      var doneOk: Atomic[bool]
      doneOk.store(false, moRelease)
      var writerThr: Thread[SyncBarrierArg]
      var joined = false
      createThread(writerThr, syncBarrierWriter, SyncBarrierArg(
        volId: v.id, doFlush: false, doneOk: addr doneOk
      ))
      defer:
        gBarrierRelease.store(true, moRelease)
        if not joined:
          joined = true
          joinThread(writerThr)
        setFsFaultHook(nil)

      while not gBarrierEntered.load(moAcquire):
        sleep(1)

      # While writer is stalled inside ffSync with maxBytes > 0, ALL read & scan
      # operations MUST complete immediately without blocking!
      check v.readString("seed").get() == "initial-value"
      check v.keys() == @["seed"]
      check v.scanRange("a", "z").get().len == 1
      check v.countRange("a", "z").get() == 1
      check v.stats().liveKeys == 1

      gBarrierRelease.store(true, moRelease)
      joined = true
      joinThread(writerThr)
      setFsFaultHook(nil)

      check doneOk.load(moAcquire)
      check v.readString("k3").get() == "v3"
      check v.keys() == @["k3", "seed"]

    test "SegmentStore readers complete unblocked during stalled append/syncSegment/sealIndex/writeMeta ffSync":
      let dir = getTempDir() / ("nim_cow_seg_locksplit_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gSegBarrierRelease.store(true, moRelease)
        gSegBarrierActive.store(false, moRelease)
        gSegBarrierFailAfter.store(false, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      let s = openSegmentStore(dir, SegmentStoreConfig(durability: durSync)).get()
      defer: s.close()
      let loc1 = s.append(1'u64, "sealed-rec-payload").get()
      s.sealIndex(1'u64, @[byte(10), byte(20), byte(30), byte(40)], sync = true).get()
      s.writeMeta("m1", @[byte(77), byte(88)], sync = true).get()
      let loc2 = s.append(2'u64, "live-seg-seed").get()

      template verifyReadersUnblocked(opKind: SegBarrierOp, targetSeg: uint64, extMode: int) =
        block:
          let preSeg2Bytes = s.segmentDataBytes(2'u64)
          gSegBarrierMatchExt.store(extMode, moRelease)
          gSegBarrierFailAfter.store(false, moRelease)
          gSegBarrierEntered.store(false, moRelease)
          gSegBarrierRelease.store(false, moRelease)
          gSegBarrierActive.store(true, moRelease)
          setFsFaultHook(segBarrierFaultHook)

          var doneOk: Atomic[bool]
          doneOk.store(false, moRelease)
          var thr: Thread[SegBarrierArg]
          var joined = false
          createThread(thr, segBarrierWriter, SegBarrierArg(
            storeId: s.id, op: opKind, segId: targetSeg, doneOk: addr doneOk
          ))
          defer:
            gSegBarrierRelease.store(true, moRelease)
            if not joined:
              joined = true
              joinThread(thr)
            setFsFaultHook(nil)

          while not gSegBarrierEntered.load(moAcquire):
            sleep(1)

          # While writer is parked inside ffSync, EVERY read/metadata/index/stat
          # operation MUST complete immediately without stalling!
          check s.readString(loc1).get() == "sealed-rec-payload"
          check s.readString(loc2).get() == "live-seg-seed"
          check s.readIndex(1'u64).get() == @[byte(10), byte(20), byte(30), byte(40)]
          check s.preadIndexBody(1'u64, 1'i64, 2).get() == @[byte(20), byte(30)]
          check s.hasMeta("m1")
          check s.readMeta("m1").get() == @[byte(77), byte(88)]
          check s.hasIndex(1'u64)
          check s.listSegments().len >= 2
          check s.totalBytes() > 0'u64
          if opKind == sboAppendSync:
            # Uncommitted append MUST NOT bump segmentDataBytes before fsync completes!
            check s.segmentDataBytes(2'u64) == preSeg2Bytes

          gSegBarrierRelease.store(true, moRelease)
          joined = true
          joinThread(thr)
          setFsFaultHook(nil)
          check doneOk.load(moAcquire)

      # 1. append(sync = true) stalled on .dat ffSync
      verifyReadersUnblocked(sboAppendSync, 2'u64, 0)
      # 2. syncSegment() stalled on .dat ffSync
      discard s.append(2'u64, "unsynced-rec").get()
      verifyReadersUnblocked(sboSyncSegment, 2'u64, 0)
      # 3. sealIndex() stalled on .idx.tmp ffSync
      verifyReadersUnblocked(sboSealIndex, 2'u64, 1)
      # 4. writeMeta() stalled on .meta.tmp ffSync
      verifyReadersUnblocked(sboWriteMeta, 0'u64, 2)
      check s.readMeta("manifest").get() == @[byte(9), byte(8), byte(7), byte(6)]
      # 5. dropSegment() stalled on .dat / tombstone ffUnlink (readers on seg 1 & 2 stay unblocked!)
      discard s.append(3'u64, "victim-to-drop").get()
      verifyReadersUnblocked(sboDropSegment, 3'u64, 3)
      check not (3'u64 in s.listSegments())
      # 6. iterRecords() tail repair stalled on .dat ffTruncate (POSIX runs ftruncate unlocked!)
      when not defined(windows):
        discard s.append(4'u64, "repair-target").get()
        s.crash(corruptTail = true, corruptSegId = 4'u64).get()
        verifyReadersUnblocked(sboIterRepair, 4'u64, 4)
        check s.append(4'u64, "after-repair").isOk

    test "SegmentStore verifyExternalChanges=true read of repaired segment succeeds during stalled and failed ffTruncate":
      when not defined(windows):
        let dir = getTempDir() / ("nim_cow_seg_verext_trunc_" & $getCurrentProcessId())
        if dirExists(dir): removeDir(dir)
        defer:
          gSegBarrierRelease.store(true, moRelease)
          gSegBarrierActive.store(false, moRelease)
          gSegBarrierFailAfter.store(false, moRelease)
          resetHooks()
          if dirExists(dir): removeDir(dir)

        let s = openSegmentStore(dir, SegmentStoreConfig(verifyExternalChanges: true, durability: durSync)).get()
        defer: s.close()
        let loc4 = s.append(4'u64, "valid-prefix-payload").get()
        s.crash(corruptTail = true, corruptSegId = 4'u64).get()

        # Case 1: Fail ffTruncate after stalling — reading loc4 DURING the stall AND
        # AFTER ffTruncate fails must both succeed (no spurious cowCorrupt!).
        gSegBarrierMatchExt.store(4, moRelease)
        gSegBarrierFailAfter.store(true, moRelease)
        gSegBarrierEntered.store(false, moRelease)
        gSegBarrierRelease.store(false, moRelease)
        gSegBarrierActive.store(true, moRelease)
        setFsFaultHook(segBarrierFaultHook)

        var doneOk: Atomic[bool]
        doneOk.store(false, moRelease)
        var thr: Thread[SegBarrierArg]
        var joined = false
        createThread(thr, segBarrierWriter, SegBarrierArg(
          storeId: s.id, op: sboIterRepair, segId: 4'u64, doneOk: addr doneOk
        ))
        defer:
          gSegBarrierRelease.store(true, moRelease)
          if not joined:
            joined = true
            joinThread(thr)
          setFsFaultHook(nil)

        while not gSegBarrierEntered.load(moAcquire):
          sleep(1)

        # The repair drops committed bytes, so it publishes the next
        # `tailTruncCount` before it touches the file. The incarnation stays,
        # so the locator of the surviving record still reads it (never
        # `cowCorrupt`), and so does a wildcard locator.
        let anyInc4 = initSegmentLoc(loc4.segId, loc4.offset, loc4.len)
        check s.readString(loc4).get() == "valid-prefix-payload"
        check s.readString(anyInc4).get() == "valid-prefix-payload"

        gSegBarrierRelease.store(true, moRelease)
        joined = true
        joinThread(thr)
        setFsFaultHook(nil)
        gSegBarrierFailAfter.store(false, moRelease)
        check not doneOk.load(moAcquire) # ffTruncate failed cleanly

        # Reading after failed ffTruncate must STILL succeed (tracked size restored!).
        check s.readString(loc4).get() == "valid-prefix-payload"
        check s.readString(anyInc4).get() == "valid-prefix-payload"

        # Retry recoverSegment cleanly -> truncates torn tail & unpoisons segment 4!
        let rec = s.recoverSegment(4'u64).get()
        check rec.count == 1 and rec.truncatedTail
        check s.readString(loc4).get() == "valid-prefix-payload"
        check s.readString(anyInc4).get() == "valid-prefix-payload"
        let post = s.append(4'u64, "post-repair").get()
        check post.incarnation == loc4.incarnation
        check post.tailTruncCount > loc4.tailTruncCount

    test "SegmentStore verifyExternalChanges=true read succeeds during live stalled append(sync=true) and after rollback":
      let dir = getTempDir() / ("nim_cow_seg_verext_race_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gSegBarrierRelease.store(true, moRelease)
        gSegBarrierActive.store(false, moRelease)
        gSegBarrierFailAfter.store(false, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      let s = openSegmentStore(dir, SegmentStoreConfig(verifyExternalChanges: true, durability: durSync)).get()
      defer: s.close()
      let locSeed = s.append(1'u64, "verify-ext-seed").get()

      # Part A: concurrent verifyExternalChanges=true read while append(sync=true)
      # has grown .dat on disk and is parked inside ffSync -> MUST NOT report cowCorrupt!
      block:
        gSegBarrierMatchExt.store(0, moRelease)
        gSegBarrierFailAfter.store(false, moRelease)
        gSegBarrierEntered.store(false, moRelease)
        gSegBarrierRelease.store(false, moRelease)
        gSegBarrierActive.store(true, moRelease)
        setFsFaultHook(segBarrierFaultHook)

        var doneOk: Atomic[bool]
        doneOk.store(false, moRelease)
        var thr: Thread[SegBarrierArg]
        var joined = false
        createThread(thr, segBarrierWriter, SegBarrierArg(
          storeId: s.id, op: sboAppendSync, segId: 1'u64, doneOk: addr doneOk
        ))
        defer:
          gSegBarrierRelease.store(true, moRelease)
          if not joined:
            joined = true
            joinThread(thr)
          setFsFaultHook(nil)

        while not gSegBarrierEntered.load(moAcquire):
          sleep(1)

        check s.readString(locSeed).get() == "verify-ext-seed"

        gSegBarrierRelease.store(true, moRelease)
        joined = true
        joinThread(thr)
        setFsFaultHook(nil)
        check doneOk.load(moAcquire)

      # Part B: append(sync=true) fails on ffSync -> rolls back + poisons seg 1;
      # concurrent read during stalled ffSync STILL succeeds cleanly without false cowCorrupt!
      block:
        gSegBarrierMatchExt.store(0, moRelease)
        gSegBarrierFailAfter.store(true, moRelease)
        gSegBarrierEntered.store(false, moRelease)
        gSegBarrierRelease.store(false, moRelease)
        gSegBarrierActive.store(true, moRelease)
        setFsFaultHook(segBarrierFaultHook)

        var doneOk: Atomic[bool]
        doneOk.store(false, moRelease)
        var thr: Thread[SegBarrierArg]
        var joined = false
        createThread(thr, segBarrierWriter, SegBarrierArg(
          storeId: s.id, op: sboAppendSync, segId: 1'u64, doneOk: addr doneOk
        ))
        defer:
          gSegBarrierRelease.store(true, moRelease)
          if not joined:
            joined = true
            joinThread(thr)
          setFsFaultHook(nil)

        while not gSegBarrierEntered.load(moAcquire):
          sleep(1)

        check s.readString(locSeed).get() == "verify-ext-seed"

        gSegBarrierRelease.store(true, moRelease)
        joined = true
        joinThread(thr)
        setFsFaultHook(nil)
        check not doneOk.load(moAcquire)
        # Segment 1 is poisoned after fsync failure, while existing committed record
        # remains intact on disk at its rolled-back size.
        check s.readString(locSeed).get() == "verify-ext-seed"

    test "SegmentStore crash() and closeChecked() racing with iterRecords callback calling append() never deadlock":
      let dir = getTempDir() / ("nim_cow_seg_iter_abba_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        if dirExists(dir): removeDir(dir)

      # Case 1: crash() waiting on activeIters while iterRecords callback calls append()
      block:
        wipeSegmentStoreDir(dir).get()
        let s = openSegmentStore(dir).get()
        defer: s.close()
        discard s.append(1'u64, "rec1").get()

        var ctx = SegIterRaceCtx(storeId: s.id)
        ctx.inCb.store(false, moRelease)
        ctx.allowExitCb.store(false, moRelease)
        ctx.appendDone.store(false, moRelease)

        var iterThr: Thread[ptr SegIterRaceCtx]
        var crashThr: Thread[uint32]
        var iterStarted = false
        var crashStarted = false
        defer:
          ctx.allowExitCb.store(true, moRelease)
          if iterStarted:
            joinThread(iterThr)
          if crashStarted:
            joinThread(crashThr)
        createThread(iterThr, segIterReenterWorker, addr ctx)
        iterStarted = true
        while not ctx.inCb.load(moAcquire):
          sleep(1)
        createThread(crashThr, segCrashWorker, s.id)
        crashStarted = true
        sleep(20)
        ctx.allowExitCb.store(true, moRelease)
        joinThread(iterThr)
        iterStarted = false
        joinThread(crashThr)
        crashStarted = false
        check ctx.appendDone.load(moAcquire)

      # Case 2: closeChecked() waiting on activeIters while iterRecords callback calls append()
      block:
        wipeSegmentStoreDir(dir).get()
        let s = openSegmentStore(dir).get()
        discard s.append(1'u64, "rec1").get()

        var ctx = SegIterRaceCtx(storeId: s.id)
        ctx.inCb.store(false, moRelease)
        ctx.allowExitCb.store(false, moRelease)
        ctx.appendDone.store(false, moRelease)

        var iterThr: Thread[ptr SegIterRaceCtx]
        var closeThr: Thread[uint32]
        var iterStarted = false
        var closeStarted = false
        defer:
          ctx.allowExitCb.store(true, moRelease)
          if iterStarted:
            joinThread(iterThr)
          if closeStarted:
            joinThread(closeThr)
        createThread(iterThr, segIterReenterWorker, addr ctx)
        iterStarted = true
        while not ctx.inCb.load(moAcquire):
          sleep(1)
        createThread(closeThr, segCloseWorker, s.id)
        closeStarted = true
        sleep(20)
        ctx.allowExitCb.store(true, moRelease)
        joinThread(iterThr)
        iterStarted = false
        joinThread(closeThr)
        closeStarted = false
        check ctx.appendDone.load(moAcquire)

    test "Volume group commit coalesces 8 concurrent writers (put, del, commit, VolumeTx, flush) into 1 combined ffSync":
      let dir = getTempDir() / ("nim_cow_gc_coalesce_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      block:
        let v = openVolume(dir).get()
        defer: v.close()
        v.put("del_me", "to-delete").get()
        v.put("tx_src", "tx-ok").get()
        let baseSeq = v.stats().durableFrameSeq

        gGcSyncCount.store(0, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)

        var leadOk: Atomic[bool]
        leadOk.store(false, moRelease)
        var leadThr: Thread[GcWorkerArg]
        var joinedLead = false
        createThread(leadThr, gcWorker, GcWorkerArg(
          volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk
        ))

        var peerOk: array[8, Atomic[bool]]
        var delExist0, delExist1: Atomic[bool]
        var flushSeqOut: Atomic[uint64]
        var peers: array[8, Thread[GcWorkerArg]]
        var peersStarted = false
        defer:
          gBarrierRelease.store(true, moRelease)
          if not joinedLead:
            joinedLead = true
            joinThread(leadThr)
          if peersStarted:
            for i in 0 ..< 8:
              joinThread(peers[i])
          setFsFaultHook(nil)

        while not gBarrierEntered.load(moAcquire):
          sleep(1)

        # Leader 0 is stalled inside ffSync #1. Enqueue 8 diverse writers concurrently!
        for i in 0 ..< 8:
          peerOk[i].store(false, moRelease)
        delExist0.store(false, moRelease)
        delExist1.store(true, moRelease)
        flushSeqOut.store(0'u64, moRelease)
        createThread(peers[0], gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 1, okFlag: addr peerOk[0]))
        createThread(peers[1], gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 2, okFlag: addr peerOk[1]))
        createThread(peers[2], gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 3, okFlag: addr peerOk[2]))
        createThread(peers[3], gcWorker, GcWorkerArg(volId: v.id, op: gwoDel, idx: 0, okFlag: addr peerOk[3], delExisted: addr delExist0))
        createThread(peers[4], gcWorker, GcWorkerArg(volId: v.id, op: gwoDel, idx: 1, okFlag: addr peerOk[4], delExisted: addr delExist1))
        createThread(peers[5], gcWorker, GcWorkerArg(volId: v.id, op: gwoBatch, idx: 5, okFlag: addr peerOk[5]))
        createThread(peers[6], gcWorker, GcWorkerArg(volId: v.id, op: gwoTxDisjoint, idx: 6, okFlag: addr peerOk[6]))
        createThread(peers[7], gcWorker, GcWorkerArg(volId: v.id, op: gwoFlush, idx: 7, okFlag: addr peerOk[7], flushSeq: addr flushSeqOut))
        peersStarted = true

        # Deterministically wait until all 8 peers are actually queued in groupHead!
        while v.groupCommitQueueLen() < 8:
          sleep(1)

        gBarrierRelease.store(true, moRelease)
        joinedLead = true
        joinThread(leadThr)
        for i in 0 ..< 8:
          joinThread(peers[i])
        peersStarted = false
        setFsFaultHook(nil)

        check leadOk.load(moAcquire)
        for i in 0 ..< 8:
          check peerOk[i].load(moAcquire)
        check delExist0.load(moAcquire) == true
        check delExist1.load(moAcquire) == false
        # 1 ffSync for Leader 0 + 1 SINGLE combined ffSync for all 8 queued peers!
        check gGcSyncCount.load(moAcquire) == 2
        check v.stats().durableFrameSeq == baseSeq + 2'u64
        check flushSeqOut.load(moAcquire) == baseSeq + 2'u64
        check v.stats().liveSnapshots == 0
        check not v.exists("del_me").get()
        check v.readString("gc_k_0").get() == "gc_v_0"
        check v.readString("gc_k_1").get() == "gc_v_1"
        check v.readString("gc_k_2").get() == "gc_v_2"
        check v.readString("gc_k_3").get() == "gc_v_3"
        check v.readString("gc_b1").get() == "vb1"
        check v.readString("gc_b2").get() == "vb1"
        check v.readString("gc_tx_key").get() == "tx-committed"

      # Reopen from disk to prove the single coalesced WAL frame replays cleanly!
      let v2 = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: v2.close()
      check not v2.exists("del_me").get()
      check v2.readString("gc_k_0").get() == "gc_v_0"
      check v2.readString("gc_k_1").get() == "gc_v_1"
      check v2.readString("gc_k_2").get() == "gc_v_2"
      check v2.readString("gc_k_3").get() == "gc_v_3"
      check v2.readString("gc_b1").get() == "vb1"
      check v2.readString("gc_b2").get() == "vb1"
      check v2.readString("gc_tx_key").get() == "tx-committed"

    test "Q03-01 / B02-02: group commit keeps DelRange batch alone in its own frame without quotas":
      let dir = getTempDir() / ("nim_cow_gc_delrange_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)
      let v = openVolume(dir).get()
      defer: v.close()
      for i in 0 ..< 100:
        v.put("gone:" & $i, "x").get()
      let baseSeq = v.stats().durableFrameSeq
      gGcSyncCount.store(0, moRelease)
      gGcFailOnSyncNum.store(0, moRelease)
      gBarrierEntered.store(false, moRelease)
      gBarrierRelease.store(false, moRelease)
      gBarrierActive.store(true, moRelease)
      setFsFaultHook(barrierFaultHook)
      var leadOk: Atomic[bool]
      leadOk.store(false, moRelease)
      var leadThr: Thread[GcWorkerArg]
      createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk))
      while not gBarrierEntered.load(moAcquire):
        sleep(1)
      let plan = [(gwoPut, 1), (gwoDelPrefix, 0), (gwoPut, 2)]
      var pOk: array[3, Atomic[bool]]
      var peers: array[3, Thread[GcWorkerArg]]
      for i, (op, idx) in plan:
        pOk[i].store(false, moRelease)
        createThread(peers[i], gcWorker, GcWorkerArg(volId: v.id, op: op, idx: idx, okFlag: addr pOk[i]))
        while v.groupCommitQueueLen() < i + 1:
          sleep(1)
      gBarrierRelease.store(true, moRelease)
      joinThread(leadThr)
      for i in 0 ..< 3:
        joinThread(peers[i])
      setFsFaultHook(nil)
      check leadOk.load(moAcquire)
      for i in 0 ..< 3:
        check pOk[i].load(moAcquire)
      check gGcSyncCount.load(moAcquire) == 4
      check v.stats().durableFrameSeq == baseSeq + 4'u64
      check v.countPrefix("gone:").get() == 0
      check v.get("gc_k_1").get() == "gc_v_1" and v.get("gc_k_2").get() == "gc_v_2"

    test "S02-02 & R03-01: group commit coalesces >=256-op WriteBatches into one fsync while keeping VolumeTx isolated":
      let dir = getTempDir() / ("nim_cow_gc_bigbatch_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)
      let v = openVolume(dir).get()
      defer: v.close()
      v.put("del_me", "yes").get()
      # 1. [put, gwoBigBatch, put] shares ONE fsync (total 2 with leader) via combined unlocked tree;
      #    [put, gwoBigTx, put] keeps gwoBigTx isolated (total 4).
      for (bigOp, expectSyncs) in [(gwoBigBatch, 2), (gwoBigTx, 4)]:
        let baseSeq = v.stats().durableFrameSeq
        gGcSyncCount.store(0, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)
        var leadOk: Atomic[bool]
        leadOk.store(false, moRelease)
        var leadThr: Thread[GcWorkerArg]
        createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk))
        while not gBarrierEntered.load(moAcquire):
          sleep(1)
        let plan = [(gwoPut, 1), (bigOp, 0), (gwoPut, 2)]
        var pOk: array[3, Atomic[bool]]
        var peers: array[3, Thread[GcWorkerArg]]
        for i, (op, idx) in plan:
          pOk[i].store(false, moRelease)
          createThread(peers[i], gcWorker, GcWorkerArg(volId: v.id, op: op, idx: idx, okFlag: addr pOk[i]))
          while v.groupCommitQueueLen() < i + 1:
            sleep(1)
        gBarrierRelease.store(true, moRelease)
        joinThread(leadThr)
        for i in 0 ..< 3:
          joinThread(peers[i])
        setFsFaultHook(nil)
        check leadOk.load(moAcquire)
        for i in 0 ..< 3:
          check pOk[i].load(moAcquire)
        check gGcSyncCount.load(moAcquire) == expectSyncs
        check v.stats().durableFrameSeq == baseSeq + uint64(expectSyncs)
      # 2. Four concurrent >=256-op WriteBatches queued behind leader coalesce into 1 combined fsync (total 2).
      block:
        let baseSeq = v.stats().durableFrameSeq
        gGcSyncCount.store(0, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)
        var leadOk: Atomic[bool]
        leadOk.store(false, moRelease)
        var leadThr: Thread[GcWorkerArg]
        createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk))
        while not gBarrierEntered.load(moAcquire):
          sleep(1)
        var pOk: array[4, Atomic[bool]]
        var peers: array[4, Thread[GcWorkerArg]]
        for i in 0 ..< 4:
          pOk[i].store(false, moRelease)
          createThread(peers[i], gcWorker, GcWorkerArg(volId: v.id, op: gwoBigBatch, idx: i, okFlag: addr pOk[i]))
          while v.groupCommitQueueLen() < i + 1:
            sleep(1)
        gBarrierRelease.store(true, moRelease)
        joinThread(leadThr)
        for i in 0 ..< 4:
          joinThread(peers[i])
        setFsFaultHook(nil)
        check leadOk.load(moAcquire)
        for i in 0 ..< 4:
          check pOk[i].load(moAcquire)
        check gGcSyncCount.load(moAcquire) == 2
        check v.stats().durableFrameSeq == baseSeq + 2'u64
      check v.countPrefix("bigb:").get() == 300
      check v.countPrefix("bigtx:").get() == 300
      check v.get("bigb:299").get() == "bv-299"
      check v.get("bigtx:299").get() == "tv-299"

    test "T02-01, T03-01, T03-02, T02-02: large group unlocked tree, non-tree yield, maxKeys headroom coalescing, and needsCompact during compaction":
      let base = getTempDir() / ("nim_cow_w13_mt_" & $getCurrentProcessId())
      if dirExists(base): removeDir(base)
      createDir(base)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        resetHooks()
        if dirExists(base): removeDir(base)

      # 1. T02-01 & T03-02: four 100-put batches coalesce (1 fsync) onto unlocked tree (0 locked hold ops);
      #    four 100-put+patch batches coalesce (1 fsync) and yield st.lock (<= 255 ops/hold).
      block:
        let v = openVolume(base / "grp_hold").get()
        defer: v.close()
        v.put("patch_seed", "AAAA").get()
        # 1a. Compatible 4 x 100 = 400 puts -> unlocked group tree (0 locked apply ops).
        resetGroupApplyMaxHoldOps()
        gGcSyncCount.store(0, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)
        var leadOk: Atomic[bool]
        var leadThr: Thread[GcWorkerArg]
        createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk))
        while not gBarrierEntered.load(moAcquire): sleep(1)
        var pOk: array[4, Atomic[bool]]
        var peers: array[4, Thread[GcWorkerArg]]
        for i in 0 ..< 4:
          createThread(peers[i], gcWorker, GcWorkerArg(volId: v.id, op: gwoMidBatch, idx: i, okFlag: addr pOk[i]))
          while v.groupCommitQueueLen() < i + 1: sleep(1)
        gBarrierRelease.store(true, moRelease)
        joinThread(leadThr)
        for i in 0 ..< 4: joinThread(peers[i])
        setFsFaultHook(nil)
        check leadOk.load(moAcquire)
        for i in 0 ..< 4: check pOk[i].load(moAcquire)
        check gGcSyncCount.load(moAcquire) == 2
        check v.countPrefix("mid:").get() == 400
        check lastGroupApplyMaxHoldOps() <= 1 # only leader's 1 put took locked path; 400-op group used unlocked tree
        # 1b. Non-tree 4 x 101 = 404 ops -> yields st.lock between requests (<= 255 ops/hold).
        resetGroupApplyMaxHoldOps()
        gGcSyncCount.store(0, moRelease)
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)
        leadOk.store(false, moRelease)
        createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 1, okFlag: addr leadOk))
        while not gBarrierEntered.load(moAcquire): sleep(1)
        for i in 0 ..< 4:
          pOk[i].store(false, moRelease)
          createThread(peers[i], gcWorker, GcWorkerArg(volId: v.id, op: gwoMidPatch, idx: i, okFlag: addr pOk[i]))
          while v.groupCommitQueueLen() < i + 1: sleep(1)
        gBarrierRelease.store(true, moRelease)
        joinThread(leadThr)
        for i in 0 ..< 4: joinThread(peers[i])
        setFsFaultHook(nil)
        check leadOk.load(moAcquire)
        for i in 0 ..< 4: check pOk[i].load(moAcquire)
        check gGcSyncCount.load(moAcquire) == 2
        check v.countPrefix("midp:").get() == 400
        check lastGroupApplyMaxHoldOps() <= 255

      # 2. T03-01: maxKeys headroom coalesces [put, gwoBigBatch, put] AND 4 x gwoBigBatch into 1 fsync.
      block:
        let v = openVolume(base / "maxkeys_gc", VolumeConfig(maxKeys: 1_000_000'u64)).get()
        defer: v.close()
        gGcSyncCount.store(0, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)
        var leadOk: Atomic[bool]
        var leadThr: Thread[GcWorkerArg]
        createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk))
        while not gBarrierEntered.load(moAcquire): sleep(1)
        let plan = [(gwoPut, 1), (gwoBigBatch, 0), (gwoPut, 2)]
        var pOk: array[3, Atomic[bool]]
        var peers: array[3, Thread[GcWorkerArg]]
        for i, (op, idx) in plan:
          createThread(peers[i], gcWorker, GcWorkerArg(volId: v.id, op: op, idx: idx, okFlag: addr pOk[i]))
          while v.groupCommitQueueLen() < i + 1: sleep(1)
        gBarrierRelease.store(true, moRelease)
        joinThread(leadThr)
        for i in 0 ..< 3: joinThread(peers[i])
        setFsFaultHook(nil)
        check leadOk.load(moAcquire)
        for i in 0 ..< 3: check pOk[i].load(moAcquire)
        check gGcSyncCount.load(moAcquire) == 2
        # Four large batches behind leader also coalesce into 1 fsync.
        gGcSyncCount.store(0, moRelease)
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)
        leadOk.store(false, moRelease)
        createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 3, okFlag: addr leadOk))
        while not gBarrierEntered.load(moAcquire): sleep(1)
        var bOk: array[4, Atomic[bool]]
        var bPeers: array[4, Thread[GcWorkerArg]]
        for i in 0 ..< 4:
          createThread(bPeers[i], gcWorker, GcWorkerArg(volId: v.id, op: gwoBigBatch, idx: i, okFlag: addr bOk[i]))
          while v.groupCommitQueueLen() < i + 1: sleep(1)
        gBarrierRelease.store(true, moRelease)
        joinThread(leadThr)
        for i in 0 ..< 4: joinThread(bPeers[i])
        setFsFaultHook(nil)
        check leadOk.load(moAcquire)
        for i in 0 ..< 4: check bOk[i].load(moAcquire)
        check gGcSyncCount.load(moAcquire) == 2

      # 3. T02-02: needsCompact() is false while a compaction is actively running.
      block:
        proc snapSyncBusyHook(
            op: FsFaultOp, path: string, extra: string, arg: int64
        ): Result[void, CowError] {.gcsafe, raises: [].} =
          if op == ffSync and path.endsWith("snapshot.cow.tmp"):
            if gBarrierActive.exchange(false, moAcquireRelease):
              gBarrierEntered.store(true, moRelease)
              while not gBarrierRelease.load(moAcquire):
                sleep(1)
          ok()
        let v = openVolume(base / "needs_compact_busy", VolumeConfig(autoCompactWalBytes: 1, autoCompactRatio: 0)).get()
        defer: v.close()
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(snapSyncBusyHook)
        var putOk: Atomic[bool]
        var thr: Thread[GcWorkerArg]
        createThread(thr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 9, okFlag: addr putOk))
        while not gBarrierEntered.load(moAcquire): sleep(1)
        let duringCompaction = v.needsCompact()
        gBarrierRelease.store(true, moRelease)
        joinThread(thr)
        setFsFaultHook(nil)
        check putOk.load(moAcquire)
        check not duringCompaction
        check v.stats().compactCount == 1'u64

    test "F01-01/F02-01/U02-01/U03-01 & U03-02: put+patch batch reserves its own block across yield, and no-op prefix does not simulate large tx":
      let base = getTempDir() / ("nim_cow_w14_mt_" & $getCurrentProcessId())
      if dirExists(base): removeDir(base)
      createDir(base)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        setArenaAllocFaultHook(nil)
        resetHooks()
        if dirExists(base): removeDir(base)

      # 1. F01-01 / F02-01 / U02-01 / U03-01: gwoPut777 + gwoPatch777 in one group
      #    must reserve 2 blocks of 777 bytes (one for the put, one for the patch).
      block:
        var gCap777Allocs {.global.}: Atomic[int]
        proc countCap777(cap: uint64): bool {.gcsafe, raises: [].} =
          if cap == 777'u64:
            discard gCap777Allocs.fetchAdd(1, moRelaxed)
          false
        let v = openVolume(base / "put_patch_res").get()
        defer: v.close()
        gGcSyncCount.store(0, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)
        var leadOk: Atomic[bool]
        var leadThr: Thread[GcWorkerArg]
        createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk))
        while not gBarrierEntered.load(moAcquire): sleep(1)
        var pOk: array[2, Atomic[bool]]
        var peers: array[2, Thread[GcWorkerArg]]
        createThread(peers[0], gcWorker, GcWorkerArg(volId: v.id, op: gwoPut777, idx: 0, okFlag: addr pOk[0]))
        while v.groupCommitQueueLen() < 1: sleep(1)
        createThread(peers[1], gcWorker, GcWorkerArg(volId: v.id, op: gwoPatch777, idx: 0, okFlag: addr pOk[1]))
        while v.groupCommitQueueLen() < 2: sleep(1)
        gCap777Allocs.store(0, moRelease)
        setArenaAllocFaultHook(countCap777)
        gBarrierRelease.store(true, moRelease)
        joinThread(leadThr)
        joinThread(peers[0])
        joinThread(peers[1])
        setArenaAllocFaultHook(nil)
        setFsFaultHook(nil)
        check leadOk.load(moAcquire) and pOk[0].load(moAcquire) and pOk[1].load(moAcquire)
        check gGcSyncCount.load(moAcquire) == 2
        check gCap777Allocs.load(moAcquire) == 2
        check v.readString("pk").get()[0] == 'Z'

      # 2. U03-02: absent del or flush in front of gwoBigTx skips simulator (0 sim ops).
      block:
        let v = openVolume(base / "noop_prefix_bigtx").get()
        defer: v.close()
        for prefixOp in [gwoDel, gwoFlush]:
          resetGroupSimMultiOps()
          gGcSyncCount.store(0, moRelease)
          gBarrierEntered.store(false, moRelease)
          gBarrierRelease.store(false, moRelease)
          gBarrierActive.store(true, moRelease)
          setFsFaultHook(barrierFaultHook)
          var leadOk: Atomic[bool]
          var leadThr: Thread[GcWorkerArg]
          createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk))
          while not gBarrierEntered.load(moAcquire): sleep(1)
          var pOk: array[2, Atomic[bool]]
          var peers: array[2, Thread[GcWorkerArg]]
          createThread(peers[0], gcWorker, GcWorkerArg(volId: v.id, op: prefixOp, idx: 1, okFlag: addr pOk[0]))
          while v.groupCommitQueueLen() < 1: sleep(1)
          createThread(peers[1], gcWorker, GcWorkerArg(volId: v.id, op: gwoBigTx, idx: 0, okFlag: addr pOk[1]))
          while v.groupCommitQueueLen() < 2: sleep(1)
          gBarrierRelease.store(true, moRelease)
          joinThread(leadThr)
          joinThread(peers[0])
          joinThread(peers[1])
          setFsFaultHook(nil)
          check leadOk.load(moAcquire) and pOk[0].load(moAcquire) and pOk[1].load(moAcquire)
          check gGcSyncCount.load(moAcquire) == 2
          check lastGroupSimMultiOps() == 0
          check v.countPrefix("bigtx:").get() == 300

      # 3. V03-01: checkTxReadSetSimOnlyLocked walks O(min(R, M)) in both directions.
      block:
        let v = openVolume(base / "tx_readset_min").get()
        defer: v.close()
        for i in 0 ..< 200:
          v.put("rs:" & $i, "v" & $i).get()
        v.put("tx_src", "tx-ok").get()
        for (firstOp, firstIdx, secondOp) in [
          (gwoPut, 1, gwoReadTx),         # M=1, R=200 -> min = 1
          (gwoMidBatch, 0, gwoTxDisjoint), # M=100, R=1 -> min = 1
        ]:
          resetTxReadSetLockedChecks()
          gGcSyncCount.store(0, moRelease)
          gBarrierEntered.store(false, moRelease)
          gBarrierRelease.store(false, moRelease)
          gBarrierActive.store(true, moRelease)
          setFsFaultHook(barrierFaultHook)
          var leadOk: Atomic[bool]
          var leadThr: Thread[GcWorkerArg]
          createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk))
          while not gBarrierEntered.load(moAcquire): sleep(1)
          var pOk: array[2, Atomic[bool]]
          var peers: array[2, Thread[GcWorkerArg]]
          createThread(peers[0], gcWorker, GcWorkerArg(volId: v.id, op: firstOp, idx: firstIdx, okFlag: addr pOk[0]))
          while v.groupCommitQueueLen() < 1: sleep(1)
          createThread(peers[1], gcWorker, GcWorkerArg(volId: v.id, op: secondOp, idx: 0, okFlag: addr pOk[1]))
          while v.groupCommitQueueLen() < 2: sleep(1)
          gBarrierRelease.store(true, moRelease)
          joinThread(leadThr)
          joinThread(peers[0])
          joinThread(peers[1])
          setFsFaultHook(nil)
          check leadOk.load(moAcquire) and pOk[0].load(moAcquire) and pOk[1].load(moAcquire)
          check gGcSyncCount.load(moAcquire) == 2
          check lastTxReadSetLockedChecks() == 1'u64

    test "Q02-06: closeChecked flushes durManual pendingOps to WAL before waiting for stalled compact":
      let dir = getTempDir() / ("nim_cow_close_early_flush_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      v.put("seed", "1").get()
      discard v.flush(sync = true).get()
      let walBefore = getFileSize(dir / "wal.cow")

      proc snapTmpBarrierHook(
          op: FsFaultOp, path: string, extra: string, arg: int64
      ): Result[void, CowError] {.gcsafe, raises: [].} =
        if op == ffSync and path.endsWith("snapshot.cow.tmp"):
          if gBarrierActive.exchange(false, moAcquireRelease):
            gBarrierEntered.store(true, moRelease)
            while not gBarrierRelease.load(moAcquire):
              sleep(1)
        ok()

      proc compactThrFn(volId: uint32) {.thread, gcsafe.} =
        let vr = volumeById(volId)
        if vr.isOk:
          discard vr.value.compact()

      proc closeThrFn(volId: uint32) {.thread, gcsafe.} =
        let vr = volumeById(volId)
        if vr.isOk:
          discard vr.value.closeChecked()

      gBarrierEntered.store(false, moRelease)
      gBarrierRelease.store(false, moRelease)
      gBarrierActive.store(true, moRelease)
      setFsFaultHook(snapTmpBarrierHook)
      var cThr, clThr: Thread[uint32]
      createThread(cThr, compactThrFn, v.id)
      while not gBarrierEntered.load(moAcquire):
        sleep(1)
      v.put("late", "persisted-early").get()
      createThread(clThr, closeThrFn, v.id)
      var grew = false
      for _ in 0 ..< 500:
        if fileExists(dir / "wal.cow") and getFileSize(dir / "wal.cow") > walBefore:
          grew = true
          break
        sleep(10)
      gBarrierRelease.store(true, moRelease)
      joinThread(clThr)
      joinThread(cThr)
      setFsFaultHook(nil)
      check grew
      let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: re.close()
      check re.get("seed").get() == "1"
      check re.get("late").get() == "persisted-early"

    test "Volume group commit fsyncgate failure poisons WAL and leaves zero ghost writes across all waiting writers":
      let dir = getTempDir() / ("nim_cow_gc_fsyncgate_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      block:
        let v = openVolume(dir).get()
        defer: v.close()
        v.put("keep", "intact").get()

        gGcSyncCount.store(0, moRelease)
        gGcFailOnSyncNum.store(2, moRelease) # Fail the combined group's ffSync #2!
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)

        var leadOk: Atomic[bool]
        leadOk.store(false, moRelease)
        var leadThr: Thread[GcWorkerArg]
        var joinedLead = false
        var pOk: array[4, Atomic[bool]]
        var pErr: array[4, Atomic[int]]
        var peers: array[4, Thread[GcWorkerArg]]
        var peersStarted = false
        createThread(leadThr, gcWorker, GcWorkerArg(
          volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk
        ))
        defer:
          gBarrierRelease.store(true, moRelease)
          if not joinedLead:
            joinedLead = true
            joinThread(leadThr)
          if peersStarted:
            for i in 0 ..< 4:
              joinThread(peers[i])
          setFsFaultHook(nil)
          gGcFailOnSyncNum.store(0, moRelease)

        while not gBarrierEntered.load(moAcquire):
          sleep(1)

        for i in 0 ..< 4:
          pOk[i].store(false, moRelease)
          pErr[i].store(-1, moRelease)
        createThread(peers[0], gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 11, okFlag: addr pOk[0], errKind: addr pErr[0]))
        createThread(peers[1], gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 12, okFlag: addr pOk[1], errKind: addr pErr[1]))
        createThread(peers[2], gcWorker, GcWorkerArg(volId: v.id, op: gwoBatch, idx: 13, okFlag: addr pOk[2], errKind: addr pErr[2]))
        createThread(peers[3], gcWorker, GcWorkerArg(volId: v.id, op: gwoFlush, idx: 14, okFlag: addr pOk[3], errKind: addr pErr[3]))
        peersStarted = true
        while v.groupCommitQueueLen() < 4:
          sleep(1)

        gBarrierRelease.store(true, moRelease)
        joinedLead = true
        joinThread(leadThr)
        for i in 0 ..< 4:
          joinThread(peers[i])
        peersStarted = false
        setFsFaultHook(nil)
        gGcFailOnSyncNum.store(0, moRelease)

        check leadOk.load(moAcquire)
        for i in 0 ..< 4:
          check not pOk[i].load(moAcquire)
          check pErr[i].load(moAcquire) == ord(cowIo)
        check v.stats().walPoisoned
        check v.readString("keep").get() == "intact"
        check v.readString("gc_k_0").get() == "gc_v_0"
        check not v.exists("gc_k_11").get()
        check not v.exists("gc_k_12").get()
        check not v.exists("gc_b1").get()
        check not v.exists("gc_b2").get()

      let vReopen = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: vReopen.close()
      check vReopen.readString("keep").get() == "intact"
      check vReopen.readString("gc_k_0").get() == "gc_v_0"
      check not vReopen.exists("gc_k_11").get()
      check not vReopen.exists("gc_b1").get()

    test "inc requests share a group-commit frame, count on earlier incs of the group, and wait for an earlier put of their key":
      let dir = getTempDir() / ("nim_cow_gc_inc_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      block:
        let v = openVolume(dir).get()
        defer: v.close()
        v.putVal("gc_ctr_0", 100'i64).get()
        v.put("gc_ctr_3", "abc").get()
        let baseSeq = v.stats().durableFrameSeq
        gGcSyncCount.store(0, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)

        var leadOk: Atomic[bool]
        leadOk.store(false, moRelease)
        var leadThr: Thread[GcWorkerArg]
        var joinedLead = false
        createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk))
        const N = 10
        var pOk: array[N, Atomic[bool]]
        var pErr: array[N, Atomic[int]]
        var pOut: array[N, Atomic[int64]]
        var peers: array[N, Thread[GcWorkerArg]]
        var started = 0
        defer:
          gBarrierRelease.store(true, moRelease)
          if not joinedLead:
            joinedLead = true
            joinThread(leadThr)
          for i in 0 ..< started:
            joinThread(peers[i])
          setFsFaultHook(nil)
        while not gBarrierEntered.load(moAcquire):
          sleep(1)
        # The leader waits in its fsync. Queue the peers one by one, so the
        # order of the next group is fixed.
        let plan = [
          (gwoInc, 0, 1'i64),          # 0. 100 -> 101 (live value)
          (gwoInc, 0, 2'i64),          # 1. 101 -> 103 (value of the group)
          (gwoInc, 100, 5'i64),        # 2. missing -> 5
          (gwoInc, 400, 1'i64),        # 3. missing -> 1
          (gwoPutCounter, 400, 0'i64), # 4. a put of gc_ctr_4 after its inc
          (gwoInc, 400, 1'i64),        # 5. waits for that put: next group, 1001
          (gwoInc, 300, 1'i64),        # 6. a 3-byte value: cowInvalidArg
          (gwoPutCounter, 200, 0'i64), # 7. a put of gc_ctr_2
          (gwoInc, 200, 1'i64),        # 8. waits for that put: a fourth group, 1001
          (gwoInc, 0, high(int64)),    # 9. 103 + high(int64): cowInvalidArg
        ]
        for i, (op, idx, delta) in plan:
          pOk[i].store(false, moRelease)
          pErr[i].store(-1, moRelease)
          pOut[i].store(0'i64, moRelease)
          createThread(peers[i], gcWorker, GcWorkerArg(
            volId: v.id, op: op, idx: idx, incDelta: delta, okFlag: addr pOk[i],
            errKind: addr pErr[i], incOut: addr pOut[i],
          ))
          inc started
          while v.groupCommitQueueLen() < i + 1:
            sleep(1)
        gBarrierRelease.store(true, moRelease)
        joinedLead = true
        joinThread(leadThr)
        for i in 0 ..< started:
          joinThread(peers[i])
        started = 0
        setFsFaultHook(nil)

        check:
          leadOk.load(moAcquire)
          pOut[0].load(moAcquire) == 101'i64
          pOut[1].load(moAcquire) == 103'i64
          pOut[2].load(moAcquire) == 5'i64
          pOut[3].load(moAcquire) == 1'i64
          pOk[4].load(moAcquire)
          pOut[5].load(moAcquire) == 1001'i64
          pErr[6].load(moAcquire) == ord(cowInvalidArg)
          pOk[7].load(moAcquire)
          pOut[8].load(moAcquire) == 1001'i64
          pErr[9].load(moAcquire) == ord(cowInvalidArg)
          # The leader, then groups that end before each inc of a key that a
          # put of the group changed (peers 0-4, 5-7 and 8-9).
          gGcSyncCount.load(moAcquire) == 4
          v.stats().durableFrameSeq == baseSeq + 4'u64
          v.readVal("gc_ctr_0", int64).get() == 103'i64
          v.stat("gc_ctr_0").get().version >= 3'u64
          v.get("gc_ctr_3").get() == "abc"

      let again = openVolume(dir).get()
      defer: again.close()
      check:
        again.readVal("gc_ctr_0", int64).get() == 103'i64
        again.readVal("gc_ctr_1", int64).get() == 5'i64
        again.readVal("gc_ctr_2", int64).get() == 1001'i64
        again.readVal("gc_ctr_4", int64).get() == 1001'i64

    test "a failed group-commit fsync fails every inc of the group and leaves each counter as it was":
      let dir = getTempDir() / ("nim_cow_gc_inc_fail_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      block:
        let v = openVolume(dir).get()
        defer: v.close()
        v.putVal("gc_ctr_0", 10'i64).get()
        gGcSyncCount.store(0, moRelease)
        gGcFailOnSyncNum.store(2, moRelease) # the fsync of the peer group
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)
        var leadOk: Atomic[bool]
        leadOk.store(false, moRelease)
        var leadThr: Thread[GcWorkerArg]
        var joinedLead = false
        createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk))
        var pOk: array[3, Atomic[bool]]
        var pErr: array[3, Atomic[int]]
        var peers: array[3, Thread[GcWorkerArg]]
        var started = 0
        defer:
          gBarrierRelease.store(true, moRelease)
          if not joinedLead:
            joinedLead = true
            joinThread(leadThr)
          for i in 0 ..< started:
            joinThread(peers[i])
          setFsFaultHook(nil)
        while not gBarrierEntered.load(moAcquire):
          sleep(1)
        # The third inc overflows on the value that the first two give in the
        # group. That value never becomes durable, so it gets the group error.
        for i, delta in [1'i64, 2'i64, high(int64) - 12'i64]:
          pOk[i].store(false, moRelease)
          pErr[i].store(-1, moRelease)
          createThread(peers[i], gcWorker, GcWorkerArg(
            volId: v.id, op: gwoInc, idx: 0, incDelta: delta, okFlag: addr pOk[i], errKind: addr pErr[i],
          ))
          inc started
          while v.groupCommitQueueLen() < i + 1:
            sleep(1)
        gBarrierRelease.store(true, moRelease)
        joinedLead = true
        joinThread(leadThr)
        for i in 0 ..< started:
          joinThread(peers[i])
        started = 0
        setFsFaultHook(nil)
        gGcFailOnSyncNum.store(0, moRelease)
        check leadOk.load(moAcquire)
        for i in 0 ..< 3:
          check:
            not pOk[i].load(moAcquire)
            pErr[i].load(moAcquire) == ord(cowIo)
        check:
          v.stats().walPoisoned
          v.readVal("gc_ctr_0", int64).get() == 10'i64
          v.stat("gc_ctr_0").get().version == 1'u64
      let again = openVolume(dir).get()
      defer: again.close()
      check again.readVal("gc_ctr_0", int64).get() == 10'i64

    test "Volume group commit isolates intra-group maxKeys cowFull and VolumeTx cowVersionMismatch without aborting peers":
      let dir = getTempDir() / ("nim_cow_gc_isolate_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      let v = openVolume(dir, VolumeConfig(maxKeys: 3'u64)).get()
      defer: v.close()
      v.put("shared", "v1").get() # 1 / 3 keys

      gGcSyncCount.store(0, moRelease)
      gGcFailOnSyncNum.store(0, moRelease)
      gBarrierEntered.store(false, moRelease)
      gBarrierRelease.store(false, moRelease)
      gBarrierActive.store(true, moRelease)
      setFsFaultHook(barrierFaultHook)

      # Leader 0 inserts key 2 / 3 ("gc_k_0") and stalls in ffSync #1.
      var leadOk: Atomic[bool]
      leadOk.store(false, moRelease)
      var leadThr: Thread[GcWorkerArg]
      var joinedLead = false
      var pOk: array[4, Atomic[bool]]
      var pErr: array[4, Atomic[int]]
      var peers: array[4, Thread[GcWorkerArg]]
      var peersStarted = false
      createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk))
      defer:
        gBarrierRelease.store(true, moRelease)
        if not joinedLead:
          joinedLead = true
          joinThread(leadThr)
        if peersStarted:
          for i in 0 ..< 4:
            joinThread(peers[i])
        setFsFaultHook(nil)

      while not gBarrierEntered.load(moAcquire):
        sleep(1)

      # Queue 4 peers (all VolumeTxs created & committed thread-locally!):
      # - 2 new-key puts ("gc_k_1", "gc_k_2"): exactly 1 fills slot 3/3, 1 gets cowFull!
      # - 2 conflicting VolumeTxs on "shared": exactly 1 commits, 1 gets cowVersionMismatch!
      for i in 0 ..< 4:
        pOk[i].store(false, moRelease)
        pErr[i].store(-1, moRelease)
      createThread(peers[0], gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 1, okFlag: addr pOk[0], errKind: addr pErr[0]))
      createThread(peers[1], gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 2, okFlag: addr pOk[1], errKind: addr pErr[1]))
      createThread(peers[2], gcWorker, GcWorkerArg(volId: v.id, op: gwoTxConflict, idx: 1, okFlag: addr pOk[2], errKind: addr pErr[2]))
      createThread(peers[3], gcWorker, GcWorkerArg(volId: v.id, op: gwoTxConflict, idx: 2, okFlag: addr pOk[3], errKind: addr pErr[3]))
      peersStarted = true
      while v.groupCommitQueueLen() < 4:
        sleep(1)

      gBarrierRelease.store(true, moRelease)
      joinedLead = true
      joinThread(leadThr)
      for i in 0 ..< 4:
        joinThread(peers[i])
      peersStarted = false
      setFsFaultHook(nil)

      check leadOk.load(moAcquire)
      check gGcSyncCount.load(moAcquire) == 2
      let putOkCount = (if pOk[0].load(moAcquire): 1 else: 0) + (if pOk[1].load(moAcquire): 1 else: 0)
      let putFullCount = (if pErr[0].load(moAcquire) == ord(cowFull): 1 else: 0) +
                         (if pErr[1].load(moAcquire) == ord(cowFull): 1 else: 0)
      check putOkCount == 1
      check putFullCount == 1

      let txOkCount = (if pOk[2].load(moAcquire): 1 else: 0) + (if pOk[3].load(moAcquire): 1 else: 0)
      let txConflictCount = (if pErr[2].load(moAcquire) == ord(cowVersionMismatch): 1 else: 0) +
                            (if pErr[3].load(moAcquire) == ord(cowVersionMismatch): 1 else: 0)
      check txOkCount == 1
      check txConflictCount == 1
      check v.stats().liveKeys == 3
      check v.stats().liveSnapshots == 0
      let sharedVal = v.readString("shared").get()
      check sharedVal == "from-tx1" or sharedVal == "from-tx2"

    test "Volume group commit drains every follower onWrite and leader onFlush before racing close() onClose":
      let dir = getTempDir() / ("nim_cow_gc_close_order_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      var hctx: CloseHookOrderCtx
      let v = openVolume(
        dir,
        VolumeConfig(
          hooks: VolumeHooks(
            ctx: addr hctx,
            onWrite: orderOnWrite,
            onFlush: orderOnFlush,
            onClose: orderOnClose,
          ),
        ),
      ).get()

      gGcSyncCount.store(0, moRelease)
      gGcFailOnSyncNum.store(0, moRelease)
      gBarrierEntered.store(false, moRelease)
      gBarrierRelease.store(false, moRelease)
      gBarrierActive.store(true, moRelease)
      setFsFaultHook(barrierFaultHook)

      var leadOk: Atomic[bool]
      leadOk.store(false, moRelease)
      var leadThr: Thread[GcWorkerArg]
      var joinedLead = false
      var pOk: array[3, Atomic[bool]]
      var peers: array[3, Thread[GcWorkerArg]]
      var peersStarted = false
      var closerThr: Thread[uint32]
      var closerStarted = false
      createThread(leadThr, gcWorker, GcWorkerArg(volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk))
      defer:
        gBarrierRelease.store(true, moRelease)
        if not joinedLead:
          joinedLead = true
          joinThread(leadThr)
        if peersStarted:
          for i in 0 ..< 3:
            joinThread(peers[i])
        if closerStarted:
          joinThread(closerThr)
        setFsFaultHook(nil)

      while not gBarrierEntered.load(moAcquire):
        sleep(1)

      for i in 0 ..< 3:
        pOk[i].store(false, moRelease)
        createThread(peers[i], gcWorker, GcWorkerArg(
          volId: v.id, op: gwoPut, idx: i + 1, okFlag: addr pOk[i]
        ))
      peersStarted = true
      while v.groupCommitQueueLen() < 3:
        sleep(1)

      # Release Leader 0 and race close() while peers commit!
      createThread(closerThr, syncBarrierCloser, v.id)
      closerStarted = true
      sleep(5)
      gBarrierRelease.store(true, moRelease)
      joinedLead = true
      joinThread(leadThr)
      for i in 0 ..< 3:
        joinThread(peers[i])
      peersStarted = false
      joinThread(closerThr)
      closerStarted = false
      setFsFaultHook(nil)

      check leadOk.load(moAcquire)
      check hctx.closeSeen.load(moAcquire)
      check not hctx.sawWriteAfterClose.load(moAcquire)
      check not hctx.sawFlushAfterClose.load(moAcquire)
      let committedCount = 1 +
        (if pOk[0].load(moAcquire): 1 else: 0) +
        (if pOk[1].load(moAcquire): 1 else: 0) +
        (if pOk[2].load(moAcquire): 1 else: 0)
      check hctx.writesSeen.load(moAcquire) == committedCount

      # Also verify empty commit(flushNow = false) on closed durSync volume returns cowClosed!
      var emptyBatch: WriteBatch
      let closedEmpty = v.commit(emptyBatch, flushNow = false)
      check closedEmpty.isErr and closedEmpty.error.kind == cowClosed

    test "Volume onClose flush(sync = true) delivers final onFlush synchronously even when external writers race":
      let dir = getTempDir() / ("nim_cow_onclose_flush_race_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        if dirExists(dir): removeDir(dir)

      for round in 0 ..< 5:
        var ctx: CloseFlushCtx
        wipeVolumeDir(dir).get()
        let v = openVolume(
          dir,
          VolumeConfig(
            durability: durManual,
            hooks: VolumeHooks(
              ctx: addr ctx,
              onFlush: closeFlushOnFlush,
              onClose: closeFlushOnClose,
            ),
          ),
        ).get()
        v.put("buffered", "must-flush-on-close").get()

        # Spawn external writers hammering flush(sync = true) while close() runs onClose -> flush(sync = true).
        var pOk: array[4, Atomic[bool]]
        var peers: array[4, Thread[GcWorkerArg]]
        for i in 0 ..< 4:
          pOk[i].store(false, moRelease)
          createThread(peers[i], gcWorker, GcWorkerArg(
            volId: v.id, op: gwoFlush, idx: i, okFlag: addr pOk[i]
          ))
        let cr = v.closeDiscardChecked()
        for i in 0 ..< 4:
          joinThread(peers[i])
        check cr.isOk
        check ctx.closeFlushOk.load(moAcquire)
        # Either an external flusher flushed before close, or onClose flushed synchronously;
        # in all cases onFlush MUST have fired strictly before onClose completed!
        check ctx.flushesBeforeCloseDone.load(moAcquire) >= 1
        check ctx.flushesSeen.load(moAcquire) == ctx.flushesBeforeCloseDone.load(moAcquire)

    test "SegmentStore onDrop hook runs outside writeLock so re-entrant writeMeta, append, and cascading dropSegment never deadlock":
      let dir = getTempDir() / ("nim_cow_seg_ondrop_reenter_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        if dirExists(dir): removeDir(dir)

      for useDisk in [false, true]:
        var ctx: DropReenterCtx
        if useDisk:
          wipeSegmentStoreDir(dir).get()
        let cfg = SegmentStoreConfig(hooks: SegmentHooks(ctx: addr ctx, onDrop: reenterOnDrop))
        let s = (if useDisk: openSegmentStore(dir, cfg) else: openMemorySegmentStore(cfg)).get()
        defer: s.close()
        discard s.append(1'u64, "seg1").get()
        discard s.append(2'u64, "seg2").get()
        s.dropSegment(1'u64).get()
        check ctx.dropsSeen.load(moAcquire) == 2
        check ctx.writeMetaOk.load(moAcquire)
        check ctx.appendOk.load(moAcquire)
        check ctx.cascadeOk.load(moAcquire)
        check s.readMeta("after_drop").get() == @[byte(42)]
        check s.listSegments() == @[3'u64]

    test "Volume group commit prevents speculative gckDel dirty-read on fsyncgate EIO and walPoisoned":
      let dir = getTempDir() / ("nim_cow_gc_del_eio_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      block:
        let v = openVolume(dir).get()
        defer: v.close()
        v.put("del_me", "still-alive").get()

        gGcSyncCount.store(0, moRelease)
        gGcFailOnSyncNum.store(2, moRelease) # Fail combined group's ffSync #2 with EIO!
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)

        var leadOk: Atomic[bool]
        leadOk.store(false, moRelease)
        var leadThr: Thread[GcWorkerArg]
        var joinedLead = false
        var pOk: array[3, Atomic[bool]]
        var pErr: array[3, Atomic[int]]
        var pExisted: array[3, Atomic[bool]]
        var peers: array[3, Thread[GcWorkerArg]]
        var peersStarted = false
        createThread(leadThr, gcWorker, GcWorkerArg(
          volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk
        ))
        defer:
          gBarrierRelease.store(true, moRelease)
          if not joinedLead:
            joinedLead = true
            joinThread(leadThr)
          if peersStarted:
            for i in 0 ..< 3:
              joinThread(peers[i])
          setFsFaultHook(nil)
          gGcFailOnSyncNum.store(0, moRelease)

        while not gBarrierEntered.load(moAcquire):
          sleep(1)

        for i in 0 ..< 3:
          pOk[i].store(false, moRelease)
          pErr[i].store(-1, moRelease)
          pExisted[i].store(true, moRelease)
        # Two concurrent del("del_me") + one del("never_existed") coalesced in one group!
        createThread(peers[0], gcWorker, GcWorkerArg(
          volId: v.id, op: gwoDel, idx: 0, okFlag: addr pOk[0], errKind: addr pErr[0], delExisted: addr pExisted[0]
        ))
        createThread(peers[1], gcWorker, GcWorkerArg(
          volId: v.id, op: gwoDel, idx: 0, okFlag: addr pOk[1], errKind: addr pErr[1], delExisted: addr pExisted[1]
        ))
        createThread(peers[2], gcWorker, GcWorkerArg(
          volId: v.id, op: gwoDel, idx: 1, okFlag: addr pOk[2], errKind: addr pErr[2], delExisted: addr pExisted[2]
        ))
        peersStarted = true
        while v.groupCommitQueueLen() < 3:
          sleep(1)

        gBarrierRelease.store(true, moRelease)
        joinedLead = true
        joinThread(leadThr)
        for i in 0 ..< 3:
          joinThread(peers[i])
        peersStarted = false
        setFsFaultHook(nil)
        gGcFailOnSyncNum.store(0, moRelease)

        check leadOk.load(moAcquire)
        # BOTH concurrent del("del_me") peers MUST fail with cowIo (zero dirty-read ok(false))!
        check not pOk[0].load(moAcquire)
        check pErr[0].load(moAcquire) == ord(cowIo)
        check not pOk[1].load(moAcquire)
        check pErr[1].load(moAcquire) == ord(cowIo)
        # Genuinely absent key still returns ok(false)!
        check pOk[2].load(moAcquire)
        check pExisted[2].load(moAcquire) == false
        check v.stats().walPoisoned
        check v.readString("del_me").get() == "still-alive"

        # Pre-existing walPoisoned: del("del_me") and put fail with cowIo; del("never_existed") -> ok(false).
        let dLive = v.del("del_me")
        check dLive.isErr and dLive.error.kind == cowIo
        let dMiss = v.del("never_existed")
        check dMiss.isOk and dMiss.value == false
        let pAfter = v.put("after_poison", "nope")
        check pAfter.isErr and pAfter.error.kind == cowIo

      let vReopen = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: vReopen.close()
      check vReopen.readString("del_me").get() == "still-alive"
      check not vReopen.exists("after_poison").get()

    test "Volume group commit splits >16 MiB queued payload cleanly into multiple WAL frames":
      let dir = getTempDir() / ("nim_cow_gc_split16m_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      block:
        let v = openVolume(dir).get()
        defer: v.close()
        let baseSeq = v.stats().durableFrameSeq

        gGcSyncCount.store(0, moRelease)
        gGcFailOnSyncNum.store(0, moRelease)
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        setFsFaultHook(barrierFaultHook)

        var leadOk: Atomic[bool]
        leadOk.store(false, moRelease)
        var leadThr: Thread[GcWorkerArg]
        var joinedLead = false
        var pOk: array[5, Atomic[bool]]
        var peers: array[5, Thread[GcWorkerArg]]
        var peersStarted = false
        createThread(leadThr, gcWorker, GcWorkerArg(
          volId: v.id, op: gwoPut, idx: 0, okFlag: addr leadOk
        ))
        defer:
          gBarrierRelease.store(true, moRelease)
          if not joinedLead:
            joinedLead = true
            joinThread(leadThr)
          if peersStarted:
            for i in 0 ..< 5:
              joinThread(peers[i])
          setFsFaultHook(nil)

        while not gBarrierEntered.load(moAcquire):
          sleep(1)

        # Queue 5 x 4 MiB = 20 MiB (> GroupCommitMaxPayloadBytes = 16 MiB) behind Leader 0!
        for i in 0 ..< 5:
          pOk[i].store(false, moRelease)
          createThread(peers[i], gcWorker, GcWorkerArg(
            volId: v.id, op: gwoPutBig4M, idx: i, okFlag: addr pOk[i]
          ))
        peersStarted = true
        while v.groupCommitQueueLen() < 5:
          sleep(1)

        gBarrierRelease.store(true, moRelease)
        joinedLead = true
        joinThread(leadThr)
        for i in 0 ..< 5:
          joinThread(peers[i])
        peersStarted = false
        setFsFaultHook(nil)

        check leadOk.load(moAcquire)
        for i in 0 ..< 5:
          check pOk[i].load(moAcquire)
        # 1 ffSync for Leader 0 + 2 split batches for the 20 MiB followers = 3 ffSyncs total!
        check gGcSyncCount.load(moAcquire) == 3
        check v.stats().durableFrameSeq == baseSeq + 3'u64

      let vReopen = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: vReopen.close()
      check vReopen.readString("gc_k_0").get() == "gc_v_0"
      for i in 0 ..< 5:
        let s = vReopen.readString("gc_big_" & $i).get()
        check s.len == 4 * 1024 * 1024
        let ch = char(ord('A') + (i mod 26))
        check s[0] == ch and s[s.len - 1] == ch

suite "SegmentStore fsyncgate poisoned recovery re-dirty verification":
  test "iterRecords re-dirties unconfirmed range above syncedBytes via ffWrite strictly before ffSync":
    proc runRedirtyTest() =
      let dir = getTempDir() / ("nim_cow_seg_redirty_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        resetHooks()
        if dirExists(dir): removeDir(dir)

      let s = openSegmentStore(dir).get()
      defer: s.close()
      let loc1 = s.append(1'u64, "synced-prefix-record").get()
      s.syncSegment(1'u64).get()
      let loc2 = s.append(1'u64, "unsynced-after-watermark").get()

      # Fail syncSegment() with ffSync EIO -> poisons segment 1!
      armFault(dir, ffSync, after = 1, kind = cowIo)
      let badSync = s.syncSegment(1'u64)
      resetHooks()
      check badSync.isErr and badSync.error.kind == cowIo
      check s.syncSegment(1'u64).isErr # blind retry refused while poisoned

      # 1. If the re-dirty ffWrite inside recoverSegment fails, segment 1 MUST stay poisoned!
      armFault(dir, ffWrite, after = 1, kind = cowIo)
      let failRec = s.recoverSegment(1'u64)
      resetHooks()
      check failRec.isErr and failRec.error.kind == cowIo
      check s.syncSegment(1'u64).isErr # STILL poisoned!

      # 2. On clean recoverSegment recovery, verify ffWrite (re-dirtying unconfirmed bytes)
      #    runs strictly BEFORE ffSync, and then syncSegment succeeds cleanly!
      gTargetDir = dir
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      let okRec = s.recoverSegment(1'u64)
      setFsTraceHook(nil)
      check okRec.isOk and okRec.value.count == 2
      var writeIdx = -1
      var syncIdx = -1
      for idx, ev in gTrace:
        if ev.relPath.endsWith(".dat"):
          if ev.op == ffWrite and writeIdx < 0:
            writeIdx = idx
          elif ev.op == ffSync and syncIdx < 0:
            syncIdx = idx
      check writeIdx >= 0
      check syncIdx > writeIdx
      check s.syncSegment(1'u64).isOk
      check s.readString(loc1).get() == "synced-prefix-record"
      check s.readString(loc2).get() == "unsynced-after-watermark"
    runRedirtyTest()

  test "C04-01: reopen after failed syncSegment re-dirties recovered bytes before next sync":
    proc runReopenRedirtyTest() =
      const datName = "seg_0000000000000001.dat"
      let dir = getTempDir() / ("nim_cow_seg_reopen_redirty_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        resetHooks()
        if dirExists(dir): removeDir(dir)
      block:
        let s = openSegmentStore(dir).get()
        discard s.append(1'u64, "record-1").get()
        discard s.append(1'u64, "record-2").get()
        armFault(dir, ffSync, after = 1, kind = cowIo, suffix = datName)
        let bad = s.syncSegment(1'u64)
        let fired = gFailTriggered
        resetHooks()
        check bad.isErr and bad.error.kind == cowIo and fired
        check s.closeChecked().error.kind == cowIo
      let datLen = getFileSize(dir / datName)
      gTargetDir = dir
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      let re = openSegmentStore(dir).get()
      defer: re.close()
      let synced = re.syncSegment(1'u64)
      setFsTraceHook(nil)
      check synced.isOk
      var covered = 0'i64
      var syncSeen = false
      for ev in gTrace:
        if ev.relPath != datName:
          continue
        if ev.op == ffSync:
          syncSeen = true
          break
        if ev.op == ffWrite and ev.relExtra == "pwrite" and ev.arg == covered:
          covered += int64(ev.data.len)
      check syncSeen
      check covered == datLen
    runReopenRedirtyTest()

  test "failed ffTruncate during iterRecords never resurrects failed-rollback ghost writes or bricks brand-new segments":
    proc runFailedTruncateRecoveryTest() =
      let dir = getTempDir() / ("nim_cow_seg_failtrunc_rec_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        resetHooks()
        if dirExists(dir): removeDir(dir)

      let s = openSegmentStore(dir, SegmentStoreConfig(durability: durSync)).get()
      defer: s.close()

      # Case 1: Existing segment fails append sync AND rollback truncate -> uncommitted ghost record on disk.
      let loc1 = s.append(1'u64, "committed-rec").get()
      # Arm hook that fails BOTH the append ffSync and its rollback ffTruncate!
      proc failSyncAndTruncHook(
          op: FsFaultOp, path: string, extra: string, arg: int64
      ): Result[void, CowError] {.gcsafe, raises: [].} =
        if op in {ffSync, ffTruncate} and path.endsWith(".dat"):
          return err(cowErr(cowIo, "injected sync+truncate EIO"))
        ok()
      setFsFaultHook(failSyncAndTruncHook)
      let badAppend = s.append(1'u64, "ghost-must-never-commit")
      setFsFaultHook(nil)
      check badAppend.isErr and badAppend.error.kind == cowIo

      # First recoverSegment fails its ffTruncate -> MUST NOT promote ghost bytes into datSizes!
      armFault(dir, ffTruncate, after = 1, kind = cowIo)
      let failRec1 = s.recoverSegment(1'u64)
      resetHooks()
      check failRec1.isErr and failRec1.error.kind == cowIo

      # Second recoverSegment succeeds -> MUST deliver ONLY "committed-rec" (0 ghost records)!
      var seen1: seq[string]
      let okRec1 = s.recoverSegment(
        1'u64,
        proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
          seen1.add(cowString(data))
          true
      ).get()
      check seen1 == @["committed-rec"]
      check okRec1.count == 1 and okRec1.truncatedTail
      check s.readString(loc1).get() == "committed-rec"

      # Case 2: Brand-new segment 2 fails first append sync AND rollback truncate!
      setFsFaultHook(failSyncAndTruncHook)
      let badFirst = s.append(2'u64, "uncommitted-first")
      setFsFaultHook(nil)
      check badFirst.isErr and badFirst.error.kind == cowIo
      check not (2'u64 in s.listSegments())

      # First recoverSegment fails its ffTruncate -> MUST NOT fabricate phantom datSizes entry!
      armFault(dir, ffTruncate, after = 1, kind = cowIo)
      let failRec2 = s.recoverSegment(2'u64)
      resetHooks()
      check failRec2.isErr and failRec2.error.kind == cowIo
      check not (2'u64 in s.listSegments())

      # Second recoverSegment succeeds cleanly (NOT bricked with cowCorrupt!) and allows fresh appends!
      let okRec2 = s.recoverSegment(2'u64).get()
      check okRec2.count == 0 and okRec2.validBytes == 0'i64 and okRec2.truncatedTail
      let loc2 = s.append(2'u64, "fresh-after-heal").get()
      check s.readString(loc2).get() == "fresh-after-heal"
    runFailedTruncateRecoveryTest()

suite "VOPR-discovered power-loss durability regressions":
  test "sealIndex(sync=false) still syncs .dat and dir strictly before renaming .idx":
    proc runSealOrderingTest() =
      let dir = getTempDir() / ("nim_cow_vopr_seal_ord_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        resetHooks()
        if dirExists(dir): removeDir(dir)
      let s = openSegmentStore(dir).get()
      defer: s.close()
      # Brand-new un-fsynced segment: neither .dat nor its dir entry is durable yet.
      discard s.append(1'u64, "unsynced-rec").get()

      gTargetDir = dir
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      s.sealIndex(1'u64, cowBytes("idx-body"), sync = false).get()
      setFsTraceHook(nil)

      var datSyncIdx = -1
      var dirSyncIdx = -1
      var idxRenameIdx = -1
      for i, ev in gTrace:
        if ev.op == ffSync and ev.relPath.endsWith(".dat") and datSyncIdx < 0:
          datSyncIdx = i
        elif ev.op == ffFsyncDir and dirSyncIdx < 0:
          dirSyncIdx = i
        elif ev.op == ffRename and ev.relExtra.endsWith(".idx") and idxRenameIdx < 0:
          idxRenameIdx = i
      check datSyncIdx >= 0
      check dirSyncIdx >= 0
      check idxRenameIdx > datSyncIdx
      check idxRenameIdx > dirSyncIdx
    runSealOrderingTest()

  test "dropSegment enforces fsyncDir barriers around .drop creation, unlink, and rollback":
    proc runDropBarrierTest() =
      let dir = getTempDir() / ("nim_cow_vopr_drop_ord_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        resetHooks()
        if dirExists(dir): removeDir(dir)
      let s = openSegmentStore(dir).get()
      defer: s.close()
      discard s.append(1'u64, "payload-1").get()
      s.sealIndex(1'u64, cowBytes("idx-1"), sync = true).get()

      # 1. Clean dropSegment(syncDir=false) MUST STILL fsyncDir after create(.drop)
      #    and fsyncDir after unlinking .idx/.dat strictly BEFORE unlinking .drop!
      gTargetDir = dir
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      s.dropSegment(1'u64, syncDir = false).get()
      setFsTraceHook(nil)

      var createDropIdx = -1
      var unlinkDropIdx = -1
      var lastDataDropOpIdx = -1
      var fsyncDirs: seq[int]
      for i, ev in gTrace:
        if ev.op == ffCreate and ev.relPath.endsWith(".drop"):
          createDropIdx = i
        elif ev.op == ffUnlink and ev.relPath.endsWith(".drop"):
          unlinkDropIdx = i
        elif ev.op == ffFsyncDir:
          fsyncDirs.add(i)
        elif (ev.op == ffUnlink and (ev.relPath.endsWith(".idx") or ev.relPath.endsWith(".dat"))) or
             (ev.op == ffRename and (ev.relPath.endsWith(".idx") or ev.relPath.endsWith(".dat"))):
          lastDataDropOpIdx = i
      check createDropIdx >= 0
      check lastDataDropOpIdx > createDropIdx
      check unlinkDropIdx > lastDataDropOpIdx
      # Must have at least one fsyncDir between create(.drop) and data drop,
      # AND one fsyncDir between data drop and unlink(.drop)!
      var hasPreBarrier = false
      var hasPostBarrier = false
      for idx in fsyncDirs:
        if idx > createDropIdx and idx < lastDataDropOpIdx:
          hasPreBarrier = true
        if idx > lastDataDropOpIdx and idx < unlinkDropIdx:
          hasPostBarrier = true
      check hasPreBarrier
      check hasPostBarrier

      # 2. If Step A fsyncDir fails on a live segment, rollback MUST fsyncDir the
      #    unlinked .drop (otherwise failing rollback keeps segment pending drop).
      let loc2 = s.append(2'u64, "live-seg-2").get()
      armFault(dir, ffFsyncDir, after = 1, kind = cowIo)
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      let failDrop = s.dropSegment(2'u64, syncDir = false)
      let tr = gTrace
      resetHooks()
      check failDrop.isErr and failDrop.error.kind == cowIo
      var rbUnlink = -1
      var rbDirSync = -1
      for i, ev in tr:
        if ev.op == ffUnlink and ev.relPath.endsWith(".drop"):
          rbUnlink = i
        elif ev.op == ffFsyncDir and rbUnlink >= 0 and rbDirSync < 0:
          rbDirSync = i
      check rbUnlink >= 0 and rbDirSync > rbUnlink
      check s.readString(loc2).get() == "live-seg-2"
    runDropBarrierTest()

  test "Collection.del and forceDelete honor flushNow=true on missing keys and reject poisoned WAL":
    proc runColFlushTest() =
      let dir = getTempDir() / ("nim_cow_vopr_col_del_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        resetHooks()
        if dirExists(dir): removeDir(dir)
      type Rec = object
        tag: string
      wipeVolumeDir(dir).get()
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: v.close()
      let col = openCollection[Rec](v, "recs", indexes = @[
        indexDef[Rec]("by_tag", func(r: Rec): seq[string] = @[r.tag])
      ]).get()
      discard v.flush(sync = true).get()

      # Buffered write + missing-key del(flushNow=true, sync=true) MUST flush & sync!
      v.put("buffered", "val").get()
      check v.stats().pendingOps == 1
      check not col.del("missing", flushNow = true, sync = true).get()
      check v.stats().pendingOps == 0 and v.stats().walSynced

      v.put("buffered2", "val2").get()
      check not col.forceDelete("missing", flushNow = true, sync = true).get()
      check v.stats().pendingOps == 0 and v.stats().walSynced

      # Poison WAL via ffSync EIO: missing-key del/forceDelete with flushNow=true MUST fail!
      v.put("p", "1").get()
      discard v.flush(sync = false).get()
      armFault(dir, ffSync, after = 1, kind = cowIo, suffix = "wal.cow")
      check v.flush(sync = true).isErr
      resetHooks()
      check v.stats().walPoisoned
      check col.del("missing", flushNow = true, sync = true).isErr
      check col.forceDelete("missing", flushNow = true, sync = true).isErr
    runColFlushTest()

  test "all-zero unsealed .dat recovers cleanly on openSegmentStore while bit-flipped header fails":
    proc runAllZeroDatTest() =
      let dir = getTempDir() / ("nim_cow_vopr_allzero_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      createDir(dir)
      defer:
        if dirExists(dir): removeDir(dir)
      # Unsealed 128-byte all-zero file (ext4 data=writeback unwritten Sector 0):
      writeFile(dir / "seg_0000000000000001.dat", newString(128))
      block:
        let s = openSegmentStore(dir).get()
        defer: s.close()
        check s.listSegments().len == 0
        let loc = s.append(1'u64, "fresh-after-zero").get()
        check s.readString(loc).get() == "fresh-after-zero"
      # Non-zero corrupted header MUST still fail loudly with cowCorrupt!
      # Both header slots are bad, so no valid identity remains.
      var bad = readFile(dir / "seg_0000000000000001.dat")
      bad[0] = 'X'
      bad[SegHeaderSize div 2] = 'X'
      writeFile(dir / "seg_0000000000000001.dat", bad)
      let failOpen = openSegmentStore(dir)
      check failOpen.isErr and failOpen.error.kind == cowCorrupt
    runAllZeroDatTest()

# --- Milestone 1: crash-atomic installs, batched replication, OOM atomicity ---

proc m1DirFiles(dir: string): Table[string, seq[byte]] =
  for kind, p in walkDir(dir):
    if kind == pcFile:
      let name = extractFilename(p)
      if name != ".lock":
        result[name] = cowBytes(readFile(p))

proc m1FailCap777(cap: uint64): bool {.gcsafe, raises: [].} =
  cap == 777'u64

proc m1FailCap0(cap: uint64): bool {.gcsafe, raises: [].} =
  cap == 0'u64

proc m1CountOps(op: FsFaultOp, relPath: string): int =
  for ev in gTrace:
    if ev.op == op and ev.relPath == relPath:
      inc result

suite "Crash-atomic installs, batched replication, OOM atomicity, and pre-append hooks":
  test "#3 applySnapshot(allowRollback) on a WAL-only seq-10 volume lands on seq 10 or seq 8 at every crash point":
    let baseDir = getTempDir() / ("nim_cow_m1_rollback_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    let srcDir = baseDir / "lead"
    wipeVolumeDir(srcDir).get()
    let lead = openVolume(srcDir, VolumeConfig(durability: durManual)).get()
    let side = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: side.close()
    for i in 1 .. 10:
      lead.put("k", "v" & $i).get()
      lead.put("n" & $i, $i).get()
      check lead.flush(sync = true).get() == uint64(i)
    check not fileExists(srcDir / "snapshot.cow")
    check side.applyFrames(lead.exportFrames().get().bytes, stopAtSeq = 8'u64).get() == 8
    discard side.compact().get()
    let snap8 = side.exportSnapshot().get()
    check snap8.snapSeq == 8'u64
    let lin = lead.stats().lineageId
    let initial = m1DirFiles(srcDir)
    gTargetDir = srcDir
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    check lead.applySnapshot(snap8.bytes, allowRollback = true).get() == 8'u64
    setFsTraceHook(nil)
    check lead.readString("k").get() == "v8" and not lead.exists("n9").get()
    lead.close()
    check not fileExists(srcDir / "rollback.cow") and not fileExists(srcDir / "rollback.cow.tmp")

    proc stateSeq(v: Volume): int =
      ## Returns 8 or 10 for an exact state, and -1 for any other state.
      let k = v.readString("k")
      if k.isErr:
        return -1
      let s = if k.value == "v10": 10 elif k.value == "v8": 8 else: -1
      if s < 0:
        return -1
      for i in 1 .. 10:
        if v.exists("n" & $i).get() != (i <= s):
          return -1
      s

    let images = synthesizeCrashImages(gTrace, initial)
    check images.len >= 8
    var seen8 = 0
    var seen10 = 0
    let crashDir = baseDir / "probe"
    for img in images:
      materializeDir(crashDir, img)
      let rv = openVolume(crashDir, VolumeConfig(durability: durManual))
      check rv.isOk
      if rv.isOk:
        let v = rv.value
        let s = stateSeq(v)
        check s in [8, 10]
        check v.stats().lineageId == lin
        check v.stats().durableFrameSeq == uint64(max(s, 0))
        if s == 8: inc seen8
        if s == 10: inc seen10
        v.close()
        # Recovery finished any committed install, so no install file remains.
        check not fileExists(crashDir / "rollback.cow")
        check not fileExists(crashDir / "rollback.cow.tmp")
        let again = openVolume(crashDir, VolumeConfig(durability: durManual)).get()
        check stateSeq(again) == s
        again.close()
    check seen8 > 0 and seen10 > 0

  test "#3 a history-changing applySnapshot lands on the old or the new history at every crash point":
    let baseDir = getTempDir() / ("nim_cow_m1_newhist_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: leader.close()
    for i in 1 .. 5:
      leader.put("a" & $i, $i).get()
      discard leader.flush().get()
    discard leader.compact().get()
    let snapA = leader.exportSnapshot().get()
    let dstDir = baseDir / "dst"
    wipeVolumeDir(dstDir).get()
    let dst = openVolume(dstDir, VolumeConfig(durability: durManual)).get()
    for i in 1 .. 3:
      dst.put("b" & $i, $i).get()
      discard dst.flush().get()
    let linB = dst.stats().lineageId
    let linA = leader.stats().lineageId
    check linA != linB
    let initial = m1DirFiles(dstDir)
    gTargetDir = dstDir
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    check dst.applySnapshot(snapA.bytes, sync = false).get() == 5'u64
    setFsTraceHook(nil)
    check dst.stats().lineageId == linA
    dst.close()
    let images = synthesizeCrashImages(gTrace, initial)
    var seenOld = 0
    var seenNew = 0
    let crashDir = baseDir / "probe"
    for img in images:
      materializeDir(crashDir, img)
      let rv = openVolume(crashDir, VolumeConfig(durability: durManual))
      check rv.isOk
      if rv.isOk:
        let v = rv.value
        let isOld = v.exists("b3").get() and not v.exists("a1").get() and v.stats().lineageId == linB
        let isNew = v.exists("a5").get() and not v.exists("b1").get() and v.stats().lineageId == linA
        check isOld or isNew
        if isOld: inc seenOld
        if isNew: inc seenNew
        v.close()
    check seenOld > 0 and seenNew > 0

  test "#3 an install that fails after its commit point is finished by compact() or by reopen":
    let baseDir = getTempDir() / ("nim_cow_m1_rbfail_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    for finishBySave in [true, false]:
      let dir = baseDir / ("v_" & $finishBySave)
      wipeVolumeDir(dir).get()
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      let side = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      for i in 1 .. 10:
        v.put("k", "v" & $i).get()
        v.put("n" & $i, $i).get()
        discard v.flush().get()
      discard side.applyFrames(v.exportFrames().get().bytes, stopAtSeq = 8'u64).get()
      discard side.compact().get()
      let snap8 = side.exportSnapshot().get()
      side.close()
      armFault(dir, ffTruncate, suffix = "wal.cow")
      let r = v.applySnapshot(snap8.bytes, allowRollback = true)
      let fired = gFailTriggered
      resetHooks()
      check r.isErr and fired
      check fileExists(dir / "rollback.cow")
      # Live RAM shows the committed image, and WAL writes wait for the repair.
      check v.readString("k").get() == "v8" and not v.exists("n9").get()
      check v.stats().walPoisoned
      check v.flush().isErr
      if finishBySave:
        v.put("after", "x").get()
        check v.compact().isOk
        check not fileExists(dir / "rollback.cow")
      v.close()
      let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
      check re.readString("k").get() == "v8" and not re.exists("n9").get()
      check re.exists("after").get() == finishBySave
      check not fileExists(dir / "rollback.cow")
      re.close()

  test "#7 createDir syncs each new ancestor and returns fsyncDir errors":
    let base = getTempDir() / ("nim_cow_m1_mkdir_" & $getCurrentProcessId())
    if dirExists(base): removeDir(base)
    createDir(base)
    defer:
      resetHooks()
      if dirExists(base): removeDir(base)
    let target = base / "a" / "b" / "vol"
    armFault(base, ffFsyncDir, after = 1)
    let r = openVolume(target, VolumeConfig(durability: durManual))
    let fired = gFailTriggered
    resetHooks()
    check r.isErr and r.error.kind == cowIo and fired
    removeDir(base / "a")
    gTargetDir = base
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    let v = openVolume(target, VolumeConfig(durability: durManual)).get()
    setFsTraceHook(nil)
    v.close()
    var synced: seq[string]
    for ev in gTrace:
      if ev.op == ffFsyncDir:
        synced.add(ev.relPath)
    check extractFilename(base) in synced
    check "a" in synced and ("a" / "b") in synced
    let segTarget = base / "c" / "d" / "segs"
    armFault(base, ffFsyncDir, after = 2)
    let sr = openSegmentStore(segTarget)
    let segFired = gFailTriggered
    resetHooks()
    check sr.isErr and sr.error.kind == cowIo and segFired

  test "#9 applyFrames appends a whole batch with one write and one fsync":
    let fdir = getTempDir() / ("nim_cow_m1_batch_" & $getCurrentProcessId())
    if dirExists(fdir): removeDir(fdir)
    defer:
      resetHooks()
      if dirExists(fdir): removeDir(fdir)
    let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: leader.close()
    for i in 1 .. 6:
      leader.put("k" & $i, $i).get()
      discard leader.flush().get()
    wipeVolumeDir(fdir).get()
    let f = openVolume(fdir, VolumeConfig(durability: durManual)).get()
    defer: f.close()
    gTargetDir = fdir
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    check f.applyFrames(leader.exportFrames().get().bytes).get() == 6
    setFsTraceHook(nil)
    check m1CountOps(ffWrite, "wal.cow") == 1
    check m1CountOps(ffSync, "wal.cow") == 1
    check f.stats().durableFrameSeq == 6'u64
    for i in 7 .. 9:
      leader.put("k" & $i, $i).get()
      discard leader.flush().get()
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    check f.applyFrames(leader.exportFrames(sinceSeq = 6'u64).get().bytes, sync = false).get() == 3
    setFsTraceHook(nil)
    check m1CountOps(ffWrite, "wal.cow") == 1
    check m1CountOps(ffSync, "wal.cow") == 0
    check f.stats().writtenFrameSeq == 9'u64 and f.stats().durableFrameSeq == 6'u64
    check f.flush(sync = true).get() == 9'u64
    check f.stats().durableFrameSeq == 9'u64
    # A failed write leaves the follower unchanged, and a retry applies.
    for i in 10 .. 11:
      leader.put("k" & $i, $i).get()
      discard leader.flush().get()
    let tail = leader.exportFrames(sinceSeq = 9'u64).get().bytes
    let walBefore = f.stats().walBytes
    armFault(fdir, ffWrite, suffix = "wal.cow")
    let bad = f.applyFrames(tail)
    let fired = gFailTriggered
    resetHooks()
    check bad.isErr and fired
    check f.stats().writtenFrameSeq == 9'u64 and f.stats().walBytes == walBefore
    check not f.exists("k10").get()
    check f.applyFrames(tail).get() == 2
    check f.readString("k11").get() == "11"

  test "#10 batch commits reserve every block first: an allocation failure changes nothing":
    let baseDir = getTempDir() / ("nim_cow_m1_oom_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    setArenaAllocFaultHook(m1FailCap777)
    defer:
      setArenaAllocFaultHook(nil)
      if dirExists(baseDir): removeDir(baseDir)
    let big = newSeq[byte](777)
    proc batch3(): WriteBatch =
      result.put("a", newSeq[byte](10))
      result.put("b", big)
      result.put("c", newSeq[byte](5))
    template checkUntouched(v: Volume, before: CowStats) =
      let now = v.stats()
      check not v.exists("a").get() and not v.exists("b").get() and not v.exists("c").get()
      check now.pendingOps == before.pendingOps and now.writtenFrameSeq == before.writtenFrameSeq
      check now.walBytes == before.walBytes and now.liveKeys == before.liveKeys
    # 1. RAM volume, buffered commit.
    block:
      let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: v.close()
      v.put("seed", "s").get()
      let before = v.stats()
      check v.commit(batch3()).error.kind == cowFull
      checkUntouched(v, before)
    # 2-5. Disk volumes: buffered, flushNow + sync (group commit), flushNow
    #      without sync, and durSync.
    for mode in 0 .. 3:
      let dir = baseDir / ("disk_" & $mode)
      wipeVolumeDir(dir).get()
      let v = openVolume(dir, VolumeConfig(durability: if mode == 3: durSync else: durManual)).get()
      v.put("seed", "s").get()
      discard v.flush().get()
      let before = v.stats()
      let r =
        case mode
        of 0: v.commit(batch3())
        of 1: v.commit(batch3(), flushNow = true, sync = true)
        of 2: v.commit(batch3(), flushNow = true, sync = false)
        else: v.commit(batch3())
      check r.isErr and r.error.kind == cowFull
      checkUntouched(v, before)
      v.close()
      let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
      check re.exists("seed").get() and not re.exists("a").get() and not re.exists("b").get()
      re.close()
    # 6. Transaction commit with flushNow.
    block:
      wipeVolumeDir(baseDir / "tx").get()
      let v = openVolume(baseDir / "tx", VolumeConfig(durability: durManual)).get()
      defer: v.close()
      let before = v.stats()
      let tx = v.beginTx().get()
      tx.put("a", newSeq[byte](10))
      tx.put("b", big)
      check tx.commit(flushNow = true).error.kind == cowFull
      check not tx.committed
      checkUntouched(v, before)
    # 7-8. Single put and patch with durSync.
    block:
      wipeVolumeDir(baseDir / "sow1").get()
      let v = openVolume(baseDir / "sow1").get()
      defer: v.close()
      v.put("p", newSeq[byte](700)).get()
      let before = v.stats()
      check v.put("b", big).error.kind == cowFull
      check v.patch("p", 770, newSeq[byte](7)).error.kind == cowFull
      let now = v.stats()
      check now.writtenFrameSeq == before.writtenFrameSeq and now.walBytes == before.walBytes
      check v.readBytes("p").get().len == 700 and not v.exists("b").get()
    # 8b. C02-02: first empty value of a durBuffered volume reserves block before WAL append.
    block:
      let edir = baseDir / "empty_buffered"
      setArenaAllocFaultHook(nil)
      wipeVolumeDir(edir).get()
      let v = openVolume(edir, VolumeConfig(durability: durBuffered)).get()
      v.put("seed", "s").get()
      let before = v.stats()
      setArenaAllocFaultHook(m1FailCap0)
      let r = v.put("e", "")
      setArenaAllocFaultHook(nil)
      check r.isErr and r.error.kind == cowFull
      let now = v.stats()
      check now.writtenFrameSeq == before.writtenFrameSeq and now.walBytes == before.walBytes
      check not v.exists("e").get()
      v.closeChecked().get()
      let re = openVolume(edir, VolumeConfig(durability: durManual)).get()
      check re.exists("seed").get() and not re.exists("e").get()
      re.close()
      setArenaAllocFaultHook(m1FailCap777)
    # 9. applyFrames.
    block:
      setArenaAllocFaultHook(nil)
      let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: leader.close()
      leader.put("x", "1").get()
      discard leader.flush().get()
      leader.put("b", big).get()
      discard leader.flush().get()
      setArenaAllocFaultHook(m1FailCap777)
      wipeVolumeDir(baseDir / "follow").get()
      let f = openVolume(baseDir / "follow", VolumeConfig(durability: durManual)).get()
      defer: f.close()
      let before = f.stats()
      check f.applyFrames(leader.exportFrames().get().bytes).error.kind == cowFull
      let now = f.stats()
      check now.writtenFrameSeq == before.writtenFrameSeq and now.walBytes == before.walBytes
      check not f.exists("x").get()
      setArenaAllocFaultHook(nil)
      check f.applyFrames(leader.exportFrames().get().bytes).get() == 2
      check f.readBytes("b").get().len == 777
    # 10. B02-01: applyFrames with the large value in the FIRST frame of a multi-frame stream.
    block:
      setArenaAllocFaultHook(nil)
      let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: leader.close()
      leader.put("b", big).get()
      discard leader.flush().get()
      leader.put("x", "1").get()
      discard leader.flush().get()
      let stream = leader.exportFrames().get().bytes
      let fdir = baseDir / "follow_first"
      wipeVolumeDir(fdir).get()
      let f = openVolume(fdir, VolumeConfig(durability: durManual)).get()
      setArenaAllocFaultHook(m1FailCap777)
      check f.applyFrames(stream).error.kind == cowFull
      check not f.exists("b").get() and not f.exists("x").get()
      setArenaAllocFaultHook(nil)
      check f.applyFrames(stream).get() == 2
      check getFileSize(fdir / "wal.cow") == int64(stream.len)
      f.closeChecked().get()
      let re = openVolume(fdir, VolumeConfig(durability: durManual))
      check re.isOk
      if re.isOk:
        check re.value.readBytes("b").get().len == 777
        check re.value.get("x").get() == "1"
        re.value.close()

# --- Milestone 2: read-only opens, hot backup, and streaming installs --------

proc m2CopyFile(src, dst: string) =
  writeFile(dst, readFile(src))

suite "Syscall and crash properties: read-only opens, hot backup, streaming installs":
  test "a read-only Volume and SegmentStore issue zero file-changing syscalls (open, read, verify, backup, close)":
    let baseDir = getTempDir() / ("nim_cow_m2_rotrace_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    let vDir = baseDir / "vol"
    let sDir = baseDir / "seg"
    block:
      wipeVolumeDir(vDir).get()
      let v = openVolume(vDir, VolumeConfig(durability: durManual)).get()
      v.put("a", "1").get()
      discard v.compact().get()
      v.put("b", "2").get()
      v.closeChecked().get()
      wipeSegmentStoreDir(sDir).get()
      let s = openSegmentStore(sDir).get()
      discard s.append(1'u64, "x").get()
      s.sealSegment(1'u64).get()
      discard s.append(2'u64, "y").get()
      s.writeMeta("m", "v").get()
      s.crash(corruptSegId = 2'u64, corruptTail = true).get()
      s.close()
    # Torn tails, leftover temp files and a pending drop: a writer would change each.
    writeFile(vDir / "wal.cow", readFile(vDir / "wal.cow") & "torn")
    writeFile(vDir / "wal.cow.tmp", "x")
    writeFile(sDir / "meta_t.meta.tmp", "x")
    writeFile(sDir / "seg_0000000000000001.drop", "")
    gTargetDir = baseDir
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    block:
      let v = openVolumeReadOnly(vDir).get()
      check v.readString("b").get() == "2"
      check v.verify().isOk
      check v.backupTo(getTempDir() / ("nim_cow_m2_rotrace_bk_" & $getCurrentProcessId())).isOk
      v.closeChecked().get()
      let s = openSegmentStoreReadOnly(sDir).get()
      check s.listSegments() == @[2'u64]
      check s.verify().isOk
      s.closeChecked().get()
    setFsTraceHook(nil)
    removeFile(getTempDir() / ("nim_cow_m2_rotrace_bk_" & $getCurrentProcessId()))
    check gTrace.len == 0

  test "backupTo without unflushed writes issues zero syscalls in the volume directory":
    let baseDir = getTempDir() / ("nim_cow_m2_bktrace_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    let vDir = baseDir / "vol"
    wipeVolumeDir(vDir).get()
    let v = openVolume(vDir, VolumeConfig(durability: durManual)).get()
    defer: v.close()
    for i in 1 .. 20:
      v.put("k" & $i, "v" & $i).get()
    discard v.flush().get()
    gTargetDir = vDir
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    check v.backupTo(baseDir / "image.cow").get() == 1'u64
    setFsTraceHook(nil)
    check gTrace.len == 0

  test "applySnapshotFromFile(allowRollback) lands on the old or the new state at every crash point":
    let baseDir = getTempDir() / ("nim_cow_m2_ffrollback_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    createDir(baseDir)
    let srcDir = baseDir / "lead"
    wipeVolumeDir(srcDir).get()
    let lead = openVolume(srcDir, VolumeConfig(durability: durManual)).get()
    let side = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: side.close()
    for i in 1 .. 10:
      lead.put("k", "v" & $i).get()
      lead.put("n" & $i, $i).get()
      check lead.flush(sync = true).get() == uint64(i)
    check side.applyFrames(lead.exportFrames().get().bytes, stopAtSeq = 8'u64).get() == 8
    let img = baseDir / "seq8.cow"
    check side.backupTo(img).get() == 8'u64
    let lin = lead.stats().lineageId
    let initial = m1DirFiles(srcDir)
    gTargetDir = srcDir
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    check lead.applySnapshotFromFile(img, allowRollback = true).get() == 8'u64
    setFsTraceHook(nil)
    check lead.readString("k").get() == "v8" and not lead.exists("n9").get()
    lead.close()
    check not fileExists(srcDir / "rollback.cow") and not fileExists(srcDir / "rollback.cow.tmp")

    proc stateSeq(v: Volume): int =
      let k = v.readString("k")
      if k.isErr:
        return -1
      let s = if k.value == "v10": 10 elif k.value == "v8": 8 else: -1
      if s < 0:
        return -1
      for i in 1 .. 10:
        if v.exists("n" & $i).get() != (i <= s):
          return -1
      s

    let images = synthesizeCrashImages(gTrace, initial)
    check images.len >= 8
    var seen8 = 0
    var seen10 = 0
    let crashDir = baseDir / "probe"
    for imgFiles in images:
      materializeDir(crashDir, imgFiles)
      let rv = openVolume(crashDir, VolumeConfig(durability: durManual))
      check rv.isOk
      if rv.isOk:
        let v = rv.value
        let s = stateSeq(v)
        check s in [8, 10]
        check v.stats().lineageId == lin
        if s == 8: inc seen8
        if s == 10: inc seen10
        v.close()
        check not fileExists(crashDir / "rollback.cow")
    check seen8 > 0 and seen10 > 0

  test "a history-changing applySnapshotFromFile lands on the old or the new history at every crash point":
    let baseDir = getTempDir() / ("nim_cow_m2_ffhist_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    createDir(baseDir)
    let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: leader.close()
    for i in 1 .. 5:
      leader.put("a" & $i, $i).get()
      discard leader.flush().get()
    let img = baseDir / "a.cow"
    check leader.backupTo(img).get() == 5'u64
    let dstDir = baseDir / "dst"
    wipeVolumeDir(dstDir).get()
    let dst = openVolume(dstDir, VolumeConfig(durability: durManual)).get()
    for i in 1 .. 3:
      dst.put("b" & $i, $i).get()
      discard dst.flush().get()
    let linB = dst.stats().lineageId
    let linA = leader.stats().lineageId
    check linA != linB
    let initial = m1DirFiles(dstDir)
    gTargetDir = dstDir
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    check dst.applySnapshotFromFile(img, sync = false).get() == 5'u64
    setFsTraceHook(nil)
    dst.close()
    var seenOld = 0
    var seenNew = 0
    let crashDir = baseDir / "probe"
    for imgFiles in synthesizeCrashImages(gTrace, initial):
      materializeDir(crashDir, imgFiles)
      let rv = openVolume(crashDir, VolumeConfig(durability: durManual))
      check rv.isOk
      if rv.isOk:
        let v = rv.value
        let isOld = v.exists("b3").get() and not v.exists("a1").get() and v.stats().lineageId == linB
        let isNew = v.exists("a5").get() and not v.exists("b1").get() and v.stats().lineageId == linA
        check isOld or isNew
        if isOld: inc seenOld
        if isNew: inc seenNew
        v.close()
    check seenOld > 0 and seenNew > 0

  test "applySnapshotFromFile that fails after its commit point is finished by compact() or by reopen":
    let baseDir = getTempDir() / ("nim_cow_m2_fffail_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    createDir(baseDir)
    for finishBySave in [true, false]:
      let dir = baseDir / ("v_" & $finishBySave)
      wipeVolumeDir(dir).get()
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      let side = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      for i in 1 .. 10:
        v.put("k", "v" & $i).get()
        v.put("n" & $i, $i).get()
        discard v.flush().get()
      discard side.applyFrames(v.exportFrames().get().bytes, stopAtSeq = 8'u64).get()
      let img = baseDir / ("seq8_" & $finishBySave & ".cow")
      check side.backupTo(img).get() == 8'u64
      side.close()
      armFault(dir, ffTruncate, suffix = "wal.cow")
      let r = v.applySnapshotFromFile(img, allowRollback = true)
      let fired = gFailTriggered
      resetHooks()
      check r.isErr and fired
      check fileExists(dir / "rollback.cow")
      check v.readString("k").get() == "v8" and not v.exists("n9").get()
      check v.stats().walPoisoned
      if finishBySave:
        v.put("after", "x").get()
        check v.compact().isOk
        check not fileExists(dir / "rollback.cow")
      v.close()
      let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
      check re.readString("k").get() == "v8" and not re.exists("n9").get()
      check re.exists("after").get() == finishBySave
      check not fileExists(dir / "rollback.cow")
      re.close()

  test "a forward install after an unfinished committed install finishes the old one first, so reopen keeps the newer image":
    let baseDir = getTempDir() / ("nim_cow_m2_pendingfwd_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    createDir(baseDir)
    for fromFile in [false, true]:
      let dir = baseDir / ("v_" & $fromFile)
      wipeVolumeDir(dir).get()
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      let side = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      for i in 1 .. 10:
        v.put("k", "v" & $i).get()
        discard v.flush().get()
      discard side.applyFrames(v.exportFrames().get().bytes, stopAtSeq = 6'u64).get()
      let img6 = baseDir / ("seq6_" & $fromFile & ".cow")
      check side.backupTo(img6).get() == 6'u64
      # Leave the rollback install of seq 6 committed but unfinished.
      armFault(dir, ffTruncate, suffix = "wal.cow")
      check v.applySnapshotFromFile(img6, allowRollback = true).isErr
      resetHooks()
      check fileExists(dir / "rollback.cow")
      # Install a newer image of the same history (seq 9) on top.
      side.put("k", "side-v9").get()
      check side.flush().get() == 7'u64
      side.put("k", "side-v9b").get()
      discard side.flush().get()
      side.put("k", "side-v9c").get()
      check side.flush().get() == 9'u64
      let img9 = baseDir / ("seq9_" & $fromFile & ".cow")
      check side.backupTo(img9).get() == 9'u64
      side.close()
      let r =
        if fromFile: v.applySnapshotFromFile(img9)
        else: v.applySnapshot(cowBytes(readFile(img9)))
      check r.get() == 9'u64
      check not fileExists(dir / "rollback.cow")
      check v.readString("k").get() == "side-v9c"
      v.close()
      let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
      check re.readString("k").get() == "side-v9c"
      check re.stats().writtenFrameSeq == 9'u64
      re.close()

# --- Cold audit: rollback install, forward install, durable sequence, dirs ---

type AuditFault = object
  op: FsFaultOp
  suffix: string ## Relative path of the target. Empty matches any path.
  used: bool

var gAuditFaults: seq[AuditFault]
var gAuditFired: int

proc auditFaultHook(
    op: FsFaultOp, path: string, extra: string, arg: int64
): Result[void, CowError] {.gcsafe, raises: [].} =
  ## Fails the first call of each armed `(op, suffix)` once.
  {.cast(gcsafe).}:
    if gTargetDir.len == 0 or not (path.len >= gTargetDir.len and path[0 ..< gTargetDir.len] == gTargetDir):
      return ok()
    for i in 0 ..< gAuditFaults.len:
      if not gAuditFaults[i].used and gAuditFaults[i].op == op and
          (gAuditFaults[i].suffix.len == 0 or relOf(gTargetDir, path) == gAuditFaults[i].suffix):
        gAuditFaults[i].used = true
        inc gAuditFired
        return err(cowErr(cowIo, "injected " & $op & " failure on " & relOf(gTargetDir, path)))
  ok()

proc armAuditFaults(dir: string, faults: openArray[(FsFaultOp, string)]) =
  gTargetDir = dir
  gAuditFaults.setLen(0)
  gAuditFired = 0
  for f in faults:
    gAuditFaults.add(AuditFault(op: f[0], suffix: f[1]))
  setFsFaultHook(auditFaultHook)

proc auditVolumeAt10(dir: string): tuple[v: Volume, snap8: seq[byte]] =
  ## A disk volume at seq 10 (`k = v10`, keys `n1..n10`) and a seq-8 image of
  ## the same history.
  wipeVolumeDir(dir).get()
  let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
  let side = openMemoryVolume(VolumeConfig(durability: durManual)).get()
  defer: side.close()
  for i in 1 .. 10:
    v.put("k", "v" & $i).get()
    v.put("n" & $i, $i).get()
    discard v.flush(sync = true).get()
  discard side.applyFrames(v.exportFrames().get().bytes, stopAtSeq = 8'u64).get()
  discard side.compact().get()
  (v, side.exportSnapshot().get().bytes)

proc auditSeqOf(v: Volume): int =
  ## Returns 8 or 10 for an exact state of `auditVolumeAt10`, else -1.
  let k = v.readString("k")
  if k.isErr:
    return -1
  let s = if k.value == "v10": 10 elif k.value == "v8": 8 else: -1
  if s < 0:
    return -1
  for i in 1 .. 10:
    if v.exists("n" & $i).get() != (i <= s):
      return -1
  s

proc firstTraceIdx(op: FsFaultOp, relPath: string, fromIdx = 0): int =
  result = -1
  for i in fromIdx ..< gTrace.len:
    if gTrace[i].op == op and (relPath.len == 0 or gTrace[i].relPath == relPath):
      return i

suite "Crash-safe installs, durable sequence and directory syncs":
  test "#1 a failed rename of rollback.cow to snapshot.cow keeps rollback.cow, and a reopen installs it":
    let baseDir = getTempDir() / ("nim_cow_audit1_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    let dir = baseDir / "v"
    var (v, snap8) = auditVolumeAt10(dir)
    # The install renames `rollback.cow.tmp` to `rollback.cow` first, then
    # (after the WAL is empty) `rollback.cow` to `snapshot.cow`.
    armAuditFaults(dir, [(ffRename, "rollback.cow")])
    let r = v.applySnapshot(snap8, allowRollback = true)
    let fired = gAuditFired
    resetHooks()
    check r.isErr and fired == 1
    # The committed image survives the failed rename.
    check fileExists(dir / "rollback.cow")
    check getFileSize(dir / "wal.cow") == 0
    # A power loss now keeps exactly these files. Reopen them elsewhere.
    let probe = baseDir / "probe"
    materializeDir(probe, m1DirFiles(dir))
    block:
      let re = openVolume(probe, VolumeConfig(durability: durManual)).get()
      check auditSeqOf(re) == 8
      check not fileExists(probe / "rollback.cow")
      re.close()
    v.close()
    let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: re.close()
    check auditSeqOf(re) == 8
    check not fileExists(dir / "rollback.cow")

  test "#2 a failed commit-point sync whose cleanup also fails never empties the WAL":
    let baseDir = getTempDir() / ("nim_cow_audit2_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    for finishBySave in [true, false]:
      let dir = baseDir / ("v_" & $finishBySave)
      var (v, snap8) = auditVolumeAt10(dir)
      let walBefore = readFile(dir / "wal.cow")
      armAuditFaults(dir, [(ffFsyncDir, ""), (ffUnlink, "rollback.cow")])
      let r = v.applySnapshot(snap8, allowRollback = true)
      let fired = gAuditFired
      resetHooks()
      check r.isErr and fired == 2
      # The name `rollback.cow` is possibly not durable, so the WAL stays.
      check readFile(dir / "wal.cow") == walBefore
      check fileExists(dir / "rollback.cow")
      # RAM shows the image that a reopen installs, and WAL writes wait.
      check auditSeqOf(v) == 8
      check v.stats().walPoisoned
      check v.flush(sync = true).isErr
      # Each file state that a crash can keep reopens to seq 10 or seq 8.
      for withRollback in [true, false]:
        var files = m1DirFiles(dir)
        if not withRollback:
          files.del("rollback.cow")
        let probe = baseDir / "probe"
        materializeDir(probe, files)
        let pv = openVolume(probe, VolumeConfig(durability: durManual)).get()
        check auditSeqOf(pv) == (if withRollback: 8 else: 10)
        pv.close()
      if finishBySave:
        v.put("after", "x").get()
        check v.compact().isOk
        check not fileExists(dir / "rollback.cow")
      v.close()
      let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
      check re.readString("k").get() == "v8" and not re.exists("n9").get()
      check re.exists("after").get() == finishBySave
      re.close()

  test "#2 a reopen syncs the directory before it empties the WAL of a pending rollback.cow":
    let baseDir = getTempDir() / ("nim_cow_audit2b_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    let dir = baseDir / "v"
    var (v, snap8) = auditVolumeAt10(dir)
    armAuditFaults(dir, [(ffTruncate, "wal.cow")])
    check v.applySnapshot(snap8, allowRollback = true).isErr
    resetHooks()
    check fileExists(dir / "rollback.cow")
    v.close()
    gTargetDir = dir
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
    setFsTraceHook(nil)
    defer: re.close()
    check auditSeqOf(re) == 8
    let syncIdx = firstTraceIdx(ffFsyncDir, "")
    let truncIdx = firstTraceIdx(ffTruncate, "wal.cow")
    check syncIdx >= 0 and truncIdx >= 0 and syncIdx < truncIdx

  test "#3 a forward applySnapshot(sync = false) syncs the directory after the snapshot rename and before the WAL shrinks":
    let baseDir = getTempDir() / ("nim_cow_audit3_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    let dir = baseDir / "f"
    wipeVolumeDir(dir).get()
    let f = openVolume(dir, VolumeConfig(durability: durManual)).get()
    for i in 1 .. 10:
      f.put("n" & $i, $i).get()
      discard f.flush(sync = true).get()
    # A leader of the same history at seq 12.
    let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: leader.close()
    discard leader.applyFrames(f.exportFrames().get().bytes).get()
    for i in 11 .. 12:
      leader.put("n" & $i, $i).get()
      discard leader.flush().get()
    discard leader.compact().get()
    let snap12 = leader.exportSnapshot().get()
    check snap12.snapSeq == 12'u64
    let initial = m1DirFiles(dir)
    gTargetDir = dir
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    check f.applySnapshot(snap12.bytes, sync = false).get() == 12'u64
    setFsTraceHook(nil)
    f.close()
    let renIdx = firstTraceIdx(ffRename, "snapshot.cow.tmp")
    check renIdx >= 0 and gTrace[renIdx].relExtra == "snapshot.cow"
    let syncIdx = firstTraceIdx(ffFsyncDir, "", renIdx + 1)
    let truncIdx = firstTraceIdx(ffTruncate, "wal.cow", renIdx + 1)
    check syncIdx > renIdx and truncIdx > syncIdx
    # No crash image loses one of the ten durable frames.
    let probe = baseDir / "probe"
    for img in synthesizeCrashImages(gTrace, initial):
      materializeDir(probe, img)
      let rv = openVolume(probe, VolumeConfig(durability: durManual))
      check rv.isOk
      if rv.isOk:
        let pv = rv.value
        for i in 1 .. 10:
          check pv.exists("n" & $i).get()
        pv.close()

  test "#4 applySnapshotFromFile refuses a source footer that changes after the verification pass":
    let baseDir = getTempDir() / ("nim_cow_audit4_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    createDir(baseDir)
    defer:
      setArenaAllocFaultHook(nil)
      if dirExists(baseDir): removeDir(baseDir)
    let src = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: src.close()
    for i in 1 .. 4:
      src.put("s" & $i, "src-" & $i).get()
      discard src.flush().get()
    discard src.compact().get()
    let srcPath = baseDir / "image.cow"
    check src.backupTo(srcPath).get() == 4'u64
    let image = readFile(srcPath)
    var mutatePath {.global.}: string
    mutatePath = srcPath
    proc flipFooterOnce(cap: uint64): bool {.gcsafe, raises: [].} =
      {.cast(gcsafe).}:
        if mutatePath.len > 0:
          try:
            var data = readFile(mutatePath)
            data[^1] = char(uint8(data[^1]) xor 0xFF'u8)
            writeFile(mutatePath, data)
          except CatchableError, IOError:
            discard
          mutatePath = ""
      false
    for mode in ["disk-forward", "disk-rollback", "ram"]:
      writeFile(srcPath, image)
      mutatePath = srcPath
      let dir = baseDir / mode
      if mode != "ram":
        wipeVolumeDir(dir).get()
      let dst =
        if mode == "ram": openMemoryVolume(VolumeConfig(durability: durManual)).get()
        else: openVolume(dir, VolumeConfig(durability: durManual)).get()
      if mode == "disk-rollback":
        for i in 1 .. 6:
          dst.put("d" & $i, $i).get()
          discard dst.flush(sync = true).get()
      setArenaAllocFaultHook(flipFooterOnce)
      let r = dst.applySnapshotFromFile(srcPath, allowRollback = mode == "disk-rollback")
      setArenaAllocFaultHook(nil)
      check mutatePath.len == 0
      check r.isErr and r.error.kind == cowCorrupt
      check not dst.exists("s1").get()
      if mode == "ram":
        dst.close()
        continue
      check dst.exists("d1").get() == (mode == "disk-rollback")
      check not fileExists(dir / "snapshot.cow.tmp") and not fileExists(dir / "rollback.cow.tmp")
      check not fileExists(dir / "rollback.cow")
      dst.close()
      # The directory reopens with its old state.
      let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
      check not re.exists("s1").get() and re.exists("d1").get() == (mode == "disk-rollback")
      re.close()
    # The same file installs once it is stable again.
    writeFile(srcPath, image)
    let ok1 = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: ok1.close()
    check ok1.applySnapshotFromFile(srcPath).get() == 4'u64
    check ok1.readString("s4").get() == "src-4"

  test "#19 flush(sync = true) promotes durableFrameSeq only after the directory sync succeeds":
    let dir = getTempDir() / ("nim_cow_audit19_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)
    wipeVolumeDir(dir).get()
    let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: v.close()
    v.put("a", "1").get()
    check v.flush(sync = false).get() == 1'u64
    check v.stats().durableFrameSeq == 0'u64
    armAuditFaults(dir, [(ffFsyncDir, "")])
    let r = v.flush(sync = true)
    let fired = gAuditFired
    resetHooks()
    check r.isErr and fired == 1
    # `wal.cow` was synced, but its name is possibly not durable.
    check v.stats().durableFrameSeq == 0'u64 and not v.stats().walSynced
    check v.exportFrames().get().lastSeq == 0'u64
    check v.flush(sync = true).get() == 1'u64
    check v.stats().durableFrameSeq == 1'u64 and v.stats().walSynced

  test "#33 a retry after a failed parent sync syncs the parent of an empty store directory again":
    let base = getTempDir() / ("nim_cow_audit33_" & $getCurrentProcessId())
    if dirExists(base): removeDir(base)
    createDir(base)
    defer:
      resetHooks()
      if dirExists(base): removeDir(base)
    for kind in ["volume", "segments"]:
      let target = base / kind / "a" / "store"
      # 1. A failed sync removes the empty directories that the open made.
      armAuditFaults(base, [(ffFsyncDir, "")])
      let failed =
        if kind == "volume": openVolume(target, VolumeConfig(durability: durManual)).isErr
        else: openSegmentStore(target).isErr
      resetHooks()
      check failed and gAuditFired == 1
      check not dirExists(base / kind)
      # 2. If the directories stay (for example the removal failed), the next
      #    open of the empty store syncs the parent again.
      createDir(target)
      gTargetDir = base
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      if kind == "volume":
        openVolume(target, VolumeConfig(durability: durManual)).get().close()
      else:
        openSegmentStore(target).get().close()
      setFsTraceHook(nil)
      check firstTraceIdx(ffFsyncDir, kind / "a") >= 0

  test "#34 deleteMeta(sync = true) and syncAll retry the directory sync of an earlier unlink":
    let dir = getTempDir() / ("nim_cow_audit34_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)
    wipeSegmentStoreDir(dir).get()
    let s = openSegmentStore(dir).get()
    defer: s.close()
    for useSyncAll in [false, true]:
      s.writeMeta("m", "body").get()
      armAuditFaults(dir, [(ffFsyncDir, "")])
      let r = s.deleteMeta("m", sync = true)
      let fired = gAuditFired
      resetHooks()
      check r.isErr and fired == 1
      check not fileExists(dir / "meta_m.meta")
      gTargetDir = dir
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      if useSyncAll:
        check s.syncAll().isOk
      else:
        # The file is already gone, and the retry still syncs the directory.
        check s.deleteMeta("m", sync = true).get() == false
      setFsTraceHook(nil)
      check firstTraceIdx(ffFsyncDir, "") >= 0
      # Once the sync succeeded, an absent name needs no new sync.
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      check s.deleteMeta("m", sync = true).get() == false
      setFsTraceHook(nil)
      check firstTraceIdx(ffFsyncDir, "") < 0

# --- Convergence audit: recovery, flush, install and segment repair faults ---

import std/importutils
import ../cow/private/cmem
import ../cow/private/wal

var gConvProbeVol: Volume
var gConvProbeOn = false
var gConvDurableAtDirSync: seq[uint64]

proc convDurableProbeHook(
    op: FsFaultOp, path: string, extra: string, arg: int64
): Result[void, CowError] {.gcsafe, raises: [].} =
  ## Records `durableFrameSeq` at each directory sync, then runs the armed
  ## audit faults.
  {.cast(gcsafe).}:
    if gConvProbeOn and op == ffFsyncDir:
      gConvDurableAtDirSync.add(gConvProbeVol.stats().durableFrameSeq)
  auditFaultHook(op, path, extra, arg)

proc liveFileSize(path: string): int64 =
  ## Queries the live file size via an open handle. On Windows NTFS,
  ## `std/os.getFileSize(path)` uses `FindFirstFileW` (directory index cache),
  ## which can report a stale size for an open, un-fsynced file.
  let f = open(path, fmRead)
  defer: f.close()
  f.getFileSize()

var gConvMetaStore: SegmentStore
var gConvMetaVerify: seq[CowErrorKind]
var gConvMetaVerifyOk = 0
when defined(windows) and compileOption("threads"):
  var gConvMetaStart: Atomic[bool]

  proc convWinVerifyWorker(storeId: uint32) {.thread.} =
    while not gConvMetaStart.load(moAcquire):
      sleep(1)
    let sr = segmentStoreById(storeId)
    if sr.isErr:
      {.cast(gcsafe).}:
        gConvMetaVerify.add(sr.error.kind)
      return
    let r = sr.value.verify()
    {.cast(gcsafe).}:
      if r.isOk:
        inc gConvMetaVerifyOk
      else:
        gConvMetaVerify.add(r.error.kind)

proc convVerifyAfterMetaUnlink(
    op: FsFaultOp, path: string, data: openArray[byte], extra: string, arg: int64
) {.gcsafe, raises: [].} =
  ## Runs `verify` just after the unlink of a metadata file, before
  ## `deleteMeta` continues. On Windows, `deleteMeta` holds the reader drain
  ## across the unlink, so we trigger a concurrent thread instead of calling
  ## `verify` synchronously on the thread that holds the lock.
  {.cast(gcsafe).}:
    if op == ffUnlink and path.endsWith("meta_m.meta"):
      when defined(windows) and compileOption("threads"):
        gConvMetaStart.store(true, moRelease)
      elif not defined(windows):
        let r = gConvMetaStore.verify()
        if r.isOk:
          inc gConvMetaVerifyOk
        else:
          gConvMetaVerify.add(r.error.kind)

var gConvReadStore: SegmentStore
var gConvReadAt = -1'i64
var gConvReadBusy = false
var gConvReadPay = ""
var gConvReadNewLoc: SegmentLoc
var gConvReadFired = 0
when defined(windows) and compileOption("threads"):
  var gConvWinRepairStart: Atomic[bool]

  proc convWinRepairWorker(args: tuple[storeId: uint32, pay: string]) {.thread.} =
    while not gConvWinRepairStart.load(moAcquire):
      sleep(1)
    let sr = segmentStoreById(args.storeId)
    if sr.isErr:
      return
    let s = sr.value
    let ir = s.recoverSegment(1'u64)
    if ir.isOk and ir.value.truncatedTail:
      let ar = s.append(1'u64, args.pay)
      if ar.isOk:
        {.cast(gcsafe).}:
          gConvReadNewLoc = ar.value
          inc gConvReadFired

  proc convWinRepairOnRead(path: string, offset: int64, length: int) {.gcsafe, raises: [].} =
    {.cast(gcsafe).}:
      if gConvReadAt < 0 or offset != gConvReadAt or
          not path.endsWith("seg_0000000000000001.dat"):
        return
      gConvReadAt = -1
      gConvWinRepairStart.store(true, moRelease)

proc convRepairOnRead(path: string, offset: int64, length: int) {.gcsafe, raises: [].} =
  ## At the armed offset of segment 1, just before the read: a scan from
  ## offset 0 cuts the bad tail and adds 1 to `tailTruncCount`, and an append
  ## puts a new record at that offset.
  {.cast(gcsafe).}:
    if gConvReadBusy or gConvReadAt < 0 or offset != gConvReadAt or
        not path.endsWith("seg_0000000000000001.dat"):
      return
    gConvReadBusy = true
    gConvReadAt = -1
    let s = gConvReadStore
    let ir = s.recoverSegment(1'u64)
    if ir.isOk and ir.value.truncatedTail:
      let ar = s.append(1'u64, gConvReadPay)
      if ar.isOk:
        gConvReadNewLoc = ar.value
        inc gConvReadFired
    gConvReadBusy = false

proc convWalFrames(wal: string): seq[string] =
  ## Splits the bytes of a valid `wal.cow` into its frames.
  var pos = 0
  while pos < wal.len:
    var h: WalHeader
    doAssert checkWalHeader(wal.toOpenArrayByte(pos, pos + WalHeaderSize - 1), h) == whcValid
    let n = WalHeaderSize + int(h.payloadLen)
    result.add(wal[pos ..< pos + n])
    pos += n

proc convFollowerAt10(dir: string): tuple[f: Volume, snap12: seq[byte]] =
  ## A disk follower at seq 10 (keys `n1..n10`, each frame synced) and a
  ## seq-12 image of the same history.
  wipeVolumeDir(dir).get()
  let f = openVolume(dir, VolumeConfig(durability: durManual)).get()
  for i in 1 .. 10:
    f.put("n" & $i, $i).get()
    discard f.flush(sync = true).get()
  let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
  defer: leader.close()
  discard leader.applyFrames(f.exportFrames().get().bytes).get()
  for i in 11 .. 12:
    leader.put("n" & $i, $i).get()
    discard leader.flush().get()
  discard leader.compact().get()
  (f, leader.exportSnapshot().get().bytes)

suite "Recovery, flush and install durability, segment repair and metadata races":
  test "#C2 a failed directory sync after crash(corruptTail = true) cuts the tail but keeps durableFrameSeq":
    let dir = getTempDir() / ("nim_cow_conv2_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)
    block:
      wipeVolumeDir(dir).get()
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: v.close()
      for i in 1 .. 2:
        v.put("s" & $i, $i).get()
        discard v.flush(sync = true).get()
      v.put("u", "unsynced").get()
      discard v.flush(sync = false).get()
      check v.stats().durableFrameSeq == 2'u64 and v.stats().writtenFrameSeq == 3'u64
      let walLen = liveFileSize(dir / "wal.cow")
      check walLen == int64(v.stats().walBytes)
      armAuditFaults(dir, [(ffFsyncDir, "")])
      let r = v.crash(corruptTail = true)
      let fired = gAuditFired
      resetHooks()
      check r.isErr and fired == 1
      # The recovery cut the torn tail and synced `wal.cow`, but the name of
      # the file is possibly not durable. Frame 3 is not durable yet.
      check liveFileSize(dir / "wal.cow") == walLen
      check v.stats().durableFrameSeq == 2'u64 and not v.stats().walSynced
      check v.stats().writtenFrameSeq == 3'u64 and not v.stats().walPoisoned
      check v.exportFrames().get().lastSeq == 2'u64
      # The next frame follows frame 3 at the end of the cut file.
      v.put("after", "x").get()
      check v.flush(sync = true).get() == 4'u64
      check v.stats().durableFrameSeq == 4'u64
      check v.verify().isOk
    let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: re.close()
    check re.stats().writtenFrameSeq == 4'u64
    for k in ["s1", "s2", "u", "after"]:
      check re.exists(k).get()

  test "#C3 flush(sync = true) and closeChecked(flushFirst = true) work after a forward install with no wal.cow fails its directory sync":
    let dir = getTempDir() / ("nim_cow_conv3_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)
    let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: leader.close()
    discard leader.compact().get()
    let snap0 = leader.exportSnapshot().get()
    check snap0.snapSeq == 0'u64
    block:
      wipeVolumeDir(dir).get()
      let f = openVolume(dir, VolumeConfig(durability: durManual)).get()
      # The follower takes the history of the leader with a seq-0 snapshot.
      check f.applySnapshot(snap0.bytes).get() == 0'u64
      check fileExists(dir / "snapshot.cow") and not fileExists(dir / "wal.cow")
      for i in 1 .. 3:
        leader.put("k" & $i, $i).get()
        discard leader.flush().get()
      discard leader.compact().get()
      let snap3 = leader.exportSnapshot().get()
      armAuditFaults(dir, [(ffFsyncDir, "")])
      let r = f.applySnapshot(snap3.bytes)
      let fired = gAuditFired
      resetHooks()
      check r.isErr and fired == 1
      check not fileExists(dir / "wal.cow")
      check f.stats().durableFrameSeq == 0'u64 and not f.stats().walSynced
      # The retry has no WAL data to sync. It syncs the directory only.
      gTargetDir = dir
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      check f.flush(sync = true).get() == 3'u64
      setFsTraceHook(nil)
      check firstTraceIdx(ffFsyncDir, "") >= 0 and firstTraceIdx(ffSync, "wal.cow") < 0
      check f.stats().durableFrameSeq == 3'u64 and f.stats().walSynced
      check not fileExists(dir / "wal.cow")
      check f.closeChecked().isOk
    # The same failure, then a close with `flushFirst = true` and no flush.
    let dir2 = dir & "_close"
    if dirExists(dir2): removeDir(dir2)
    defer:
      if dirExists(dir2): removeDir(dir2)
    block:
      wipeVolumeDir(dir2).get()
      let f = openVolume(dir2, VolumeConfig(durability: durManual)).get()
      check f.applySnapshot(snap0.bytes).get() == 0'u64
      armAuditFaults(dir2, [(ffFsyncDir, "")])
      check f.applySnapshot(leader.exportSnapshot().get().bytes).isErr
      resetHooks()
      check f.closeChecked().isOk
    for d in [dir, dir2]:
      let re = openVolume(d, VolumeConfig(durability: durManual)).get()
      check re.stats().writtenFrameSeq == 3'u64 and re.readString("k3").get() == "3"
      re.close()

  test "#C4 an install never shows a frame as durable before the directory sync of its commit point":
    let baseDir = getTempDir() / ("nim_cow_conv4_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      gConvProbeOn = false
      gConvProbeVol = Volume()
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    # 1. A rollback install whose commit-point sync and cleanup both fail.
    block:
      let dir = baseDir / "rollback"
      var (v, snap8) = auditVolumeAt10(dir)
      check v.stats().durableFrameSeq == 10'u64
      armAuditFaults(dir, [(ffFsyncDir, ""), (ffUnlink, "rollback.cow")])
      let r = v.applySnapshot(snap8, allowRollback = true)
      let fired = gAuditFired
      resetHooks()
      check r.isErr and fired == 2
      check auditSeqOf(v) == 8 and v.stats().walPoisoned
      # A power loss can remove the name `rollback.cow`, so no frame of the
      # history in RAM is durable.
      check v.stats().durableFrameSeq == 0'u64 and not v.stats().walSynced
      check v.compact().isOk
      check v.stats().durableFrameSeq == 8'u64
      v.close()
    # 2. A forward install: other threads see `durableFrameSeq` while the
    #    directory sync runs. A failed sync keeps it, and a retry promotes it.
    for failSync in [false, true]:
      let dir = baseDir / ("forward_" & $failSync)
      var (f, snap12) = convFollowerAt10(dir)
      check f.stats().durableFrameSeq == 10'u64
      gTargetDir = dir
      gAuditFaults.setLen(0)
      gAuditFired = 0
      if failSync:
        gAuditFaults.add(AuditFault(op: ffFsyncDir, suffix: ""))
      gConvProbeVol = f
      gConvDurableAtDirSync.setLen(0)
      gConvProbeOn = true
      setFsFaultHook(convDurableProbeHook)
      let r = f.applySnapshot(snap12)
      gConvProbeOn = false
      gConvProbeVol = Volume()
      resetHooks()
      check gConvDurableAtDirSync.len >= 1
      for seen in gConvDurableAtDirSync:
        check seen == 10'u64
      if failSync:
        check r.isErr
        check f.stats().durableFrameSeq == 10'u64 and not f.stats().walSynced
        check f.flush(sync = true).get() == 12'u64
      else:
        check r.get() == 12'u64
      check f.stats().durableFrameSeq == 12'u64 and f.stats().walSynced
      f.close()
      let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
      check re.stats().writtenFrameSeq == 12'u64 and re.exists("n12").get()
      re.close()

  test "#C5 verify accepts stale frames before the live frames, and refuses a stale frame after a live frame":
    let dir = getTempDir() / ("nim_cow_conv5_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)
    var (f, snap12) = convFollowerAt10(dir)
    defer: f.close()
    # The WAL cannot shrink, so it keeps frames 1..10 before the next frame.
    armAuditFaults(dir, [(ffTruncate, "wal.cow")])
    let r = f.applySnapshot(snap12)
    let fired = gAuditFired
    resetHooks()
    check r.isErr and fired == 1
    f.put("live", "13").get()
    check f.flush(sync = true).get() == 13'u64
    let wal = readFile(dir / "wal.cow")
    let frames = convWalFrames(wal)
    check frames.len == 11
    check f.verify().isOk
    # Move frame 1 after frame 13. The size, each checksum and the last frame
    # stay correct, so only the order shows the damage.
    let moved = frames[1 .. 9].join("") & frames[10] & frames[0]
    check moved.len == wal.len
    writeFile(dir / "wal.cow", moved)
    let bad = f.verify()
    check bad.isErr and bad.error.kind == cowCorrupt
    writeFile(dir / "wal.cow", wal)
    check f.verify().isOk

  test "#C7 iterRecords with startOffset > 0 on a segment without a header changes nothing":
    let dir = getTempDir() / ("nim_cow_conv7_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)
    proc failSyncAndTrunc(
        op: FsFaultOp, path: string, extra: string, arg: int64
    ): Result[void, CowError] {.gcsafe, raises: [].} =
      if (op == ffSync or op == ffTruncate) and path.endsWith(".dat"):
        return err(cowErr(cowIo, "injected " & $op & " failure on new segment"))
      ok()
    let cb = proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} = true
    # Disk: a failed first append leaves a poisoned file with no tracked size.
    block:
      let s = openSegmentStore(dir, SegmentStoreConfig(durability: durSync)).get()
      defer: s.close()
      setFsFaultHook(failSyncAndTrunc)
      check s.append(1'u64, "hello").isErr
      setFsFaultHook(nil)
      let datP = dir / "seg_0000000000000001.dat"
      let before = readFile(datP)
      check before.len > 0
      let r = s.iterRecords(1'u64, cb, startOffset = uint32(SegHeaderSize))
      check r.isErr and r.error.kind == cowInvalidArg
      check readFile(datP) == before
      check s.append(1'u64, "blocked").isErr
      # Explicit recoverSegment repairs the segment.
      check s.recoverSegment(1'u64).get().truncatedTail
      check s.readString(s.append(1'u64, "ok").get()).get() == "ok"
    # RAM: no public operation leaves fewer than `SegHeaderSize` bytes, so
    # make that state directly.
    block:
      let s = openMemorySegmentStore().get()
      defer: s.close()
      discard s.append(1'u64, "hello").get()
      privateAccess(SegmentStore)
      privateAccess(typeof(s.raw[]))
      privateAccess(typeof(s.raw.ramData.data[0]))
      privateAccess(typeof(s.raw.datSizes.data[0]))
      proc ramLen(s: SegmentStore): int =
        for i in 0 ..< s.raw.ramData.len:
          if s.raw.ramData[i].segId == 1'u64:
            return s.raw.ramData[i].buf.len
        -1
      for i in 0 ..< s.raw.ramData.len:
        if s.raw.ramData[i].segId == 1'u64:
          s.raw.ramData[i].buf.setLen(10)
      for i in 0 ..< s.raw.datSizes.len:
        if s.raw.datSizes[i].segId == 1'u64:
          s.raw.datSizes[i].incarnation = 0'u64
          s.raw.datSizes[i].size = 10'u64
      s.raw.poisonedSegs.add(1'u64)
      let r = s.iterRecords(1'u64, cb, startOffset = uint32(SegHeaderSize))
      check r.isErr and r.error.kind == cowInvalidArg
      check ramLen(s) == 10 and s.stats().poisonedSegments == 1
      check s.recoverSegment(1'u64).get().truncatedTail
      check ramLen(s) == 0 and s.stats().poisonedSegments == 0

  test "#C8 deleteMeta stops the tracking before the unlink, so a concurrent verify never sees a missing file":
    let dir = getTempDir() / ("nim_cow_conv8_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      gConvMetaStore = SegmentStore()
      if dirExists(dir): removeDir(dir)
    wipeSegmentStoreDir(dir).get()
    let s = openSegmentStore(dir).get()
    defer: s.close()
    # 1. A failed unlink keeps the tracking.
    s.writeMeta("m", "body").get()
    let metaBytes = s.stats().metaBytes
    armAuditFaults(dir, [(ffUnlink, "meta_m.meta")])
    let failed = s.deleteMeta("m")
    let fired = gAuditFired
    resetHooks()
    check failed.isErr and fired == 1
    check s.listMeta().get() == @["m"] and s.stats().metaBytes == metaBytes
    check s.verify().isOk
    # 2. `verify` runs just after the unlink, before `deleteMeta` returns.
    gConvMetaStore = s
    gConvMetaVerify.setLen(0)
    gConvMetaVerifyOk = 0
    gTargetDir = dir
    when defined(windows):
      when compileOption("threads"):
        gConvMetaStart.store(false, moRelaxed)
        var vt: Thread[uint32]
        createThread(vt, convWinVerifyWorker, s.id())
        setFsTraceHook(convVerifyAfterMetaUnlink)
        check s.deleteMeta("m").get()
        setFsTraceHook(nil)
        gConvMetaStart.store(true, moRelease)
        joinThread(vt)
        gConvMetaStore = SegmentStore()
        check gConvMetaVerifyOk == 1 and gConvMetaVerify.len == 0
      else:
        check s.deleteMeta("m").get()
        gConvMetaStore = SegmentStore()
        check s.verify().isOk
    else:
      setFsTraceHook(convVerifyAfterMetaUnlink)
      check s.deleteMeta("m").get()
      setFsTraceHook(nil)
      gConvMetaStore = SegmentStore()
      check gConvMetaVerifyOk == 1 and gConvMetaVerify.len == 0
    check s.listMeta().get().len == 0 and s.stats().metaBytes == 0'u64

  test "#C9 a failed sync after the header write of a tail repair keeps the new identity, so a retry repairs the segment":
    let dir = getTempDir() / ("nim_cow_conv9_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)
    let cb = proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} = true
    block:
      wipeSegmentStoreDir(dir).get()
      let s = openSegmentStore(dir).get()
      defer: s.close()
      for i in 1 .. 3:
        discard s.append(1'u64, "rec-" & $i).get()
      s.crash(corruptSegId = 1'u64, corruptTail = true).get()
      # The first sync of the `.dat` in the repair follows the header write.
      armFault(dir, ffSync, after = 1, suffix = "seg_0000000000000001.dat")
      let r = s.recoverSegment(1'u64)
      let triggered = gFailTriggered
      resetHooks()
      check triggered and r.isErr and r.error.kind == cowIo
      check s.stats().poisonedSegments == 1
      check s.append(1'u64, "blocked").isErr
      let retry = s.recoverSegment(1'u64)
      check retry.isOk
      if retry.isOk:
        check retry.value.count == 3 and retry.value.truncatedTail
      check s.stats().poisonedSegments == 0
      check s.readString(s.append(1'u64, "after").get()).get() == "after"
      check s.verify().isOk
    let re = openSegmentStore(dir).get()
    defer: re.close()
    check re.iterRecords(1'u64, cb).get().count == 4

  test "#C10 a repair and an append between the identity check and the read give cowStaleHandle to a cursor and a read":
    let dir = getTempDir() / ("nim_cow_conv10_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      gConvReadStore = SegmentStore()
      if dirExists(dir): removeDir(dir)
    let datP = dir / "seg_0000000000000001.dat"
    # 1. A cursor reads the place of a torn tail.
    block:
      wipeSegmentStoreDir(dir).get()
      let s = openSegmentStore(dir).get()
      defer: s.close()
      for i in 1 .. 3:
        discard s.append(1'u64, "c" & $i).get()
      let goodLen = s.segmentDataBytes(1'u64)
      s.crash(corruptSegId = 1'u64, corruptTail = true).get()
      let tornLen = s.segmentDataBytes(1'u64)
      let c = s.openSegmentCursor(1'u64).get()
      check c.dataString() == "c1"
      gConvReadStore = s
      gConvReadFired = 0
      # The new record fills the place of the torn tail exactly.
      gConvReadPay = repeat('N', int(tornLen - goodLen) - SegRecordHeaderSize)
      gConvReadAt = int64(goodLen)
      setFsReadHook(convRepairOnRead)
      check c.next() and c.dataString() == "c2"
      check c.next() and c.dataString() == "c3"
      check not c.next()
      setFsReadHook(nil)
      gConvReadStore = SegmentStore()
      check gConvReadFired == 1
      check c.status().isErr and c.status().error.kind == cowStaleHandle
      c.close()
      check gConvReadNewLoc.tailTruncCount == 1'u32
      check s.readString(gConvReadNewLoc).get() == gConvReadPay
    # 2. A read of a locator whose record a repair cuts and an append replaces
    #    with a longer record.
    block:
      wipeSegmentStoreDir(dir).get()
      let s = openSegmentStore(dir).get()
      defer: s.close()
      discard s.append(1'u64, "d1").get()
      let l2 = s.append(1'u64, "d2").get()
      # Damage the payload of the last record, so a scan cuts it.
      var bytes = readFile(datP)
      let p = int(l2.offset) + SegRecordHeaderSize
      bytes[p] = char(uint8(bytes[p]) xor 0xFF'u8)
      writeFile(datP, bytes)
      gConvReadStore = s
      gConvReadFired = 0
      gConvReadPay = "a-longer-payload"
      gConvReadAt = int64(l2.offset)
      when defined(windows):
        # On Windows, `iterRecords` drains `activeReads` before truncating, so
        # a concurrent repair runs on another thread and waits for `s.read(l2)`
        # instead of interleaving inside it.
        when compileOption("threads"):
          gConvWinRepairStart.store(false, moRelaxed)
          var rt: Thread[tuple[storeId: uint32, pay: string]]
          createThread(rt, convWinRepairWorker, (s.id(), gConvReadPay))
          setFsReadHook(convWinRepairOnRead)
          let rd = s.read(l2)
          setFsReadHook(nil)
          gConvWinRepairStart.store(true, moRelease)
          joinThread(rt)
          gConvReadStore = SegmentStore()
          check gConvReadFired == 1
          check rd.isErr and rd.error.kind in {cowBitRot, cowCorrupt, cowStaleHandle}
          check gConvReadNewLoc.offset == l2.offset
          check s.readString(gConvReadNewLoc).get() == gConvReadPay
        else:
          let rd = s.read(l2)
          gConvReadStore = SegmentStore()
          check rd.isErr and rd.error.kind == cowBitRot
      else:
        setFsReadHook(convRepairOnRead)
        let rd = s.read(l2)
        setFsReadHook(nil)
        gConvReadStore = SegmentStore()
        check gConvReadFired == 1
        check rd.isErr and rd.error.kind == cowStaleHandle
        check gConvReadNewLoc.offset == l2.offset
        check s.readString(gConvReadNewLoc).get() == gConvReadPay

  test "C04-02: tail repair during openSegmentCursor startOffset check gives cowStaleHandle, not cowInvalidArg":
    let dir = getTempDir() / ("nim_cow_cursor_start_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      gConvReadStore = SegmentStore()
      if dirExists(dir): removeDir(dir)
    let s = openSegmentStore(dir).get()
    defer: s.close()
    discard s.append(1'u64, "r1").get()
    let l2 = s.append(1'u64, "r2").get()
    discard s.append(1'u64, "r3").get()
    s.crash(corruptSegId = 1'u64, corruptTail = true).get()
    gConvReadStore = s
    gConvReadFired = 0
    gConvReadPay = ""
    gConvReadAt = int64(l2.offset)
    setFsReadHook(convRepairOnRead)
    let c = s.openSegmentCursor(1'u64, startOffset = l2.offset)
    setFsReadHook(nil)
    gConvReadStore = SegmentStore()
    check gConvReadFired == 1
    check c.isErr and c.error.kind == cowStaleHandle
    let c2 = s.openSegmentCursor(1'u64, startOffset = l2.offset).get()
    check c2.dataString() == "r2"
    c2.close()

proc traceCount(op: FsFaultOp, relPath: string): int =
  for e in gTrace:
    if e.op == op and e.relPath == relPath:
      inc result

suite "Durability modes and clean close (syscall traces)":
  test "durSync syncs each write, durBuffered syncs only on flush, commit(flushNow) and close, durManual writes nothing before close":
    let baseDir = getTempDir() / ("nim_cow_durmodes_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      resetHooks()
      if dirExists(baseDir): removeDir(baseDir)
    for mode in [durSync, durBuffered, durManual]:
      let dir = baseDir / $mode
      let v = openVolume(dir, VolumeConfig(durability: mode)).get()
      resetHooks()
      gTargetDir = dir
      setFsTraceHook(testTraceHook)
      for i in 1 .. 5:
        v.put("k" & $i, "v" & $i).get()
      let st = v.stats()
      case mode
      of durSync:
        check traceCount(ffWrite, "wal.cow") == 5
        check traceCount(ffSync, "wal.cow") == 5
        check st.writtenFrameSeq == 5 and st.durableFrameSeq == 5 and st.pendingOps == 0
      of durBuffered:
        check traceCount(ffWrite, "wal.cow") == 5
        check traceCount(ffSync, "wal.cow") == 0
        check st.writtenFrameSeq == 5 and st.durableFrameSeq == 0 and st.pendingOps == 0
        check not st.walSynced
        # A plain commit writes its frame without `fsync`; flushNow syncs it.
        var b1: WriteBatch
        b1.put("b1", "x")
        v.commit(b1).get()
        check traceCount(ffSync, "wal.cow") == 0
        check v.stats().writtenFrameSeq == 6 and v.stats().durableFrameSeq == 0
        var b2: WriteBatch
        b2.put("b2", "y")
        v.commit(b2, flushNow = true).get()
        check traceCount(ffSync, "wal.cow") == 1
        check v.stats().durableFrameSeq == 7
        v.put("k6", "v6").get()
        check v.stats().durableFrameSeq == 7
      of durManual:
        check traceCount(ffWrite, "wal.cow") == 0
        check traceCount(ffSync, "wal.cow") == 0
        check st.writtenFrameSeq == 0 and st.pendingOps == 5
        # A transaction stays buffered too, unless flushNow = true.
        let tx = v.beginTx().get()
        tx.put("tx", "t")
        tx.commit().get()
        check v.stats().pendingOps == 6 and v.stats().writtenFrameSeq == 0
      else:
        discard
      gTrace.setLen(0)
      v.closeChecked().get()
      case mode
      of durSync:
        # Every frame is durable already, so a clean close has nothing to sync.
        check traceCount(ffWrite, "wal.cow") == 0
        check traceCount(ffSync, "wal.cow") == 0
      of durBuffered:
        check traceCount(ffWrite, "wal.cow") == 0
        check traceCount(ffSync, "wal.cow") == 1
      of durManual:
        check traceCount(ffWrite, "wal.cow") == 1
        check traceCount(ffSync, "wal.cow") == 1
      else:
        discard
      resetHooks()
      let r = openVolumeReadOnly(dir).get()
      for i in 1 .. 5:
        check r.readString("k" & $i).get() == "v" & $i
      case mode
      of durBuffered:
        check r.readString("b1").get() == "x" and r.readString("k6").get() == "v6"
      of durManual:
        check r.readString("tx").get() == "t"
      else:
        discard
      r.close()

  test "closeDiscard drops buffered durManual writes, and close keeps them":
    let dir = getTempDir() / ("nim_cow_closediscard_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    block:
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      v.put("kept", "1").get()
      discard v.flush().get()
      v.put("dropped", "2").get()
      v.closeDiscardChecked().get()
    block:
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      check v.readString("kept").get() == "1"
      check not v.exists("dropped").get()
      v.put("closed", "3").get()
      v.close()
    block:
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      check v.readString("closed").get() == "3"
      v.put("discarded", "4").get()
      v.closeDiscard()
    let v = openVolumeReadOnly(dir).get()
    defer: v.close()
    check v.exists("kept").get() and v.exists("closed").get() and not v.exists("discarded").get()

  test "durBuffered frames survive a simulated process crash":
    let dir = getTempDir() / ("nim_cow_durbuffered_crash_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    let v = openVolume(dir, VolumeConfig(durability: durBuffered)).get()
    defer: v.close()
    for i in 1 .. 3:
      v.put("k" & $i, $i).get()
    check v.stats().durableFrameSeq == 0
    discard v.crash().get()
    for i in 1 .. 3:
      check v.readString("k" & $i).get() == $i

var gBkStore: SegmentStore
var gBkAction = 0 ## 1 = drop segment 2, 2 = repair segment 1, at the first read of its `.dat`.
var gBkBusy = false
var gBkFired = 0

proc backupReadHook(path: string, offset: int64, length: int) {.gcsafe, raises: [].} =
  ## Runs one store operation just before the first read of a `.dat` file by
  ## `backupTo`, while the copy holds no store lock.
  {.cast(gcsafe).}:
    if gBkBusy or gBkAction == 0 or offset != 0'i64:
      return
    let action = gBkAction
    if action == 1 and path.endsWith("seg_0000000000000002.dat"):
      gBkBusy = true
      gBkAction = 0
      if gBkStore.dropSegment(2'u64).isOk:
        inc gBkFired
      gBkBusy = false
    elif action == 2 and path.endsWith("seg_0000000000000001.dat"):
      gBkBusy = true
      gBkAction = 0
      let ir = gBkStore.recoverSegment(1'u64)
      if ir.isOk and ir.value.truncatedTail:
        inc gBkFired
      gBkBusy = false

proc noStagingLeft(base: string): bool =
  for kind, path in walkDir(base):
    if extractFilename(path).contains(".tmp."):
      return false
  true

suite "SegmentStore.backupTo under concurrent drops, repairs and I/O faults":
  test "a segment dropped during its copy is left out, and the rest of the backup verifies":
    let base = getTempDir() / ("nim_cow_bk_drop_" & $getCurrentProcessId())
    removeDir(base)
    defer:
      resetHooks()
      gBkStore = SegmentStore()
      removeDir(base)
    let s = openSegmentStore(base / "store").get()
    defer: s.close()
    for id in 1'u64 .. 3'u64:
      for i in 0 ..< 5:
        discard s.append(id, "s" & $id & "-" & $i).get()
    s.sealSegment(2'u64).get()
    gBkStore = s
    gBkFired = 0
    gBkAction = 1
    setFsReadHook(backupReadHook)
    let rep = s.backupTo(base / "bk").get()
    setFsReadHook(nil)
    check:
      gBkFired == 1
      rep.segmentsBackedUp == 2
      rep.indexesBackedUp == 0
      not fileExists(base / "bk" / "seg_0000000000000002.dat")
      not fileExists(base / "bk" / "seg_0000000000000002.idx")
      noStagingLeft(base)
    let b = openSegmentStore(base / "bk").get()
    check:
      b.listSegments() == @[1'u64, 3'u64]
      b.verify().get().recordsChecked == 10'u64
    b.close()

  test "a tail repair during the copy of a segment makes backupTo copy it again from the repaired size":
    let base = getTempDir() / ("nim_cow_bk_repair_" & $getCurrentProcessId())
    removeDir(base)
    defer:
      resetHooks()
      gBkStore = SegmentStore()
      removeDir(base)
    let s = openSegmentStore(base / "store").get()
    defer: s.close()
    for i in 0 ..< 3:
      discard s.append(1'u64, "r" & $i).get()
    let goodLen = s.segmentDataBytes(1'u64)
    s.crash(corruptSegId = 1'u64, corruptTail = true).get()
    check s.segmentDataBytes(1'u64) > goodLen
    gBkStore = s
    gBkFired = 0
    gBkAction = 2
    setFsReadHook(backupReadHook)
    let rep = s.backupTo(base / "bk").get()
    setFsReadHook(nil)
    check:
      gBkFired == 1
      rep.segmentsBackedUp == 1
      s.segmentDataBytes(1'u64) == goodLen
      uint64(getFileSize(base / "bk" / "seg_0000000000000001.dat")) == goodLen
      noStagingLeft(base)
    let b = openSegmentStore(base / "bk").get()
    check b.verify().get().recordsChecked == 3'u64
    b.close()

  test "an I/O fault in a write, a sync or the final rename removes every staged file and leaves no backup directory":
    let base = getTempDir() / ("nim_cow_bk_fault_" & $getCurrentProcessId())
    removeDir(base)
    defer:
      resetHooks()
      removeDir(base)
    let s = openSegmentStore(base / "store").get()
    defer: s.close()
    for id in 1'u64 .. 3'u64:
      discard s.append(id, "f" & $id).get()
    s.sealSegment(1'u64).get()
    s.writeMeta("m", "x").get()
    for (op, after) in [(ffWrite, 1), (ffWrite, 4), (ffSync, 2), (ffFsyncDir, 1), (ffRename, 1), (ffCreate, 3)]:
      resetHooks()
      armFault(base / "bk", op, after = after)
      let r = s.backupTo(base / "bk")
      resetHooks()
      check:
        r.isErr
        not dirExists(base / "bk")
        noStagingLeft(base)
    let ok = s.backupTo(base / "bk").get()
    check ok.segmentsBackedUp == 3 and ok.indexesBackedUp == 1 and ok.metasBackedUp == 1

  test "B04-03: read and verify() just before tail-repair header write do not report cowCorrupt":
    when not defined(windows):
      var gHdrRepairStore {.global.}: SegmentStore
      var gHdrRepairLoc {.global.}: SegmentLoc
      var gHdrRepairFired {.global.} = 0
      var gHdrRepairRead {.global.} = ""
      var gHdrRepairVerifyOk {.global.} = false

      proc readBeforeRepairHeader(
          op: FsFaultOp, path: string, extra: string, arg: int64
      ): Result[void, CowError] {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          if op == ffWrite and arg == int64(SegHeaderSize div 2) and path.endsWith(".dat"):
            inc gHdrRepairFired
            let r = gHdrRepairStore.readString(gHdrRepairLoc)
            gHdrRepairRead = if r.isOk: r.value else: "error " & $r.error.kind
            gHdrRepairVerifyOk = gHdrRepairStore.verify().isOk
        ok()

      let dir = getTempDir() / ("nim_cow_repair_hdr_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        resetHooks()
        gHdrRepairStore = SegmentStore()
        if dirExists(dir): removeDir(dir)
      let cb = proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} = true
      let s = openSegmentStore(dir, SegmentStoreConfig(verifyExternalChanges: true)).get()
      defer: s.close()
      gHdrRepairLoc = s.append(1'u64, "kept-record-payload").get()
      s.crash(corruptSegId = 1'u64, corruptTail = true).get()
      gHdrRepairStore = s
      gHdrRepairFired = 0
      gHdrRepairRead = ""
      gHdrRepairVerifyOk = false
      setFsFaultHook(readBeforeRepairHeader)
      let r = s.recoverSegment(1'u64)
      setFsFaultHook(nil)
      gHdrRepairStore = SegmentStore()
      check r.isOk and r.value.count == 1 and r.value.truncatedTail
      check gHdrRepairFired == 1
      check gHdrRepairRead == "kept-record-payload"
      check gHdrRepairVerifyOk

  test "Q02-05: syncAll syncs sealed segments outside writeLock so concurrent append never blocks":
    when compileOption("threads"):
      let dir = getTempDir() / ("nim_cow_syncall_unlocked_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)
      block:
        let s0 = openSegmentStore(dir).get()
        for segId in 1'u64 .. 10'u64:
          discard s0.append(segId, "seg-" & $segId).get()
          if segId <= 9'u64:
            s0.sealSegment(segId, sync = false).get()
        s0.close()
      let s = openSegmentStore(dir).get()
      defer: s.close()
      check s.stats().unsyncedSegments == 10

      proc sealedSyncBarrierHook(
          op: FsFaultOp, path: string, extra: string, arg: int64
      ): Result[void, CowError] {.gcsafe, raises: [].} =
        if op == ffSync and path.endsWith("seg_0000000000000001.dat"):
          if gBarrierActive.exchange(false, moAcquireRelease):
            gBarrierEntered.store(true, moRelease)
            while not gBarrierRelease.load(moAcquire):
              sleep(1)
        ok()

      proc syncAllWorker(storeId: uint32) {.thread, gcsafe.} =
        let sr = segmentStoreById(storeId)
        if sr.isOk:
          discard sr.value.syncAll()

      gBarrierEntered.store(false, moRelease)
      gBarrierRelease.store(false, moRelease)
      gBarrierActive.store(true, moRelease)
      setFsFaultHook(sealedSyncBarrierHook)
      var sThr: Thread[uint32]
      createThread(sThr, syncAllWorker, s.id)
      while not gBarrierEntered.load(moAcquire):
        sleep(1)
      # Concurrent append to active unsealed segment 10 must complete while sealed seg 1 is inside fsync!
      let loc = s.append(10'u64, "concurrent-append")
      gBarrierRelease.store(true, moRelease)
      joinThread(sThr)
      setFsFaultHook(nil)
      check loc.isOk
      check s.stats().unsyncedSegments == 0

  test "Q03-13: VolumeTx with 5,000 descending delPrefix calls merges cleanly in O(D log D)":
    let v = openMemoryVolume().get()
    defer: v.close()
    for i in 0 ..< 100:
      v.put("p" & align($i, 5, '0') & ":a", "v").get()
    let tx = v.beginTx().get()
    for i in countdown(4999, 0):
      tx.delPrefix("p" & align($i, 5, '0') & ":")
    check not tx.exists("p00050:a").get()
    tx.put("p00050:a", "reborn")
    check tx.readString("p00050:a").get() == "reborn"
    tx.commit().get()
    check v.stats().liveKeys == 1
    check v.get("p00050:a").get() == "reborn"

  test "Q02-04: exportSnapshot and exportFrames read disk files outside writeLock so concurrent put finishes unblocked":
    when compileOption("threads"):
      let dir = getTempDir() / ("nim_cow_export_unlocked_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        gBarrierRelease.store(true, moRelease)
        gBarrierActive.store(false, moRelease)
        resetHooks()
        if dirExists(dir): removeDir(dir)

      var gExpReadSuffix {.global.} = ""
      proc exportReadBarrierHook(path: string, offset: int64, length: int) {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          if offset > 0'i64 and gExpReadSuffix.len > 0 and path.endsWith(gExpReadSuffix):
            if gBarrierActive.exchange(false, moAcquireRelease):
              gBarrierEntered.store(true, moRelease)
              while not gBarrierRelease.load(moAcquire):
                sleep(1)

      type ExportThrArg = object
        volId: uint32
        isSnap: bool
        okFlag: ptr Atomic[bool]

      proc exportWorker(a: ExportThrArg) {.thread, gcsafe.} =
        let vr = volumeById(a.volId)
        if vr.isErr:
          return
        let ok =
          if a.isSnap: vr.value.exportSnapshot().isOk
          else: vr.value.exportFrames().isOk
        a.okFlag[].store(ok, moRelease)

      # 1. exportSnapshot right after compact() reads >64 KiB snapshot.cow outside writeLock.
      block:
        let v = openVolume(dir, VolumeConfig(durability: durManual, autoCompactWalBytes: 0)).get()
        defer: v.close()
        let blk = repeat('s', 1024)
        for i in 0 ..< 200:
          v.put("k" & align($i, 4, '0'), blk).get()
        discard v.compact().get()

        gExpReadSuffix = "snapshot.cow"
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        var expOk: Atomic[bool]
        expOk.store(false, moRelease)
        setFsReadHook(exportReadBarrierHook)
        var thr: Thread[ExportThrArg]
        createThread(thr, exportWorker, ExportThrArg(volId: v.id, isSnap: true, okFlag: addr expOk))
        while not gBarrierEntered.load(moAcquire):
          sleep(1)
        # Concurrent put MUST succeed while snapshot.cow read is stalled!
        check v.put("concurrent_during_snap_export", "yes").isOk
        gBarrierRelease.store(true, moRelease)
        joinThread(thr)
        setFsReadHook(nil)
        check expOk.load(moAcquire)

      # 2. exportFrames reads >64 KiB wal.cow outside writeLock.
      removeDir(dir)
      block:
        let v = openVolume(dir, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
        defer: v.close()
        let blk = repeat('w', 1024)
        for i in 0 ..< 200:
          v.put("k" & align($i, 4, '0'), blk).get()
        v.sync().get()

        gExpReadSuffix = "wal.cow"
        gBarrierEntered.store(false, moRelease)
        gBarrierRelease.store(false, moRelease)
        gBarrierActive.store(true, moRelease)
        var expOk: Atomic[bool]
        expOk.store(false, moRelease)
        setFsReadHook(exportReadBarrierHook)
        var thr: Thread[ExportThrArg]
        createThread(thr, exportWorker, ExportThrArg(volId: v.id, isSnap: false, okFlag: addr expOk))
        while not gBarrierEntered.load(moAcquire):
          sleep(1)
        # Concurrent put + sync MUST succeed while wal.cow export is stalled!
        check v.put("concurrent_during_wal_export", "yes").isOk
        gBarrierRelease.store(true, moRelease)
        joinThread(thr)
        setFsReadHook(nil)
        check expOk.load(moAcquire)

  test "Q02-03 & B02-02 path 3 & Q03-04: multi-frame applyFrames with DelRange + large batch pre-fill verifies cleanly":
    let lDir = getTempDir() / ("nim_cow_repl_q0203_l_" & $getCurrentProcessId())
    let fDir = getTempDir() / ("nim_cow_repl_q0203_f_" & $getCurrentProcessId())
    if dirExists(lDir): removeDir(lDir)
    if dirExists(fDir): removeDir(fDir)
    defer:
      if dirExists(lDir): removeDir(lDir)
      if dirExists(fDir): removeDir(fDir)
    let leader = openVolume(lDir, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
    defer: leader.close()
    # Large batch (>256 ops -> exercises opsCanUseUnlockedTree + pre-filled ReservedBlock).
    var bigBatch: WriteBatch
    for i in 0 ..< 400:
      bigBatch.put("wipe:" & align($i, 4, '0'), repeat('a', 128))
    leader.commit(bigBatch, flushNow = true, sync = false).get()
    # Single-key frames + DelRange frame (exercises per-frame apply + unlocked DelRange on follower).
    for i in 0 ..< 50:
      leader.put("keep:" & align($i, 4, '0'), "val-" & $i).get()
    var delBatch: WriteBatch
    delBatch.delPrefix("wipe:")
    leader.commit(delBatch, flushNow = true, sync = false).get()
    leader.sync().get()

    let stream = leader.exportFrames().get().bytes
    let follower = openVolume(fDir, VolumeConfig(durability: durManual, autoCompactWalBytes: 0)).get()
    defer: follower.close()
    check follower.applyFrames(stream).get() == 52
    check follower.stats().liveKeys == 50
    check follower.countPrefix("wipe:").get() == 0
    for i in 0 ..< 50:
      check follower.get("keep:" & align($i, 4, '0')).get() == "val-" & $i
    check follower.verify().isOk
    follower.closeChecked().get()
    let re = openVolume(fDir).get()
    defer: re.close()
    check re.stats().liveKeys == 50
    check re.verify().isOk

  test "C03-01 & R02-02: compact() finishes while exportSnapshot onFlush hook runs":
    when compileOption("threads"):
      let dir = getTempDir() / ("nim_cow_export_hook_gate_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        if dirExists(dir): removeDir(dir)

      var gHookArmed {.global.}: Atomic[bool]
      var gHookEntered {.global.}: Atomic[bool]
      var gHookCompactDone {.global.}: Atomic[bool]
      var gHookSawCompact {.global.}: Atomic[bool]
      gHookArmed.store(false, moRelease)
      gHookEntered.store(false, moRelease)
      gHookCompactDone.store(false, moRelease)
      gHookSawCompact.store(false, moRelease)

      proc compactAfterHookEntry(volId: uint32) {.thread, gcsafe.} =
        while not gHookEntered.load(moAcquire):
          sleep(1)
        let vr = volumeById(volId)
        if vr.isOk and vr.value.compact().isOk:
          gHookCompactDone.store(true, moRelease)

      proc waitForCompact(
          ctx: pointer, v: Volume, ev: VolumeFlushEvent
      ) {.nimcall, gcsafe, raises: [].} =
        if not gHookArmed.exchange(false, moAcquireRelease):
          return
        gHookEntered.store(true, moRelease)
        for _ in 0 ..< 1000:
          if gHookCompactDone.load(moAcquire):
            gHookSawCompact.store(true, moRelease)
            return
          sleep(10)

      let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: leader.close()
      leader.put("k", "v1").get()
      discard leader.compact().get()
      let snap1 = leader.exportSnapshot().get()
      leader.put("k", "v2").get()
      discard leader.compact().get()
      let snap2 = leader.exportSnapshot().get()

      let mid = openVolume(
        dir,
        VolumeConfig(
          durability: durManual, autoCompactWalBytes: 0,
          hooks: VolumeHooks(onFlush: waitForCompact),
        ),
      ).get()
      defer: mid.close()
      check mid.applySnapshot(snap1.bytes).get() == 1'u64
      mid.put("old", "x").get()
      check mid.flush(sync = true).get() == 2'u64
      check mid.applySnapshot(snap2.bytes, sync = false).get() == 2'u64
      check not mid.stats().walSynced

      var thr: Thread[uint32]
      createThread(thr, compactAfterHookEntry, mid.id)
      gHookArmed.store(true, moRelease)
      let ex = mid.exportSnapshot()
      let hookRan = gHookEntered.exchange(true, moAcquireRelease)
      joinThread(thr)
      check hookRan
      check gHookSawCompact.load(moAcquire)
      check ex.isOk and ex.value.snapSeq == 2'u64
      let probe = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: probe.close()
      check probe.applySnapshot(ex.value.bytes).get() == 2'u64
      check probe.readString("k").get() == "v2" and not probe.exists("old").get()

  test "C03-02: closeChecked returns ok when second flush saves writes after early flush cowFull":
    let dir = getTempDir() / ("nim_cow_close_repaired_flush_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)
    let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
    v.put("seed", "1").get()
    check v.flush(sync = true).get() == 1'u64
    v.put("late", "2").get()
    armFault(dir, ffWrite, after = 1, kind = cowFull, suffix = "wal.cow")
    let closed = v.closeChecked()
    let fired = gFailTriggered
    resetHooks()
    check fired
    check closed.isOk
    let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: re.close()
    check re.readString("seed").get() == "1"
    check re.readString("late").get() == "2"

  test "C02-01: maxBytes holds when a snapshot starts during a tight batch with overwrites and DelRange":
    when compileOption("threads"):
      var gQuotaSnapEnter {.global.}: Atomic[bool]
      var gQuotaSnapDone {.global.}: Atomic[bool]

      proc quotaSnapAllocHook(cap: uint64): bool {.gcsafe, raises: [].} =
        if cap == 1000'u64 and not gQuotaSnapEnter.exchange(true, moAcquireRelease):
          for _ in 0 ..< 200:
            if gQuotaSnapDone.load(moAcquire):
              break
            sleep(1)
        false

      proc quotaSnapWorker(v: Volume) {.thread, gcsafe.} =
        while not gQuotaSnapEnter.load(moAcquire):
          sleep(1)
        discard v.snapshot()
        gQuotaSnapDone.store(true, moRelease)

      defer: setArenaAllocFaultHook(nil)
      for viaTx in [false, true]:
        const TightQuota = 6000'u64
        let v = openMemoryVolume(VolumeConfig(durability: durMemory, maxBytes: TightQuota)).get()
        defer: v.close()
        v.put("a", repeat('a', 1000)).get()
        v.put("b", repeat('b', 1000)).get()
        v.put("tmp:1", "").get()
        gQuotaSnapEnter.store(false, moRelease)
        gQuotaSnapDone.store(false, moRelease)
        var thr: Thread[Volume]
        createThread(thr, quotaSnapWorker, v)
        setArenaAllocFaultHook(quotaSnapAllocHook)
        var r: Result[void, CowError]
        if viaTx:
          let tx = v.beginTx().get()
          tx.put("a", repeat('x', 1000))
          tx.put("b", repeat('y', 1000))
          tx.delPrefix("tmp:")
          r = tx.commit()
        else:
          var b: WriteBatch
          b.put("a", repeat('x', 1000))
          b.put("b", repeat('y', 1000))
          b.delPrefix("tmp:")
          r = v.commit(b)
        gQuotaSnapEnter.store(true, moRelease)
        joinThread(thr)
        setArenaAllocFaultHook(nil)
        check r.isOk
        check v.openSnapshots().len == 1
        check v.stats().estimatedRamBytes <= TightQuota
        check v.get("a").get() == repeat('x', 1000) and not v.exists("tmp:1").get()
        check v.put("c", "1").isOk

  test "R02-07: alternating synced appends across tracked segments skip redundant fsyncDir":
    let dir = getTempDir() / ("nim_cow_seg_alt_dirsync_" & $getCurrentProcessId())
    let dirBase = extractFilename(dir)
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)
    block:
      let s = openSegmentStore(dir, SegmentStoreConfig(durability: durSync)).get()
      defer: s.close()
      gTargetDir = dir
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      discard s.append(1'u64, "init-1").get()
      discard s.append(2'u64, "init-2").get()
      check traceCount(ffFsyncDir, dirBase) == 2
      gTrace.setLen(0)
      for i in 0 ..< 10:
        let segId = if (i and 1) == 0: 1'u64 else: 2'u64
        discard s.append(segId, "rec-" & $i).get()
      setFsTraceHook(nil)
      check traceCount(ffFsyncDir, dirBase) == 0
    # After reopen, the first synced append must still sync the directory (A04-07).
    block:
      let s = openSegmentStore(dir, SegmentStoreConfig(durability: durSync)).get()
      defer: s.close()
      gTargetDir = dir
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      discard s.append(1'u64, "after-reopen").get()
      setFsTraceHook(nil)
      check traceCount(ffFsyncDir, dirBase) == 1

  test "R02-04 & R03-07: applyFrames simulates 1 frame per st.lock hold with maxKeys or Patch, preserves cowFull/cowBitRot, and exportFrames chunks >4096 WAL frames":
    let lDir = getTempDir() / ("nim_cow_r0204_l_" & $getCurrentProcessId())
    let fDir = getTempDir() / ("nim_cow_r0204_f_" & $getCurrentProcessId())
    let pDir = getTempDir() / ("nim_cow_r0204_p_" & $getCurrentProcessId())
    for d in [lDir, fDir, pDir]:
      if dirExists(d): removeDir(d)
    defer:
      for d in [lDir, fDir, pDir]:
        if dirExists(d): removeDir(d)
    let leader = openVolume(lDir, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
    defer: leader.close()
    const FramesN = 5000
    for i in 0 ..< FramesN:
      leader.put("k" & align($i, 5, '0'), "v" & $i).get()
    leader.sync().get()
    # Exercises R03-07 multi-chunk copyWalFrameIndexChunked (> 4096 entries).
    let stream = leader.exportFrames().get()
    check stream.lastSeq == uint64(FramesN)

    # 1. Follower with generous maxKeys simulates 1 op per st.lock hold.
    let fKeys = openVolume(
      fDir, VolumeConfig(durability: durManual, autoCompactWalBytes: 0, maxKeys: 50_000'u64)
    ).get()
    defer: fKeys.close()
    resetApplySimMaxHoldOps()
    check fKeys.applyFrames(stream.bytes).get() == FramesN
    check lastApplySimMaxHoldOps() == 1
    check fKeys.stats().liveKeys == FramesN
    check fKeys.get("k04999").get() == "v4999"

    # 2. Stream containing a Patch op (no quota) also simulates 1 op per st.lock hold
    #    and catches RAM bit-rot on patched blocks outside st.lock.
    discard leader.patch("k00000", 0, cowBytes("Z")).get()
    leader.sync().get()
    let patchTail = leader.exportFrames(sinceSeq = uint64(FramesN)).get().bytes
    let fPatch = openVolume(pDir, VolumeConfig(durability: durManual, autoCompactWalBytes: 0)).get()
    defer: fPatch.close()
    resetApplySimMaxHoldOps()
    let fullStream = leader.exportFrames().get().bytes
    check fPatch.applyFrames(fullStream).get() == FramesN + 1
    check lastApplySimMaxHoldOps() == 1
    check fPatch.get("k00000").get() == "Z0"

    # Corrupt k00000 in fKeys RAM and verify Patch detects bit-rot unlocked.
    fKeys.injectBitRot(fKeys.lookup("k00000").get()).get()
    let rotRes = fKeys.applyFrames(patchTail)
    check rotRes.isErr and rotRes.error.kind == cowBitRot
    check fKeys.stats().bitRotDetected >= 1'u64

    # 3. Stream exceeding maxBytes returns cowFull without growing wal.cow.
    let qDir = getTempDir() / ("nim_cow_r0204_q_" & $getCurrentProcessId())
    if dirExists(qDir): removeDir(qDir)
    defer:
      if dirExists(qDir): removeDir(qDir)
    let fQuota = openVolume(
      qDir, VolumeConfig(durability: durManual, autoCompactWalBytes: 0, maxBytes: 1024'u64)
    ).get()
    defer: fQuota.close()
    let walBefore = fQuota.stats().walBytes
    let qr = fQuota.applyFrames(stream.bytes)
    check qr.isErr and qr.error.kind == cowFull
    check fQuota.stats().walBytes == walBefore
    check fQuota.stats().liveKeys == 0

  test "R03-02: durManual large batch pending append and oversized flush buffer release cleanly":
    let dir = getTempDir() / ("nim_cow_r0302_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    block:
      let v = openVolume(dir, VolumeConfig(durability: durManual, autoCompactWalBytes: 0)).get()
      defer: v.close()
      let val = repeat('p', 4096)
      var b: WriteBatch
      for i in 0 ..< 400:
        b.put("b" & align($i, 4, '0'), val)
      v.commit(b).get()
      check v.stats().pendingOps == 400
      check v.stats().pendingBytes > 1024 * 1024
      let tx = v.beginTx().get()
      for i in 0 ..< 300:
        tx.put("t" & align($i, 4, '0'), val)
      tx.commit().get()
      check v.stats().pendingOps == 700
      check v.flush(sync = true).get() == 1'u64
      check v.stats().pendingOps == 0 and v.stats().pendingBytes == 0
    let re = openVolume(dir).get()
    defer: re.close()
    check re.stats().liveKeys == 700
    check re.get("b0399").get().len == 4096
    check re.get("t0299").get().len == 4096

  test "D03-02: closeChecked returns ok when an onClose compact() saves writes that earlier flushes could not":
    let dir = getTempDir() / ("nim_cow_close_hook_repair_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)

    proc compactOnClose(
        ctx: pointer, v: Volume
    ): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
      discard ?v.compact()
      ok()

    let v = openVolume(
      dir, VolumeConfig(durability: durManual, hooks: VolumeHooks(onClose: compactOnClose))
    ).get()
    v.put("seed", "1").get()
    check v.flush(sync = true).get() == 1'u64
    v.put("late", "2").get()
    armFault(dir, ffSync, after = 1, suffix = "wal.cow")
    let closed = v.closeChecked()
    let fired = gFailTriggered
    resetHooks()
    check fired
    check closed.isOk
    let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: re.close()
    check re.readString("seed").get() == "1"
    check re.readString("late").get() == "2"

  test "D04-02: deleteMeta(sync = true) of an absent name syncs the directory once after a reopen":
    let dir = getTempDir() / ("nim_cow_meta_reopen_" & $getCurrentProcessId())
    let dirBase = extractFilename(dir)
    if dirExists(dir): removeDir(dir)
    defer:
      resetHooks()
      if dirExists(dir): removeDir(dir)
    block:
      let a = openSegmentStore(dir).get()
      a.writeMeta("m", "body").get()
      check a.deleteMeta("m", sync = false).get()
      a.closeChecked().get()
    let s = openSegmentStore(dir).get()
    defer: s.close()
    gTargetDir = dir
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    check s.deleteMeta("m", sync = true).get() == false
    setFsTraceHook(nil)
    check traceCount(ffFsyncDir, dirBase) == 1
    gTrace.setLen(0)
    setFsTraceHook(testTraceHook)
    check s.deleteMeta("m", sync = true).get() == false
    setFsTraceHook(nil)
    check traceCount(ffFsyncDir, dirBase) == 0

  test "S02-01: close() stops SegmentStore.verify after the current file with cowClosed":
    when compileOption("threads"):
      var gVcStore {.global.}: SegmentStore
      var gVcFired {.global.}: Atomic[bool]
      var gVcLaterReads {.global.}: Atomic[int]
      var gVcCloser {.global.}: Thread[uint32]
      gVcFired.store(false, moRelease)
      gVcLaterReads.store(0, moRelease)

      proc vcCloser(id: uint32) {.thread, gcsafe.} =
        let r = segmentStoreById(id)
        if r.isOk:
          discard r.value.closeChecked()

      proc vcReadHook(path: string, offset: int64, length: int) {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          if path.endsWith("seg_0000000000000003.dat"):
            discard gVcLaterReads.fetchAdd(1, moRelaxed)
          if path.endsWith("seg_0000000000000001.dat") and not gVcFired.exchange(true, moAcquireRelease):
            try:
              createThread(gVcCloser, vcCloser, gVcStore.id())
            except CatchableError:
              return
            while not gVcStore.stats().closed:
              sleep(1)

      let dir = getTempDir() / ("nim_cow_verify_close_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        setFsReadHook(nil)
        gVcStore = SegmentStore()
        if dirExists(dir): removeDir(dir)
      gVcStore = openSegmentStore(dir).get()
      for id in 1'u64 .. 3'u64:
        discard gVcStore.append(id, "x").get()
        gVcStore.sealSegment(id).get()
      setFsReadHook(vcReadHook)
      let r = gVcStore.verify()
      setFsReadHook(nil)
      joinThread(gVcCloser)
      gVcStore = SegmentStore()
      check r.isErr and r.error.kind == cowClosed
      check gVcLaterReads.load(moAcquire) == 0

  test "S03-01, S03-05, S03-03, S03-04, S03-06: unlocked value pre-fill, unlocked pending free, single preadv, unlocked tx read-set, zero-copy exportSnapshot":
    let base = getTempDir() / ("nim_cow_wave12b_" & $getCurrentProcessId())
    if dirExists(base): removeDir(base)
    defer:
      resetHooks()
      if dirExists(base): removeDir(base)
    createDir(base)

    # 1. S03-01: zero bytes copied/hashed inside st.lock for putIfVersion (durSync),
    #    small batch commit (durBuffered), Collection.put (durBuffered), and tight-quota 3x1MiB overwrite still works.
    block:
      type BigDoc = object
        body: string
      let oneMiB = repeat('M', 1024 * 1024)
      let vSync = openVolume(base / "s0301_sync").get()
      defer: vSync.close()
      resetAllocUnfilledBytes()
      discard vSync.putIfVersion("cas1", 0'u64, oneMiB).get()
      check lastAllocUnfilledBytes() == 0'u64

      let vBuf = openVolume(base / "s0301_buf", VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
      defer: vBuf.close()
      var b: WriteBatch
      for i in 0 ..< 4:
        b.put("b" & $i, oneMiB)
      resetAllocUnfilledBytes()
      vBuf.commit(b).get()
      check lastAllocUnfilledBytes() == 0'u64

      let col = openCollection[BigDoc](vBuf, "docs").get()
      resetAllocUnfilledBytes()
      col.put("d1", BigDoc(body: oneMiB)).get()
      check lastAllocUnfilledBytes() == 0'u64

      # Tight maxBytes = 4 MiB + 64 KiB overwriting 3 x 1 MiB keys still succeeds via locked fallback.
      const Tight4M = 4'u64 * 1024'u64 * 1024'u64 + 64'u64 * 1024'u64
      let vQ = openMemoryVolume(VolumeConfig(durability: durMemory, maxBytes: Tight4M)).get()
      defer: vQ.close()
      for i in 0 ..< 3:
        vQ.put("q" & $i, oneMiB).get()
      var bq: WriteBatch
      for i in 0 ..< 3:
        bq.put("q" & $i, repeat('N', 1024 * 1024))
      check vQ.commit(bq).isOk
      check vQ.stats().estimatedRamBytes <= Tight4M

    # 2. S03-05: durManual >1 MiB pending buffer + commit(flushNow = true) frees strictly outside st.lock.
    block:
      let vMan = openVolume(base / "s0305_man", VolumeConfig(durability: durManual, autoCompactWalBytes: 0)).get()
      defer: vMan.close()
      let chunk = repeat('P', 512 * 1024)
      for i in 0 ..< 4:
        vMan.put("p" & $i, chunk).get()
      check vMan.stats().pendingBytes > 1024 * 1024
      resetLockedPendingFrees()
      var b: WriteBatch
      b.put("final", "ok")
      vMan.commit(b, flushNow = true, sync = true).get()
      check lastLockedPendingFrees() == 0'u64
      check vMan.stats().pendingOps == 0

    # 3. S03-03: 64 KiB SegmentStore.read uses 1 vectored preadv call on Linux (not 2 preads).
    when defined(linux):
      block:
        var gReadCalls {.global.}: int
        proc countReadsHook(path: string, offset: int64, length: int) {.gcsafe, raises: [].} =
          {.cast(gcsafe).}:
            if path.endsWith(".dat"):
              inc gReadCalls
        let s = openSegmentStore(base / "s0303_seg").get()
        defer: s.close()
        let big = repeat('S', 65536)
        let loc = s.append(1'u64, big).get()
        check s.readString(loc).get() == big # warm FD cache
        gReadCalls = 0
        setFsReadHook(countReadsHook)
        let got = s.readString(loc).get()
        setFsReadHook(nil)
        check got == big
        check gReadCalls == 1

    # 4. S03-04: VolumeTx read-set checks run outside st.lock (read-only, non-GC, GC) and still catch conflicts.
    block:
      let vTx = openVolume(base / "s0304_tx").get()
      defer: vTx.close()
      for i in 0 ..< 200:
        vTx.put("k" & $i, "v" & $i).get()
      resetTxReadSetLockedChecks()
      # Read-only tx
      let txRo = vTx.beginTx().get()
      for i in 0 ..< 200:
        check txRo.readString("k" & $i).get() == "v" & $i
      check txRo.commit().isOk
      # Writing GC tx
      let txGc = vTx.beginTx().get()
      for i in 0 ..< 200:
        discard txGc.readString("k" & $i).get()
      txGc.put("written", "yes")
      check txGc.commit().isOk
      # Conflict still caught
      let txBad = vTx.beginTx().get()
      check txBad.readString("k0").get() == "v0"
      vTx.put("k0", "changed").get()
      txBad.put("other", "no")
      check txBad.commit().error.kind == cowVersionMismatch
      check lastTxReadSetLockedChecks() == 0'u64

    # 5. S03-06: exportSnapshot moves streamed image buffer with zero extra copy.
    block:
      let vEx = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: vEx.close()
      for i in 0 ..< 64:
        vEx.put("e" & $i, repeat('E', 1024)).get()
      discard vEx.flush(sync = true).get()
      var exRes = vEx.exportSnapshot()
      check exRes.isOk
      check exRes.value.bytes.len > 64 * 1024
      check cast[uint](unsafeAddr exRes.value.bytes[0]) == lastExportStreamAddr()

  test "E03-01, E04-01, E04-02/T02-03, T03-03, T03-04: Wave 13 single-patch reserve, cursor scan repair, writeMeta syncAll, unlocked large frees, zero-copy exportFrames":
    let base = getTempDir() / ("nim_cow_w13_" & $getCurrentProcessId())
    if dirExists(base): removeDir(base)
    createDir(base)
    defer:
      resetHooks()
      gConvReadStore = SegmentStore()
      if dirExists(base): removeDir(base)

    # 1. E03-01: 2,000 same-length Patch ops on one 4 KiB key in 1 WAL frame reserve ONLY 1 block on applyFrames.
    block:
      let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: leader.close()
      let follower = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: follower.close()
      leader.put(7'u64, repeat('A', 4096)).get()
      discard leader.flush(sync = true).get()
      let f1 = leader.exportFrames(0'u64).get()
      check follower.applyFrames(f1.bytes).get() == 1
      for i in 0 ..< 2000:
        let b = char(ord('a') + (i mod 26))
        discard leader.patch(7'u64, int64((i * 13) mod 4088), repeat(b, 8)).get()
      discard leader.flush(sync = true).get()
      let f2 = leader.exportFrames(f1.lastSeq).get()
      check follower.applyFrames(f2.bytes).get() == 1
      check lastReplStagedReservedCount() == 1
      check follower.readString(7'u64).get() == leader.readString(7'u64).get()

    # 2. E04-01: tail repair during damage scan of SegmentCursor yields cowStaleHandle, not cowBitRot.
    block:
      let dir = base / "e0401_cursor_scan"
      let datP = dir / "seg_0000000000000001.dat"
      let s = openSegmentStore(dir).get()
      defer: s.close()
      discard s.append(1'u64, "r1").get()
      let l2 = s.append(1'u64, repeat('x', 100)).get()
      var bytes = readFile(datP)
      let p = int(l2.offset) + SegRecordHeaderSize
      bytes[p] = char(uint8(bytes[p]) xor 0xFF'u8)
      writeFile(datP, bytes)
      let c = s.openSegmentCursor(1'u64).get()
      defer: c.close()
      check c.dataString() == "r1"
      gConvReadStore = s
      gConvReadFired = 0
      gConvReadPay = bytes[SegHeaderSize ..< int(l2.offset)]
      gConvReadAt = int64(l2.offset) + 1
      setFsReadHook(convRepairOnRead)
      check not c.next()
      setFsReadHook(nil)
      gConvReadStore = SegmentStore()
      check gConvReadFired == 1
      check c.status().isErr and c.status().error.kind == cowStaleHandle

    # 3. E04-02 / T02-03: syncAll() syncs directory after writeMeta(sync=false) AND after failed writeMeta(sync=true).
    when not defined(windows):
      block:
        let dir = base / "e0402_meta_syncall"
        let s = openSegmentStore(dir).get()
        defer: s.close()
        for failedSync in [false, true]:
          discard s.syncAll().get()
          if failedSync:
            armAuditFaults(dir, [(ffFsyncDir, "")])
            check s.writeMeta("cursor", "v2", sync = true).isErr
            resetHooks()
          else:
            s.writeMeta("cursor", "v2", sync = false).get()
          gTargetDir = dir
          gTrace.setLen(0)
          setFsTraceHook(testTraceHook)
          check s.syncAll().isOk
          setFsTraceHook(nil)
          check traceCount(ffFsyncDir, extractFilename(dir)) == 1

    # 4. T03-03: overwriting/deleting >=64 KiB values frees old blocks strictly outside st.lock
    #    across put, putIfVersion, del, WriteBatch, durSync, and last-unpinning reader.
    block:
      let v = openVolume(base / "t0303_free").get()
      defer: v.close()
      let big1 = repeat('1', 128 * 1024)
      let big2 = repeat('2', 128 * 1024)
      v.put("k", big1).get()
      resetLockedLargeFreeBytes()
      # durSync put overwrite + del
      v.put("k", big2).get()
      discard v.del("k").get()
      # putIfVersion overwrite
      v.put("cas", big1).get()
      discard v.putIfVersion("cas", v.stat("cas").get().version, big2).get()
      # WriteBatch overwrite + del
      var wb: WriteBatch
      wb.put("cas", big1)
      wb.del("cas")
      v.commit(wb).get()
      # Pinned reader unpinning retired 128 KiB block frees outside st.lock
      let h = v.putRef("pin", big1).get()
      var sawLen = 0
      v.readView(h, proc(b: openArray[byte]) {.gcsafe, raises: [].} =
        sawLen = b.len
        discard v.put("pin", repeat('2', 128 * 1024))
      ).get()
      check sawLen == big1.len
      check lastLockedLargeFreeBytes() == 0'u64

    # 5. T03-04: exportFrames fast path moves buffer zero-copy (disk and RAM).
    block:
      let vd = openVolume(base / "t0304_disk").get()
      defer: vd.close()
      for i in 0 ..< 8:
        vd.put("dk" & $i, repeat('D', 1024)).get()
      var exDisk = vd.exportFrames(0'u64)
      check exDisk.isOk
      check exDisk.value.bytes.len > 8 * 1024
      check cast[uint](unsafeAddr exDisk.value.bytes[0]) == lastExportFramesBufAddr()

      let vr = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: vr.close()
      for i in 0 ..< 8:
        vr.put("rk" & $i, repeat('R', 1024)).get()
      discard vr.flush(sync = true).get()
      var exRam = vr.exportFrames(0'u64)
      check exRam.isOk
      check exRam.value.bytes.len > 8 * 1024
      check cast[uint](unsafeAddr exRam.value.bytes[0]) == lastExportFramesBufAddr()

  test "Q02-07: clean-close .lock marker skips WAL rewrite on next open, while failed fsync or discard forces full rewrite":
    proc runCleanCloseTest() =
      let base = getTempDir() / ("nim_cow_q0207_clean_" & $getCurrentProcessId())
      if dirExists(base): removeDir(base)
      createDir(base)
      defer:
        resetHooks()
        if dirExists(base): removeDir(base)

      # 1. Clean durSync close writes `clean=<walSize>,3` into `.lock`; next open does 0 ffWrite on wal.cow.
      let dClean = base / "clean"
      var expectedWalSize = 0'i64
      block:
        let v = openVolume(dClean, VolumeConfig(durability: durSync, autoCompactWalBytes: 0)).get()
        v.put("k1", "val-one").get()
        v.put("k2", "val-two").get()
        v.put("k3", "val-three").get()
        expectedWalSize = v.stats().walBytes
        check expectedWalSize > 0'i64
        v.closeChecked().get()
      let lockText = readFile(dClean / ".lock")
      check ("clean=" & $expectedWalSize & ",3") in lockText
      gTargetDir = dClean
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      let v2 = openVolume(dClean, VolumeConfig(durability: durSync, autoCompactWalBytes: 0)).get()
      setFsTraceHook(nil)
      check traceCount(ffWrite, "wal.cow") == 0
      check traceCount(ffSync, "wal.cow") >= 1
      check v2.get("k1").get() == "val-one" and v2.get("k3").get() == "val-three"
      # Live open overwrote `.lock` with pid=<n> only (clearing stale clean= marker).
      # Windows does not let another handle read the exclusive `.lock` of a live writer.
      when defined(posix):
        check "clean=" notin readFile(dClean / ".lock")
      v2.closeChecked().get()

      # 2. Failed ffSync (fsyncgate) before close leaves NO clean= marker; next open rewrites full wal.cow.
      let dFail = base / "fail_sync"
      block:
        let v = openVolume(dFail, VolumeConfig(durability: durSync, autoCompactWalBytes: 0)).get()
        v.put("a", "one").get()
        v.put("b", "two").get()
        armFault(dFail, ffSync, after = 1, kind = cowIo, suffix = "wal.cow")
        check v.put("c", "fail").isErr
        resetHooks()
        check v.closeChecked().isErr
      check "clean=" notin readFile(dFail / ".lock")
      gTargetDir = dFail
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      let v3 = openVolume(dFail, VolumeConfig(durability: durSync, autoCompactWalBytes: 0)).get()
      setFsTraceHook(nil)
      check traceCount(ffWrite, "wal.cow") >= 1
      check traceCount(ffSync, "wal.cow") >= 1
      check v3.get("a").get() == "one" and v3.get("b").get() == "two"
      v3.closeChecked().get()

      # 3. closeDiscard() on unsynced durBuffered volume writes NO clean= marker; next open rewrites wal.cow.
      let dUnsync = base / "unsynced_discard"
      block:
        let v = openVolume(dUnsync, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
        v.put("u1", "buffered").get()
        v.closeDiscard()
      check "clean=" notin readFile(dUnsync / ".lock")
      gTargetDir = dUnsync
      gTrace.setLen(0)
      setFsTraceHook(testTraceHook)
      let v4 = openVolume(dUnsync, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
      setFsTraceHook(nil)
      check traceCount(ffWrite, "wal.cow") >= 1
      check v4.get("u1").get() == "buffered"
      v4.closeChecked().get()
    runCleanCloseTest()
