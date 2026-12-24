## Persistence, compaction, garbage-tail recovery, replication, and point-in-time
## time-travel tests for `nim-cow`.

import std/[os, strutils, unittest]
import ../cow
import ../cow/testing
from ../cow/private/wal import WalHeaderSize

proc countSync(ctx: pointer, v: Volume, ev: VolumeFlushEvent) {.nimcall, gcsafe, raises: [].} =
  if ev.synced: inc cast[ptr int](ctx)[]

proc liveFileSize(path: string): int64 =
  ## Queries the live file size via an open handle. On Windows NTFS,
  ## `std/os.getFileSize(path)` uses `FindFirstFileW` (parent directory index),
  ## which can report a stale `0` for a newly created, open, un-fsynced file.
  let f = open(path, fmRead)
  defer: f.close()
  f.getFileSize()

suite "nim-cow persistence, WAL recovery, replication, and point-in-time replay":
  test "directory persistence survives close/reopen, drops unflushed writes, and compacts on compact()":
    let dir = getTempDir() / ("nim_cow_test_persist_" & $getCurrentProcessId())
    defer:
      if dirExists(dir):
        removeDir(dir)

    # Session 1: flush 2 durable frames + leave 1 unflushed write behind!
    block:
      wipeVolumeDir(dir).get()
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      v.put(1'u64, "alpha").get()
      v.put(2'u64, "beta").get()
      check v.flush(sync = true).get() == 1'u64

      discard v.patch(1'u64, 0, cowBytes("A")).get()
      discard v.del(2'u64).get()
      check v.flush(sync = true).get() == 2'u64

      # Unflushed write -> MUST vanish when closed without flushFirst!
      v.put(3'u64, "unflushed-ghost").get()
      v.closeDiscard()

    # Session 2: reopen from WAL, verify exact durable state, then compact via compact()!
    block:
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      check:
        v.stats().durableFrameSeq == 2'u64
        v.readString(v.lookup(1'u64).get()).get() == "Alpha"
        not v.exists(2'u64).get()
        not v.exists(3'u64).get()

      v.put(4'u64, "delta").get()
      check v.compact().get() == 3'u64
      check v.stats().walBytes == 0 # WAL rotated/truncated after snapshot!
      v.put(5'u64, "post-save").get()
      check v.flush(sync = true).get() == 4'u64
      v.close()

    # Session 3: reopen from snapshot.cow + post-save wal.cow!
    block:
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      check:
        v.stats().durableFrameSeq == 4'u64
        v.readString(v.lookup(1'u64).get()).get() == "Alpha"
        v.readString(v.lookup(4'u64).get()).get() == "delta"
        v.readString(v.lookup(5'u64).get()).get() == "post-save"
      v.close()

  test "automatic compaction keeps the old snapshot and new WAL on bit rot":
    let dir = getTempDir() / ("nim_cow_auto_bitrot_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    proc countSave(ctx: pointer, v: Volume, ev: VolumeCompactEvent) {.nimcall, gcsafe, raises: [].} =
      inc cast[ptr int](ctx)[]
    for location in ["", dir]:
      var saves = 0
      let cfg = VolumeConfig(
        durability: durManual,
        verifyOnRead: false,
        autoCompactWalBytes: 1,
        autoCompactRatio: 0,
        hooks: VolumeHooks(ctx: addr saves, onCompact: countSave),
      )
      let v = (if location.len > 0: openVolume(location, cfg) else: openMemoryVolume(cfg)).get()
      defer: v.close()
      let h = v.putRef("base", "hello").get()
      check v.compact().get() == 1
      let snapshot = v.exportSnapshot().get().bytes
      v.injectBitRot(h).get()
      v.put("new", "safe").get()
      # Flush succeeds independently of best-effort compaction.
      check v.flush().get() == 2
      check:
        v.stats().bitRotDetected == 1
        saves == 1
        v.exportSnapshot().get().bytes == snapshot
        v.exportFrames(1).get().bytes.len > 0
      check v.crash().get().recoveredSeq == 2
      check v.readString("base").get() == "hello"
      check v.readString("new").get() == "safe"

  test "cloning one block to multiple keys preserves sharing on replay at quota":
    let dir = getTempDir() / ("nim_cow_clone_replay_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let val = "hello" & repeat('x', 8187) # 8 KiB
    const Quota = 28'u64 * 1024'u64 # fits 1 shared 8 KiB block + meta + WAL, refuses 2 blocks
    let vol = openVolume(dir, VolumeConfig(durability: durManual, maxBytes: Quota)).get()
    defer: vol.close()
    vol.put("", val).get()
    discard vol.clone("", "alias").get()
    discard vol.clone("alias", "").get()
    check vol.stat("").get().version == 3'u64
    discard vol.flush().get()
    let follower = openMemoryVolume(VolumeConfig(durability: durManual, maxBytes: Quota)).get()
    defer: follower.close()
    let applied = follower.applyFrames(vol.exportFrames().get().bytes)
    check applied.isOk and follower.stats().liveBlocks == 1
    vol.close()
    let reopened = openVolume(dir, VolumeConfig(durability: durManual, maxBytes: Quota))
    require reopened.isOk
    let recovered = reopened.get()
    defer: recovered.close()
    check:
      recovered.lookup("").get() == recovered.lookup("alias").get()
      recovered.stat("").get().version == 3'u64
      recovered.readString("alias").get() == val
      recovered.stats().liveBytes == 8192'u64
      recovered.stats().estimatedRamBytes <= Quota

  test "corrupted garbage tail on disk is truncated cleanly by CRC32 on reopen":
    let dir = getTempDir() / ("nim_cow_test_garbagetail_" & $getCurrentProcessId())
    defer:
      if dirExists(dir):
        removeDir(dir)

    block:
      wipeVolumeDir(dir).get()
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      v.put("good", "intact").get()
      check v.flush(sync = true).get() == 1'u64
      v.close()

    # Append corrupt partial bytes directly to wal.cow (simulating power cut).
    let f = open(dir / "wal.cow", fmAppend)
    let junk = [byte('C'), byte('W'), byte('A'), byte('L'), 1, 0, 0, 0, 99, 88, 77]
    discard f.writeBuffer(unsafeAddr junk[0], junk.len)
    f.close()

    let v2 = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: v2.close()
    check:
      v2.stats().durableFrameSeq == 1'u64
      v2.readString(v2.lookup("good").get()).get() == "intact"
      # Reopening truncated the corrupt tail so subsequent flushes append cleanly!
      v2.put("after", "clean").isOk
      v2.flush(sync = true).get() == 2'u64

  test "volatile replay needs a saved baseline before appending durable frames":
    let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: leader.close()
    for key in ["one", "two", "three"]:
      leader.put(key, key).get()
      discard leader.flush().get()
    let stream = leader.exportFrames().get().bytes
    for action in ["apply", "commit", "flush"]:
      let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: v.close()
      check v.applyFrames(stream, stopAtSeq = 1).get() == 1
      let durableBytes = v.stats().walBytes
      check v.applyFrames(stream, stopAtSeq = 2, persist = false).get() == 1
      check v.readString("two").get() == "two"
      # Volatile replay advances `writtenFrameSeq` only. The durable export
      # stops at the recorded frame, and the volatile frame is not in the WAL.
      check v.stats().writtenFrameSeq == 2'u64 and v.stats().durableFrameSeq == 1'u64
      let durableOnly = v.exportFrames()
      check durableOnly.isOk and durableOnly.get().lastSeq == 1'u64
      let incomplete = v.exportFrames(includeUnsynced = true)
      check incomplete.isErr and incomplete.error.kind == cowSeqGap
      case action
      of "apply":
        let applied = v.applyFrames(stream)
        check applied.isErr and applied.error.kind == cowSeqGap
        check not v.exists("three").get()
      of "commit":
        var batch: WriteBatch
        batch.put("local", "data")
        let committed = v.commit(batch, flushNow = true)
        check committed.isErr and committed.error.kind == cowSeqGap
        check not v.exists("local").get()
      else:
        v.put("local", "data").get()
        let flushed = v.flush()
        check flushed.isErr and flushed.error.kind == cowSeqGap
        check v.stats().pendingOps == 1
      check v.stats().walBytes == durableBytes
      check v.crash().isOk
      check v.keys() == @["one"]
      check v.applyFrames(stream, stopAtSeq = 2, persist = false).get() == 1
      check v.compact().get() == 2
      check v.applyFrames(stream).get() == 1
      check v.crash().get().recoveredSeq == 3
      check v.keys() == @["one", "three", "two"]

  test "WAL writers cannot commit through a detached file or recreate a lost prefix":
    let dir = getTempDir() / ("nim_cow_wal_writer_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let wal = dir / "wal.cow"
    let saved = dir / "saved"
    let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: leader.close()
    for k in ["base", "next"]:
      leader.put(k, k).get()
      discard leader.flush().get()
    let frames = leader.exportFrames().get().bytes
    for action in ["flush", "batch", "apply", "reopen"]:
      var syncs = 0
      let hooks = VolumeHooks(ctx: addr syncs, onFlush: countSync)
      wipeVolumeDir(dir).get()
      var v = openVolume(dir, VolumeConfig(durability: durManual, hooks: hooks, verifyExternalChanges: true)).get()
      defer: v.close()
      v.put("base", "base").get()
      discard v.flush().get()
      if action == "reopen":
        v.close()
        v = openVolume(dir, VolumeConfig(durability: durManual, hooks: hooks, verifyExternalChanges: true)).get()
      let original = readFile(wal)
      moveFile(wal, saved)
      if action != "reopen": writeFile(wal, original)
      case action
      of "batch":
        var batch: WriteBatch
        batch.put("next", "next")
        check v.commit(batch, flushNow = true).isErr
        check not v.exists("next").get()
      of "apply":
        check v.applyFrames(frames).isErr
        check not v.exists("next").get()
      else:
        v.put("next", "next").get()
        check v.flush().isErr
        check v.stats().pendingOps == 1
      check v.stats().durableFrameSeq == 1
      check syncs == 1
      check readFile(saved) == original
      if action == "reopen":
        check not fileExists(wal)
      else:
        check readFile(wal) == original
      v.close()
      removeFile(saved)

  test "an empty flush reports known WAL loss until save repairs it":
    let dir = getTempDir() / ("nim_cow_failed_wal_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    for repair in [false, true]:
      wipeVolumeDir(dir).get()
      let v = openVolume(dir, VolumeConfig(durability: durManual, verifyExternalChanges: true)).get()
      defer: v.close()
      v.put("base", "original").get()
      check v.flush().get() == 1
      moveFile(dir / "wal.cow", dir / "detached")
      var batch: WriteBatch
      batch.put("extra", "uncommitted")
      check v.commit(batch, flushNow = true).isErr
      check v.stats().pendingOps == 0
      check v.flush().isErr
      check not fileExists(dir / "wal.cow")
      if repair:
        check v.compact().get() == 1
        check v.flush().get() == 1
        discard v.crash().get()
        check v.readString("base").get() == "original"
        check not v.exists("extra").get()
        v.closeChecked().get()
      else:
        check v.closeChecked().isErr
        check v.closeChecked().isErr
      removeFile(dir / "detached")

  test "sync-only flush validates buffered WAL data and retries without a false event":
    let dir = getTempDir() / ("nim_cow_buffered_wal_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let wal = dir / "wal.cow"
    let saved = dir / "saved"
    for change in ["missing", "copy", "short", "long"]:
      var syncs = 0
      wipeVolumeDir(dir).get()
      let v = openVolume(
        dir,
        VolumeConfig(
          durability: durManual,
          hooks: VolumeHooks(ctx: addr syncs, onFlush: countSync),
          verifyExternalChanges: true,
        ),
      ).get()
      defer: v.close()
      v.put("k", "value").get()
      check v.flush(sync = false).get() == 1
      let original = readFile(wal)
      case change
      of "short": writeFile(wal, original[0 ..< original.high])
      of "long": writeFile(wal, original & "tail")
      else:
        moveFile(wal, saved)
        if change == "copy": writeFile(wal, original)
      check v.flush().isErr
      check syncs == 0
      if change == "missing":
        check v.closeChecked().isErr
        check not fileExists(wal)
        check syncs == 0
        moveFile(saved, wal)
      else:
        if change == "copy":
          removeFile(wal)
          moveFile(saved, wal)
        else:
          writeFile(wal, original)
        v.closeChecked().get()
        check syncs == 1
      let reopened = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: reopened.close()
      check reopened.readString("k").get() == "value"

  test "WAL sync and append need the original snapshot and last frame":
    let dir = getTempDir() / ("nim_cow_wal_prefix_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let other = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: other.close()
    other.put("k", "other").get()
    discard other.flush().get()
    let otherLog = cowString(other.exportFrames().get().bytes)
    discard other.compact().get()
    let otherSnap = cowString(other.exportSnapshot().get().bytes)

    for change in ["missing snapshot", "short snapshot", "different snapshot", "different log"]:
      for action in ["sync", "append", "reopen"]:
        wipeVolumeDir(dir).get()
        var v = openVolume(dir, VolumeConfig(durability: durManual, verifyExternalChanges: true)).get()
        defer: v.close()
        v.put("k", "first").get()
        let wal = dir / "wal.cow"
        let path = if change == "different log": wal else: dir / "snapshot.cow"
        if path == wal:
          discard v.flush(sync = false).get()
        else:
          discard v.compact().get()
          if action == "sync":
            v.put("buffered", "data").get()
            discard v.flush(sync = false).get()
        if action == "reopen":
          v.close()
          v = openVolume(dir, VolumeConfig(durability: durManual, verifyExternalChanges: true)).get()
        let good = readFile(path)
        let before = v.stats()
        case change
        of "missing snapshot": removeFile(path)
        of "short snapshot": writeFile(path, good[0 ..< good.high])
        else:
          let replacement = if path == wal: otherLog else: otherSnap
          require good.len == replacement.len and good != replacement
          writeFile(path, replacement)
        if action != "sync":
          v.put("next", "value").get()
        check v.flush().isErr
        check v.stats().durableFrameSeq == before.durableFrameSeq
        check v.stats().pendingOps == int(action != "sync")
        check liveFileSize(wal) == before.walBytes
        if change == "missing snapshot": check not fileExists(path)
        writeFile(path, good)
        # `flush(sync = false)` advanced `writtenFrameSeq` but not
        # `durableFrameSeq`, so the repaired flush and save count from the
        # last written frame.
        if action == "sync":
          check v.flush().get() == before.writtenFrameSeq
        else:
          check v.compact().get() == before.writtenFrameSeq + 1
        discard v.crash().get()
        check v.readString("k").get() == "first"
        if action != "sync": check v.readString("next").get() == "value"

  test "an unexpected snapshot cannot supersede a WAL-only volume":
    let dir = getTempDir() / ("nim_cow_unexpected_snapshot_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let other = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: other.close()
    other.put("k", "other").get()
    check other.compact().get() == 1
    let image = other.exportSnapshot().get().bytes
    for action in ["first", "sync", "reopen"]:
      wipeVolumeDir(dir).get()
      var v = openVolume(dir, VolumeConfig(durability: durManual, verifyExternalChanges: true)).get()
      defer: v.close()
      v.put("k", "local").get()
      if action != "first":
        discard v.flush(sync = action == "reopen").get()
      if action == "reopen":
        v.close()
        v = openVolume(dir, VolumeConfig(durability: durManual, verifyExternalChanges: true)).get()
        v.put("next", "value").get()
      let wal = dir / "wal.cow"
      let path = dir / "snapshot.cow"
      let before = v.stats()
      writeFile(path, cowString(image))
      check v.flush().isErr
      check v.stats().durableFrameSeq == before.durableFrameSeq
      check v.stats().pendingOps == before.pendingOps
      check cowBytes(readFile(path)) == image
      if action == "first": check not fileExists(wal)
      else: check liveFileSize(wal) == before.walBytes
      removeFile(path)
      if action == "sync": discard v.flush().get()
      else: discard v.compact().get()
      discard v.crash().get()
      check v.readString("k").get() == "local"
      if action == "reopen": check v.readString("next").get() == "value"

  test "WAL export refuses a missing final frame or a discontinuous middle":
    let dir = getTempDir() / ("nim_cow_export_gap_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: v.close()
    for key in ["a", "b", "c"]:
      v.put(key, key).get()
      discard v.flush().get()
    let wal = dir / "wal.cow"
    let good = readFile(wal)
    let frameLen = good.len div 3
    # One torn frame and one intact but duplicated frame of the same length.
    for damaged in [good[0 ..< good.high], good[0 ..< frameLen] & good[0 ..< frameLen] &
        good[2 * frameLen .. ^1]]:
      writeFile(wal, damaged)
      let exported = v.exportFrames()
      check exported.isErr and exported.error.kind == cowSeqGap
    writeFile(wal, good)
    check v.exportFrames().get().bytes == cowBytes(good)

  test "R02-06: WAL export reports damaged frame via bitRotDetected and diagnostic message, and compact() heals it":
    let dir = getTempDir() / ("nim_cow_export_bitrot_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    block:
      let v = openVolume(dir, VolumeConfig(durability: durManual, autoCompactWalBytes: 0)).get()
      defer: v.close()
      for key in ["a", "b", "c"]:
        v.put(key, "val-" & key).get()
        discard v.flush().get()
      let wal = dir / "wal.cow"
      var damaged = readFile(wal)
      let frameLen = damaged.len div 3
      # Flip one payload byte inside frame #2.
      let flipPos = frameLen + frameLen - 1
      damaged[flipPos] = char(uint8(damaged[flipPos]) xor 0xFF'u8)
      writeFile(wal, damaged)

      check v.stats().bitRotDetected == 0'u64
      let exported = v.exportFrames()
      check exported.isErr and exported.error.kind == cowSeqGap
      check "frame #2" in exported.error.msg
      check "compact()" in exported.error.msg
      check v.stats().bitRotDetected == 1'u64

      # compact() replaces the damaged WAL from healthy RAM.
      discard v.compact().get()
      # A normal compacted sinceSeq gap must NOT increment bitRotDetected.
      let gap = v.exportFrames(sinceSeq = 1'u64)
      check gap.isErr and gap.error.kind == cowSeqGap
      check v.stats().bitRotDetected == 1'u64
    let re = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: re.close()
    check re.readString("a").get() == "val-a"
    check re.readString("b").get() == "val-b"
    check re.readString("c").get() == "val-c"

  test "WAL export compares each requested frame with the leader's original":
    let dir = getTempDir() / ("nim_cow_wal_swap_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let other = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: other.close()
    var v = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: v.close()
    for k in ["a", "b", "c"]:
      v.put(k, k).get()
      discard v.flush().get()
      other.put(k, if k == "b": "x" else: k).get()
      discard other.flush().get()
    let wal = dir / "wal.cow"
    let good = readFile(wal)
    let different = cowString(other.exportFrames().get().bytes)
    require good.len == different.len and good != different
    for reopen in [false, true]:
      if reopen:
        v.close()
        v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      writeFile(wal, different)
      check v.exportFrames().isErr
      check v.exportFrames(1).isErr
      # Frame 3 has the same payload, but its header has the lineage of
      # `other`, and the frame CRC covers the header fields.
      check v.exportFrames(2).isErr
      check readFile(wal) == different
      writeFile(wal, good)
      check v.exportFrames().get().bytes == cowBytes(good)

  test "snapshot export refuses missing, damaged and unrelated images":
    let dir = getTempDir() / ("nim_cow_snapshot_swap_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let other = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: other.close()
    other.put("k", "other").get()
    discard other.compact().get()
    let different = cowString(other.exportSnapshot().get().bytes)
    var v = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: v.close()
    # A new volume exports the image of its empty live state.
    let empty = v.exportSnapshot().get()
    check empty.snapSeq == 0'u64 and empty.bytes.len > 0 and not fileExists(dir / "snapshot.cow")
    v.put("k", "first").get()
    discard v.compact().get()
    let path = dir / "snapshot.cow"
    let good = readFile(path)
    require good.len == different.len and good != different
    var damaged = good
    damaged[24] = char(uint8(damaged[24]) xor 1'u8)
    for source in ["save", "reopen", "apply"]:
      if source == "reopen":
        v.close()
        v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      elif source == "apply":
        discard v.applySnapshot(cowBytes(different)).get()
        check v.exportSnapshot().get().bytes == cowBytes(different)
        discard v.applySnapshot(cowBytes(good)).get()
      removeFile(path)
      check v.exportSnapshot().isErr
      check not fileExists(path)
      for data in ["", good[0 ..< good.high], damaged, different]:
        writeFile(path, data)
        check v.exportSnapshot().isErr
        check readFile(path) == data
      writeFile(path, good)
      check v.exportSnapshot().get().bytes == cowBytes(good)
      check v.readString("k").get() == "first"

  test "leader-follower replication streaming and point-in-time recovery (stopAtSeq)":
    let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    let follower = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    let timeMachine = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer:
      leader.close()
      follower.close()
      timeMachine.close()

    # Frame 1
    leader.put("acct", "100").get()
    check leader.flush().get() == 1'u64
    # Frame 2
    leader.put("acct", "250").get()
    leader.put("note", "bonus").get()
    check leader.flush().get() == 2'u64
    # Frame 3
    discard leader.del("note").get()
    leader.put("acct", "0").get()
    check leader.flush().get() == 3'u64

    # Stream incremental frames to follower (1..2, then 3)
    let streamAll = leader.exportFrames(sinceSeq = 0'u64).get().bytes
    check follower.applyFrames(streamAll, stopAtSeq = 2'u64).get() == 2
    check:
      follower.readString(follower.lookup("acct").get()).get() == "250"
      follower.readString(follower.lookup("note").get()).get() == "bonus"
      follower.stats().durableFrameSeq == 2'u64

    let tail = leader.exportFrames(sinceSeq = 2'u64).get().bytes
    check follower.applyFrames(tail).get() == 1
    check:
      follower.readString(follower.lookup("acct").get()).get() == "0"
      not follower.exists("note").get()
      follower.stats().durableFrameSeq == 3'u64

    # Point-in-time time-travel to exact frame #1!
    check timeMachine.applyFrames(streamAll, stopAtSeq = 1'u64).get() == 1
    check:
      timeMachine.readString(timeMachine.lookup("acct").get()).get() == "100"
      not timeMachine.exists("note").get()

  test "first save heals deleted WAL, applySnapshot sync=false syncs dir on flush/closeChecked, empty commit honors flushNow/closed, and obsolete WAL corruption does not brick intact snapshot":
    let baseDir = getTempDir() / ("nim_cow_durability_regressions_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      if dirExists(baseDir): removeDir(baseDir)

    # 1. Regression (H4): after buffered flush + deleted wal.cow + another write,
    #    the VERY FIRST compact() must heal directly into snapshot.cow rather than
    #    failing pre-flush and requiring a second compact() call.
    block:
      let d1 = baseDir / "h4_heal"
      wipeVolumeDir(d1).get()
      let v = openVolume(d1, VolumeConfig(durability: durManual, verifyExternalChanges: true)).get()
      defer: v.close()
      v.put("a", "1").get()
      check v.flush(sync = false).get() == 1'u64
      removeFile(d1 / "wal.cow")
      check v.flush(sync = true).isErr
      v.put("b", "2").get()
      check v.compact().get() == 2'u64
      discard v.crash().get()
      check:
        v.readString("a").get() == "1"
        v.readString("b").get() == "2"

    # 2. Regression (H5): applySnapshot(..., sync = false) leaves walDirSynced=false
    #    (and WAL truncation unsynced when wal.cow existed); a subsequent flush(sync=true)
    #    or closeChecked(flushFirst=true) must sync directory/WAL and emit synced onFlush.
    block:
      let src = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: src.close()
      src.put("k", "v1").get()
      discard src.compact().get()
      let snap1 = src.exportSnapshot().get().bytes
      src.put("k", "v2").get()
      discard src.compact().get()
      let snap2 = src.exportSnapshot().get().bytes

      for useClose in [false, true]:
        let d2 = baseDir / ("h5_" & $useClose)
        var syncs = 0
        wipeVolumeDir(d2).get()
        let dst = openVolume(
          d2,
          VolumeConfig(
            durability: durManual,
            hooks: VolumeHooks(ctx: addr syncs, onFlush: countSync),
          ),
        ).get()
        defer: dst.close()
        # Adopt the history of `src` first. An install from another history
        # always uses the synced two-phase protocol.
        check dst.applySnapshot(snap1).get() == 1'u64
        dst.put("old", "x").get()
        discard dst.flush(sync = true).get()
        check syncs == 1
        # Forward applySnapshot with sync=false (same history: deferred dir sync)
        check dst.applySnapshot(snap2, sync = false).get() == 2'u64
        if useClose:
          dst.closeChecked().get()
          check syncs == 2
        else:
          check dst.flush(sync = true).get() == 2'u64
          check syncs == 2
          # A rollback always uses the synced two-phase `rollback.cow` install,
          # even with sync=false, so the next flush(sync=true) has nothing to sync.
          check dst.applySnapshot(snap1, allowRollback = true, sync = false).get() == 1'u64
          check dst.flush(sync = true).get() == 1'u64
          check syncs == 2
          check dst.flush(sync = true).get() == 1'u64
          check syncs == 2

    # 3. Regression (M1): Volume.commit on an empty WriteBatch must still reject a
    #    closed volume with cowClosed and flush pending ops when flushNow = true.
    block:
      let d3 = baseDir / "m1_empty_commit"
      wipeVolumeDir(d3).get()
      let v = openVolume(d3, VolumeConfig(durability: durManual)).get()
      v.put("a", "1").get()
      check v.stats().pendingOps == 1
      var empty: WriteBatch
      v.commit(empty, flushNow = true, sync = true).get()
      check:
        v.stats().pendingOps == 0
        v.stats().durableFrameSeq == 1'u64
      v.close()
      let closedRes = v.commit(empty)
      check closedRes.isErr and closedRes.error.kind == cowClosed

    # 4. Regression: an obsolete bit-flip inside pre-snapshot WAL frames (<= snapSeq)
    #    must NOT brick reopen when snapshot.cow is already intact at snapSeq and no
    #    post-snapshot frames (> snapSeq) exist, while post-snapshot mid-WAL corruption
    #    is still refused loudly with cowCorrupt.
    block:
      let d4 = baseDir / "obsolete_wal_corrupt"
      wipeVolumeDir(d4).get()
      var v = openVolume(d4, VolumeConfig(durability: durManual)).get()
      v.put("a", "1").get()
      discard v.flush(sync = true).get() # seq 1
      v.put("b", "2").get()
      discard v.flush(sync = true).get() # seq 2
      v.put("c", "3").get()
      discard v.flush(sync = true).get() # seq 3
      let oldWal = readFile(d4 / "wal.cow")
      check v.compact().get() == 3'u64
      v.close()
      # Restore obsolete wal.cow (frames 1..3) and flip a byte in frame 1's payload
      var damagedOldWal = oldWal
      damagedOldWal[WalHeaderSize + 2] = char(uint8(damagedOldWal[WalHeaderSize + 2]) xor 0xFF'u8)
      writeFile(d4 / "wal.cow", damagedOldWal)
      # Snapshot at seq 3 is intact and all WAL frames are <= 3 -> recovers cleanly!
      let v2 = openVolume(d4, VolumeConfig(durability: durManual)).get()
      check:
        v2.readString("a").get() == "1"
        v2.readString("b").get() == "2"
        v2.readString("c").get() == "3"
        v2.stats().walBytes == 0'i64
      # Now add post-snapshot frames 4 and 5 and corrupt frame 4 -> MUST refuse!
      v2.put("d", "4").get()
      discard v2.flush(sync = true).get() # seq 4
      v2.put("e", "5").get()
      discard v2.flush(sync = true).get() # seq 5
      v2.close()
      var postWal = readFile(d4 / "wal.cow")
      postWal[WalHeaderSize + 2] = char(uint8(postWal[WalHeaderSize + 2]) xor 0xFF'u8)
      writeFile(d4 / "wal.cow", postWal)
      let failOpen = openVolume(d4, VolumeConfig(durability: durManual))
      check failOpen.isErr and failOpen.error.kind == cowCorrupt

  test "default verifyExternalChanges=false protects CRC32, save/export, and reopen while opt-in catches live unlink":
    let dir = getTempDir() / ("nim_cow_verify_ext_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    block:
      wipeVolumeDir(dir).get()
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: v.close()
      v.put("k1", "value-1").get()
      check v.compact().get() == 1'u64
      check:
        v.stats().walBaseSeq == 1'u64
        v.stats().walSynced
        not v.stats().walPoisoned
      v.put("k2", "value-2").get()
      check v.flush(sync = false).get() == 2'u64
      check not v.stats().walSynced
      check v.flush(sync = true).get() == 2'u64
      check:
        v.stats().walBaseSeq == 1'u64
        v.stats().walSynced
        not v.stats().walPoisoned
      # Corrupt snapshot.cow externally. Frame 2 is after it, so
      # exportSnapshot streams the verified live state and never ships the
      # damaged base (the export of an up-to-date base always verifies it).
      var snapData = readFile(dir / "snapshot.cow")
      snapData[snapData.len - 1] = char(uint8(snapData[^1]) xor 1'u8)
      writeFile(dir / "snapshot.cow", snapData)
      let ex = v.exportSnapshot()
      check ex.isOk and ex.get().snapSeq == 2'u64
      let probe = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: probe.close()
      check probe.applySnapshot(ex.get().bytes).get() == 2'u64
      check probe.readString("k1").get() == "value-1" and probe.readString("k2").get() == "value-2"
    # Reopen always verifies snapshot.cow regardless of verifyExternalChanges!
    let reopen = openVolume(dir, VolumeConfig(durability: durManual))
    check reopen.isErr and reopen.error.kind in {cowCorrupt, cowBitRot}

suite "safe defaults: config structs, explicit RAM opens, and flush on a clean close":
  test "empty directories, disk-only modes in RAM, and durMemory on disk give cowInvalidArg":
    let dir = getTempDir() / ("nim_cow_cfg_args_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    check openVolume("").error.kind == cowInvalidArg
    check openVolumeReadOnly("").error.kind == cowInvalidArg
    check recoverCorruptWal("").error.kind == cowInvalidArg
    check openSegmentStore("").error.kind == cowInvalidArg
    check openSegmentStoreReadOnly("").error.kind == cowInvalidArg
    # A refused open does not create the directory.
    check openVolume(dir, VolumeConfig(durability: durMemory)).error.kind == cowInvalidArg
    check not dirExists(dir)
    for d in [durSync, durBuffered]:
      check openMemoryVolume(VolumeConfig(durability: d)).error.kind == cowInvalidArg
    check openMemoryVolume(VolumeConfig(durability: durManual, readOnly: true)).error.kind == cowInvalidArg
    check openMemorySegmentStore(SegmentStoreConfig(readOnly: true)).error.kind == cowInvalidArg

  test "default configs: durSync disk volumes with 16 MiB auto-compaction, durMemory RAM volumes":
    let d = defaultVolumeConfig()
    check:
      d.durability == durSync
      d.createDir and not d.readOnly and d.verifyOnRead and not d.verifyExternalChanges
      d.maxBytes == 0'u64 and d.maxKeys == 0'u64
      d.autoCompactWalBytes == 16 * 1024 * 1024 and d.autoCompactRatio == 2
      d.coalesceYieldUs == 150
      d.hooks.isEmpty
    let m = defaultMemoryVolumeConfig()
    check m.durability == durMemory and m.verifyOnRead and m.hooks.isEmpty
    check m.autoCompactWalBytes == d.autoCompactWalBytes
    let s = defaultSegmentStoreConfig()
    check s.createDir and not s.readOnly and s.maxOpenReadFds == 64 and
      not s.verifyExternalChanges and s.hooks.isEmpty
    # An object constructor gives the same defaults to the fields it does not name.
    let c = VolumeConfig(durability: durManual)
    check c.autoCompactWalBytes == d.autoCompactWalBytes and c.createDir and c.verifyOnRead

  test "openVolume(dir) with defaults: each write and tx.commit() is durable, and close() persists":
    let dir = getTempDir() / ("nim_cow_cfg_default_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    block:
      let v = openVolume(dir).get()
      defer: v.close()
      v.put("a", "1").get()
      check v.stats().pendingOps == 0 and v.stats().durableFrameSeq == 1
      let tx = v.beginTx().get()
      tx.put("b", "2")
      tx.commit().get()
      check v.stats().durableFrameSeq == 2
      var batch: WriteBatch
      batch.put("c", "3")
      v.commit(batch).get()
      check v.stats().durableFrameSeq == 3 and v.stats().walSynced
    let v = openVolume(dir).get()
    defer: v.close()
    check v.readString("a").get() == "1"
    check v.readString("b").get() == "2"
    check v.readString("c").get() == "3"

  test "a durManual disk volume flushes on close() and keeps buffered writes out of the WAL until then":
    let dir = getTempDir() / ("nim_cow_cfg_manual_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    block:
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      v.put("a", "1").get()
      check v.stats().pendingOps == 1 and v.stats().walBytes == 0
      v.close()
    let v = openVolume(dir).get()
    defer: v.close()
    check v.readString("a").get() == "1"

  test "the default 16 MiB auto-compaction bounds the WAL of a disk volume":
    let dir = getTempDir() / ("nim_cow_cfg_autocompact_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    let v = openVolume(dir).get()
    defer: v.close()
    let mib = newSeq[byte](1024 * 1024)
    for i in 0 ..< 20:
      v.put("big", mib).get()
    let st = v.stats()
    check st.snapshotBytes > 0
    check st.walBytes < 16 * 1024 * 1024

  test "openMemoryVolume() keeps no WAL, and durManual opts into a WAL in RAM":
    let m = openMemoryVolume().get()
    defer: m.close()
    check not m.tracksWal() and m.dir() == ""
    for i in 0 ..< 10_000:
      m.put("k" & $(i mod 100), "v" & $i).get()
    check m.stats().pendingOps == 0 and m.stats().pendingBytes == 0
    check m.stats().walBytes == 0 and m.stats().liveKeys == 100
    check m.flush().error.kind == cowInvalidArg
    check m.closeChecked().isOk
    let w = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: w.close()
    check w.tracksWal()
    w.put("k", "v").get()
    check w.stats().pendingOps == 1
    check w.flush().get() == 1
    w.put("lost", "x").get()
    discard w.crash().get()
    check w.readString("k").get() == "v" and not w.exists("lost").get()

  test "closeChecked is a no-op flush on a read-only volume":
    let dir = getTempDir() / ("nim_cow_cfg_roclose_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    block:
      let v = openVolume(dir).get()
      v.put("a", "1").get()
      v.close()
    let r = openVolumeReadOnly(dir).get()
    check r.isReadOnly() and r.readString("a").get() == "1"
    check r.closeChecked().isOk
    check r.isClosed()
