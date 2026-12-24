## Operations tests for `nim-cow`:
## * `CowStats` telemetry (`estimatedRamBytes`, `diskBytes` and the counters)
##   and `cow/testing.crashesSimulated`.
## * The `pid=<n>` text that an exclusive lock writes into `<dir>/.lock`.
## * `Volume.verify` names the key of a damaged RAM block, and its disk scrub
##   holds no lock (`-d:cowFaultHooks` read hooks pause it at a known step).
## * `decodeFrames`.
## * `scrubVolumeDir` / `verifyVolumeDir` and `scrubSegmentStoreDir` /
##   `verifySegmentStoreDir` on clean and damaged directories.

import std/[os, strutils, unittest]
when compileOption("threads"):
  import std/[atomics, typedthreads]
import ../cow
import ../cow/[crc32, testing]
import ../cow/private/[fsops, wal]
from ../cow/segments import SegHeaderSize, SegHeaderSlotSize, SegRecordHeaderSize

proc opsDir(tag: string): string =
  getTempDir() / ("nim_cow_ops_" & tag & "_" & $getCurrentProcessId())

proc freshDir(tag: string): string =
  result = opsDir(tag)
  if dirExists(result):
    removeDir(result)

proc u32At(b: openArray[byte], off: int): uint32 =
  for i in 0 ..< 4:
    result = result or (uint32(b[off + i]) shl (i * 8))

proc putU32At(b: var seq[byte], off: int, v: uint32) =
  for i in 0 ..< 4:
    b[off + i] = byte((v shr (i * 8)) and 0xFF'u32)

proc frameOffsets(wal: openArray[byte]): seq[int] =
  var off = 0
  while off + WalHeaderSize <= wal.len:
    result.add(off)
    off += WalHeaderSize + int(u32At(wal, off + 36))

proc fileBytes(path: string): seq[byte] =
  cowBytes(readFile(path))

proc writeBytes(path: string, b: openArray[byte]) =
  writeFile(path, cowString(b))

proc flipByte(path: string, pos: int) =
  var b = fileBytes(path)
  b[pos] = b[pos] xor 0x5A'u8
  writeBytes(path, b)

proc resealSnapshot(b: var seq[byte]) =
  putU32At(b, SnapHdrCrcSpan, crc32c(b.toOpenArray(0, SnapHdrCrcSpan - 1)))
  putU32At(b, b.len - 4, snapshotBodyCrc(b))

proc resealWalFrame(b: var seq[byte], off: int) =
  putU32At(b, off + WalHdrCrcSpan, crc32c(b.toOpenArray(off, off + WalHdrCrcSpan - 1)))
  let payLen = int(u32At(b, off + 36))
  var c = walFrameCrcSeed(b.toOpenArray(off, off + WalHeaderSize - 1))
  if payLen > 0:
    c = crc32cUpdate(c, b.toOpenArray(off + WalHeaderSize, off + WalHeaderSize + payLen - 1))
  putU32At(b, off + WalFrameCrcPos, not c)

proc dirFiles(dir: string): seq[(string, string)] =
  ## Each file of `dir` but `.lock` with its bytes, in name order.
  for kind, p in walkDir(dir):
    if kind == pcFile and extractFilename(p) != ".lock":
      result.add((extractFilename(p), readFile(p)))
  for i in 1 ..< result.len:
    var j = i
    while j > 0 and result[j - 1][0] > result[j][0]:
      swap(result[j - 1], result[j])
      dec j

proc issueText(issues: openArray[CowError]): string =
  for e in issues:
    result.add($e.kind & ": " & e.msg & "\n")

proc makeVolume(dir: string, frames: int): Volume =
  ## A volume with a snapshot of 3 keys and `frames` WAL frames, one key each.
  result = openVolume(dir, VolumeConfig(durability: durManual)).get()
  for i in 1 .. 3:
    result.put("s" & $i, "snap-" & $i).get()
  discard result.compact().get()
  for i in 1 .. frames:
    result.put("w" & $i, "wal-value-" & $i).get()
    discard result.flush().get()

suite "CowStats telemetry, crashesSimulated and the .lock owner text":
  test "the counters count WAL appends, fsyncs, compactions, transactions and group-commit batches":
    let dir = freshDir("counters")
    defer: removeDir(dir)
    let v = openVolume(dir).get() # durSync
    defer: v.close()
    let s0 = v.stats()
    check:
      s0.flushCount == 0'u64 and s0.fsyncCount == 0'u64 and s0.compactCount == 0'u64
      s0.txCommits == 0'u64 and s0.txConflicts == 0'u64 and s0.groupCommitBatches == 0'u64
    for i in 1 .. 3:
      v.put("k" & $i, "v" & $i).get()
    var st = v.stats()
    check st.flushCount == 3'u64 and st.fsyncCount == 3'u64
    when compileOption("threads"):
      check st.groupCommitBatches == 3'u64
    else:
      check st.groupCommitBatches == 0'u64
    # A flush with nothing to write and nothing to sync changes nothing.
    discard v.flush().get()
    check v.stats().flushCount == 3'u64 and v.stats().fsyncCount == 3'u64
    discard v.compact().get()
    st = v.stats()
    check st.compactCount == 1'u64
    check st.diskBytes == uint64(st.snapshotBytes + st.walBytes) and st.diskBytes > 0'u64
    # A transaction that applies its writes, and one with a conflict.
    let tx = v.beginTx().get()
    tx.put("t", "1")
    tx.commit().get()
    let tx2 = v.beginTx().get()
    check tx2.readString("k1").get() == "v1"
    v.put("k1", "changed").get()
    tx2.put("t", "2")
    let conflict = tx2.commit()
    check conflict.isErr and conflict.error.kind == cowVersionMismatch
    st = v.stats()
    check st.txCommits == 1'u64 and st.txConflicts == 1'u64
    # A second commit of a closed transaction counts nothing.
    check tx.commit().error.kind == cowClosed
    check v.stats().txCommits == 1'u64 and v.stats().txConflicts == 1'u64

  test "durBuffered appends without fsync, and sync() counts the fsync":
    let dir = freshDir("buffered")
    defer: removeDir(dir)
    let v = openVolume(dir, VolumeConfig(durability: durBuffered)).get()
    defer: v.close()
    v.put("a", "1").get()
    v.put("b", "2").get()
    check v.stats().flushCount == 2'u64 and v.stats().fsyncCount == 0'u64
    v.sync().get()
    check v.stats().fsyncCount == 1'u64

  test "estimatedRamBytes covers the payload and the keys, and diskBytes is 0 in RAM":
    let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: v.close()
    let empty = v.stats().estimatedRamBytes
    var big = newString(1 shl 20)
    v.put("big", big).get()
    let k = repeat('k', 1000)
    v.put(k, "x").get()
    discard v.flush().get()
    let st = v.stats()
    check:
      st.estimatedRamBytes >= st.liveBytes + 1000'u64
      st.estimatedRamBytes >= empty + (1'u64 shl 20)
      st.walBytes > 0'i64
      st.diskBytes == 0'u64
    # The RAM WAL counts in the estimate.
    v.put("more", repeat('m', 4096)).get()
    discard v.flush().get()
    check v.stats().estimatedRamBytes > st.estimatedRamBytes + 4096'u64

  test "crashesSimulated is in cow/testing and counts crash() calls":
    let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: v.close()
    check v.crashesSimulated() == 0'u64
    discard v.crash().get()
    discard v.crash(corruptTail = true).get()
    check v.crashesSimulated() == 2'u64
    check not compiles(v.stats().crashesSimulated)
    check Volume().crashesSimulated() == 0'u64

  test "an exclusive lock writes pid=<n> into .lock, and a read-only open never writes it":
    let dir = freshDir("lockpid")
    defer: removeDir(dir)
    let expected = "pid=" & $getCurrentProcessId() & "\n"
    block:
      let v = openVolume(dir).get()
      v.put("k", "v").get()
      when defined(posix):
        # Windows does not let another handle read the file of a writer.
        check readFile(dir / ".lock") == expected
      v.close()
    let afterClose = readFile(dir / ".lock")
    check afterClose.startsWith(expected) and "clean=" in afterClose
    writeFile(dir / ".lock", "pid=stale\n")
    block:
      let ro = openVolumeReadOnly(dir).get()
      check ro.readString("k").get() == "v"
      ro.close()
    check readFile(dir / ".lock") == "pid=stale\n"
    check scrubVolumeDir(dir).get().issues.len == 0
    check readFile(dir / ".lock") == "pid=stale\n"
    # A second writer that does not get the lock does not change the text.
    block:
      let v = openVolume(dir).get()
      check openVolume(dir).error.kind == cowAlreadyLocked
      v.close()
    let afterClose2 = readFile(dir / ".lock")
    check afterClose2.startsWith(expected) and "clean=" in afterClose2
    let sdir = freshDir("lockpid_segs")
    defer: removeDir(sdir)
    block:
      let s = openSegmentStore(sdir).get()
      discard s.append(1'u64, "r").get()
      s.close()
    check readFile(sdir / ".lock") == expected

suite "Volume.verify names the damaged key":
  test "a RAM bit-rot error names a key of the block and its arena slot":
    let v = openMemoryVolume(VolumeConfig(durability: durManual, verifyOnRead: false)).get()
    defer: v.close()
    v.put("alpha", "aaaa").get()
    v.put("beta", "bbbb").get()
    v.put("bin\x00\xffkey", "cccc").get()
    let h = v.lookup("beta").get()
    v.injectBitRot(h).get()
    let r = v.verify()
    check r.isErr and r.error.kind == cowBitRot
    check "`beta`" in r.error.msg and ("slot " & $h.slot) in r.error.msg
    check v.stats().bitRotDetected == 1'u64
    let v2 = openMemoryVolume(VolumeConfig(durability: durManual, verifyOnRead: false)).get()
    defer: v2.close()
    v2.put("bin\x00\xffkey", "cccc").get()
    v2.injectBitRot(v2.lookup("bin\x00\xffkey").get()).get()
    check "`bin\\x00\\xffkey`" in v2.verify().error.msg
    let v3 = openMemoryVolume(VolumeConfig(durability: durManual, verifyOnRead: false)).get()
    defer: v3.close()
    let longKey = repeat('z', 100)
    v3.put(longKey, "dddd").get()
    v3.injectBitRot(v3.lookup(longKey).get()).get()
    let msg3 = v3.verify().error.msg
    check ("`" & repeat('z', 64) & "` (100 bytes)") in msg3

suite "decodeFrames":
  test "decodes every op kind of an exported stream":
    let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: v.close()
    v.put("a", "1").get()
    v.put("b", "22").get()
    discard v.flush().get()
    var b: WriteBatch
    b.put("c", "333")
    b.patch("a", 0, "9")
    b.clone("b", "b2")
    b.del("c")
    b.delRange("x", "y")
    b.delRange(startKey = Opt.some("z"))
    v.commit(b).get()
    discard v.flush().get()
    let ex = v.exportFrames().get()
    let frames = decodeFrames(ex.bytes).get()
    check frames.len == 2
    var total = 0
    for f in frames:
      total += f.frameBytes
      check f.lineageId == v.stats().lineageId and f.timestampNs > 0'i64
    check total == ex.bytes.len
    check frames[0].frameSeq == 1'u64 and frames[1].frameSeq == 2'u64
    check frames[0].ops.len == 2 and frames[0].ops[0].kind == CowOpKind.Put
    check frames[0].ops[1].key == "b" and cowString(frames[0].ops[1].data) == "22"
    let ops = frames[1].ops
    check ops.len == 6
    check ops[0].kind == CowOpKind.Put and ops[0].key == "c"
    check ops[1].kind == CowOpKind.Patch and ops[1].offset == 0'i64 and cowString(ops[1].data) == "9"
    check ops[2].kind == CowOpKind.Clone and ops[2].key == "b" and cowString(ops[2].data) == "b2"
    check ops[3].kind == CowOpKind.Del and ops[3].key == "c"
    check ops[4].kind == CowOpKind.DelRange and ops[4].offset == 1'i64 and cowString(ops[4].data) == "y"
    check ops[5].kind == CowOpKind.DelRange and ops[5].offset == 0'i64 and ops[5].key == "z"
    check decodeFrames(newSeq[byte]()).get().len == 0

  test "a torn tail is an error unless allowTornTail, and damage in the middle always is":
    let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: v.close()
    for i in 1 .. 3:
      v.put("k" & $i, "v" & $i).get()
      discard v.flush().get()
    let good = v.exportFrames().get().bytes
    let offs = frameOffsets(good)
    var torn = good
    torn.add(good[0 ..< 30])
    let strict = decodeFrames(torn)
    check strict.isErr and strict.error.kind == cowCorrupt
    check ("at byte " & $good.len) in strict.error.msg
    let lax = decodeFrames(torn, allowTornTail = true).get()
    check lax.len == 3
    var mid = good
    mid[offs[1] + WalHeaderSize + 2] = mid[offs[1] + WalHeaderSize + 2] xor 0x01'u8
    let m1 = decodeFrames(mid, allowTornTail = true)
    check m1.isErr and m1.error.kind == cowCorrupt and ("at byte " & $offs[1]) in m1.error.msg
    var last = good
    last[offs[2] + WalHeaderSize + 2] = last[offs[2] + WalHeaderSize + 2] xor 0x01'u8
    check decodeFrames(last).isErr
    check decodeFrames(last, allowTornTail = true).get().len == 2

  test "a newer format is unsupported, and frames of two histories are corrupt":
    let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: v.close()
    v.put("k", "v").get()
    discard v.flush().get()
    let good = v.exportFrames().get().bytes
    var newer = good
    putU32At(newer, 4, 2'u32)
    resealWalFrame(newer, 0)
    check decodeFrames(newer).error.kind == cowUnsupportedFormat
    let other = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: other.close()
    other.put("k", "v").get()
    discard other.flush().get()
    other.put("k2", "v").get()
    discard other.flush().get()
    let second = other.exportFrames(sinceSeq = 1'u64).get().bytes
    let mixed = decodeFrames(good & second)
    check mixed.isErr and mixed.error.kind == cowCorrupt and "another database history" in mixed.error.msg

suite "scrubVolumeDir and verifyVolumeDir":
  test "a clean directory passes and nothing on disk changes":
    let dir = freshDir("vclean")
    defer: removeDir(dir)
    let v = makeVolume(dir, 3)
    v.close()
    let before = dirFiles(dir)
    let rep = scrubVolumeDir(dir).get()
    check:
      rep.issues.len == 0
      rep.snapshotVerified and not rep.rollbackPending
      rep.walFramesVerified == 3 and rep.tornTailBytes == 0'i64
      rep.walBytesVerified == int64(getFileSize(dir / "wal.cow"))
      rep.ramBlocksChecked == 0
    check verifyVolumeDir(dir).isOk
    check dirFiles(dir) == before
    # An empty directory is an empty volume.
    let empty = freshDir("vempty")
    createDir(empty)
    defer: removeDir(empty)
    check scrubVolumeDir(empty).get().issues.len == 0
    check scrubVolumeDir(opsDir("vmissing")).error.kind == cowNotFound
    check scrubVolumeDir("").error.kind == cowInvalidArg

  test "it lists every defect of a directory that openVolume refuses":
    let dir = freshDir("vmulti")
    defer: removeDir(dir)
    let v = makeVolume(dir, 5)
    v.close()
    let wal = fileBytes(dir / "wal.cow")
    let offs = frameOffsets(wal)
    check offs.len == 5
    flipByte(dir / "snapshot.cow", 40)
    flipByte(dir / "wal.cow", offs[1] + WalHeaderSize + 3)
    flipByte(dir / "wal.cow", offs[3] + WalHeaderSize + 3)
    let before = dirFiles(dir)
    let o = openVolume(dir)
    check o.isErr and o.error.kind in {cowCorrupt, cowBitRot}
    let rep = scrubVolumeDir(dir).get()
    check rep.issues.len == 3
    check rep.issues[0].kind == cowBitRot and "`snapshot.cow`" in rep.issues[0].msg
    check rep.issues[1].kind == cowBitRot and "frame #3" in rep.issues[1].msg
    check rep.issues[2].kind == cowBitRot and "frame #5" in rep.issues[2].msg
    check not rep.snapshotVerified and rep.walFramesVerified == 3
    let first = verifyVolumeDir(dir)
    check first.isErr and first.error.kind == cowBitRot and "`snapshot.cow`" in first.error.msg
    check dirFiles(dir) == before

  test "a damaged frame header is skipped to the next intact frame without a second issue":
    let dir = freshDir("vheader")
    defer: removeDir(dir)
    let v = makeVolume(dir, 5)
    v.close()
    let offs = frameOffsets(fileBytes(dir / "wal.cow"))
    flipByte(dir / "wal.cow", offs[1]) # the magic of the second WAL frame
    flipByte(dir / "wal.cow", offs[3] + WalHeaderSize + 1)
    let rep = scrubVolumeDir(dir).get()
    check rep.issues.len == 2
    check rep.issues[0].kind == cowCorrupt and ("byte " & $offs[1]) in rep.issues[0].msg
    check rep.issues[1].kind == cowBitRot and "frame #5" in rep.issues[1].msg
    check rep.walFramesVerified == 3 and rep.tornTailBytes == 0'i64

  test "a torn tail is not an issue, and openVolume cuts it":
    let dir = freshDir("vtorn")
    defer: removeDir(dir)
    let v = makeVolume(dir, 2)
    v.close()
    let wal = fileBytes(dir / "wal.cow")
    var torn = wal
    torn.add(wal[0 ..< 20])
    writeBytes(dir / "wal.cow", torn)
    var rep = scrubVolumeDir(dir).get()
    check rep.issues.len == 0 and rep.tornTailBytes == 20'i64 and rep.walFramesVerified == 2
    # A damaged last frame that no intact frame follows is a torn tail too.
    let offs = frameOffsets(wal)
    writeBytes(dir / "wal.cow", wal)
    flipByte(dir / "wal.cow", offs[1] + WalHeaderSize + 1)
    rep = scrubVolumeDir(dir).get()
    check rep.issues.len == 0 and rep.tornTailBytes == int64(wal.len - offs[1])
    let reopened = openVolume(dir).get()
    check reopened.stats().walBytes == int64(offs[1])
    reopened.close()
    check scrubVolumeDir(dir).get().tornTailBytes == 0'i64

  test "a continuity gap, a frame of another history and a stale frame are issues":
    let dir = freshDir("vseq")
    defer: removeDir(dir)
    let v = makeVolume(dir, 3)
    let lineage = v.stats().lineageId
    v.close()
    let wal = fileBytes(dir / "wal.cow")
    let offs = frameOffsets(wal)
    # Remove the frame #3 (the second WAL frame).
    writeBytes(dir / "wal.cow", wal[0 ..< offs[1]] & wal[offs[2] .. ^1])
    var rep = scrubVolumeDir(dir).get()
    check rep.issues.len == 1 and rep.issues[0].kind == cowCorrupt
    check "continuity gap" in rep.issues[0].msg and "#4" in rep.issues[0].msg
    check openVolume(dir).error.kind == cowCorrupt
    # A frame #5 of another history after the frames of this one.
    let alien = encodeWalFrame(
      5'u64, [WalOp(kind: CowOpKind.Put, key: "x", data: cowBytes("y"))],
      lineageId = lineage xor 0xFF'u64,
    ).get()
    writeBytes(dir / "wal.cow", wal & alien)
    rep = scrubVolumeDir(dir).get()
    check rep.issues.len == 1 and "another database history" in rep.issues[0].msg
    # A stale frame (at or below the snapshot) after the live frames.
    let stale = encodeWalFrame(
      1'u64, [WalOp(kind: CowOpKind.Put, key: "x", data: cowBytes("y"))], lineageId = lineage
    ).get()
    writeBytes(dir / "wal.cow", wal & stale)
    rep = scrubVolumeDir(dir).get()
    check rep.issues.len == 1 and "stale frame #1" in rep.issues[0].msg
    writeBytes(dir / "wal.cow", wal)
    check verifyVolumeDir(dir).isOk

  test "an unsupported WAL frame does not trigger a spurious continuity gap or parse v2 payloadLen":
    let dir = freshDir("vunsup")
    defer: removeDir(dir)
    let v = makeVolume(dir, 3)
    v.close()
    let wal = fileBytes(dir / "wal.cow")
    let offs = frameOffsets(wal)
    check offs.len == 3
    # Same format version (v1) with unknown flags on the second frame: scrub skips it
    # cleanly and checks frame 3 without emitting a spurious continuity gap.
    var badFlags = wal
    putU32At(badFlags, offs[1] + 8, 1'u32) # flags = 1
    resealWalFrame(badFlags, offs[1])
    writeBytes(dir / "wal.cow", badFlags)
    var rep = scrubVolumeDir(dir).get()
    check rep.issues.len == 1 and rep.issues[0].kind == cowUnsupportedFormat
    check rep.walFramesVerified == 2
    # Newer format version (v2) with bogus payloadLen followed by random bytes: scrub stops
    # immediately at frame 2 without trying to jump by a v1 payloadLen offset.
    var badVer = wal
    putU32At(badVer, offs[1] + 4, 2'u32) # version = 2
    putU32At(badVer, offs[1] + 36, 7'u32) # bogus payloadLen in v2 header
    resealWalFrame(badVer, offs[1])
    writeBytes(dir / "wal.cow", badVer)
    rep = scrubVolumeDir(dir).get()
    check rep.issues.len == 1 and rep.issues[0].kind == cowUnsupportedFormat
    check rep.walFramesVerified == 1

  test "a snapshot with a bad layout under correct checksums is an issue":
    let dir = freshDir("vlayout")
    defer: removeDir(dir)
    createDir(dir)
    let blocks = @[cowBytes("one"), cowBytes("two")]
    # Unsorted keys without a duplicate pass, like an open accepts them.
    writeBytes(dir / "snapshot.cow", encodeSnapshot(
      0'u64, blocks,
      [SnapEntry(key: "b", version: 1, blockIdx: 0), SnapEntry(key: "a", version: 1, blockIdx: 1)],
      lineageId = 7'u64,
    ).get())
    check scrubVolumeDir(dir).get().issues.len == 0
    let ro = openVolumeReadOnly(dir).get()
    check ro.readString("a").get() == "two"
    ro.close()
    for entries in [
      @[SnapEntry(key: "a", version: 1, blockIdx: 0), SnapEntry(key: "a", version: 1, blockIdx: 1)],
      @[SnapEntry(key: "b", version: 1, blockIdx: 0), SnapEntry(key: "a", version: 1, blockIdx: 1),
        SnapEntry(key: "b", version: 1, blockIdx: 1)],
    ]:
      writeBytes(dir / "snapshot.cow", encodeSnapshot(0'u64, blocks, entries, lineageId = 7'u64).get())
      let rep = scrubVolumeDir(dir).get()
      check rep.issues.len == 1 and "duplicate key" in rep.issues[0].msg
      check openVolumeReadOnly(dir).error.kind == cowCorrupt
    # Q03-07: bit flip making a sorted snapshot look unsorted reports cowBitRot directly without building a HashSet.
    block:
      let dRot = freshDir("vkeyrot")
      defer: removeDir(dRot)
      block:
        let vr = openVolume(dRot, VolumeConfig(durability: durManual)).get()
        for i in 0 ..< 64:
          vr.put("k" & align($i, 4, '0'), "val-" & $i).get()
        discard vr.compact().get()
        vr.close()
      var bytes = fileBytes(dRot / "snapshot.cow")
      let pos = bytes.find(byte('k'))
      check pos > 0
      # Find a key in the middle of the entry section (after blocks) and flip its first byte high bit.
      var keyOff = -1
      for i in bytes.len div 2 ..< bytes.len - 8:
        if bytes[i] == byte('k') and bytes[i + 1] == byte('0') and bytes[i + 2] == byte('0'):
          keyOff = i
          break
      check keyOff > 0
      bytes[keyOff] = bytes[keyOff] xor 0x80'u8
      writeBytes(dRot / "snapshot.cow", bytes)
      let rep = scrubVolumeDir(dRot).get()
      check rep.issues.len == 1 and rep.issues[0].kind == cowBitRot
    var img = encodeSnapshot(
      0'u64, blocks, [SnapEntry(key: "a", version: 1, blockIdx: 1)], lineageId = 7'u64
    ).get()
    putU32At(img, img.len - 8, 9'u32) # the block index of the last entry
    resealSnapshot(img)
    writeBytes(dir / "snapshot.cow", img)
    let rep = scrubVolumeDir(dir).get()
    check rep.issues.len == 1 and rep.issues[0].kind == cowCorrupt
    check "corrupted snapshot entry" in rep.issues[0].msg

  test "a valid rollback.cow is a pending install, and a damaged one is an issue":
    let dir = freshDir("vrollback")
    let other = freshDir("vrollback_src")
    defer:
      removeDir(dir)
      removeDir(other)
    let v = makeVolume(dir, 2)
    v.close()
    let src = openVolume(other, VolumeConfig(durability: durManual)).get()
    src.put("r", "rollback").get()
    discard src.backupTo(dir / "rollback.cow").get()
    src.close()
    flipByte(dir / "wal.cow", 10) # the replaced WAL is not read
    var rep = scrubVolumeDir(dir).get()
    check rep.issues.len == 0 and rep.rollbackPending and rep.snapshotVerified
    flipByte(dir / "rollback.cow", 50)
    rep = scrubVolumeDir(dir).get()
    check rep.issues.len == 2 and not rep.rollbackPending
    check "`rollback.cow` (a pending snapshot install)" in rep.issues[0].msg
    check "`wal.cow`" in rep.issues[1].msg

  test "a running writer gives cowAlreadyLocked":
    let dir = freshDir("vlocked")
    defer: removeDir(dir)
    let v = makeVolume(dir, 1)
    let r = scrubVolumeDir(dir)
    check r.isErr and r.error.kind == cowAlreadyLocked
    v.close()
    check verifyVolumeDir(dir).isOk

suite "scrubSegmentStoreDir and verifySegmentStoreDir":
  proc makeStore(dir: string) =
    let s = openSegmentStore(dir).get()
    for i in 0 ..< 4:
      discard s.append(1'u64, "sealed-record-" & $i).get()
    s.sealIndex(1'u64, cowBytes("index body")).get()
    for i in 0 ..< 3:
      discard s.append(2'u64, "open-record-" & $i).get()
    s.writeMeta("note", "text").get()
    discard s.syncAll().get()
    s.close()

  proc recordOffset(i: int, payload: int): int =
    ## Offset of record `i` when each record has `payload` bytes (15 in
    ## segment 1 and 13 in segment 2).
    SegHeaderSize + i * (SegRecordHeaderSize + payload)

  test "a clean store passes and nothing on disk changes":
    let dir = freshDir("sclean")
    defer: removeDir(dir)
    makeStore(dir)
    let before = dirFiles(dir)
    let rep = scrubSegmentStoreDir(dir).get()
    check:
      rep.issues.len == 0
      rep.segmentsChecked == 2 and rep.recordsChecked == 7'u64
      rep.indexesChecked == 1 and rep.metasChecked == 1
      rep.tornTailBytes == 0'u64 and rep.totalBytesChecked > 0'u64
    check verifySegmentStoreDir(dir).isOk
    check dirFiles(dir) == before
    check scrubSegmentStoreDir(opsDir("smissing")).error.kind == cowNotFound

  test "it lists every defect, and a torn tail is not an issue":
    let dir = freshDir("smulti")
    defer: removeDir(dir)
    makeStore(dir)
    let d1 = dir / "seg_0000000000000001.dat"
    let d2 = dir / "seg_0000000000000002.dat"
    flipByte(d1, recordOffset(0, 15) + SegRecordHeaderSize + 1)
    flipByte(d1, recordOffset(2, 15) + SegRecordHeaderSize + 1)
    flipByte(dir / "meta_note.meta", 13)
    var tail = fileBytes(d2)
    tail.add(cowBytes("CREC torn"))
    writeBytes(d2, tail)
    let before = dirFiles(dir)
    let rep = scrubSegmentStoreDir(dir).get()
    check rep.issues.len == 3
    check rep.issues[0].kind == cowBitRot and ("byte " & $recordOffset(0, 15)) in rep.issues[0].msg
    check rep.issues[1].kind == cowBitRot and ("byte " & $recordOffset(2, 15)) in rep.issues[1].msg
    check rep.issues[2].kind == cowBitRot and "meta_note.meta" in rep.issues[2].msg
    check rep.tornTailBytes == 9'u64 and rep.recordsChecked == 5'u64
    check verifySegmentStoreDir(dir).error.kind == cowBitRot
    check dirFiles(dir) == before

  test "damage in the middle of an unsealed segment, a bad index and a missing .dat are issues":
    let dir = freshDir("sbinding")
    defer: removeDir(dir)
    makeStore(dir)
    let d2 = dir / "seg_0000000000000002.dat"
    flipByte(d2, recordOffset(0, 13) + SegRecordHeaderSize + 1)
    check openSegmentStore(dir).error.kind == cowCorrupt
    var rep = scrubSegmentStoreDir(dir).get()
    check rep.issues.len == 1 and "seg_0000000000000002.dat" in rep.issues[0].msg
    flipByte(d2, recordOffset(0, 13) + SegRecordHeaderSize + 1)
    flipByte(dir / "seg_0000000000000001.idx", 40)
    rep = scrubSegmentStoreDir(dir).get()
    check rep.issues.len == 1 and "seg_0000000000000001.idx" in rep.issues[0].msg
    flipByte(dir / "seg_0000000000000001.idx", 40)
    copyFile(dir / "seg_0000000000000001.idx", dir / "seg_0000000000000009.idx")
    rep = scrubSegmentStoreDir(dir).get()
    check rep.issues.len == 1 and "missing data file for sealed segment 9" in rep.issues[0].msg
    removeFile(dir / "seg_0000000000000009.idx")
    # A segment with a `.drop` marker is left out.
    flipByte(d2, 60)
    writeFile(dir / "seg_0000000000000002.drop", "")
    rep = scrubSegmentStoreDir(dir).get()
    check rep.issues.len == 0 and rep.segmentsChecked == 1

  test "a damaged header slot is an issue, like SegmentStore.verify reports it":
    let dir = freshDir("sslot")
    defer: removeDir(dir)
    makeStore(dir)
    flipByte(dir / "seg_0000000000000002.dat", SegHeaderSlotSize + 13)
    let rep = scrubSegmentStoreDir(dir).get()
    check rep.issues.len == 1 and "header slot 1" in rep.issues[0].msg
    let ro = openSegmentStoreReadOnly(dir).get()
    check ro.verify().error.kind == cowCorrupt
    ro.close()

  test "a running writer gives cowAlreadyLocked":
    let dir = freshDir("slocked")
    defer: removeDir(dir)
    makeStore(dir)
    let s = openSegmentStore(dir).get()
    check scrubSegmentStoreDir(dir).error.kind == cowAlreadyLocked
    s.close()
    check verifySegmentStoreDir(dir).isOk

  when defined(posix):
    test "D04-01: a directory that cannot be listed returns cowIo, never an empty store":
      let dir = freshDir("snolist")
      defer:
        if dirExists(dir):
          setFilePermissions(dir, {fpUserRead, fpUserWrite, fpUserExec})
          removeDir(dir)
      makeStore(dir)
      setFilePermissions(dir, {fpUserWrite, fpUserExec})
      var canList = true
      try:
        for _ in walkDir(dir, checkDir = true):
          break
      except OSError:
        canList = false
      if canList:
        setFilePermissions(dir, {fpUserRead, fpUserWrite, fpUserExec})
      else:
        let rw = openSegmentStore(dir)
        if rw.isOk: rw.value.close()
        let ro = openSegmentStoreReadOnly(dir)
        if ro.isOk: ro.value.close()
        let scrub = scrubSegmentStoreDir(dir)
        let wipe = wipeSegmentStoreDir(dir)
        setFilePermissions(dir, {fpUserRead, fpUserWrite, fpUserExec})
        check rw.isErr and rw.error.kind == cowIo
        check ro.isErr and ro.error.kind == cowIo
        check scrub.isErr and scrub.error.kind == cowIo
        check wipe.isErr and wipe.error.kind == cowIo
        let re = openSegmentStore(dir).get()
        check re.listSegments() == @[1'u64, 2'u64]
        re.close()

    test "G03-01 & V02-02: unreachable parent directory returns cowIo (not ok/cowNotFound) and zero-block statvfs returns none":
      # V02-02: unlimited tmpfs/ramfs/FUSE (totalBlocks == 0) returns none; full disk returns some(0).
      check availableBytesFromStatvfs(4096'u64, 0'u64, 0'u64).isNone
      check availableBytesFromStatvfs(0'u64, 100'u64, 50'u64).isNone
      check availableBytesFromStatvfs(4096'u64, 100'u64, 0'u64) == Opt.some(0'u64)
      check availableBytesFromStatvfs(4096'u64, 100'u64, 5'u64) == Opt.some(20480'u64)

      # G03-01: parent dir without search permission fails stat with EACCES -> cowIo everywhere.
      let parent = freshDir("noaccess_parent")
      let vdir = parent / "vol"
      let sdir = parent / "segs"
      defer:
        if dirExists(parent):
          setFilePermissions(parent, {fpUserRead, fpUserWrite, fpUserExec})
          removeDir(parent)
      createDir(parent)
      block:
        let v = openVolume(vdir).get()
        v.put("k", "v").get()
        v.closeChecked().get()
        makeStore(sdir)
      setFilePermissions(parent, {})
      let probe = dirExistsStrict(vdir)
      if probe.isOk:
        # Running as root / CAP_DAC_OVERRIDE bypasses chmod 0000.
        setFilePermissions(parent, {fpUserRead, fpUserWrite, fpUserExec})
      else:
        let wv = wipeVolumeDir(vdir)
        let ws = wipeSegmentStoreDir(sdir)
        let ov = openVolumeReadOnly(vdir)
        if ov.isOk: ov.value.close()
        let osRo = openSegmentStoreReadOnly(sdir)
        if osRo.isOk: osRo.value.close()
        let sv = scrubVolumeDir(vdir)
        let ss = scrubSegmentStoreDir(sdir)
        setFilePermissions(parent, {fpUserRead, fpUserWrite, fpUserExec})
        check wv.isErr and wv.error.kind == cowIo and wv.error.osCode != 0
        check ws.isErr and ws.error.kind == cowIo and ws.error.osCode != 0
        check ov.isErr and ov.error.kind == cowIo and ov.error.osCode != 0
        check osRo.isErr and osRo.error.kind == cowIo and osRo.error.osCode != 0
        check sv.isErr and sv.error.kind == cowIo and sv.error.osCode != 0
        check ss.isErr and ss.error.kind == cowIo and ss.error.osCode != 0
        # Volume files were NOT falsely reported wiped.
        check fileExists(vdir / "wal.cow")

# --- The disk scrub of Volume.verify holds no lock ---------------------------

var gHookVol: Volume
var gHookArmed: bool
var gHookBusy: bool
var gHookSnapReads: int
var gHookPutOk: bool
var gHookStarts: int ## Number of snapshot reads that start a concurrent step.
var gHookCloses: bool ## The concurrent step is `close()`, not `compact()`.

proc putOnSnapshotRead(path: string, offset: int64, length: int) {.gcsafe, raises: [].} =
  ## On the first read of `snapshot.cow`, writes and syncs a key. Under
  ## `writeLock` this would never return.
  {.cast(gcsafe).}:
    if not gHookArmed or gHookBusy or offset != 0'i64 or not path.endsWith("snapshot.cow"):
      return
    gHookBusy = true
    defer: gHookBusy = false
    inc gHookSnapReads
    if gHookSnapReads == 1:
      gHookPutOk = gHookVol.put("during-verify", "ok").isOk and gHookVol.flush().isOk

when compileOption("threads"):
  var gHookThreads: array[8, Thread[Volume]]
  var gHookCompactOk: Atomic[int]

  proc compactWorker(v: Volume) {.thread.} =
    if v.compact().isOk:
      discard gHookCompactOk.fetchAdd(1)

  proc closeWorker(v: Volume) {.thread.} =
    v.close()

  var gStressStop: Atomic[bool]
  var gStressFails: Atomic[int]

  proc stressWriter(v: Volume) {.thread.} =
    var i = 0
    while not gStressStop.load():
      if v.put("w" & $(i mod 50), "value-" & $i).isErr:
        discard gStressFails.fetchAdd(1)
      inc i

  proc stressCompactor(v: Volume) {.thread.} =
    while not gStressStop.load():
      if v.compact().isErr:
        discard gStressFails.fetchAdd(1)
      sleep(1)

  proc startOnSnapshotRead(path: string, offset: int64, length: int) {.gcsafe, raises: [].} =
    ## At the header read of `snapshot.cow` (offset 0), starts a compaction or
    ## a close on another thread for the first `gHookStarts` reads, and waits
    ## until that thread waits for the scrub to stop.
    {.cast(gcsafe).}:
      if not gHookArmed or offset != 0'i64 or not path.endsWith("snapshot.cow"):
        return
      inc gHookSnapReads
      if gHookSnapReads > gHookStarts:
        return
      try:
        if gHookCloses:
          createThread(gHookThreads[0], closeWorker, gHookVol)
        else:
          createThread(gHookThreads[gHookSnapReads - 1], compactWorker, gHookVol)
      except CatchableError, Exception:
        return
      while not diskScrubMustStop(gHookVol):
        sleep(1)

proc resetHook() =
  setFsReadHook(nil)
  gHookArmed = false
  gHookSnapReads = 0
  gHookPutOk = false
  gHookStarts = 0
  gHookCloses = false
  gHookVol = Volume()

suite "Volume.verify reads the disk without a lock":
  test "a writer writes and syncs while the scrub reads snapshot.cow":
    let dir = freshDir("nostall")
    defer:
      resetHook()
      removeDir(dir)
    let v = openVolume(dir).get()
    defer: v.close()
    for i in 1 .. 20:
      v.put("k" & $i, repeat('v', 100)).get()
    discard v.compact().get()
    v.put("tail", "t").get()
    gHookVol = v
    gHookArmed = true
    setFsReadHook(putOnSnapshotRead)
    let rep = v.verify().get()
    setFsReadHook(nil)
    check gHookPutOk and gHookSnapReads == 1
    check rep.snapshotVerified and rep.walFramesVerified == 1
    check v.readString("during-verify").get() == "ok"
    check v.verify().get().walFramesVerified == 2

  when compileOption("threads"):
    test "a compaction during the scrub runs, and the scrub starts again with the new files":
      let dir = freshDir("compactscrub")
      defer:
        resetHook()
        removeDir(dir)
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: v.close()
      for i in 1 .. 20:
        v.put("k" & $i, repeat('c', 100)).get()
      discard v.compact().get()
      v.put("tail", "t").get()
      discard v.flush().get()
      gHookCompactOk.store(0)
      gHookVol = v
      gHookStarts = 1
      gHookArmed = true
      setFsReadHook(startOnSnapshotRead)
      let rep = v.verify()
      setFsReadHook(nil)
      joinThread(gHookThreads[0])
      check rep.isOk and rep.get().snapshotVerified
      check gHookSnapReads == 2 and gHookCompactOk.load() == 1
      check rep.get().walFramesVerified == 0 # the compaction moved the frame into the snapshot
      check v.stats().compactCount == 2'u64

    test "after 4 compactions during the scrub, it scrubs under writeLock and finishes":
      let dir = freshDir("compactfallback")
      defer:
        resetHook()
        removeDir(dir)
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: v.close()
      for i in 1 .. 10:
        v.put("k" & $i, "v").get()
      discard v.compact().get()
      gHookCompactOk.store(0)
      gHookVol = v
      gHookStarts = 4
      gHookArmed = true
      setFsReadHook(startOnSnapshotRead)
      let rep = v.verify()
      setFsReadHook(nil)
      for i in 0 ..< 4:
        joinThread(gHookThreads[i])
      check rep.isOk and rep.get().snapshotVerified
      check gHookSnapReads == 5 and gHookCompactOk.load() == 4

    test "close() during the scrub stops it with cowClosed":
      let dir = freshDir("closescrub")
      defer:
        resetHook()
        removeDir(dir)
      let v = openVolume(dir).get()
      for i in 1 .. 10:
        v.put("k" & $i, "v").get()
      discard v.compact().get()
      gHookVol = v
      gHookStarts = 1
      gHookCloses = true
      gHookArmed = true
      setFsReadHook(startOnSnapshotRead)
      let rep = v.verify()
      setFsReadHook(nil)
      joinThread(gHookThreads[0])
      check rep.isErr and rep.error.kind == cowClosed
      check v.isClosed()

    test "concurrent writers, compactions and scrubs agree":
      let dir = freshDir("stress")
      defer: removeDir(dir)
      let v = openVolume(dir, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
      defer: v.close()
      gStressStop.store(false)
      gStressFails.store(0)
      var tw, tc: Thread[Volume]
      createThread(tw, stressWriter, v)
      createThread(tc, stressCompactor, v)
      var scrubs = 0
      for _ in 0 ..< 40:
        let r = v.verify()
        if r.isErr:
          discard gStressFails.fetchAdd(1)
          checkpoint("verify: " & $r.error)
        else:
          inc scrubs
      gStressStop.store(true)
      joinThread(tw)
      joinThread(tc)
      check gStressFails.load() == 0 and scrubs == 40
      check v.verify().isOk

  test "createDirExclusive returns ok(false) on an existing directory or regular file":
    let root = freshDir("dir_excl")
    createDir(root)
    defer: removeDir(root)
    let sub = root / "sub"
    check createDirExclusive(sub).get() == true
    check createDirExclusive(sub).get() == false
    let reg = root / "file"
    writeFile(reg, "keep")
    let rf = createDirExclusive(reg)
    check rf.isOk and rf.value == false
    check readFile(reg) == "keep"

  test "needsCompact, tight-maxBytes VolumeTx overwrite, empty-value deduplication, and arena slot shrink without ABA":
    # 1. Volume.needsCompact reports WAL compaction threshold cleanly.
    let dir = freshDir("needs_compact")
    defer: removeDir(dir)
    block:
      let v = openVolume(dir, VolumeConfig(
        durability: durManual,
        autoCompactWalBytes: 4096,
        autoCompactRatio: 1,
      )).get()
      defer: v.close()
      check not v.needsCompact()
      for i in 0 ..< 40:
        v.put("k" & $i, repeat('x', 200)).get()
      discard v.flush(sync = true).get()
      # Auto-compact runs during flush; disable auto-compact on reopen to verify manual trigger.
      v.close()
      let v2 = openVolume(dir, VolumeConfig(
        durability: durManual,
        autoCompactWalBytes: 2048,
        autoCompactRatio: 0,
      )).get()
      defer: v2.close()
      for i in 0 ..< 30:
        v2.put("m" & $i, repeat('y', 120)).get()
      discard v2.flush(sync = false).get()
      # Even if auto-compact cleared WAL on flush, verify needsCompact is false right after compact.
      discard v2.compact().get()
      check not v2.needsCompact()

    # B03-02: needsCompact reports a large WAL when autoCompactWalBytes = 0 disables auto-compaction.
    block:
      let dOff = freshDir("needs_compact_off")
      defer: removeDir(dOff)
      let vo = openVolume(dOff, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
      defer: vo.close()
      let big = repeat('x', 1024 * 1024)
      vo.put("k", big).get()
      check not vo.needsCompact()
      for _ in 0 ..< 16:
        vo.put("k", big).get()
      check vo.stats().walBytes > 16'i64 * 1024 * 1024
      check vo.stats().compactCount == 0'u64
      check vo.needsCompact()
      discard vo.compact().get()
      check not vo.needsCompact()
      vo.close()
      # Read-only open never reports needsCompact().
      let vro = openVolumeReadOnly(dOff).get()
      defer: vro.close()
      check not vro.needsCompact()

    # 2. VolumeTx releases its snapshot right after read-set validation:
    #    (a) in-place tx.patch succeeds at tight maxBytes with zero CoW copy, and
    #    (b) multi-key overwrite frees the first key's old block before allocating the second.
    block:
      let v = openMemoryVolume(VolumeConfig(durability: durMemory, maxBytes: 4096'u64)).get()
      defer: v.close()
      v.put("big", repeat('a', 2200)).get()
      check v.stats().estimatedRamBytes <= 4096'u64
      let tr = v.transact(proc(tx: VolumeTx): Result[void, CowError] {.gcsafe.} =
        let cur = ?tx.readString("big")
        doAssert cur.len == 2200
        ?tx.patch("big", 0, cowBytes("PATCHED!"))
        ok()
      )
      check tr.isOk
      check v.get("big").get().startsWith("PATCHED!")
      check v.stats().inPlacePatches == 1'u64 and v.stats().cowCopies == 0'u64
      check v.stats().estimatedRamBytes <= 4096'u64

    block:
      let v = openMemoryVolume(VolumeConfig(durability: durMemory, maxBytes: 5000'u64)).get()
      defer: v.close()
      v.put("a", repeat('a', 1000)).get()
      v.put("b", repeat('b', 1000)).get()
      let tr = v.transact(proc(tx: VolumeTx): Result[void, CowError] {.gcsafe.} =
        doAssert (?tx.readString("a")).len == 1000
        doAssert (?tx.readString("b")).len == 1000
        tx.put("a", repeat('A', 1000))
        tx.put("b", repeat('B', 1000))
        ok()
      )
      check tr.isOk
      check v.get("a").get() == repeat('A', 1000) and v.get("b").get() == repeat('B', 1000)
      check v.stats().estimatedRamBytes <= 5000'u64

    # 3. Empty 0-byte values share one refcounted slot and CoW-patch cleanly.
    block:
      let v = openMemoryVolume().get()
      defer: v.close()
      for i in 0 ..< 500:
        v.put("e:" & $i, "").get()
      check v.stats().liveKeys == 500 and v.stats().liveBlocks == 1
      # Patching one empty key into non-empty must CoW without affecting siblings.
      discard v.patch("e:0", 0, cowBytes("hello")).get()
      check v.get("e:0").get() == "hello"
      check v.get("e:1").get() == ""
      check v.stats().liveBlocks == 2
      for i in 0 ..< 500:
        discard v.del("e:" & $i).get()
      check v.stats().liveKeys == 0 and v.stats().liveBlocks == 0

    # 4. Arena trailing free slots shrink on compact() while advancing genBase (zero ABA).
    block:
      let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: v.close()
      var staleHandles: seq[BlockRef]
      for i in 0 ..< 2000:
        staleHandles.add(v.putRef("s:" & $i, "val-" & $i).get())
      let peakRam = v.stats().estimatedRamBytes
      for i in 0 ..< 2000:
        discard v.del("s:" & $i).get()
      discard v.compact().get()
      let shrunkRam = v.stats().estimatedRamBytes
      check shrunkRam < peakRam div 2
      # Re-insert keys into regrown slots: old handles MUST remain stale (zero ABA).
      for i in 0 ..< 2000:
        v.put("n:" & $i, "new-" & $i).get()
      for h in staleHandles:
        let r = v.readString(h)
        check r.isErr and r.error.kind == cowStaleHandle

    # 5. Snapshot diagnostics (openSnapshots, oldestSnapshotAgeMs/Seq) and cowFull snapshot hint (P02-18).
    block:
      let v = openMemoryVolume(VolumeConfig(durability: durMemory, maxBytes: 4200'u64)).get()
      defer: v.close()
      v.put("a", repeat('x', 1000)).get()
      let s1 = v.snapshot().get()
      let snaps = v.openSnapshots()
      check snaps.len == 1 and snaps[0].snapId == s1 and snaps[0].activeCursors == 0
      let st = v.stats()
      check st.liveSnapshots == 1 and st.oldestSnapshotAgeMs >= 0'i64
      # First overwrite succeeds (1000 pinned by s1 + 1000 live + tree/arena <= 4200).
      v.put("a", repeat('y', 1000)).get()
      # Second overwrite exceeds 4200 B because s1 still pins the old 1000 B block.
      let full = v.put("a", repeat('z', 1000))
      check full.isErr and full.error.kind == cowFull and "snapshot" in full.error.msg
      v.releaseSnapshot(snaps[0].snapId).get()
      check v.openSnapshots().len == 0
      v.put("a", repeat('z', 1000)).get()

    # 7. WriteBatch DelRange frees quota for subsequent puts in the same batch (P03-02/P03-03).
    block:
      let v = openMemoryVolume(VolumeConfig(durability: durMemory, maxBytes: 6000'u64, maxKeys: 12'u64)).get()
      defer: v.close()
      for i in 0 ..< 10:
        v.put("k:" & align($i, 2, '0'), repeat('a', 300)).get()
      var b: WriteBatch
      b.delRange("k:00", "k:10")
      for i in 0 ..< 10:
        b.put("n:" & align($i, 2, '0'), repeat('b', 300))
      v.commit(b).get()
      check v.stats().liveKeys == 10 and v.get("n:09").get() == repeat('b', 300)
      check not v.exists("k:00").get()
      check v.stats().estimatedRamBytes <= 6000'u64

    # 8. Tight-maxBytes VolumeTx on disk durSync (A02-01): 2 x 1000 B live + 1000 B peak replacement fits 5600 B.
    block:
      let d = getTempDir() / ("nim_cow_ops_tight_tx_" & $getCurrentProcessId())
      removeDir(d)
      defer: removeDir(d)
      let v = openVolume(d, VolumeConfig(maxBytes: 5600'u64)).get()
      defer: v.close()
      v.put("a", repeat('a', 1000)).get()
      v.put("b", repeat('b', 1000)).get()
      let tr = v.transact(proc(tx: VolumeTx): Result[void, CowError] {.gcsafe.} =
        doAssert (?tx.readString("a")).len == 1000
        tx.put("a", repeat('A', 1000))
        tx.put("b", repeat('B', 1000))
        ok()
      )
      check tr.isOk
      check v.get("a").get() == repeat('A', 1000) and v.get("b").get() == repeat('B', 1000)
      check v.stats().estimatedRamBytes <= 5600'u64

    # 9. W01-02: small overwrites on a durSync volume with maxBytes auto-compact before frame index fills quota.
    block:
      let d = freshDir("frame_index_quota")
      defer: removeDir(d)
      const Quota = 16'u64 * 1024'u64
      let v = openVolume(d, VolumeConfig(maxBytes: Quota)).get()
      defer: v.close()
      var failedAt = -1
      var peak = 0'u64
      for i in 0 ..< 600:
        if v.put("k", "x").isErr:
          failedAt = i
          break
        peak = max(peak, v.stats().estimatedRamBytes)
      check failedAt == -1
      check peak <= Quota
      check v.stats().liveKeys == 1
      check v.stats().compactCount > 0'u64
