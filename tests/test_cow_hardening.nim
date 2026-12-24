## Adversarial systems-hardening tests for `nim-cow`:
## * Exclusive OS directory locking (`flock`) for both `Volume` and `SegmentStore`.
## * Mid-WAL bit-rot detection (`corruptMiddle`) vs genuine torn tail truncation.
## * `patch` ENOSPC preserves intact bytes and CRC32.
## * Proportional `autoCompactWalRatio` prevents write amplification.
## * `SegmentStore` atomic `writeMeta`/`readMeta`, `preadIndexBody`, and O(1) `totalBytes`.
## * Multithreaded `volumeById` vs concurrent `=destroy` stress test.
## * `import cow` exports only the `Result` core, and `CowError.osCode`.

import std/[os, strutils, unittest]
when compileOption("threads"):
  import std/atomics
import ../cow
from ../cow/private/wal import WalHeaderSize
from ../cow/private/fsops import renameFileAtomic

when compileOption("threads"):
  var gStressStop: Atomic[bool]
  var gStressReady: Atomic[int]
  var gStressVolId: Atomic[uint32]
  var gStressHits: Atomic[int]
  var gStressAttempts: Atomic[int]

  proc lookupWorker() {.thread.} =
    discard gStressReady.fetchAdd(1, moRelease)
    while not gStressStop.load(moAcquire):
      let id = gStressVolId.load(moAcquire)
      if id != 0'u32:
        discard gStressAttempts.fetchAdd(1, moRelaxed)
        let r = volumeById(id)
        if r.isOk:
          discard r.value.stats()
          discard gStressHits.fetchAdd(1, moRelaxed)

suite "import cow is the Result core, and CowError.osCode":
  test "import cow gives the core and none of the opt-in layers":
    # This module imports only `cow`. The core is there.
    check:
      declared(openVolume) and declared(openMemoryVolume) and declared(openCollection)
      declared(openSegmentStore) and declared(initSegmentLoc) and declared(WriteBatch)
      declared(cowEncode) and declared(cowDecode) and declared(cowCborToJson) and declared(cowInspectObject)
      declared(cowKeyToU64) and declared(cowKeyToI64) and declared(SegmentBackupReport)
      declared(DefaultTargetSegmentBytes) and cowAlreadyExists is CowErrorKind
    # The new everyday verbs are in the core, and their helpers are not.
    check:
      compiles(openMemoryVolume().get().inc("k")) and compiles(openMemoryVolume().get().get("k"))
      compiles(openMemorySegmentStore().get().appendAuto("x"))
      compiles(openMemorySegmentStore().get().backupTo("d"))
      not declared(PayloadBuf) and not declared(readRecordInto) and not declared(incImpl)
      not declared(UniqueClaim) and not declared(checkUniqueClaimsLocked) and not declared(BackupSegState)
    # Each other layer is a separate import.
    check:
      not declared(withVolume) and not declared(CowException) # cow/sugar
      not declared(chainVolumeHooks) and not declared(coalescedFlush) # cow/hooks
      not declared(encodeTuple) and not declared(formatTuple) # cow/keyenc
      not declared(initZoneMap) and not declared(xxHash64) # cow/zonemap
      not declared(initBTree) # cow/btree
      not declared(crc32cUpdate) # cow/crc32
      not declared(encodeInto) and not declared(MaxCodecDepth) # the rest of cow/codec
      not declared(injectBitRot) and not declared(crashesSimulated) # cow/testing
      not declared(SegRecordHeaderSize) # internal wire constant
    # `decodeFrames` returns `WalOp` values, so the op types are public.
    check:
      declared(decodeFrames) and declared(DecodedWalFrame) and declared(WalOp) and declared(CowOpKind)
      declared(scrubVolumeDir) and declared(verifyVolumeDir)
      declared(scrubSegmentStoreDir) and declared(verifySegmentStoreDir)
    let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: v.close()
    check not compiles(v.crash())
    # Handle fields are private; read-only getters give their values.
    let h = v.putRef("k", "value").get()
    check h.len == 5'u32 and h.offset == 0'u32 and h.gen > 0'u64 and h.volId == v.id()
    check not compiles(h.fLen) and not compiles(BlockRef(fLen: 1'u32))
    var b: WriteBatch
    check not compiles(b.ops)
    # `put` gives `Result[void, CowError]`, so `.get()` needs no `discard`.
    check typeof(v.put("k", "v")) is Result[void, CowError]
    check typeof(v.putRef("k", "v")) is Result[BlockRef, CowError]
    v.put("k", "v").get()

  test "CowError.osCode holds the OS error code of a failed system call":
    let base = getTempDir() / ("nim_cow_oscode_" & $getCurrentProcessId())
    if dirExists(base): removeDir(base)
    createDir(base)
    defer:
      if dirExists(base): removeDir(base)
    let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: v.close()
    v.put("k", "v").get()
    # An error that no system call gave has code 0.
    let notFound = v.readString("missing")
    check notFound.isErr and notFound.error.kind == cowNotFound and notFound.error.osCode == 0'i32
    # The open of a file in a missing directory fails with `ENOENT` on
    # POSIX and `ERROR_PATH_NOT_FOUND` on Windows.
    let missing = v.backupTo(base / "no_such_dir" / "image.cow")
    check missing.isErr and missing.error.kind == cowNotFound and missing.error.osCode != 0'i32
    when defined(posix):
      check missing.error.osCode == 2'i32 # ENOENT
    when defined(windows):
      check missing.error.osCode == 3'i32 # ERROR_PATH_NOT_FOUND
    # A second writable open of a locked directory gives the code of the
    # refused lock (`EWOULDBLOCK` on POSIX, a sharing violation on Windows).
    let dir = base / "locked"
    let first = openVolume(dir, VolumeConfig(durability: durManual)).get()
    defer: first.close()
    let second = openVolume(dir, VolumeConfig(durability: durManual))
    check second.isErr and second.error.kind == cowAlreadyLocked and second.error.osCode != 0'i32
    let renErr = renameFileAtomic(base / "no_such_src.tmp", base / "no_such_dst.tmp")
    check renErr.isErr and renErr.error.osCode != 0'i32
    when defined(linux):
      # An error that wraps a lower error keeps its code: `mkdir` in
      # `/proc` fails with `ENOENT` under "cannot prepare volume directory".
      let wrapped = openVolume("/proc/nim_cow_no_such_dir/vol")
      check wrapped.isErr and wrapped.error.kind == cowIo and wrapped.error.osCode == 2'i32
      check "cannot prepare volume directory" in wrapped.error.msg

suite "nim-cow adversarial systems hardening":
  test "exclusive OS directory lock rejects dual openVolume and releases cleanly on close":
    let dir = getTempDir() / ("nim_cow_test_flock_vol_" & $getCurrentProcessId())
    if dirExists(dir):
      removeDir(dir)
    defer:
      if dirExists(dir):
        removeDir(dir)

    let v1 = openVolume(dir, VolumeConfig(durability: durManual)).get()
    let v2Res = openVolume(dir, VolumeConfig(durability: durManual))
    check:
      v2Res.isErr
      "already locked" in $v2Res.error

    v1.close()
    let v3Res = openVolume(dir, VolumeConfig(durability: durManual))
    check v3Res.isOk
    v3Res.value.close()

  test "exclusive OS directory lock rejects dual openSegmentStore and releases on close":
    let dir = getTempDir() / ("nim_cow_test_flock_seg_" & $getCurrentProcessId())
    if dirExists(dir):
      removeDir(dir)
    defer:
      if dirExists(dir):
        removeDir(dir)

    let s1 = openSegmentStore(dir).get()
    let s2Res = openSegmentStore(dir)
    check:
      s2Res.isErr
      "already locked" in $s2Res.error

    s1.close()
    let s3Res = openSegmentStore(dir)
    check s3Res.isOk
    s3Res.value.close()

  test "mid-WAL bit-rot is rejected instead of silently truncating later committed frames":
    let dir = getTempDir() / ("nim_cow_test_mid_wal_corrupt_" & $getCurrentProcessId())
    if dirExists(dir):
      removeDir(dir)
    defer:
      if dirExists(dir):
        removeDir(dir)

    var frame1Len = 0
    block writer:
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      v.put("k1", "frame-one").get()
      discard v.flush(sync = true).get()
      frame1Len = v.stats().walBytes
      v.put("k2", "frame-two-victim").get()
      discard v.flush(sync = true).get()
      v.put("k3", "frame-three-intact").get()
      discard v.flush(sync = true).get()
      v.close()

    # Flip 1 bit inside frame #2 payload while leaving frame #1 and frame #3 intact!
    let walFile = dir / "wal.cow"
    var raw = readFile(walFile)
    let corruptIdx = frame1Len + WalHeaderSize + 6 # inside frame #2 payload
    raw[corruptIdx] = char(uint8(raw[corruptIdx]) xor 0xFF'u8)
    writeFile(walFile, raw)

    # Default reopen MUST fail loudly instead of silently erasing frame #3!
    let badOpen = openVolume(dir, VolumeConfig(durability: durManual))
    check:
      badOpen.isErr
      "middle of WAL" in $badOpen.error

    # Explicit opt-in recovery truncates cleanly back to frame #1.
    let recVol = recoverCorruptWal(dir).get()
    defer: recVol.close()
    check:
      recVol.exists("k1").get()
      not recVol.exists("k2").get()
      not recVol.exists("k3").get()
      recVol.stats().durableFrameSeq == 1'u64

  test "patch ENOSPC preserves existing block bytes and CRC32 without corruption":
    let v = openMemoryVolume(VolumeConfig(durability: durMemory, maxBytes: 4096'u64, verifyOnRead: true)).get()
    defer: v.close()

    let initVal = repeat('0', 1000)
    let h = v.putRef("k", initVal).get()
    # Growing to 3000 bytes exceeds 4096-byte estimatedRamBytes quota -> MUST fail cleanly!
    let pRes = v.patch("k", 500, cowBytes(repeat('a', 2500)))
    check pRes.isErr
    check v.readString(h).get() == initVal
    check v.stats().bitRotDetected == 0'u64

  test "proportional autoCompactWalRatio prevents snapshot write amplification":
    let dir = getTempDir() / ("nim_cow_test_ratio_compact_" & $getCurrentProcessId())
    if dirExists(dir):
      removeDir(dir)
    defer:
      if dirExists(dir):
        removeDir(dir)

    # liveBytes ~ 4 KiB, min threshold 256B, ratio 2 -> effective threshold ~ 8 KiB
    let v = openVolume(dir, VolumeConfig(durability: durManual, autoCompactWalBytes: 256, autoCompactRatio: 2)).get()
    defer: v.close()

    let bigVal = newSeq[byte](4096)
    v.put("big", bigVal).get()
    discard v.flush(sync = false).get()
    # First flush wrote ~4.1 KiB (< 8 KiB = 2 * 4 KiB) -> MUST NOT prematurely compact!
    check:
      v.stats().snapshotBytes == 0
      v.stats().walBytes > 4096

    # Adding another 4.5 KiB crosses 2 * liveBytes -> triggers clean compaction!
    v.put("big", bigVal).get()
    discard v.flush(sync = false).get()
    check:
      v.stats().snapshotBytes > 4096
      v.stats().walBytes == 0

  test "SegmentStore atomic writeMeta/readMeta, preadIndexBody, and O(1) totalBytes":
    for mode in ["ram", "disk"]:
      let dir = if mode == "disk": getTempDir() / ("nim_cow_test_seg_hardening_" & $getCurrentProcessId()) else: ""
      if dir.len > 0 and dirExists(dir):
        removeDir(dir)
      defer:
        if dir.len > 0 and dirExists(dir):
          removeDir(dir)

      let s = (if dir.len > 0: openSegmentStore(dir) else: openMemorySegmentStore()).get()
      let loc1 = s.append(1'u64, cowBytes("hello-world")).get()
      s.syncSegment(1'u64).get()
      let loc2 = s.append(1'u64, cowBytes("second-rec")).get()
      check:
        s.read(loc1).get() == cowBytes("hello-world")
        s.read(loc2).get() == cowBytes("second-rec")
        s.totalBytes() == s.segmentBytes(1'u64)
        s.totalBytes() > 0'u64

      let idxPayload = cowBytes("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
      check s.sealIndex(1'u64, idxPayload, sync = true).isOk
      let totalWithIdx = s.totalBytes()
      check totalWithIdx > uint64(idxPayload.len)

      # Targeted preadIndexBody reads exact sub-range without full index decode
      check s.preadIndexBody(1'u64, 10'i64, 6).get() == cowBytes("ABCDEF")
      check s.preadIndexBody(1'u64, 30'i64, 100).get() == cowBytes("UVWXYZ")

      # Atomic metadata manifest survives reopen and rejects corruption
      check not s.hasMeta("manifest")
      check s.writeMeta("manifest", cowBytes("gen=1;segs=1"), sync = true).isOk
      check s.hasMeta("manifest")
      check s.readMeta("manifest").get() == cowBytes("gen=1;segs=1")

      # Overwrite manifest atomically
      check s.writeMeta("manifest", cowBytes("gen=2;segs=1,2"), sync = true).isOk
      check s.readMeta("manifest").get() == cowBytes("gen=2;segs=1,2")

      if dir.len > 0:
        s.close()
        let s2 = openSegmentStore(dir).get()
        check:
          s2.totalBytes() == totalWithIdx
          s2.readMeta("manifest").get() == cowBytes("gen=2;segs=1,2")
          s2.preadIndexBody(1'u64, 10'i64, 6).get() == cowBytes("ABCDEF")
        check s2.dropSegment(1'u64, syncDir = true).isOk
        check s2.totalBytes() == 0'u64
        s2.close()
      else:
        check s.dropSegment(1'u64).isOk
        check s.totalBytes() == 0'u64
        s.close()

  when compileOption("threads"):
    test "multithreaded volumeById vs concurrent Volume destroy never resurrects UAF":
      gStressStop.store(false, moRelease)
      gStressReady.store(0, moRelease)
      gStressVolId.store(0'u32, moRelease)
      gStressHits.store(0, moRelease)
      gStressAttempts.store(0, moRelease)

      var t1, t2: Thread[void]
      createThread(t1, lookupWorker)
      createThread(t2, lookupWorker)

      while gStressReady.load(moAcquire) < 2:
        sleep(1)

      # Hold the first volume until lookup workers observe at least one live hit,
      # proving workers are actively racing before slamming rapid destroy cycles.
      block warmup:
        let v0 = openMemoryVolume(VolumeConfig(durability: durManual)).get()
        gStressVolId.store(v0.id, moRelease)
        v0.put("x", "y").get()
        while gStressHits.load(moAcquire) == 0:
          sleep(1)
      gStressVolId.store(0'u32, moRelease)

      for _ in 0 ..< 500:
        block life:
          let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
          gStressVolId.store(v.id, moRelease)
          v.put("x", "y").get()
          # Deliberately let `=destroy` drop the last handle WITHOUT `close()` first
          # so the lookup threads race directly with `handleRefs 1 -> 0` + `destroyVolumeState`!
        gStressVolId.store(0'u32, moRelease)

      gStressStop.store(true, moRelease)
      joinThread(t1)
      joinThread(t2)
      check:
        gStressHits.load(moAcquire) > 0
        gStressAttempts.load(moAcquire) > 0
