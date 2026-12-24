import std/[json, os, strutils, tables, unittest]
when compileOption("threads"):
  import std/[atomics, typedthreads]
when defined(posix):
  import std/posix
import ../cow/sugar
import ../cow/[crc32, hooks, testing, zonemap]
from ../cow/segments import SegHeaderSize, SegHeaderSlotSize, SegRecordHeaderSize,
  SegIdxHeaderSize, SegTaggedHeaderSize

proc flipBothHeaderSlots(data: var string) =
  ## Changes the incarnation in both `.dat` header slots, so no slot is valid.
  for slot in 0 .. 1:
    let pos = slot * SegHeaderSlotSize + 14
    data[pos] = char(uint8(data[pos]) xor 1'u8)
from ../cow/private/fsops import renameFileAtomic

proc scanAll(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
  true

proc runSegmentSuite(dir: string) =
  if dir.len > 0:
    wipeSegmentStoreDir(dir).get()
  let s = (if dir.len > 0: openSegmentStore(dir) else: openMemorySegmentStore()).get()
  var locs: seq[(uint64, SegmentLoc, string)]

  # Append across 12 segments to exercise FD LRU eviction too.
  for seg in 1'u64 .. 12'u64:
    for i in 0 ..< 15:
      let payload = "seg=" & $seg & ",idx=" & $i & ",body=0123456789abcdef"
      let loc = s.append(seg, cowBytes(payload)).get()
      locs.add((seg, loc, payload))
    let idxPayload = cowBytes("index-for-seg-" & $seg)
    s.sealIndex(seg, idxPayload, sync = true).get()
    check s.hasIndex(seg)

  check s.listSegments().len == 12
  check s.totalBytes() > 0'u64

  # Random pread across all 12 segments (exercises read-FD LRU rotation).
  for item in locs:
    let got = s.read(item[1]).get()
    check cowString(got) == item[2]

  for seg in 1'u64 .. 12'u64:
    let idxBytes = s.readIndex(seg).get()
    check cowString(idxBytes) == "index-for-seg-" & $seg

  # O(1) dropSegment reclaims space cleanly.
  let bytesBefore = s.totalBytes()
  s.dropSegment(1'u64).get()
  s.dropSegment(2'u64).get()
  check s.listSegments().len == 10
  check s.totalBytes() < bytesBefore
  check s.read(locs[0][1]).isErr

  # Crash with torn tail on a new unsealed hot segment:
  # iterRecords stays read-only (does not truncate or clear poison); recoverSegment repairs!
  let hotSeg = 13'u64
  var hotExpected: seq[string]
  for i in 0 ..< 5:
    let p = "hot-" & $i
    discard s.append(hotSeg, cowBytes(p)).get()
    hotExpected.add(p)
  s.crash(corruptSegId = hotSeg, corruptTail = true).get()

  var roRecovered: seq[string]
  let roScan = s.iterRecords(
    hotSeg,
    proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
      roRecovered.add(cowString(data))
      true,
  ).get()
  check roScan.truncatedTail and roScan.count == 5 and roRecovered == hotExpected
  # iterRecords did NOT clear poison or repair the torn tail.
  check s.append(hotSeg, cowBytes("still-poisoned")).isErr

  var recovered: seq[string]
  let scanRes = s.recoverSegment(
    hotSeg,
    proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
      recovered.add(cowString(data))
      true,
  ).get()
  check scanRes.truncatedTail
  check scanRes.count == 5
  check recovered == hotExpected

  # Appending AFTER torn-tail truncation works cleanly and scans without truncation!
  let postLoc = s.append(hotSeg, cowBytes("after-recovery")).get()
  check cowString(s.read(postLoc).get()) == "after-recovery"
  var recovered2: seq[string]
  let scanRes2 = s.iterRecords(
    hotSeg,
    proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
      recovered2.add(cowString(data))
      true,
  ).get()
  check not scanRes2.truncatedTail
  check scanRes2.count == 6
  check recovered2[^1] == "after-recovery"

  s.close()

suite "nim-cow SegmentStore: append-only CRC32 segments, pread, atomic idx, O(1) drop, crash DST":
  test "sealIndex needs a segment and reopen checks sealed data headers":
    let dir = getTempDir() / ("nim_cow_sealed_header_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    for location in ["", dir]:
      let s = (if location.len > 0: openSegmentStore(location) else: openMemorySegmentStore()).get()
      defer: s.close()
      let missing = s.sealIndex(3, cowBytes("index"))
      check missing.isErr and missing.error.kind == cowNotFound
      check not s.hasIndex(3)
      check s.totalBytes() == 0
      discard s.append(1, "payload").get()
      s.sealIndex(1, cowBytes("index")).get()

    let path = dir / "seg_0000000000000001.dat"
    let good = readFile(path)
    var damaged = good
    damaged.flipBothHeaderSlots()
    for data in [damaged, good[0 ..< SegHeaderSize - 1], ""]:
      writeFile(path, data)
      let opened = openSegmentStore(dir)
      check opened.isErr and opened.error.kind == cowCorrupt
      check readFile(path) == data
      if opened.isOk: opened.get().close()
    removeFile(path)
    let absent = openSegmentStore(dir)
    check absent.isErr and absent.error.kind == cowCorrupt
    if absent.isOk: absent.get().close()
    writeFile(path, good)
    let reopened = openSegmentStore(dir).get()
    defer: reopened.close()
    check reopened.readIndex(1).get() == cowBytes("index")

  test "rotation cannot hide a torn record, replaced header or missing file":
    let dir = getTempDir() / ("nim_cow_rotated_data_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let path = dir / "seg_0000000000000001.dat"
    for change in ["short", "header", "replaced", "missing"]:
      for action in ["append", "seal", "async seal"]:
        wipeSegmentStoreDir(dir).get()
        let s = openSegmentStore(dir, SegmentStoreConfig(verifyExternalChanges: true)).get()
        defer: s.close()
        let loc = s.append(1, "first").get()
        discard s.append(2, "other").get()
        var data = readFile(path)
        case change
        of "short": data.setLen(data.len - 1)
        of "header": data.flipBothHeaderSlots()
        of "replaced": data = readFile(dir / "seg_0000000000000002.dat")
        else: discard
        if change == "missing": removeFile(path)
        else: writeFile(path, data)
        if action == "append":
          check s.append(1, "more").isErr
        else:
          check s.sealIndex(1, [], sync = action == "seal").isErr
          check not s.hasIndex(1)
        if change == "missing":
          check not fileExists(path)
        else:
          check readFile(path) == data
        if change == "header":
          s.crash().get()
          let read = s.read(loc)
          check read.isErr and read.error.kind == cowCorrupt

  test "sync and closeChecked report changed files and retry outstanding data":
    let dir = getTempDir() / ("nim_cow_sync_changed_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let path = dir / "seg_0000000000000001.dat"
    proc onSync(ctx: pointer, s: SegmentStore, id: uint64) {.nimcall, gcsafe, raises: [].} =
      inc cast[ptr int](ctx)[]
    for rotated in [false, true]:
      for change in ["short", "header", "replaced", "missing"]:
        var syncs = 0
        wipeSegmentStoreDir(dir).get()
        let s = openSegmentStore(
          dir,
          SegmentStoreConfig(
            hooks: SegmentHooks(ctx: addr syncs, onSync: onSync),
            verifyExternalChanges: true,
          ),
        ).get()
        defer: s.close()
        s.syncSegment(99).get()
        discard s.append(0, "removed").get()
        s.dropSegment(0).get()
        s.syncSegment(0).get()
        check syncs == 0
        discard s.append(2, "other").get()
        s.syncSegment(2).get()
        syncs = 0
        discard s.append(1, "first").get()
        if rotated:
          discard s.iterRecords(1, scanAll).get() # closes the active writer
        let good = readFile(path)
        case change
        of "short": writeFile(path, good[0 ..< good.high])
        of "header":
          var damaged = good
          damaged.flipBothHeaderSlots()
          writeFile(path, damaged)
        of "replaced": writeFile(path, readFile(dir / "seg_0000000000000002.dat"))
        else: moveFile(path, dir / "saved")
        check s.syncSegment(1).isErr
        check syncs == 0
        if change == "missing":
          check not fileExists(path)
          check s.closeChecked().isErr
          moveFile(dir / "saved", path)
        else:
          writeFile(path, good)
          s.closeChecked().get()
          check syncs == 1

  test "an active writer refuses a changed header or detached descriptor":
    let dir = getTempDir() / ("nim_cow_active_changed_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let path = dir / "seg_0000000000000001.dat"
    proc onAppend(
        ctx: pointer, s: SegmentStore, ev: SegmentAppendEvent
    ): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
      inc cast[ptr int](ctx)[]
      ok()
    for change in ["header", "replaced", "missing", "copy"]:
      var appends = 0
      wipeSegmentStoreDir(dir).get()
      let s = openSegmentStore(
        dir,
        SegmentStoreConfig(
          hooks: SegmentHooks(ctx: addr appends, onAppend: onAppend),
          verifyExternalChanges: true,
        ),
      ).get()
      defer: s.close()
      discard s.append(2, "other").get()
      discard s.append(1, "first").get()
      let before = s.totalBytes()
      let good = readFile(path)
      var data = good
      case change
      of "header": data.flipBothHeaderSlots()
      of "replaced": data = readFile(dir / "seg_0000000000000002.dat")
      else: moveFile(path, dir / "old")
      if change != "missing": writeFile(path, data)
      check s.append(1, "after").isErr
      check s.totalBytes() == before
      check appends == 2
      if change == "missing": check not fileExists(path)
      else: check readFile(path) == data
      if change in ["missing", "copy"]:
        check readFile(dir / "old") == good
        removeFile(dir / "old")

  test "read and scan detect missing, shortened and replaced live segments":
    let dir = getTempDir() / ("nim_cow_read_changed_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let path = dir / "seg_0000000000000001.dat"
    for sealed in [false, true]:
      for change in ["short", "empty", "long", "header", "replaced", "missing"]:
        wipeSegmentStoreDir(dir).get()
        let s = openSegmentStore(dir, SegmentStoreConfig(verifyExternalChanges: true)).get()
        defer: s.close()
        discard s.append(2, "other").get()
        discard s.append(2, "final").get()
        let first = s.append(1, "first").get()
        let last = s.append(1, "final").get()
        if sealed: s.sealIndex(1, []).get()
        check s.readString(first).get() == "first" # populate the descriptor cache
        var data = readFile(path)
        case change
        of "short": data.setLen(int(last.offset))
        of "empty": data.setLen(0)
        of "long": data.add("more")
        of "header": data.flipBothHeaderSlots()
        of "replaced": data = readFile(dir / "seg_0000000000000002.dat")
        else: moveFile(path, dir / "old")
        if change != "missing": writeFile(path, data)
        let cached = s.read(first)
        check cached.isErr and cached.error.kind == cowCorrupt
        let fresh = s.read(first, verifyCrc = false)
        check fresh.isErr and fresh.error.kind == cowCorrupt
        var visited = 0
        let scan = s.iterRecords(1,
          proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
            inc visited
            true)
        check scan.isErr and scan.error.kind == cowCorrupt
        check visited == 0
        if change == "missing":
          check not fileExists(path)
          moveFile(dir / "old", path)
        else:
          check readFile(path) == data
        s.dropSegment(1).get()
        check s.iterRecords(1, scanAll).get().count == 0
        check s.iterRecords(99, scanAll).get().count == 0

  test "losing an index does not reopen a sealed segment for writes or tail repair":
    let dir = getTempDir() / ("nim_cow_lost_index_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let s = openSegmentStore(dir).get()
    defer: s.close()
    discard s.append(1, "first").get()
    discard s.append(1, "final").get()
    s.sealIndex(1, []).get()
    let path = dir / "seg_0000000000000001.dat"
    removeFile(dir / "seg_0000000000000001.idx")
    var data = readFile(path)
    check s.append(1, "more").isErr
    check readFile(path) == data
    data[^1] = char(uint8(data[^1]) xor 1'u8)
    writeFile(path, data)
    let scan = s.recoverSegment(1, scanAll, allowTruncateCorruptMid = true)
    check scan.isErr and scan.error.kind == cowCorrupt
    check readFile(path) == data

  test "tail repair refuses a file replaced during the scan":
    let dir = getTempDir() / ("nim_cow_scan_swap_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    proc runSwap(dir, change: string) =
      let path = dir / "seg_0000000000000001.dat"
      let saved = dir / "saved"
      let swap = dir / "swap"
      wipeSegmentStoreDir(dir).get()
      let s = openSegmentStore(dir).get()
      defer: s.close()
      discard s.append(1, "first").get()
      s.crash(corruptSegId = 1, corruptTail = true).get()
      let torn = readFile(path)
      discard s.append(2, newSeq[byte](torn.len - SegHeaderSize - SegRecordHeaderSize)).get()
      var replacement = readFile(dir / "seg_0000000000000002.dat")
      if change == "same header":
        replacement[0 ..< SegHeaderSize] = torn[0 ..< SegHeaderSize]
      elif change == "empty":
        replacement.setLen(0)
      if change != "missing": writeFile(swap, replacement)
      var swapped = false
      let scan = s.recoverSegment(1,
        proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
          swapped = renameFileAtomic(path, saved).isOk and
            (change == "missing" or renameFileAtomic(swap, path).isOk)
          swapped)
      require swapped
      check scan.isErr and scan.error.kind == cowCorrupt
      check readFile(saved) == torn
      if change == "missing":
        check not fileExists(path)
      else:
        check readFile(path) == replacement
        removeFile(path)
      moveFile(saved, path)
      check s.recoverSegment(1).get().truncatedTail
    for change in ["different", "same header", "empty", "missing"]:
      runSwap(dir, change)

  test "sync waits for recovery of a known torn tail":
    let dir = getTempDir() / ("nim_cow_sync_torn_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    proc onSync(ctx: pointer, s: SegmentStore, id: uint64) {.nimcall, gcsafe, raises: [].} =
      inc cast[ptr int](ctx)[]
    for location in ["", dir]:
      var syncs = 0
      let cfg = SegmentStoreConfig(
        hooks: SegmentHooks(ctx: addr syncs, onSync: onSync)
      )
      let s = (if location.len > 0: openSegmentStore(location, cfg) else: openMemorySegmentStore(cfg)).get()
      defer: s.close()
      discard s.append(1, "first").get()
      s.crash(corruptTail = true).get()
      check s.syncSegment(1).isErr
      check syncs == 0
      check s.recoverSegment(1).get().truncatedTail
      s.closeChecked().get()
      check syncs == 1

  test "RAM virtual-disk mode":
    runSegmentSuite("")

  test "real directory mode with reopen and FD LRU":
    proc runDisk() =
      let dir = getTempDir() / ("nim_cow_segments_test_" & $getCurrentProcessId())
      if dirExists(dir):
        removeDir(dir)
      defer:
        if dirExists(dir):
          removeDir(dir)
      runSegmentSuite(dir)

      # Reopen from disk and verify surviving segments remain intact!
      let s2 = openSegmentStore(dir, SegmentStoreConfig(createDir: false)).get()
      defer:
        s2.close()
      check s2.listSegments() == @[3'u64, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]
      check cowString(s2.readIndex(3'u64).get()) == "index-for-seg-3"
      var count13 = 0
      let sr = s2.iterRecords(
        13'u64,
        proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
          inc count13
          true,
      ).get()
      check not sr.truncatedTail and count13 == 6
    runDisk()

  test "preadIndexBody with length=0 still validates closed store, missing index, and offset bounds":
    # Regression (L1): preadIndexBody(..., length = 0) previously returned ok(@[])
    # before acquiring lock or checking closed state, index existence, or offset bounds.
    let s = openMemorySegmentStore().get()
    let missingRes = s.preadIndexBody(999'u64, 0'i64, 0)
    check missingRes.isErr and missingRes.error.kind == cowNotFound
    discard s.append(1'u64, "payload").get()
    s.sealIndex(1'u64, cowBytes("idxbody")).get()
    check s.preadIndexBody(1'u64, 0'i64, 0).get().len == 0
    check s.preadIndexBody(1'u64, 7'i64, 0).get().len == 0
    let oobRes = s.preadIndexBody(1'u64, 8'i64, 0)
    check oobRes.isErr and oobRes.error.kind == cowInvalidArg
    s.close()
    let closedRes = s.preadIndexBody(1'u64, 0'i64, 0)
    check closedRes.isErr and closedRes.error.kind == cowClosed

  when compileOption("threads"):
    test "concurrent unlocked SegmentStore.read across FD LRU eviction, live appends, and drops":
      let dir = getTempDir() / ("nim_cow_seg_mt_pread_" & $getCurrentProcessId())
      if dirExists(dir):
        removeDir(dir)
      defer:
        if dirExists(dir):
          removeDir(dir)
      let s = openSegmentStore(dir, SegmentStoreConfig(maxOpenReadFds: 8)).get()
      defer: s.close()

      # Populate 14 segments (> MaxOpenReadFds = 8) so readers continuously churn
      # the refcounted ReadFdBox LRU while reading concurrently unlocked.
      const NumSegs = 14
      const RecsPerSeg = 20
      var locs = newSeq[tuple[loc: SegmentLoc, expected: string]]()
      for seg in 1'u64 .. uint64(NumSegs):
        for r in 0 ..< RecsPerSeg:
          let payload = "seg-" & $seg & "-rec-" & $r & "-" & repeat("x", 128 + (r * 17) mod 256)
          let loc = s.append(seg, payload).get()
          locs.add((loc, payload))
      # Seal half of them and keep the rest writable for concurrent appends.
      for seg in 1'u64 .. 7'u64:
        s.sealIndex(seg, cowBytes("idx-" & $seg)).get()

      type
        SegReaderArg = object
          store: SegmentStore
          locsPtr: ptr UncheckedArray[tuple[loc: SegmentLoc, expected: string]]
          locsLen: int
          tid: int
          errs: ptr Atomic[int]
        SegWriterArg = object
          store: SegmentStore
          errs: ptr Atomic[int]

      proc segReaderWorker(arg: SegReaderArg) {.thread.} =
        for iter in 0 ..< 400:
          let idx = (arg.tid * 97 + iter * 13) mod arg.locsLen
          let item = arg.locsPtr[idx]
          let res = arg.store.readString(item.loc)
          if res.isErr:
            # Segments 13 and 14 are dropped concurrently by the writer thread.
            if item.loc.segId >= 13'u64 and res.error.kind in {cowNotFound, cowStaleHandle}:
              continue
            discard arg.errs[].fetchAdd(1, moRelaxed)
          elif res.value != item.expected:
            discard arg.errs[].fetchAdd(1, moRelaxed)

      proc segWriterWorker(arg: SegWriterArg) {.thread.} =
        # Concurrently append to active segments 8..12 and drop segments 13..14
        # while 6 reader threads hammer pread unlocked.
        for i in 0 ..< 80:
          let segId = 8'u64 + uint64(i mod 5)
          let r = arg.store.append(segId, "live-append-" & $i)
          if r.isErr:
            discard arg.errs[].fetchAdd(1, moRelaxed)
        for dropId in [13'u64, 14'u64]:
          let dr = arg.store.dropSegment(dropId)
          if dr.isErr:
            discard arg.errs[].fetchAdd(1, moRelaxed)

      var errs: Atomic[int]
      errs.store(0, moRelaxed)
      var readers: array[6, Thread[SegReaderArg]]
      var writer: Thread[SegWriterArg]
      for t in 0 ..< readers.len:
        createThread(
          readers[t],
          segReaderWorker,
          SegReaderArg(
            store: s,
            locsPtr: cast[ptr UncheckedArray[tuple[loc: SegmentLoc, expected: string]]](addr locs[0]),
            locsLen: locs.len,
            tid: t,
            errs: addr errs,
          ),
        )
      createThread(writer, segWriterWorker, SegWriterArg(store: s, errs: addr errs))
      for t in 0 ..< readers.len:
        joinThread(readers[t])
      joinThread(writer)
      check errs.load(moAcquire) == 0

    test "concurrent crash() waking after closeChecked() during iterRecords returns cowClosed":
      let dir = getTempDir() / ("nim_cow_seg_crash_close_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        if dirExists(dir): removeDir(dir)

      type
        IterHoldArg = object
          storeId: uint32
          entered: ptr Atomic[bool]
          release: ptr Atomic[bool]
          iterOk: ptr Atomic[bool]

        CrashArg = object
          storeId: uint32
          gotClosed: ptr Atomic[bool]

      proc iterHoldWorker(a: IterHoldArg) {.thread, gcsafe.} =
        let sr = segmentStoreById(a.storeId)
        if sr.isErr:
          return
        let st = sr.value
        let r = st.iterRecords(
          1'u64,
          proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
            a.entered[].store(true, moRelease)
            while not a.release[].load(moAcquire):
              sleep(1)
            true
        )
        if r.isOk:
          a.iterOk[].store(true, moRelease)

      proc crashRaceWorker(a: CrashArg) {.thread, gcsafe.} =
        let sr = segmentStoreById(a.storeId)
        if sr.isErr:
          return
        let r = sr.value.crash(corruptTail = true)
        if r.isErr and r.error.kind == cowClosed:
          a.gotClosed[].store(true, moRelease)

      proc closeRaceWorker(storeId: uint32) {.thread, gcsafe.} =
        let sr = segmentStoreById(storeId)
        if sr.isOk:
          discard sr.value.closeChecked()

      var loc1: SegmentLoc
      block:
        let s = openSegmentStore(dir).get()
        loc1 = s.append(1'u64, "survives-close-crash-race").get()

        var entered, release, iterOk, gotClosed: Atomic[bool]
        entered.store(false, moRelease)
        release.store(false, moRelease)
        iterOk.store(false, moRelease)
        gotClosed.store(false, moRelease)

        var iterThr: Thread[IterHoldArg]
        var crashThr: Thread[CrashArg]
        var closeThr: Thread[uint32]

        createThread(iterThr, iterHoldWorker, IterHoldArg(
          storeId: s.id, entered: addr entered, release: addr release, iterOk: addr iterOk
        ))
        while not entered.load(moAcquire):
          sleep(1)

        # Start crash() while activeIters == 1, let it block on closeCond, then closeChecked()!
        createThread(crashThr, crashRaceWorker, CrashArg(
          storeId: s.id, gotClosed: addr gotClosed
        ))
        sleep(15)
        createThread(closeThr, closeRaceWorker, s.id)
        sleep(15)

        release.store(true, moRelease)
        joinThread(iterThr)
        joinThread(crashThr)
        joinThread(closeThr)

        check iterOk.load(moAcquire)
        check gotClosed.load(moAcquire)

      # Reopen must find clean segment 1 with zero torn tail written after close!
      let s2 = openSegmentStore(dir).get()
      defer: s2.close()
      check s2.readString(loc1).get() == "survives-close-crash-race"

  test "default verifyExternalChanges=false still catches CRC32 bit-rot, torn tails, pending drops, and reopen tamper":
    let dir = getTempDir() / ("nim_cow_seg_verify_default_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    block:
      wipeSegmentStoreDir(dir).get()
      let s = openSegmentStore(dir).get()
      defer: s.close()
      let loc = s.append(1'u64, "hello-world-payload").get()
      check s.readString(loc).get() == "hello-world-payload"
      # Flip payload byte in place: default read() still verifies record CRC32!
      let p = dir / "seg_0000000000000001.dat"
      var raw = readFile(p)
      let flipPos = int(loc.offset) + SegRecordHeaderSize + 2
      raw[flipPos] = char(uint8(raw[flipPos]) xor 0xFF'u8)
      writeFile(p, raw)
      let bad = s.read(loc)
      check bad.isErr and bad.error.kind == cowBitRot
      # Restore payload, then place a .drop marker + crash() -> pendingDrops blocks append!
      raw[flipPos] = char(uint8(raw[flipPos]) xor 0xFF'u8)
      writeFile(p, raw)
      writeFile(dir / "seg_0000000000000001.drop", "")
      s.crash().get()
      let blocked = s.append(1'u64, "blocked-by-pending-drop")
      check blocked.isErr and blocked.error.kind == cowIo
    # Reopening cleans up the pending drop marker and removes segment 1 cleanly.
    block:
      let s2 = openSegmentStore(dir).get()
      defer: s2.close()
      check s2.listSegments().len == 0
      let l2 = s2.append(2'u64, "survives-torn").get()
      s2.crash(corruptSegId = 2'u64, corruptTail = true).get()
      # Reopening recovers the torn tail automatically.
      s2.close()
      let s3 = openSegmentStore(dir).get()
      defer: s3.close()
      # The repair keeps the incarnation and bumps tailTruncCount, so the
      # synced record keeps its locator.
      check s3.readString(l2).get() == "survives-torn"
      var found: seq[SegmentLoc]
      discard s3.iterRecords(
        2'u64,
        proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
          {.cast(gcsafe).}:
            found.add(loc)
          true,
      ).get()
      check found.len == 1 and found[0].offset == l2.offset
      check found[0].incarnation == l2.incarnation
      check found[0].payloadCrc == l2.payloadCrc
      check found[0].tailTruncCount == l2.tailTruncCount + 1'u32
      check s3.readString(found[0]).get() == "survives-torn"

# --- Milestone 2: tail-repair locators, read-only mode, cursors, scrub -------

proc m2SegDir(tag: string): string =
  getTempDir() / ("cow_m2_seg_" & tag & "_" & $getCurrentProcessId())

proc m2Files(dir: string): Table[string, string] =
  ## Every file in `dir` with its bytes (recording `.lock` by presence so
  ## Windows does not fail with `ERROR_SHARING_VIOLATION` on an exclusively
  ## locked `.lock` handle).
  for kind, p in walkDir(dir):
    if kind == pcFile:
      let name = extractFilename(p)
      if name == ".lock":
        result[name] = ""
      else:
        result[name] = readFile(p)

proc m2FlipByte(path: string, pos: int) =
  var raw = readFile(path)
  raw[pos] = char(uint8(raw[pos]) xor 0x5A'u8)
  writeFile(path, raw)

proc m2Le32(raw: string, off: int): uint32 =
  for i in 0 ..< 4:
    result = result or (uint32(uint8(raw[off + i])) shl (i * 8))

proc m2Le64(raw: string, off: int): uint64 =
  for i in 0 ..< 8:
    result = result or (uint64(uint8(raw[off + i])) shl (i * 8))

proc m2Recs(s: SegmentStore, segId: uint64): seq[(SegmentLoc, string)] =
  var outRecs: seq[(SegmentLoc, string)]
  discard s.iterRecords(
    segId,
    proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
      {.cast(gcsafe).}:
        outRecs.add((loc, cowString(data)))
      true,
  ).get()
  outRecs

suite "SegmentStore tail-repair locators, read-only mode, cursors, scrub, and day-1 APIs":
  test "CSEG has two 28-byte slots and a repair keeps the incarnation, bumps tailTruncCount in one slot, and keeps surviving locators across 1 and 2 crashes (disk reopen)":
    check sizeof(SegmentLoc) == 32 and SegHeaderSlotSize == 28 and SegHeaderSize == 56
    let dir = m2SegDir("ttc")
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    let datP = dir / "seg_0000000000000001.dat"
    var a, b, c: SegmentLoc
    block:
      wipeSegmentStoreDir(dir).get()
      let s = openSegmentStore(dir).get()
      a = s.append(1'u64, "alpha").get()
      b = s.append(1'u64, "bravo").get()
      check a.tailTruncCount == 0'u32 and b.incarnation == a.incarnation
      let raw = readFile(datP)
      check m2Le32(raw, 20) == 0'u32 and m2Le64(raw, 12) == a.incarnation
      check raw[0 ..< SegHeaderSlotSize] == raw[SegHeaderSlotSize ..< SegHeaderSize]
      s.crash(corruptSegId = 1'u64, corruptTail = true).get()
      s.close()
    block:
      let s = openSegmentStore(dir).get()
      # The first repair writes slot 1 only. Slot 0 keeps the old count.
      check m2Le32(readFile(datP), 20) == 0'u32
      check m2Le32(readFile(datP), SegHeaderSlotSize + 20) == 1'u32
      check m2Le64(readFile(datP), SegHeaderSlotSize + 12) == a.incarnation
      check s.readString(a).get() == "alpha" and s.readString(b).get() == "bravo"
      c = s.append(1'u64, "charlie").get()
      check c.incarnation == a.incarnation and c.tailTruncCount == 1'u32
      s.crash(corruptSegId = 1'u64, corruptTail = true).get()
      s.close()
    block:
      let s = openSegmentStore(dir).get()
      defer: s.close()
      # The second repair writes slot 0 only.
      check m2Le32(readFile(datP), 20) == 2'u32
      check m2Le32(readFile(datP), SegHeaderSlotSize + 20) == 1'u32
      check s.readString(a).get() == "alpha"
      check s.readString(b).get() == "bravo"
      check s.readString(c).get() == "charlie"
      let d = s.append(1'u64, "delta").get()
      check d.tailTruncCount == 2'u32
      let recs = m2Recs(s, 1'u64)
      check recs.len == 4 and recs[3][1] == "delta"
      check recs[0][0].payloadCrc == a.payloadCrc and recs[2][0].payloadCrc == c.payloadCrc

  test "an in-process recoverSegment repair keeps surviving locators across 2 crashes (disk and RAM)":
    let dir = m2SegDir("ttc_iter")
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    for d in [dir, ""]:
      if d.len > 0:
        wipeSegmentStoreDir(d).get()
      let s = (if d.len > 0: openSegmentStore(d) else: openMemorySegmentStore()).get()
      defer: s.close()
      var kept: seq[(SegmentLoc, string)]
      for round in 0 ..< 2:
        for i in 0 ..< 3:
          let p = "round" & $round & "-rec" & $i
          kept.add((s.append(9'u64, p).get(), p))
        s.syncSegment(9'u64).get()
        s.crash(corruptSegId = 9'u64, corruptTail = true).get()
        let ir = s.recoverSegment(9'u64).get()
        check ir.truncatedTail and ir.count == kept.len
        for item in kept:
          check s.readString(item[0]).get() == item[1]
      let last = s.append(9'u64, "after").get()
      check last.incarnation == kept[0][0].incarnation
      check last.tailTruncCount == 2'u32

  test "a locator of a cut record never reads a same-length replacement, a record over its offset, or bytes past the end":
    let dir = m2SegDir("stale")
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    var keepA, lostA, keepB, lostB1, lostB2: SegmentLoc
    block:
      wipeSegmentStoreDir(dir).get()
      let s = openSegmentStore(dir).get()
      keepA = s.append(2'u64, "keep").get()
      lostA = s.append(2'u64, "LOST-AAAA").get()
      keepB = s.append(6'u64, "keep").get()
      lostB1 = s.append(6'u64, "LOST-B1").get()
      lostB2 = s.append(6'u64, "LOST-B2").get()
      s.close()
    # Damage the tail records. A reopen finds no intact record after the first
    # bad one, so it cuts them as a torn tail.
    m2FlipByte(dir / "seg_0000000000000002.dat", int(lostA.offset) + SegRecordHeaderSize + 1)
    m2FlipByte(dir / "seg_0000000000000006.dat", int(lostB1.offset) + SegRecordHeaderSize + 1)
    m2FlipByte(dir / "seg_0000000000000006.dat", int(lostB2.offset) + SegRecordHeaderSize + 1)
    let s = openSegmentStore(dir).get()
    defer: s.close()
    check s.segmentDataBytes(2'u64) == uint64(lostA.offset)
    check s.segmentDataBytes(6'u64) == uint64(lostB1.offset)
    check s.readString(keepA).get() == "keep" and s.readString(keepB).get() == "keep"
    # Past the end of the repaired data.
    check s.readString(lostA).error.kind == cowStaleHandle
    check s.readString(lostB2).error.kind == cowStaleHandle
    # A same-length replacement at the same offset.
    let repl = s.append(2'u64, "LOST-BBBB").get()
    check repl.offset == lostA.offset and repl.len == lostA.len
    check repl.incarnation == lostA.incarnation
    check s.readString(lostA).error.kind == cowStaleHandle
    check s.readString(repl).get() == "LOST-BBBB"
    # A wildcard locator (incarnation 0) only checks the bounds and the CRCs.
    let wild = initSegmentLoc(
      lostA.segId, lostA.offset, lostA.len,
      incarnation = 0'u64, payloadCrc = lostA.payloadCrc, tailTruncCount = lostA.tailTruncCount,
    )
    check s.readString(wild).get() == "LOST-BBBB"
    # A longer record starts at the offset of `lostB1` and covers `lostB2`.
    let big = s.append(6'u64, repeat('Z', 64)).get()
    check big.offset == lostB1.offset
    check uint64(lostB2.offset) < uint64(big.offset) + uint64(SegRecordHeaderSize) + uint64(big.len)
    check s.readString(lostB1).error.kind == cowStaleHandle
    check s.readString(lostB2).error.kind == cowStaleHandle
    check s.readString(big).get() == repeat('Z', 64)

  test "a zone map saved before a tail cut is stale after same-size regrowth (saved and in-memory maps)":
    let dir = m2SegDir("zmcut")
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    let datP = dir / "seg_0000000000000003.dat"
    var zm = initZoneMap(3'u64, @[(field: "topic", expectedItems: 16, fpRate: 0.01)])
    var last: SegmentLoc
    var sizeBefore = 0'u64
    block:
      wipeSegmentStoreDir(dir).get()
      let s = openSegmentStore(dir).get()
      for i in 0 ..< 4:
        last = s.append(3'u64, "rec-" & $i & "-AAAA").get()
        zm.observeLoc(last)
        zm.observeField("topic", "alpha")
      check not zm.stale
      s.saveZoneMaps(@[zm], name = "zm").get()
      sizeBefore = s.segmentDataBytes(3'u64)
      check s.pruneSegments(s.loadZoneMaps(name = "zm").get(),
        ZoneQuery(clauses: @[ZoneFieldClause(field: "topic", values: @["omega"])])).len == 0
      s.close()
    m2FlipByte(datP, int(last.offset) + SegRecordHeaderSize + 2)
    let s = openSegmentStore(dir).get()
    defer: s.close()
    check s.segmentDataBytes(3'u64) == uint64(last.offset)
    let repl = s.append(3'u64, "rec-3-BBBB").get()
    check repl.offset == last.offset
    check s.segmentDataBytes(3'u64) == sizeBefore
    let q = ZoneQuery(clauses: @[ZoneFieldClause(field: "topic", values: @["omega"])])
    let loaded = s.loadZoneMaps(name = "zm").get()
    check loaded[0].stale
    check s.pruneSegments(loaded, q) == @[3'u64]
    check s.pruneSegments(@[zm], q) == @[3'u64]
    # A map built from the locators after the repair is fresh again.
    var fresh = initZoneMap(3'u64)
    for item in m2Recs(s, 3'u64):
      fresh.observeLoc(item[0])
    check not fresh.stale
    check fresh.segFingerprint == s.segmentFingerprint(3'u64)

  test "saveZoneMaps writes a CBOR manifest that cowCborToJson reads, with the stamped identity and an explicit stale flag":
    let dir = m2SegDir("zmcbor")
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    proc jsonU64(n: JsonNode): uint64 =
      # `cowCborToJson` writes an integer above `int64` as `{"$bigint": "..."}`.
      if n.kind == JInt: uint64(n.getBiggestInt()) else: parseBiggestUInt(n["$bigint"].getStr())
    wipeSegmentStoreDir(dir).get()
    let s = openSegmentStore(dir).get()
    defer: s.close()
    var fresh = initZoneMap(1'u64, @[(field: "topic", expectedItems: 8, fpRate: 0.01)])
    fresh.observeLoc(s.append(1'u64, "a").get())
    fresh.observeField("topic", "alpha")
    var gap = initZoneMap(2'u64)
    discard s.append(2'u64, "not-observed").get()
    gap.observeLoc(s.append(2'u64, "observed").get())
    check gap.stale
    discard s.append(3'u64, "x").get()
    s.saveZoneMaps(@[fresh, gap, initZoneMap(3'u64)], name = "zm").get()

    let js = cowCborToJson(s.readMeta("zm").get()).get()
    check js["format"].getStr() == "cow-zonemap"
    check js["version"].getInt() == 1
    let saved = js["maps"]
    check saved.len == 3
    check jsonU64(saved[0]["segByteLen"]) == s.segmentDataBytes(1'u64)
    check jsonU64(saved[0]["segFingerprint"]) == s.segmentFingerprint(1'u64)
    check not saved[0]["stale"].getBool()
    check saved[0]["blooms"][0]["field"].getStr() == "topic"
    # A stale map keeps its observed length, and `stale` is its own field.
    check saved[1]["stale"].getBool()
    check jsonU64(saved[1]["segByteLen"]) == 0'u64
    # A map with no identity gets the live identity of its segment.
    check jsonU64(saved[2]["segByteLen"]) == s.segmentDataBytes(3'u64)
    check jsonU64(saved[2]["segFingerprint"]) == s.segmentFingerprint(3'u64)

    let loaded = s.loadZoneMaps(name = "zm").get()
    check not loaded[0].stale and loaded[1].stale and not loaded[2].stale
    let q = ZoneQuery(clauses: @[ZoneFieldClause(field: "topic", values: @["omega"])])
    check s.pruneSegments(loaded, q) == @[2'u64, 3'u64]

  test "read-only SegmentStore never changes a byte on disk, hides dropped segments, and refuses every write":
    let dir = m2SegDir("ro")
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    var sealedLocs, liveLocs: seq[SegmentLoc]
    var droppedLoc: SegmentLoc
    block:
      wipeSegmentStoreDir(dir).get()
      let s = openSegmentStore(dir).get()
      for i in 0 ..< 3:
        sealedLocs.add(s.append(1'u64, "sealed-" & $i).get())
      s.sealIndex(1'u64, "idx-1").get()
      for i in 0 ..< 4:
        liveLocs.add(s.append(2'u64, "live-" & $i).get())
      droppedLoc = s.append(3'u64, "doomed").get()
      s.writeMeta("m", "meta-body").get()
      s.crash(corruptSegId = 2'u64, corruptTail = true).get()
      s.close()
    # An interrupted drop of segment 3 and leftover temp files.
    writeFile(dir / "seg_0000000000000003.drop", "")
    writeFile(dir / "meta_x.meta.tmp", "partial")
    writeFile(dir / "seg_0000000000000004.idx.tmp", "partial")
    removeFile(dir / ".lock")
    let before = m2Files(dir)
    block:
      let ro = openSegmentStoreReadOnly(dir).get()
      check ro.isReadOnly and ro.stats().readOnly
      check ro.listSegments() == @[1'u64, 2'u64]
      check not ro.hasSegment(3'u64)
      check ro.read(droppedLoc).error.kind == cowNotFound
      for i, loc in sealedLocs:
        check ro.readString(loc).get() == "sealed-" & $i
      for i, loc in liveLocs:
        check ro.readString(loc).get() == "live-" & $i
      # The torn tail stays on disk; the store stops before it in memory.
      check ro.segmentDataBytes(2'u64) == uint64(liveLocs[^1].offset) + uint64(SegRecordHeaderSize) + uint64(liveLocs[^1].len)
      let ir = ro.iterRecords(2'u64, scanAll).get()
      check ir.count == 4
      check ro.readIndexString(1'u64).get() == "idx-1"
      check ro.readMetaString("m").get() == "meta-body"
      check ro.listMeta().get() == @["m"]
      let rep = ro.verify().get()
      check rep.segmentsChecked == 2 and rep.recordsChecked == 7'u64 and rep.indexesChecked == 1 and rep.metasChecked == 1
      var n = 0
      for item in ro.records(2'u64):
        check item.loc == liveLocs[n]
        inc n
      check n == 4
      check ro.append(2'u64, "x").error.kind == cowReadOnly
      check ro.syncSegment(2'u64).error.kind == cowReadOnly
      check ro.syncAll().error.kind == cowReadOnly
      check ro.sealIndex(2'u64, "i").error.kind == cowReadOnly
      check ro.sealSegment(2'u64).error.kind == cowReadOnly
      check ro.dropSegment(1'u64).error.kind == cowReadOnly
      check ro.writeMeta("m", "y").error.kind == cowReadOnly
      check ro.deleteMeta("m").error.kind == cowReadOnly
      check ro.crash().error.kind == cowReadOnly
      check ro.saveZoneMaps(@[initZoneMap(1'u64)]).error.kind == cowReadOnly
      ro.closeChecked().get()
    check m2Files(dir) == before
    check not fileExists(dir / ".lock")
    # A read-write reopen finishes the drop and repairs the tail as usual.
    let rw = openSegmentStore(dir).get()
    check rw.listSegments() == @[1'u64, 2'u64]
    check not fileExists(dir / "seg_0000000000000003.drop")
    check not fileExists(dir / "meta_x.meta.tmp")
    for i, loc in liveLocs:
      check rw.readString(loc).get() == "live-" & $i
    rw.close()

  test "read-only SegmentStore argument checks and shared directory lock":
    let dir = m2SegDir("rolock")
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    check openMemorySegmentStore(SegmentStoreConfig(readOnly: true)).error.kind == cowInvalidArg
    check openSegmentStore("").error.kind == cowInvalidArg
    check openSegmentStoreReadOnly(dir).error.kind == cowNotFound
    check not dirExists(dir)
    block:
      let rw = openSegmentStore(dir).get()
      discard rw.append(1'u64, "x").get()
      check wipeSegmentStoreDir(dir).error.kind == cowAlreadyLocked
      check openSegmentStoreReadOnly(dir).error.kind == cowAlreadyLocked
      rw.close()
    block:
      let ro1 = openSegmentStoreReadOnly(dir).get()
      let ro2 = openSegmentStoreReadOnly(dir).get()
      check openSegmentStore(dir).error.kind == cowAlreadyLocked
      ro1.close()
      ro2.close()
    let rw2 = openSegmentStore(dir).get()
    rw2.close()

  when defined(posix):
    test "read-only SegmentStore opens, reads and scrubs a chmod 0555 directory":
      let dir = m2SegDir("chmod")
      if dirExists(dir): removeDir(dir)
      var loc: SegmentLoc
      block:
        wipeSegmentStoreDir(dir).get()
        let s = openSegmentStore(dir).get()
        loc = s.append(1'u64, "frozen").get()
        s.writeMeta("m", "v").get()
        s.close()
      removeFile(dir / ".lock")
      for kind, p in walkDir(dir):
        if kind == pcFile:
          discard chmod(p.cstring, Mode(0o444))
      discard chmod(dir.cstring, Mode(0o555))
      defer:
        discard chmod(dir.cstring, Mode(0o755))
        if dirExists(dir): removeDir(dir)
      let ro = openSegmentStoreReadOnly(dir).get()
      check ro.readString(loc).get() == "frozen"
      check ro.verify().get().recordsChecked == 1'u64
      check ro.readMetaString("m").get() == "v"
      ro.close()
      check not fileExists(dir / ".lock")

  test "stats, getters, syncAll, sealSegment, listMeta, deleteMeta and string overloads (disk and RAM)":
    let dir = m2SegDir("api")
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    for d in [dir, ""]:
      if d.len > 0:
        wipeSegmentStoreDir(d).get()
      let s = (if d.len > 0: openSegmentStore(d) else: openMemorySegmentStore()).get()
      check not s.isClosed() and not s.isReadOnly()
      check s.dir == (if d.len > 0: normalizedPath(absolutePath(d)) else: "")
      discard s.append(1'u64, "one").get()
      discard s.append(2'u64, "two").get()
      discard s.append(3'u64, "three").get()
      s.syncSegment(3'u64).get()
      var st = s.stats()
      check st.totalSegments == 3 and st.sealedSegments == 0 and st.unsealedSegments == 3
      check st.unsyncedSegments == 2 and st.poisonedSegments == 0
      check st.datBytes == s.totalBytes() and st.idxBytes == 0'u64 and st.metaBytes == 0'u64
      check not st.readOnly and not st.closed
      check s.syncAll().get() == 2
      check s.stats().unsyncedSegments == 0
      check s.syncAll().get() == 0
      s.sealSegment(1'u64).get()
      check s.hasIndex(1'u64) and s.readIndexString(1'u64).get() == ""
      s.sealIndex(2'u64, "idx-two").get()
      check s.readIndexString(2'u64).get() == "idx-two"
      st = s.stats()
      check st.sealedSegments == 2 and st.unsealedSegments == 1 and st.idxBytes > 0'u64
      check st.datBytes + st.idxBytes == s.totalBytes()
      check s.hasSegment(1'u64) and not s.hasSegment(99'u64)
      s.writeMeta("Alpha", "one").get()
      s.writeMeta("beta", "two").get()
      check s.readMetaString("alpha").get() == "one"
      check s.listMeta().get() == @["alpha", "beta"]
      check s.stats().metaBytes > 0'u64
      check s.deleteMeta("ALPHA").get()
      check not s.deleteMeta("alpha").get()
      check s.deleteMeta("../x").error.kind == cowInvalidArg
      check s.listMeta().get() == @["beta"]
      let metaBytes = s.stats().metaBytes
      if d.len > 0:
        check not fileExists(d / "meta_alpha.meta")
        s.close()
        let re = openSegmentStore(d).get()
        check re.listMeta().get() == @["beta"]
        check re.stats().metaBytes == metaBytes
        check re.readIndexString(2'u64).get() == "idx-two"
        re.close()
        check re.isClosed() and re.stats().closed
      else:
        s.close()
        check s.isClosed() and s.stats().closed
        check s.listMeta().error.kind == cowClosed

  test "readView, SegmentCursor lifecycle (startOffset, tailing, torn tail, drop, close) and iterRecords startOffset":
    let dir = m2SegDir("cursor")
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    for d in [dir, ""]:
      if d.len > 0:
        wipeSegmentStoreDir(d).get()
      let s = (if d.len > 0: openSegmentStore(d) else: openMemorySegmentStore()).get()
      defer: s.close()
      var locs: seq[SegmentLoc]
      for i in 0 ..< 10:
        locs.add(s.append(5'u64, "r" & $i).get())
      var viewed = ""
      s.readView(locs[3], proc(data: openArray[byte]) {.gcsafe, raises: [].} =
        {.cast(gcsafe).}:
          viewed = cowString(data)
      ).get()
      check viewed == "r3"
      let l3 = locs[3]
      let stale = initSegmentLoc(
        l3.segId, l3.offset, l3.len, l3.incarnation, l3.payloadCrc xor 1'u32, l3.tailTruncCount
      )
      check s.readView(stale, proc(data: openArray[byte]) {.gcsafe, raises: [].} = discard).error.kind == cowStaleHandle

      let c = s.openSegmentCursor(5'u64).get()
      var i = 0
      while c.valid():
        check c.loc() == locs[i]
        check c.dataString() == "r" & $i and cowString(c.data()) == "r" & $i
        inc i
        discard c.next()
      check i == 10 and c.status().isOk and not c.truncatedTail
      # The cursor follows records that `append` adds after it reached the end.
      let tail = s.append(5'u64, "r10").get()
      check c.next() and c.loc() == tail and c.dataString() == "r10"
      check not c.next()
      c.close()
      c.close()
      check not c.valid() and not c.next()

      let c2 = s.openSegmentCursor(5'u64, startOffset = locs[4].offset).get()
      check c2.valid() and c2.loc() == locs[4]
      c2.close()
      let atEnd = s.openSegmentCursor(5'u64, startOffset = uint32(s.segmentDataBytes(5'u64))).get()
      check not atEnd.valid() and atEnd.status().isOk
      atEnd.close()
      check s.openSegmentCursor(5'u64, startOffset = locs[4].offset + 1'u32).error.kind == cowInvalidArg
      check s.openSegmentCursor(77'u64).error.kind == cowNotFound

      var fromSix: seq[string]
      let ir = s.iterRecords(
        5'u64,
        proc(loc: SegmentLoc, data: openArray[byte]): bool {.gcsafe, raises: [].} =
          {.cast(gcsafe).}:
            fromSix.add(cowString(data))
          true,
        startOffset = locs[6].offset,
      ).get()
      check ir.count == 5 and fromSix == @["r6", "r7", "r8", "r9", "r10"]
      check s.iterRecords(5'u64, scanAll, startOffset = locs[6].offset + 3'u32).error.kind == cowInvalidArg

      # A sealed segment streams the same way.
      s.sealSegment(5'u64).get()
      var sealedCount = 0
      for item in s.records(5'u64):
        inc sealedCount
      check sealedCount == 11

      # A torn tail of an unsealed segment ends the cursor without an error.
      for j in 0 ..< 3:
        discard s.append(7'u64, "t" & $j).get()
      s.crash(corruptSegId = 7'u64, corruptTail = true).get()
      let ct = s.openSegmentCursor(7'u64).get()
      var tornCount = 0
      while ct.valid():
        inc tornCount
        discard ct.next()
      check tornCount == 3 and ct.truncatedTail and ct.status().isOk
      ct.close()

      # A drop stops the cursor at the next step with cowStaleHandle.
      for j in 0 ..< 3:
        discard s.append(8'u64, "d" & $j).get()
      let cd = s.openSegmentCursor(8'u64).get()
      check cd.valid()
      s.dropSegment(8'u64).get()
      check not cd.next()
      check cd.status().error.kind == cowStaleHandle
      cd.close()

    # A closed store stops the cursor with cowClosed.
    let s2 = openMemorySegmentStore().get()
    discard s2.append(1'u64, "a").get()
    discard s2.append(1'u64, "b").get()
    let cc = s2.openSegmentCursor(1'u64).get()
    s2.close()
    check not cc.next()
    check cc.status().error.kind == cowClosed
    cc.close()

  test "verify scrubs records, indexes and metadata without any change and reports each kind of damage":
    let dir = m2SegDir("verify")
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    wipeSegmentStoreDir(dir).get()
    let s = openSegmentStore(dir).get()
    defer: s.close()
    var locs: seq[SegmentLoc]
    for i in 0 ..< 3:
      discard s.append(1'u64, "sealed-" & $i).get()
    s.sealIndex(1'u64, "idx-body").get()
    for i in 0 ..< 5:
      locs.add(s.append(2'u64, "live-record-" & $i).get())
    s.writeMeta("m", "meta-body").get()
    let before = m2Files(dir)
    let rep = s.verify().get()
    check rep.segmentsChecked == 2 and rep.recordsChecked == 8'u64
    check rep.indexesChecked == 1 and rep.metasChecked == 1
    check rep.totalBytesChecked >= s.totalBytes()
    check m2Files(dir) == before
    let datP = dir / "seg_0000000000000002.dat"
    let idxP = dir / "seg_0000000000000001.idx"
    let metaP = dir / "meta_m.meta"
    # Payload bit-rot in a middle record.
    m2FlipByte(datP, int(locs[2].offset) + SegRecordHeaderSize + 3)
    let damaged = m2Files(dir)
    check s.verify().error.kind == cowBitRot
    check m2Files(dir) == damaged
    m2FlipByte(datP, int(locs[2].offset) + SegRecordHeaderSize + 3)
    # A damaged record header.
    m2FlipByte(datP, int(locs[1].offset))
    check s.verify().error.kind == cowCorrupt
    m2FlipByte(datP, int(locs[1].offset))
    # A damaged segment header.
    m2FlipByte(datP, 9)
    check s.verify().error.kind == cowCorrupt
    m2FlipByte(datP, 9)
    # A damaged index body.
    m2FlipByte(idxP, SegIdxHeaderSize + 2)
    check s.verify().error.kind == cowCorrupt
    m2FlipByte(idxP, SegIdxHeaderSize + 2)
    # A damaged metadata body.
    m2FlipByte(metaP, SegTaggedHeaderSize + 1)
    check s.verify().error.kind == cowBitRot
    m2FlipByte(metaP, SegTaggedHeaderSize + 1)
    check s.verify().isOk
    check m2Files(dir) == before
    # RAM stores scrub the same way.
    let ram = openMemorySegmentStore().get()
    defer: ram.close()
    discard ram.append(4'u64, "ram-a").get()
    discard ram.append(4'u64, "ram-b").get()
    ram.sealSegment(4'u64).get()
    discard ram.append(5'u64, "ram-c").get()
    ram.writeMeta("z", "zz").get()
    let rr = ram.verify().get()
    check rr.segmentsChecked == 2 and rr.recordsChecked == 3'u64 and rr.indexesChecked == 1 and rr.metasChecked == 1

  when compileOption("threads"):
    test "verify and a tailing SegmentCursor run concurrently with appends without spurious errors":
      let dir = m2SegDir("verify_mt")
      if dirExists(dir): removeDir(dir)
      defer:
        if dirExists(dir): removeDir(dir)
      wipeSegmentStoreDir(dir).get()
      let s = openSegmentStore(dir).get()
      defer: s.close()
      discard s.append(1'u64, "seed").get()
      s.syncSegment(1'u64).get()
      const Total = 5000
      var done: Atomic[bool]
      done.store(false, moRelaxed)
      proc appender(args: tuple[id: uint32, done: ptr Atomic[bool]]) {.thread.} =
        let st = segmentStoreById(args.id).get()
        for i in 0 ..< Total:
          discard st.append(1'u64, "rec-" & $i).get()
          if (i mod 500) == 0:
            st.syncSegment(1'u64).get()
        args.done[].store(true, moRelease)
      var th: Thread[tuple[id: uint32, done: ptr Atomic[bool]]]
      createThread(th, appender, (s.id, addr done))
      let c = s.openSegmentCursor(1'u64).get()
      var seen = 0
      var rounds = 0
      while not done.load(moAcquire) or rounds < 3:
        check s.verify().isOk
        while c.valid():
          inc seen
          discard c.next()
        discard c.next()
        inc rounds
      joinThread(th)
      # Drain what the appender wrote after the last round.
      while c.valid() or c.next():
        inc seen
        discard c.next()
      check c.status().isOk and seen == Total + 1
      check s.verify().get().recordsChecked == uint64(Total + 1)
      c.close()

proc payloadOf(i, n: int): string =
  result = newString(n)
  for j in 0 ..< n:
    result[j] = char((i * 31 + j * 7) and 0xFF)

proc viewString(s: SegmentStore, loc: SegmentLoc): Result[string, CowError] =
  var got = ""
  let r = s.readView(loc, proc(d: openArray[byte]) {.gcsafe, raises: [].} =
    got = cowString(d))
  if r.isErr:
    return err(r.error)
  ok(got)

proc idxCount(s: SegmentStore): int =
  for id in s.listSegments():
    if s.hasIndex(id):
      inc result

suite "SegmentStore appendAuto, zero-copy reads and hot backup":
  test "appendAuto rotates at targetSegmentBytes, seals the full segment, and goes only forward (disk and RAM)":
    let dir = getTempDir() / ("nim_cow_seg_auto_" & $getCurrentProcessId())
    wipeSegmentStoreDir(dir).get()
    defer: removeDir(dir) # the wipe keeps the directory and its `.lock`
    for onDisk in [true, false]:
      let cfg = SegmentStoreConfig(targetSegmentBytes: 1000)
      let s = (if onDisk: openSegmentStore(dir, cfg) else: openMemorySegmentStore(cfg)).get()
      var locs: seq[(SegmentLoc, string)]
      for i in 0 ..< 60:
        let p = payloadOf(i, 50 + i)
        locs.add((s.appendAuto(p).get(), p))
      let ids = s.listSegments()
      check:
        ids.len > 3
        ids[0] == 1'u64
        idxCount(s) == ids.len - 1 # every segment but the active one
        not s.hasIndex(ids[^1])
      for id in ids:
        # A segment with records stays within the target, header included.
        check s.segmentDataBytes(id) <= 1000'u64
      var prevSeg = 0'u64
      for (loc, p) in locs:
        check:
          loc.segId >= prevSeg
          s.readString(loc).get() == p
        prevSeg = loc.segId
      # A record larger than the target goes alone into an empty segment.
      let big = payloadOf(99, 5000)
      let bigLoc = s.appendAuto(big).get()
      check:
        bigLoc.segId == ids[^1] + 1
        s.hasIndex(ids[^1])
        s.readString(bigLoc).get() == big
        s.appendAuto("next").get().segId == bigLoc.segId + 1
      # A sealed highest segment (sealed by hand) moves the next record on.
      let cur = s.listSegments()[^1]
      s.sealSegment(cur).get()
      check s.appendAuto("after-seal").get().segId == cur + 1
      check s.verify().isOk
      s.close()
      if onDisk:
        # A reopen continues in the highest unsealed segment.
        let s2 = openSegmentStore(dir, cfg).get()
        let hi = s2.listSegments()[^1]
        check:
          not s2.hasIndex(hi)
          s2.appendAuto("resumed").get().segId == hi
          s2.readString(locs[0][0]).get() == locs[0][1]
        s2.close()

  test "appendAuto with sealOnRotate = false and the default 64 MiB target":
    let s = openMemorySegmentStore(SegmentStoreConfig(targetSegmentBytes: 300, sealOnRotate: false)).get()
    defer: s.close()
    for i in 0 ..< 20:
      discard s.appendAuto(payloadOf(i, 100)).get()
    check:
      s.listSegments().len > 2
      idxCount(s) == 0
    let d = openMemorySegmentStore().get()
    defer: d.close()
    for i in 0 ..< 200:
      check d.appendAuto(payloadOf(i, 1000)).get().segId == 1'u64
    check:
      defaultSegmentStoreConfig().targetSegmentBytes == 0'u64
      defaultSegmentStoreConfig().sealOnRotate
      DefaultTargetSegmentBytes == 64'u64 * 1024 * 1024

  test "appendAuto refuses a read-only store":
    let dir = getTempDir() / ("nim_cow_seg_auto_ro_" & $getCurrentProcessId())
    wipeSegmentStoreDir(dir).get()
    defer: removeDir(dir) # the wipe keeps the directory and its `.lock`
    block:
      let s = openSegmentStore(dir).get()
      discard s.appendAuto("x").get()
      s.close()
    let ro = openSegmentStoreReadOnly(dir).get()
    defer: ro.close()
    check ro.appendAuto("y").error.kind == cowReadOnly

  when compileOption("threads"):
    test "8 threads appendAuto concurrently: no lost or doubled record, every full segment sealed and within the target":
      type AutoArgs = object
        s: SegmentStore
        tid: int
        locs: ptr array[8 * 200, SegmentLoc]
        errors: ptr Atomic[int]
      proc autoWorker(a: AutoArgs) {.thread.} =
        for i in 0 ..< 200:
          let r = a.s.appendAuto(payloadOf(a.tid * 1000 + i, 20 + (i mod 40)))
          if r.isErr:
            discard a.errors[].fetchAdd(1, moRelaxed)
          else:
            a.locs[][a.tid * 200 + i] = r.value
      let dir = getTempDir() / ("nim_cow_seg_auto_mt_" & $getCurrentProcessId())
      wipeSegmentStoreDir(dir).get()
      defer: removeDir(dir) # the wipe keeps the directory and its `.lock`
      let s = openSegmentStore(dir, SegmentStoreConfig(targetSegmentBytes: 4096)).get()
      var locs: array[8 * 200, SegmentLoc]
      var errors: Atomic[int]
      errors.store(0, moRelaxed)
      var threads: array[8, Thread[AutoArgs]]
      for t in 0 ..< 8:
        createThread(threads[t], autoWorker, AutoArgs(s: s, tid: t, locs: addr locs, errors: addr errors))
      joinThreads(threads)
      check errors.load(moAcquire) == 0
      var seen = initTable[(uint64, uint32), bool]()
      for t in 0 ..< 8:
        for i in 0 ..< 200:
          let loc = locs[t * 200 + i]
          check s.readString(loc).get() == payloadOf(t * 1000 + i, 20 + (i mod 40))
          check (loc.segId, loc.offset) notin seen
          seen[(loc.segId, loc.offset)] = true
      let ids = s.listSegments()
      check idxCount(s) == ids.len - 1
      for id in ids:
        check s.segmentDataBytes(id) <= 4096'u64
      let rep = s.verify().get()
      check rep.recordsChecked == uint64(8 * 200)
      s.close()

  test "read, readString and readView return each payload size around the 8 KiB stack limit and find bit-rot in a large record":
    let dir = getTempDir() / ("nim_cow_seg_read_sizes_" & $getCurrentProcessId())
    wipeSegmentStoreDir(dir).get()
    defer: removeDir(dir) # the wipe keeps the directory and its `.lock`
    for onDisk in [true, false]:
      let s = (if onDisk: openSegmentStore(dir) else: openMemorySegmentStore()).get()
      var locs: seq[(SegmentLoc, string)]
      for n in [0, 1, 23, 24, 4095, 4096, 4097, 8167, 8168, 8191, 8192, 8193, 65536, 1_000_003]:
        let p = payloadOf(n, n)
        locs.add((s.append(1'u64, p).get(), p))
      for (loc, p) in locs:
        check:
          s.readString(loc).get() == p
          cowString(s.read(loc).get()) == p
          cowString(s.read(loc, verifyCrc = false).get()) == p
          viewString(s, loc).get() == p
      if onDisk:
        s.syncSegment(1'u64).get()
        let (bigLoc, _) = locs[^1]
        let path = dir / "seg_0000000000000001.dat"
        var raw = readFile(path)
        let pos = int(bigLoc.offset) + SegRecordHeaderSize + 777_777
        raw[pos] = char(uint8(raw[pos]) xor 0x40'u8)
        writeFile(path, raw)
        check:
          s.read(bigLoc).error.kind == cowBitRot
          s.readString(bigLoc).error.kind == cowBitRot
          s.readView(bigLoc, proc(d: openArray[byte]) {.gcsafe, raises: [].} = discard).error.kind == cowBitRot
          s.read(bigLoc, verifyCrc = false).isOk
          s.readString(locs[^2][0]).get() == locs[^2][1]
      s.close()
      if onDisk:
        wipeSegmentStoreDir(dir).get()

  test "a forged locator with a huge length fails the bounds check before any payload allocation":
    let dir = getTempDir() / ("nim_cow_seg_forged_len_" & $getCurrentProcessId())
    wipeSegmentStoreDir(dir).get()
    defer: removeDir(dir) # the wipe keeps the directory and its `.lock`
    for onDisk in [true, false]:
      let s = (if onDisk: openSegmentStore(dir) else: openMemorySegmentStore()).get()
      let loc = s.append(1'u64, "small").get()
      let forged = initSegmentLoc(1'u64, loc.offset, high(uint32) - 4096'u32)
      # The default allocator tracks its peak. `-d:useMalloc` has no `getMaxMem`.
      when declared(getMaxMem):
        let peakBefore = getMaxMem()
      check:
        s.read(forged).error.kind == cowInvalidArg
        s.readString(forged).error.kind == cowInvalidArg
        s.readView(forged, proc(d: openArray[byte]) {.gcsafe, raises: [].} = discard).error.kind == cowInvalidArg
        s.readString(loc).get() == "small"
      when declared(getMaxMem):
        check getMaxMem() - peakBefore < 256 * 1024 * 1024
      s.close()
      if onDisk:
        wipeSegmentStoreDir(dir).get()

  test "backupTo copies disk, read-only and RAM stores into a directory that opens and verifies":
    let base = getTempDir() / ("nim_cow_seg_backup_" & $getCurrentProcessId())
    removeDir(base)
    defer: removeDir(base)
    let dir = base / "store"
    let s = openSegmentStore(dir, SegmentStoreConfig(targetSegmentBytes: 2000)).get()
    var locs: seq[(SegmentLoc, string)]
    for i in 0 ..< 100:
      let p = payloadOf(i, 30 + i)
      locs.add((s.appendAuto(p).get(), p))
    s.sealIndex(s.listSegments()[0], "custom index body").get()
    s.writeMeta("catalog", "v1").get()
    s.writeMeta("other", "v2").get()
    let rep = s.backupTo(base / "nested" / "bk1").get()
    check:
      rep.segmentsBackedUp == s.listSegments().len
      rep.indexesBackedUp == idxCount(s)
      rep.metasBackedUp == 2
      rep.totalBytes == s.totalBytes() + uint64(getFileSize(dir / "meta_catalog.meta")) +
        uint64(getFileSize(dir / "meta_other.meta"))
    for kind, path in walkDir(base):
      check not extractFilename(path).contains(".tmp.")
    let b = openSegmentStore(base / "nested" / "bk1").get()
    check:
      b.verify().get().recordsChecked == 100'u64
      b.listSegments() == s.listSegments()
      b.readIndexString(s.listSegments()[0]).get() == "custom index body"
      b.readMetaString("catalog").get() == "v1"
    for (loc, p) in locs:
      check b.readString(loc).get() == p # the incarnations are the same
    b.close()
    # An empty existing directory is accepted; the store keeps working after.
    createDir(base / "empty")
    check s.backupTo(base / "empty", sync = false).isOk
    discard s.appendAuto("after").get()
    s.close()
    let ro = openSegmentStoreReadOnly(dir).get()
    let roRep = ro.backupTo(base / "bk-ro").get()
    check roRep.segmentsBackedUp == rep.segmentsBackedUp
    ro.close()
    check openSegmentStore(base / "bk-ro").get().verify().get().recordsChecked == 101'u64

    let m = openMemorySegmentStore(SegmentStoreConfig(targetSegmentBytes: 500)).get()
    var mlocs: seq[(SegmentLoc, string)]
    for i in 0 ..< 40:
      let p = payloadOf(i, 25)
      mlocs.add((m.appendAuto(p).get(), p))
    m.writeMeta("ram", "meta").get()
    let mrep = m.backupTo(base / "bk-ram").get()
    check:
      mrep.segmentsBackedUp == m.listSegments().len
      mrep.metasBackedUp == 1
    m.close()
    let mb = openSegmentStore(base / "bk-ram").get()
    check mb.verify().get().recordsChecked == 40'u64
    for (loc, p) in mlocs:
      check mb.readString(loc).get() == p
    check mb.readMetaString("ram").get() == "meta"
    mb.close()

  test "backupTo refuses an empty path, the store directory, a directory in it, a file, and a directory that is not empty":
    let base = getTempDir() / ("nim_cow_seg_backup_refuse_" & $getCurrentProcessId())
    removeDir(base)
    defer: removeDir(base)
    let dir = base / "store"
    let s = openSegmentStore(dir).get()
    discard s.append(1'u64, "x").get()
    createDir(base / "full")
    writeFile(base / "full" / "f", "x")
    writeFile(base / "afile", "x")
    when defined(posix):
      createSymlink(dir, base / "link")
    check:
      s.backupTo("").error.kind == cowInvalidArg
      s.backupTo(dir).error.kind == cowInvalidArg
      s.backupTo(dir / "inner").error.kind == cowInvalidArg
      s.backupTo(dir / "a" / "b").error.kind == cowInvalidArg
      s.backupTo(base / "full").error.kind == cowInvalidArg
      s.backupTo(base / "afile").error.kind == cowInvalidArg
    when defined(posix):
      check s.backupTo(base / "link").error.kind == cowInvalidArg
    check not dirExists(dir / "inner")
    check not dirExists(dir / "a")
    for kind, path in walkDir(base):
      check not extractFilename(path).contains(".tmp.")
    s.close()
    check s.backupTo(base / "closed").error.kind == cowClosed

  test "appendAuto seals segment 0 when rotating off segment 0":
    let dir = getTempDir() / ("nim_cow_seg_auto_zero_" & $getCurrentProcessId())
    removeDir(dir)
    defer: removeDir(dir)
    let s = openSegmentStore(dir, SegmentStoreConfig(targetSegmentBytes: 1024, sealOnRotate: true)).get()
    discard s.append(0'u64, payloadOf(1, 800)).get()
    check not s.hasIndex(0'u64)
    let loc1 = s.appendAuto(payloadOf(2, 400)).get()
    check loc1.segId == 1'u64
    check s.hasIndex(0'u64)
    s.close()

  when compileOption("threads"):
    test "backupTo runs while 4 threads append and drop: every backed-up record reads back, and the backup verifies":
      type HotArgs = object
        s: SegmentStore
        tid: int
        stop: ptr Atomic[bool]
        errors: ptr Atomic[int]
      proc hotWorker(a: HotArgs) {.thread.} =
        var i = 0
        while not a.stop[].load(moAcquire) or i < 50:
          let r =
            if a.tid == 0: a.s.appendAuto(payloadOf(i, 100 + (i mod 300)))
            else: a.s.append(uint64(a.tid), payloadOf(i, 64))
          if r.isErr:
            discard a.errors[].fetchAdd(1, moRelaxed)
          if a.tid == 3 and i mod 40 == 39:
            # Drop and recreate a segment while backups run.
            if a.s.dropSegment(uint64(a.tid)).isErr:
              discard a.errors[].fetchAdd(1, moRelaxed)
          inc i
      let base = getTempDir() / ("nim_cow_seg_backup_hot_" & $getCurrentProcessId())
      removeDir(base)
      defer: removeDir(base)
      let s = openSegmentStore(base / "store", SegmentStoreConfig(targetSegmentBytes: 20_000)).get()
      # Seed segment 100 so appendAuto advances through 100, 101, ... while
      # manual threads 1..3 append/drop segments 1..3 without colliding.
      discard s.append(100'u64, payloadOf(0, 200)).get()
      for i in 1 ..< 50:
        discard s.appendAuto(payloadOf(i, 200)).get()
      var stop: Atomic[bool]
      var errors: Atomic[int]
      stop.store(false, moRelaxed)
      errors.store(0, moRelaxed)
      var threads: array[4, Thread[HotArgs]]
      for t in 0 ..< 4:
        createThread(threads[t], hotWorker, HotArgs(s: s, tid: t, stop: addr stop, errors: addr errors))
      var reps: seq[SegmentBackupReport]
      for k in 0 ..< 5:
        reps.add(s.backupTo(base / ("bk" & $k)).get())
      stop.store(true, moRelease)
      joinThreads(threads)
      check errors.load(moAcquire) == 0
      for k in 0 ..< 5:
        let b = openSegmentStore(base / ("bk" & $k)).get()
        let vr = b.verify().get()
        check:
          vr.segmentsChecked == reps[k].segmentsBackedUp
          vr.indexesChecked == reps[k].indexesBackedUp
        var n = 0
        for id in b.listSegments():
          for rec in b.records(id):
            inc n
        check uint64(n) == vr.recordsChecked
        b.close()
      s.close()

    test "backupTo handles concurrent drop + ID reuse + sealIndex without false cowCorrupt":
      type ReuseArgs = object
        s: SegmentStore
        stop: ptr Atomic[bool]
        errors: ptr Atomic[int]
      proc reuseWorker(a: ReuseArgs) {.thread.} =
        var i = 0
        while not a.stop[].load(moAcquire) or i < 30:
          let sid = uint64(1 + (i mod 3))
          discard a.s.dropSegment(sid)
          if a.s.append(sid, payloadOf(i, 128 + (i mod 64))).isErr:
            discard a.errors[].fetchAdd(1, moRelaxed)
          if a.s.sealIndex(sid, cowBytes("idx-" & $i), sync = false).isErr:
            discard a.errors[].fetchAdd(1, moRelaxed)
          inc i
      let base = getTempDir() / ("nim_cow_seg_backup_reuse_" & $getCurrentProcessId())
      removeDir(base)
      defer: removeDir(base)
      let s = openSegmentStore(base / "store").get()
      for sid in 1'u64 .. 3'u64:
        discard s.append(sid, payloadOf(int(sid), 128)).get()
        s.sealIndex(sid, cowBytes("init"), sync = false).get()
      var stop: Atomic[bool]
      var errors: Atomic[int]
      stop.store(false, moRelaxed)
      errors.store(0, moRelaxed)
      var th: Thread[ReuseArgs]
      createThread(th, reuseWorker, ReuseArgs(s: s, stop: addr stop, errors: addr errors))
      block:
        defer:
          stop.store(true, moRelease)
          joinThread(th)
        for k in 0 ..< 15:
          let bk = base / ("bk" & $k)
          let rep = s.backupTo(bk, sync = false)
          check rep.isOk
          if rep.isOk:
            let b = openSegmentStore(bk).get()
            check b.verify().isOk
            b.close()
      check errors.load(moAcquire) == 0
      s.close()

    test "close() waits for an active backupTo before releasing handles and .lock":
      type CloseBackupArgs = object
        s: SegmentStore
        dst: string
        started: ptr Atomic[bool]
        resOk: ptr Atomic[int]
        resClosed: ptr Atomic[int]
        resOther: ptr Atomic[int]
      proc bkWorker(a: CloseBackupArgs) {.thread.} =
        a.started[].store(true, moRelease)
        let r = a.s.backupTo(a.dst, sync = false)
        if r.isOk:
          discard a.resOk[].fetchAdd(1, moRelaxed)
        elif r.error.kind == cowClosed:
          discard a.resClosed[].fetchAdd(1, moRelaxed)
        else:
          discard a.resOther[].fetchAdd(1, moRelaxed)
      let base = getTempDir() / ("nim_cow_seg_backup_close_" & $getCurrentProcessId())
      removeDir(base)
      defer: removeDir(base)
      for round in 0 ..< 5:
        let sdir = base / ("store_" & $round)
        let bdir = base / ("bk_" & $round)
        let s = openSegmentStore(sdir).get()
        for sid in 1'u64 .. 4'u64:
          for i in 0 ..< 40:
            discard s.append(sid, payloadOf(i, 512)).get()
        var started: Atomic[bool]
        var okCnt, closedCnt, otherCnt: Atomic[int]
        started.store(false, moRelaxed)
        okCnt.store(0, moRelaxed)
        closedCnt.store(0, moRelaxed)
        otherCnt.store(0, moRelaxed)
        var th: Thread[CloseBackupArgs]
        createThread(th, bkWorker, CloseBackupArgs(
          s: s, dst: bdir, started: addr started,
          resOk: addr okCnt, resClosed: addr closedCnt, resOther: addr otherCnt,
        ))
        block:
          defer: joinThread(th)
          while not started.load(moAcquire):
            discard
          s.close()
          # Once close() returns, all backupTo OS handles must be closed and .lock released,
          # so removing the store directory immediately succeeds even on Windows.
          removeDir(sdir)
        check otherCnt.load(moAcquire) == 0
        check okCnt.load(moAcquire) + closedCnt.load(moAcquire) == 1
        if okCnt.load(moAcquire) == 1:
          let b = openSegmentStore(bdir).get()
          check b.verify().isOk
          b.close()

  test "dropSegments batch drop, verifyIndexesOnOpen=false, cached preadIndexBody, >64 KiB SegmentCursor, and per-segment zonemap index":
    let dir = getTempDir() / ("nim_cow_seg_wave2_" & $getCurrentProcessId())
    removeDir(dir)
    defer: removeDir(dir)

    block:
      let s = openSegmentStore(dir).get()
      for segId in 1'u64 .. 8'u64:
        var zm = initZoneMap(segId)
        for i in 0 ..< 10:
          let loc = s.append(segId, "seg-" & $segId & "-rec-" & $i).get()
          zm.observeLoc(loc)
          zm.observeInt(int64(segId * 100'u64 + uint64(i)))
        if segId <= 4'u64:
          s.sealZoneMapIndex(zm).get()
        else:
          s.sealIndex(segId, cowBytes("idx-v1-" & $segId)).get()

      # Cached .idx FD read + invalidation on re-seal
      check cowString(s.preadIndexBody(5'u64, 0'i64, 8).get()) == "idx-v1-5"
      s.sealIndex(5'u64, cowBytes("idx-v2-5")).get()
      check cowString(s.preadIndexBody(5'u64, 0'i64, 8).get()) == "idx-v2-5"

      # Per-segment zonemap index round-trip
      let zm1 = s.readZoneMapIndex(1'u64).get()
      check zm1.segId == 1'u64 and zm1.recordCount == 10'u64 and zm1.minInt == 100'i64 and zm1.maxInt == 109'i64

      # Multi-refill (>64 KiB) SegmentCursor scan
      for i in 0 ..< 400:
        discard s.append(99'u64, payloadOf(i, 300)).get()
      let cur = s.openSegmentCursor(99'u64).get()
      var seen = 0
      while cur.valid():
        check cur.dataString() == payloadOf(seen, 300)
        inc seen
        discard cur.next()
      check cur.status().isOk and seen == 400
      cur.close()

      # Crash-atomic batch dropSegments (with duplicate and missing IDs)
      s.dropSegments([2'u64, 4'u64, 2'u64, 999'u64, 6'u64]).get()
      check s.listSegments() == @[1'u64, 3'u64, 5'u64, 7'u64, 8'u64, 99'u64]
      check s.verify().isOk
      s.close()

    # Fast O(1) open with verifyIndexesOnOpen = false validates .idx headers without full body scan
    block:
      let sFast = openSegmentStore(dir, SegmentStoreConfig(verifyIndexesOnOpen: false)).get()
      check sFast.listSegments() == @[1'u64, 3'u64, 5'u64, 7'u64, 8'u64, 99'u64]
      let zm3 = sFast.readZoneMapIndex(3'u64).get()
      check zm3.segId == 3'u64 and zm3.recordCount == 10'u64
      sFast.close()

  test "zeroed SegmentStoreConfig refused, loadZoneMapIndexes + rebuildZoneMap, and closeChecked in hook (P02-17, P02-16, A04-03)":
    let dir = getTempDir() / ("nim_cow_seg_wave9c_" & $getCurrentProcessId())
    removeDir(dir)
    defer: removeDir(dir)

    # P02-17: var cfg: SegmentStoreConfig leaves maxOpenReadFds == 0 -> cowInvalidArg.
    var badCfg: SegmentStoreConfig
    badCfg.createDir = true
    let badRes = openSegmentStore(dir, badCfg)
    check badRes.isErr and badRes.error.kind == cowInvalidArg

    # P02-16 / P03-11: loadZoneMapIndexes + rebuildZoneMap.
    block:
      let s = openSegmentStore(dir, SegmentStoreConfig(sealOnRotate: false)).get()
      defer: s.close()
      var zm1 = initZoneMap(1'u64, @[("tag", 16, 0.01)])
      for i in 0 ..< 5:
        let loc = s.append(1'u64, "t" & $i).get()
        zm1.observeLoc(loc)
        zm1.observeInt(int64(i))
        zm1.observeField("tag", "t" & $i)
      s.sealZoneMapIndex(zm1).get()

      # Segment 2 sealed with empty index -> loadZoneMapIndexes returns stale = true.
      discard s.append(2'u64, "plain").get()
      s.sealSegment(2'u64).get()

      # Segment 3 unsealed active segment -> skipped by loadZoneMapIndexes, recovered by rebuildZoneMap.
      for i in 10 ..< 15:
        discard s.append(3'u64, "u" & $i).get()

      let loaded = s.loadZoneMapIndexes().get()
      check loaded.len == 2
      check loaded[0].segId == 1'u64 and not loaded[0].stale and loaded[0].minInt == 0'i64 and loaded[0].maxInt == 4'i64
      check loaded[1].segId == 2'u64 and loaded[1].stale

      let rebuilt = s.rebuildZoneMap(
        3'u64,
        @[("tag", 16, 0.01)],
        proc(loc: SegmentLoc, data: openArray[byte], zm: var SegmentZoneMap) {.gcsafe, raises: [].} =
          zm.observeField("tag", data),
      ).get()
      check rebuilt.segId == 3'u64 and not rebuilt.stale and rebuilt.recordCount == 5'u64
      var q = ZoneQuery()
      q.addFieldEq("tag", "u12")
      let cands = s.pruneSegments(@[loaded[0], loaded[1], rebuilt], q)
      check 1'u64 notin cands and 2'u64 in cands and 3'u64 in cands

      # Appending to segment 3 after rebuild marks rebuilt stale on pruneSegments.
      discard s.append(3'u64, "u99").get()
      var qMiss = ZoneQuery()
      qMiss.addFieldEq("tag", "never")
      check 3'u64 in s.pruneSegments(@[rebuilt], qMiss)

    # Q02-08: one rotted `.idx` marks only its own segment stale in loadZoneMapIndexes.
    block:
      m2FlipByte(dir / "seg_0000000000000001.idx", SegIdxHeaderSize + 2)
      let s = openSegmentStore(dir, SegmentStoreConfig(verifyIndexesOnOpen: false)).get()
      defer: s.close()
      check s.readZoneMapIndex(1'u64).error.kind == cowBitRot
      let loaded = s.loadZoneMapIndexes().get()
      check loaded[0].segId == 1'u64 and loaded[0].stale

    # A04-03: calling closeChecked() from inside onDrop during multi-segment dropSegments must succeed without deadlock.
    block:
      let dHook = dir & "_hook"
      removeDir(dHook)
      defer: removeDir(dHook)
      type DropCloseCtx = object
        calls: int
        closedOk: bool
      var ctx = DropCloseCtx()
      proc dropClosesStore(
          p: pointer, s: SegmentStore, segId: uint64, totalBytes: uint64
      ) {.nimcall, gcsafe, raises: [].} =
        let c = cast[ptr DropCloseCtx](p)
        inc c.calls
        c.closedOk = s.closeChecked().isOk
      let s = openSegmentStore(
        dHook,
        SegmentStoreConfig(hooks: SegmentHooks(ctx: addr ctx, onDrop: dropClosesStore)),
      ).get()
      discard s.append(1'u64, "abc").get()
      discard s.append(2'u64, "def").get()
      s.dropSegments([1'u64, 2'u64]).get()
      check ctx.calls == 1 and ctx.closedOk
      check s.stats().closed

  test "B04-01, B04-02, B04-04: unsorted dropSegments, batch drop stops cursors, and probe error rolls back markers":
    # B04-01: unsorted IDs untrack every segment cleanly (no phantoms, appendAuto works).
    block:
      let dir = getTempDir() / ("nim_cow_seg_batch_order_" & $getCurrentProcessId())
      removeDir(dir)
      defer: removeDir(dir)
      block:
        let s = openSegmentStore(dir).get()
        defer: s.close()
        for segId in 1'u64 .. 4'u64:
          discard s.append(segId, "seg-" & $segId).get()
        s.sealSegment(1'u64).get()
        s.sealSegment(3'u64).get()
        let kept = s.segmentBytes(2'u64)
        s.dropSegments([4'u64, 1'u64, 3'u64]).get()
        check s.listSegments() == @[2'u64]
        check s.totalBytes() == kept
        check s.stats().sealedSegments == 0
        check s.verify().isOk
        check s.append(1'u64, "again").isOk
      removeDir(dir)
      block:
        let s = openSegmentStore(dir).get()
        defer: s.close()
        discard s.append(1'u64, "a").get()
        discard s.append(2'u64, "b").get()
        s.dropSegments([2'u64, 1'u64]).get()
        check s.listSegments().len == 0 and s.totalBytes() == 0'u64
        check s.appendAuto("next").isOk

    # B04-02: batch dropSegments bumps segChangeEpoch so open cursors stop immediately.
    block:
      let dir = getTempDir() / ("nim_cow_seg_batch_cursor_" & $getCurrentProcessId())
      removeDir(dir)
      defer: removeDir(dir)
      let s = openSegmentStore(dir).get()
      defer: s.close()
      for segId in 1'u64 .. 3'u64:
        for i in 0 ..< 3:
          discard s.append(segId, "r" & $i).get()
      let cur = s.openSegmentCursor(1'u64).get()
      let other = s.openSegmentCursor(3'u64).get()
      check cur.valid() and cur.dataString() == "r0"
      s.dropSegments([1'u64, 2'u64]).get()
      check not cur.next()
      check cur.status().isErr and cur.status().error.kind == cowStaleHandle
      check other.next() and other.dataString() == "r1"
      cur.close()
      other.close()

    # B04-04: probe error on a later segment rolls back markers written for earlier segments.
    when defined(posix):
      block:
        let dir = getTempDir() / ("nim_cow_seg_batch_probe_" & $getCurrentProcessId())
        removeDir(dir)
        defer: removeDir(dir)
        let idx2 = dir / "seg_0000000000000002.idx"
        block:
          let s = openSegmentStore(dir).get()
          defer: s.close()
          discard s.append(1'u64, "one").get()
          discard s.append(2'u64, "two").get()
          createSymlink(idx2, idx2)
          let r = s.dropSegments([1'u64, 2'u64])
          removeFile(idx2)
          check r.isErr
          check not fileExists(dir / "seg_0000000000000001.drop")
          check s.append(1'u64, "still writable").isOk
        let re = openSegmentStore(dir).get()
        defer: re.close()
        check re.listSegments() == @[1'u64, 2'u64]

  when compileOption("threads"):
    test "C04-03: reading during drop and immediate segment ID reuse never reports corruption":
      type ReuseArg = object
        store: SegmentStore
        loc: SegmentLoc
        stop: ptr Atomic[bool]
        bad: ptr Atomic[int]

      proc reuseReader(a: ReuseArg) {.thread.} =
        while not a.stop[].load(moAcquire):
          let r = a.store.read(a.loc)
          if r.isErr and r.error.kind notin {cowNotFound, cowStaleHandle}:
            discard a.bad[].fetchAdd(1, moRelaxed)

      proc wildcardReader(a: ReuseArg) {.thread.} =
        let any = initSegmentLoc(a.loc.segId, a.loc.offset, a.loc.len)
        while not a.stop[].load(moAcquire):
          let r = a.store.read(any)
          if r.isErr and r.error.kind notin {cowNotFound, cowStaleHandle}:
            discard a.bad[].fetchAdd(1, moRelaxed)

      let dir = getTempDir() / ("nim_cow_id_reuse_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        if dirExists(dir): removeDir(dir)
      let s = openSegmentStore(dir).get()
      defer: s.close()
      let loc = s.append(7'u64, "same-size").get()
      var stop: Atomic[bool]
      var bad: Atomic[int]
      stop.store(false)
      bad.store(0)
      var readers: array[4, Thread[ReuseArg]]
      for t in 0 ..< readers.len:
        let arg = ReuseArg(store: s, loc: loc, stop: addr stop, bad: addr bad)
        if t mod 2 == 0: createThread(readers[t], reuseReader, arg)
        else: createThread(readers[t], wildcardReader, arg)
      for _ in 1 .. 500:
        s.dropSegment(7'u64).get()
        discard s.append(7'u64, "same-size").get()
      stop.store(true, moRelease)
      for t in 0 ..< readers.len:
        joinThread(readers[t])
      check bad.load(moAcquire) == 0

  test "SegmentStoreConfig.durability, closeChecked auto-sync, and read-only iterRecords vs recoverSegment":
    let dir = getTempDir() / ("nim_cow_seg_dur_contract_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)

    # Unsupported durability modes are rejected cleanly.
    check openSegmentStore(dir, SegmentStoreConfig(durability: durManual)).error.kind == cowInvalidArg
    check openSegmentStore(dir, SegmentStoreConfig(durability: durMemory)).error.kind == cowInvalidArg
    check openMemorySegmentStore(SegmentStoreConfig(durability: durManual)).error.kind == cowInvalidArg
    # W02-06: SegmentStore.append/appendAuto take durability from config, not a `sync` parameter.
    block:
      let s = openMemorySegmentStore().get()
      defer: s.close()
      check not compiles(s.append(1'u64, "x", sync = false))
      check not compiles(s.appendAuto("x", sync = false))

    # durSync marks every append synced immediately.
    block:
      let s = openSegmentStore(dir, SegmentStoreConfig(durability: durSync)).get()
      defer: s.close()
      discard s.append(1'u64, "sync-1").get()
      discard s.appendAuto("sync-2").get()
      check s.stats().unsyncedSegments == 0

    # durBuffered leaves segments unsynced until syncSegment/syncAll/closeChecked.
    block:
      wipeSegmentStoreDir(dir).get()
      var syncedIds: seq[uint64]
      var unsyncedAtClose = -1
      proc onSync(ctx: pointer, s: SegmentStore, segId: uint64) {.nimcall, gcsafe, raises: [].} =
        cast[ptr seq[uint64]](ctx)[].add(segId)
      proc onClose(ctx: pointer, s: SegmentStore): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
        cast[ptr int](ctx)[] = s.stats().unsyncedSegments
        ok()
      let hooks = chainSegmentHooks(
        SegmentHooks(ctx: addr syncedIds, onSync: onSync),
        SegmentHooks(ctx: addr unsyncedAtClose, onClose: onClose),
      )
      let s = openSegmentStore(dir, SegmentStoreConfig(durability: durBuffered, hooks: hooks)).get()
      discard s.append(10'u64, "buf-a").get()
      discard s.append(11'u64, "buf-b").get()
      check s.stats().unsyncedSegments == 2
      s.closeChecked().get()
      check unsyncedAtClose == 0
      check 10'u64 in syncedIds and 11'u64 in syncedIds

    # iterRecords never modifies a torn file; recoverSegment truncates and clears poison.
    block:
      let s = openSegmentStore(dir).get()
      defer: s.close()
      discard s.append(20'u64, "rec-ok").get()
      s.syncSegment(20'u64).get()
      s.crash(corruptSegId = 20'u64, corruptTail = true).get()
      let p = dir / "seg_0000000000000014.dat"
      let beforeBytes = readFile(p)
      let ro = s.iterRecords(20'u64, scanAll).get()
      check ro.count == 1 and ro.truncatedTail
      check readFile(p) == beforeBytes
      check s.stats().poisonedSegments == 1
      # Closing a poisoned store propagates the sync error!
      let rec = s.recoverSegment(20'u64).get()
      check rec.count == 1 and rec.truncatedTail
      check readFile(p).len < beforeBytes.len
      check s.stats().poisonedSegments == 0
      check s.append(20'u64, "after-recover").isOk
      s.closeChecked().get()

  test "P02-01: recoverSegmentStore skips corrupt segments while openSegmentStore stays strict and refuses newer formats":
    let dir = getTempDir() / ("nim_cow_seg_recover_store_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)

    # Empty dir and readOnly are rejected with cowInvalidArg.
    check recoverSegmentStore("").error.kind == cowInvalidArg
    check recoverSegmentStore(dir, SegmentStoreConfig(readOnly: true)).error.kind == cowInvalidArg

    var loc1, loc3: SegmentLoc
    block:
      let s = openSegmentStore(dir).get()
      loc1 = s.append(1'u64, "healthy-1").get()
      s.sealIndex(1'u64, cowBytes("idx-1")).get()
      discard s.append(2'u64, "corrupt-idx").get()
      s.sealIndex(2'u64, cowBytes("idx-2")).get()
      loc3 = s.append(3'u64, "healthy-3").get()
      s.sealIndex(3'u64, cowBytes("idx-3")).get()
      discard s.append(4'u64, "missing-dat").get()
      s.sealIndex(4'u64, cowBytes("idx-4")).get()
      discard s.append(5'u64, "mid-1").get()
      discard s.append(5'u64, "mid-2").get()
      discard s.append(5'u64, "mid-3").get()
      s.closeChecked().get()

    # Corrupt segment 2 .idx body, delete segment 4 .dat, corrupt record 1 of unsealed segment 5 (middle).
    block:
      var idx2 = readFile(dir / "seg_0000000000000002.idx")
      idx2[33] = char(ord(idx2[33]) xor 0xFF)
      writeFile(dir / "seg_0000000000000002.idx", idx2)
      removeFile(dir / "seg_0000000000000004.dat")
      var dat5 = readFile(dir / "seg_0000000000000005.dat")
      # Corrupt payload of record 1 (at SegHeaderSize + SegRecordHeaderSize = 56 + 24 = 80) while records 2 & 3 stay intact.
      dat5[80] = char(ord(dat5[80]) xor 0xFF)
      writeFile(dir / "seg_0000000000000005.dat", dat5)

    # Strict default open refuses the directory.
    check openSegmentStore(dir).error.kind == cowCorrupt

    # Opt-in recoverSegmentStore drops 2, 4, and 5 cleanly while keeping 1 and 3 intact!
    let rec = recoverSegmentStore(dir).get()
    check rec.skippedSegments == @[2'u64, 4'u64, 5'u64]
    check rec.store.listSegments() == @[1'u64, 3'u64]
    check rec.store.readString(loc1).get() == "healthy-1"
    check rec.store.readString(loc3).get() == "healthy-3"
    check rec.store.verify().isOk
    rec.store.closeChecked().get()

    # Subsequent strict open succeeds cleanly!
    block:
      let s2 = openSegmentStore(dir).get()
      defer: s2.close()
      check s2.listSegments() == @[1'u64, 3'u64]
      check s2.readString(loc1).get() == "healthy-1"
      check s2.readString(loc3).get() == "healthy-3"

    # Never drop a segment written by an unsupported newer format version!
    block:
      var futureDat = readFile(dir / "seg_0000000000000001.dat")
      # Bump format version in BOTH header slots (offsets 4 and 32) and re-sign CRCs.
      for slotBase in [0, 28]:
        futureDat[slotBase + 4] = char(2)
        let c = crc32c(futureDat.toOpenArrayByte(slotBase, slotBase + 23))
        futureDat[slotBase + 24] = char(c and 0xFF'u32)
        futureDat[slotBase + 25] = char((c shr 8) and 0xFF'u32)
        futureDat[slotBase + 26] = char((c shr 16) and 0xFF'u32)
        futureDat[slotBase + 27] = char((c shr 24) and 0xFF'u32)
      writeFile(dir / "seg_0000000000000009.dat", futureDat)
      check recoverSegmentStore(dir).error.kind == cowUnsupportedFormat
      check fileExists(dir / "seg_0000000000000009.dat")
