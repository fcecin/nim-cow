## Multi-threaded concurrency pressure test for `VolumeCursor`, `Collection`,
## and ZigZag `intersect`: concurrent reader threads scanning & intersecting
## on frozen MVCC snapshots (including sharing one `SnapId` across threads!)
## while a writer thread continuously mutates and flushes the `Collection`.

import std/unittest
when compileOption("threads"):
  import std/[atomics, importutils, locks, os, strutils]
  import ../cow
  import ../cow/keyenc
  from ../cow/volume import NsLockBox, acquireNsExclusive, releaseNsExclusive
  privateAccess(NsLockBox)

when compileOption("threads"):
  type Item = object
    bucket: string
    parity: string
    seqNo: int64

  proc encItem(x: Item): seq[byte] {.gcsafe, raises: [].} =
    var e = newKeyEncoder(32)
    e.addString(x.bucket)
    e.addString(x.parity)
    e.addI64(x.seqNo)
    cowBytes(e.toKey())

  proc decItem(data: openArray[byte]): Result[Item, CowError] {.gcsafe, raises: [].} =
    var d = newKeyDecoder(cowString(data))
    let b = d.readString().valueOr: return err(error)
    let p = d.readString().valueOr: return err(error)
    let s = d.readI64().valueOr: return err(error)
    ok(Item(bucket: b, parity: p, seqNo: s))

  type
    SharedArgs = object
      vol: Volume
      sharedSnap: SnapId
      readyCount: ptr Atomic[int]
      stopFlag: ptr Atomic[bool]
      failures: ptr Atomic[int]
      readsDone: ptr Atomic[int]

  proc makeItemIndexes(): seq[IndexDef[Item]] =
    @[
      indexDef[Item](
        "by_bucket",
        proc(x: Item): seq[string] {.gcsafe, raises: [].} = @[x.bucket],
      ),
      indexDef[Item](
        "by_parity",
        proc(x: Item): seq[string] {.gcsafe, raises: [].} = @[x.parity],
      ),
    ]

  proc readerWorker(args: SharedArgs) {.thread.} =
    var signaled = false
    defer:
      if not signaled:
        signaled = true
        discard args.readyCount[].fetchAdd(1, moRelease)

    let colRes = openCollection[Item](
      args.vol, "items", encItem, decItem, makeItemIndexes()
    )
    if colRes.isErr:
      discard args.failures[].fetchAdd(1, moRelaxed)
      return
    let col = colRes.value

    while not args.stopFlag[].load(moAcquire) or not signaled:
      # 1) Shared-SnapId concurrent lock-free cursor traversal across threads!
      let cRes = args.vol.openPrefixCursorAt(args.sharedSnap, encodeTuple("items", "d"))
      if cRes.isErr:
        discard args.failures[].fetchAdd(1, moRelaxed)
        return
      let cur = cRes.value
      var cnt = 0
      while cur.valid():
        let r = args.vol.readBytes(cur.handle())
        if r.isErr:
          discard args.failures[].fetchAdd(1, moRelaxed)
          cur.close()
          return
        inc cnt
        discard cur.next()
      cur.close()
      if cnt != 200:
        discard args.failures[].fetchAdd(1, moRelaxed)
        return

      # 2) Live MVCC ZigZag intersect concurrent with ongoing writes!
      let iRes = col.intersect(@[eqTerm("by_bucket", "b1"), eqTerm("by_parity", "even")])
      if iRes.isErr:
        discard args.failures[].fetchAdd(1, moRelaxed)
        return
      # Every returned record MUST satisfy both terms atomically (zero torn index views!).
      for pair in iRes.value.items:
        if pair.val.bucket != "b1" or pair.val.parity != "even":
          discard args.failures[].fetchAdd(1, moRelaxed)
          return
      discard args.readsDone[].fetchAdd(1, moRelaxed)
      if not signaled:
        signaled = true
        discard args.readyCount[].fetchAdd(1, moRelease)

  suite "nim-cow query multi-threaded MVCC cursor & ZigZag concurrency":
    test "4 reader threads share a SnapId cursor + run live ZigZag intersects during concurrent writes":
      let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: vol.close()

      let col = openCollection[Item](
        vol, "items", encItem, decItem, makeItemIndexes()
      ).get()

      for i in 0 ..< 200:
        let pk = "k" & align($i, 4, '0')
        col.put(
          pk,
          Item(
            bucket: "b" & $(i mod 4),
            parity: if (i mod 2) == 0: "even" else: "odd",
            seqNo: int64(i),
          ),
        ).get()

      let sharedSnap = vol.snapshot().get()
      var readyCount: Atomic[int]
      var stopFlag: Atomic[bool]
      var failures: Atomic[int]
      var readsDone: Atomic[int]
      readyCount.store(0, moRelaxed)
      stopFlag.store(false, moRelaxed)
      failures.store(0, moRelaxed)
      readsDone.store(0, moRelaxed)

      var threads: array[4, Thread[SharedArgs]]
      let args = SharedArgs(
        vol: vol,
        sharedSnap: sharedSnap,
        readyCount: addr readyCount,
        stopFlag: addr stopFlag,
        failures: addr failures,
        readsDone: addr readsDone,
      )
      for t in 0 ..< threads.len:
        createThread(threads[t], readerWorker, args)

      while readyCount.load(moAcquire) < threads.len:
        sleep(1)

      # Writer mutates buckets/parities continuously while readers run!
      for round in 0 ..< 120:
        let i = round mod 200
        let pk = "k" & align($i, 4, '0')
        col.put(
          pk,
          Item(
            bucket: "b" & $((i + round) mod 4),
            parity: if ((i + round) mod 2) == 0: "even" else: "odd",
            seqNo: int64(1000 + round),
          ),
        ).get()

      stopFlag.store(true, moRelease)
      joinThreads(threads)

      check:
        failures.load(moAcquire) == 0
        readsDone.load(moAcquire) > 0
        vol.releaseSnapshot(sharedSnap).isOk
        vol.stats().liveSnapshots == 0
else:
  suite "nim-cow query multi-threaded MVCC cursor & ZigZag concurrency":
    test "skipped when compiled with --threads:off":
      check true

when compileOption("threads"):
  type
    Counter = object
      n: int64
      parity: string

    UpdArgs = object
      volId: uint32
      rounds: int
      failures: ptr Atomic[int]

  proc counterIndexes(): seq[IndexDef[Counter]] =
    @[indexDef[Counter]("by_parity", proc(c: Counter): seq[string] {.gcsafe, raises: [].} = @[c.parity])]

  proc updateWorker(args: UpdArgs) {.thread.} =
    let v = volumeById(args.volId).get()
    # One Collection handle per thread on the shared Volume.
    let col = openCollection[Counter](v, "ctr", indexes = counterIndexes()).get()
    for _ in 0 ..< args.rounds:
      let r = col.update(
        "c",
        proc(c: var Counter) {.gcsafe, raises: [].} =
          inc c.n
          c.parity = if c.n mod 2 == 0: "even" else: "odd",
      )
      if r.isErr:
        discard args.failures[].fetchAdd(1, moRelaxed)
      let a = col.putIfAbsent("first-" & $(getThreadId() mod 2), Counter(n: 1, parity: "odd"))
      if a.isErr:
        discard args.failures[].fetchAdd(1, moRelaxed)

  suite "nim-cow Collection.update multi-threaded read-modify-write":
    test "8 threads x 200 update() calls on one record lose no increment and keep the index exact":
      let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: v.close()
      let col = openCollection[Counter](v, "ctr", indexes = counterIndexes()).get()
      col.put("c", Counter(n: 0, parity: "even")).get()
      var failures: Atomic[int]
      failures.store(0, moRelaxed)
      var threads: array[8, Thread[UpdArgs]]
      for t in 0 ..< threads.len:
        createThread(threads[t], updateWorker, UpdArgs(volId: v.id, rounds: 200, failures: addr failures))
      joinThreads(threads)
      check failures.load(moAcquire) == 0
      let final = col.get("c").get()
      check final.n == 1600'i64 and final.parity == "even"
      check col.stat("c").get().version >= 1601'u64
      check col.countExact("by_parity", "even").get() == 1
      check col.verifyCollection().get() >= 2

when compileOption("threads"):
  const
    ClaimThreads = 8
    ClaimValues = 64
    SeqPerThread = 100

  type
    Claim = object
      email: string
      owner: int

    ClaimArgs = object
      vol: Volume
      tid: int
      seqOut: ptr array[ClaimThreads * SeqPerThread, uint64]
      wins: ptr Atomic[int]
      failures: ptr Atomic[int]

  proc claimEmail(c: Claim): seq[string] {.gcsafe, raises: [].} =
    @[c.email]

  proc claimIndexes(): seq[IndexDef[Claim]] =
    @[indexDef[Claim]("email", claimEmail, unique = true)]

  proc claimWorker(args: ClaimArgs) {.thread.} =
    let colRes = openCollection[Claim](args.vol, "claims", claimIndexes())
    if colRes.isErr:
      discard args.failures[].fetchAdd(1, moRelaxed)
      return
    let col = colRes.value
    for i in 0 ..< max(ClaimValues, SeqPerThread):
      if i < ClaimValues:
        # Every thread tries to claim every value. Odd threads use putBatch.
        let v = (i + args.tid * 7) mod ClaimValues
        let pk = "t" & $args.tid & "-v" & $v
        let rec = Claim(email: "e" & $v, owner: args.tid)
        let r =
          if args.tid mod 2 == 0: col.put(pk, rec)
          else: col.putBatch([(pk, rec)])
        if r.isOk:
          discard args.wins[].fetchAdd(1, moRelaxed)
        elif r.error.kind != cowAlreadyExists:
          discard args.failures[].fetchAdd(1, moRelaxed)
      if i < SeqPerThread:
        let s = col.nextSequence()
        if s.isErr:
          discard args.failures[].fetchAdd(1, moRelaxed)
        else:
          args.seqOut[][args.tid * SeqPerThread + i] = s.value

  suite "nim-cow Collection unique index and nextSequence under thread contention":
    test "8 threads race for 64 unique values and 800 sequence numbers on a durSync disk volume":
      let dir = getTempDir() / ("nim_cow_unique_mt_" & $getCurrentProcessId())
      wipeVolumeDir(dir).get()
      defer: removeDir(dir) # the wipe keeps the directory and its `.lock`
      let v = openVolume(dir).get()
      let col = openCollection[Claim](v, "claims", claimIndexes()).get()
      var seqOut: array[ClaimThreads * SeqPerThread, uint64]
      var wins, failures: Atomic[int]
      wins.store(0, moRelaxed)
      failures.store(0, moRelaxed)
      var threads: array[ClaimThreads, Thread[ClaimArgs]]
      for t in 0 ..< ClaimThreads:
        createThread(threads[t], claimWorker, ClaimArgs(
          vol: v, tid: t, seqOut: addr seqOut, wins: addr wins, failures: addr failures,
        ))
      joinThreads(threads)
      check:
        failures.load(moAcquire) == 0
        wins.load(moAcquire) == ClaimValues
        col.count().get() == ClaimValues
        col.verifyCollection().get() == ClaimValues
      for v2 in 0 ..< ClaimValues:
        check col.countExact("email", "e" & $v2).get() == 1
      var seen: array[ClaimThreads * SeqPerThread + 1, bool]
      var dupOrRange = 0
      for s in seqOut:
        if s == 0'u64 or s > uint64(seqOut.len) or seen[int(s)]:
          inc dupOrRange
        else:
          seen[int(s)] = true
      check dupOrRange == 0
      check col.nextSequence().get() == uint64(seqOut.len + 1)
      v.close()

when compileOption("threads"):
  type
    GcRec = object
      tag: string
      n: int

    GcPutArgs = object
      vol: Volume
      tid: int
      iters: int
      failures: ptr Atomic[int]

  proc gcRecIndexes(): seq[IndexDef[GcRec]] =
    @[indexDef[GcRec]("by_tag", proc(r: GcRec): seq[string] {.gcsafe, raises: [].} = @[r.tag])]

  proc gcPutWorker(a: GcPutArgs) {.thread.} =
    let colRes = openCollection[GcRec](a.vol, "gc_nonuniq", gcRecIndexes())
    if colRes.isErr:
      discard a.failures[].fetchAdd(1, moRelaxed)
      return
    let col = colRes.value
    for i in 0 ..< a.iters:
      let pk = "t" & $a.tid & ":" & $i
      if col.put(pk, GcRec(tag: "g" & $(i mod 4), n: i)).isErr:
        discard a.failures[].fetchAdd(1, moRelaxed)

  suite "nim-cow Collection non-unique durSync group commit":
    test "8 threads calling Collection.put coalesce fsyncs and keep indexes exact":
      let dir = getTempDir() / ("nim_cow_col_gc_mt_" & $getCurrentProcessId())
      wipeVolumeDir(dir).get()
      defer: removeDir(dir)
      let v = openVolume(dir).get()
      let col = openCollection[GcRec](v, "gc_nonuniq", gcRecIndexes()).get()
      const
        Threads = 8
        PerThread = 40
      let f0 = v.stats().fsyncCount
      var failures: Atomic[int]
      failures.store(0, moRelaxed)
      var threads: array[Threads, Thread[GcPutArgs]]
      for t in 0 ..< Threads:
        createThread(threads[t], gcPutWorker, GcPutArgs(
          vol: v, tid: t, iters: PerThread, failures: addr failures,
        ))
      joinThreads(threads)
      let fsyncs = v.stats().fsyncCount - f0
      check:
        failures.load(moAcquire) == 0
        col.count().get() == Threads * PerThread
        col.verifyCollection().get() == Threads * PerThread
        fsyncs < uint64(Threads * PerThread)
      v.close()

when compileOption("threads"):
  type NsFifoArg = object
    box: ptr NsLockBox
    gotLock: ptr Atomic[bool]

  proc nsFifoWorker(a: NsFifoArg) {.thread, gcsafe.} =
    acquireNsExclusive(a.box)
    a.gotLock[].store(true, moRelease)
    releaseNsExclusive(a.box)

  suite "R03-05: NsLockBox FIFO ticket fairness for exclusive writers":
    test "waiting exclusive caller always gets the next turn across 200 immediate re-acquires":
      var box: NsLockBox
      initLock(box.lock)
      initCond(box.cond)
      defer:
        deinitCond(box.cond)
        deinitLock(box.lock)
      for _ in 0 ..< 200:
        var gotLock: Atomic[bool]
        gotLock.store(false, moRelease)
        acquireNsExclusive(addr box)
        var thr: Thread[NsFifoArg]
        createThread(thr, nsFifoWorker, NsFifoArg(box: addr box, gotLock: addr gotLock))
        while true:
          acquire(box.lock)
          let w = box.exclusiveWaiters
          release(box.lock)
          if w == 1:
            break
          sleep(0)
        releaseNsExclusive(addr box)
        acquireNsExclusive(addr box)
        check gotLock.load(moAcquire)
        releaseNsExclusive(addr box)
        joinThread(thr)

when compileOption("threads"):
  type
    TxCompRec = object
      email: string
      seqNo: int

    TxCompArg = object
      vol: Volume
      tid: int
      rounds: int
      failures: ptr Atomic[int]
      conflicts: ptr Atomic[int]

  proc txCompIndexes(): seq[IndexDef[TxCompRec]] =
    @[indexDef[TxCompRec]("email", proc(r: TxCompRec): seq[string] {.gcsafe, raises: [].} = @[r.email], unique = true)]

  proc txCompWorker(a: TxCompArg) {.thread, gcsafe.} =
    let caRes = openCollection[TxCompRec](a.vol, "comp_a", txCompIndexes())
    let cbRes = openCollection[TxCompRec](a.vol, "comp_b", txCompIndexes())
    if caRes.isErr or cbRes.isErr:
      discard a.failures[].fetchAdd(1, moRelaxed)
      return
    let ca = caRes.value
    let cb = cbRes.value
    for i in 0 ..< a.rounds:
      let pk = "k" & $a.tid & ":" & $i
      let em = "e:" & $a.tid & ":" & $i
      let revOrder = (a.tid and 1) == 1
      let tr = a.vol.transact(proc(tx: VolumeTx): Result[void, CowError] {.gcsafe, raises: [].} =
        if revOrder:
          ?cb.put(tx, pk, TxCompRec(email: em, seqNo: i))
          ?ca.put(tx, pk, TxCompRec(email: em, seqNo: i))
        else:
          ?ca.put(tx, pk, TxCompRec(email: em, seqNo: i))
          ?cb.put(tx, pk, TxCompRec(email: em, seqNo: i))
        tx.put("marker:" & pk, $i)
        ok()
      , maxRetries = 32)
      if tr.isErr:
        if tr.error.kind == cowVersionMismatch:
          discard a.conflicts[].fetchAdd(1, moRelaxed)
        else:
          discard a.failures[].fetchAdd(1, moRelaxed)
      if a.tid == 0 and (i mod 15 == 14):
        let rr = ca.rebuildIndex("email")
        if rr.isErr:
          discard a.failures[].fetchAdd(1, moRelaxed)

  suite "P01-01: Multi-collection VolumeTx composition under contention and concurrent rebuildIndex":
    test "8 threads compose (A,B) and (B,A) transactions + rebuildIndex without deadlock or index drift":
      let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: v.close()
      let ca = openCollection[TxCompRec](v, "comp_a", txCompIndexes()).get()
      let cb = openCollection[TxCompRec](v, "comp_b", txCompIndexes()).get()
      const
        Threads = 8
        Rounds = 30
      var failures: Atomic[int]
      var conflicts: Atomic[int]
      failures.store(0, moRelaxed)
      conflicts.store(0, moRelaxed)
      var threads: array[Threads, Thread[TxCompArg]]
      for t in 0 ..< Threads:
        createThread(threads[t], txCompWorker, TxCompArg(
          vol: v, tid: t, rounds: Rounds, failures: addr failures, conflicts: addr conflicts,
        ))
      joinThreads(threads)
      check failures.load(moAcquire) == 0
      let cntA = ca.verifyCollection().get()
      let cntB = cb.verifyCollection().get()
      check cntA == cntB and cntA > 0
      check cntA + conflicts.load(moAcquire) == Threads * Rounds
