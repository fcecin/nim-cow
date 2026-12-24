import std/[algorithm, os, random, tables, unittest]
import ../cow
import ../cow/private/btree
import ../cow/testing

suite "nim-cow BTree and Volume Tier 2 ordered KV ops":
  test "BTree unsigned byte ordering and prefixStop edge cases":
    var t = initBTree[string, int]()
    let keys = @[
      "\xFF\xFF",
      "\x80",
      "\x7F",
      "\x00\x00",
      "\x00",
      "",
      "\x01\x00\xFF",
      "\x01\x01",
    ]
    for i, k in keys:
      check not t.put(k, i)
    check t.len == keys.len

    var gotKeys: seq[string]
    for k in t.keys:
      gotKeys.add(k)
    check gotKeys == @[
      "",
      "\x00",
      "\x00\x00",
      "\x01\x00\xFF",
      "\x01\x01",
      "\x7F",
      "\x80",
      "\xFF\xFF",
    ]

    let p0 = prefixStop("")
    check not p0.hasStop
    let p1 = prefixStop("\xFF\xFF")
    check not p1.hasStop
    let p2 = prefixStop("\x01\xFF")
    check p2.hasStop and p2.stop == "\x02"
    let p3 = prefixStop("abc")
    check p3.hasStop and p3.stop == "abd"

  test "BTree 5000-op randomized differential fuzz against sorted reference map":
    proc runFuzz() =
      var rng = initRand(0xC0FFEE42'i64)
      var bt = initBTree[string, int]()
      var refMap = initTable[string, int]()

      proc randKey(): string =
        let n = rng.rand(1 .. 5)
        result = newString(n)
        for i in 0 ..< n:
          result[i] = char(rng.rand(0 .. 31))

      for step in 0 ..< 5000:
        let op = rng.rand(0 .. 9)
        if op <= 5:
          let k = randKey()
          let v = step
          let had = k in refMap
          check bt.put(k, v) == had
          refMap[k] = v
        elif op <= 7:
          let k =
            if refMap.len > 0 and rng.rand(1) == 0:
              var ks: seq[string]
              for rk in refMap.keys:
                ks.add(rk)
              ks[rng.rand(0 ..< ks.len)]
            else:
              randKey()
          var removed = -1
          let had = k in refMap
          let refVal = if had: refMap[k] else: -1
          let didDel = bt.del(k, removed)
          check didDel == had
          if had:
            check removed == refVal
            refMap.del(k)
        else:
          let a = randKey()
          let b = randKey()
          let (lo, hi) = if a <= b: (a, b) else: (b, a)
          var expected: seq[(string, int)]
          for k, v in refMap.pairs:
            if k >= lo and k < hi:
              expected.add((k, v))
          expected.sort(proc(x, y: (string, int)): int = cmp(x[0], y[0]))

          let fwd = bt.scanRange(hasStart = true, startKey = lo, hasStop = true, stopKey = hi, reverse = false)
          check fwd == expected
          let rev = bt.scanRange(hasStart = true, startKey = lo, hasStop = true, stopKey = hi, reverse = true)
          var expRev = expected
          expRev.reverse()
          check rev == expRev
          check bt.countRange(hasStart = true, startKey = lo, hasStop = true, stopKey = hi) == expected.len
          check bt.countRange(hasStart = true, startKey = lo) ==
            bt.scanRange(hasStart = true, startKey = lo).len
          check bt.countRange(hasStop = true, stopKey = hi) ==
            bt.scanRange(hasStop = true, stopKey = hi).len
          check bt.verifySubtreeCounts()

          var streamed: seq[(string, int)]
          bt.forEachRange(
            proc(k: string, v: int): bool {.gcsafe, raises: [].} =
              streamed.add((k, v))
              streamed.len < 3,
            hasStart = true,
            startKey = lo,
            hasStop = true,
            stopKey = hi,
            reverse = true,
          )
          let wantLim = min(3, expRev.len)
          check streamed == expRev[0 ..< wantLim]

        check bt.len == refMap.len
        if (step and 31) == 0:
          check bt.verifySubtreeCounts()

      var allKeys: seq[string]
      for k in refMap.keys:
        allKeys.add(k)
      rng.shuffle(allKeys)
      for k in allKeys:
        check bt.del(k)
      check bt.len == 0
      check bt.verifySubtreeCounts()
      var mk: string
      var mv: int
      check not bt.minEntry(mk, mv)
      check not bt.maxEntry(mk, mv)
    runFuzz()

  test "Volume scanPrefix, scanRange, WriteBatch delPrefix ordering, overwrite versions, and autoCompactWalBytes":
    let dir = getTempDir() / ("nim_cow_tier2_test_" & $getCurrentProcessId())
    if dirExists(dir):
      removeDir(dir)
    defer:
      if dirExists(dir):
        removeDir(dir)

    let v = openVolume(dir, VolumeConfig(durability: durManual, autoCompactWalBytes: 256, autoCompactRatio: 0)).get()
    defer:
      v.close()

    check not v.exists("sds/ch1/001").get()
    v.put("sds/ch1/001", cowBytes("m1")).get()
    check v.stat("sds/ch1/001").get().version == 1
    v.put("sds/ch1/001", cowBytes("m1-v2")).get()
    check v.stat("sds/ch1/001").get().version == 2
    v.put("sds/ch1/002", "m2").get()
    v.put("sds/ch1/003", "m3").get()
    v.put("sds/ch2/001", "c2-1").get()
    v.put("rln/id", "nonce-1").get()
    discard v.flush(sync = true).get()

    let ch1Asc = v.scanPrefix("sds/ch1/").get()
    check ch1Asc.len == 3
    check ch1Asc[0].key == "sds/ch1/001"
    check ch1Asc[2].key == "sds/ch1/003"
    check v.readString(ch1Asc[0].handle).get() == "m1-v2"

    let ch1Desc = v.scanPrefix("sds/ch1/", reverse = true, limit = 2).get()
    check ch1Desc.len == 2
    check ch1Desc[0].key == "sds/ch1/003"
    check ch1Desc[1].key == "sds/ch1/002"
    check v.countPrefix("sds/ch1/").get() == 3

    # Atomic WriteBatch: delPrefix followed by put in same prefix preserves exact order!
    var batch: WriteBatch
    batch.delPrefix("sds/ch1/")
    batch.put("sds/ch1/fresh", "after-clear")
    v.commit(batch, flushNow = true).get()

    check v.countPrefix("sds/ch1/").get() == 1
    check v.readString(v.lookup("sds/ch1/fresh").get()).get() == "after-clear"
    check v.exists("sds/ch2/001").get()

    # Auto-compaction keeps WAL bounded on disk!
    for i in 0 ..< 40:
      v.put("spam/" & $i, "payload-data-0123456789").get()
      discard v.flush(sync = false).get()
    check v.stats().walBytes < 256
    check v.stats().snapshotBytes > 0

    # Reopen from disk and confirm DelRange + auto-compacted state survived cleanly!
    v.close()
    let v2 = openVolume(dir, VolumeConfig(durability: durManual, autoCompactWalBytes: 256)).get()
    defer:
      v2.close()
    check v2.countPrefix("sds/ch1/").get() == 1
    check v2.readString(v2.lookup("sds/ch1/fresh").get()).get() == "after-clear"
    check v2.countPrefix("spam/").get() == 40

    # Verify DelRange WAL replay after crash() (with torn tail) in RAM mode!
    let vr = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer:
      vr.close()
    vr.put("k/1", "a").get()
    vr.put("k/2", "b").get()
    vr.put("keep", "z").get()
    discard vr.flush().get()
    check vr.delPrefix("k/").get() == 2
    discard vr.flush().get()
    vr.put("unflushed", "drop-me").get()
    let cr = vr.crash(corruptTail = true).get()
    check cr.truncatedTail
    check not vr.exists("k/1").get()
    check not vr.exists("k/2").get()
    check not vr.exists("unflushed").get()
    check vr.readString(vr.lookup("keep").get()).get() == "z"

  test "Persistent CoW BTree snapshot isolation, exact refcount conservation, and cursor safety after clear":
    proc runCowBTreeTest() =
      type RefTracker = object
        refs: Table[int, int]
        liveTotal: int

      proc onRetain(ctx: pointer, v: int) {.gcsafe, raises: [].} =
        let tr = cast[ptr RefTracker](ctx)
        tr.refs[v] = tr.refs.getOrDefault(v) + 1
        inc tr.liveTotal

      proc onRelease(ctx: pointer, v: int) {.gcsafe, raises: [].} =
        let tr = cast[ptr RefTracker](ctx)
        let cur = tr.refs.getOrDefault(v)
        doAssert cur > 0, "over-released value " & $v
        if cur == 1:
          tr.refs.del(v)
        else:
          tr.refs[v] = cur - 1
        dec tr.liveTotal

      var tracker = RefTracker(refs: initTable[int, int](), liveTotal: 0)
      let ctx = addr tracker
      var rng = initRand(0x51A9_C011'i64)
      var live = initBTree[string, int]()
      var liveOracle = initTable[string, int]()
      var snaps: seq[tuple[tree: BTree[string, int], oracle: Table[string, int]]]
      var nextVal = 1

      # Pre-seed 3,500 keys so the B-tree reaches height >= 3 (root -> internal -> leaf),
      # ensuring subsequent CoW splits/merges exercise multi-level internal-node path copying!
      for i in 0 ..< 3500:
        let k = "k" & $i
        let v = nextVal
        inc nextVal
        onRetain(ctx, v)
        var oldV = 0
        check not live.putCow(k, v, oldV, ctx, onRetain, onRelease)
        liveOracle[k] = v
      check live.len == 3500
      snaps.add((live.cloneShallow(), liveOracle))

      for step in 0 ..< 6000:
        let k = "k" & $(rng.rand(0 .. 4499))
        let op = rng.rand(0 .. 11)
        if op <= 4:
          let v = nextVal
          inc nextVal
          onRetain(ctx, v)
          var oldV = 0
          let replaced = live.putCow(k, v, oldV, ctx, onRetain, onRelease)
          check replaced == (k in liveOracle)
          if replaced:
            check oldV == liveOracle[k]
            onRelease(ctx, oldV)
          liveOracle[k] = v
        elif op <= 7:
          var removed = 0
          let didDel = live.delCow(k, removed, ctx, onRetain, onRelease)
          check didDel == (k in liveOracle)
          if didDel:
            check removed == liveOracle[k]
            onRelease(ctx, removed)
            liveOracle.del(k)
        elif op == 8:
          let existed = live.ensurePathUniqueCow(k, ctx, onRetain, onRelease)
          check existed == (k in liveOracle)
        elif op == 9:
          if snaps.len < 5:
            snaps.add((live.cloneShallow(), liveOracle))
        else:
          if snaps.len > 0:
            let idx = rng.rand(0 ..< snaps.len)
            # Verify snapshot contents and subtree counts match its exact frozen oracle!
            check snaps[idx].tree.len == snaps[idx].oracle.len
            check snaps[idx].tree.verifySubtreeCounts()
            for okKey, okVal in snaps[idx].oracle.pairs:
              var got = 0
              check snaps[idx].tree.tryGet(okKey, got)
              check got == okVal
            snaps[idx].tree.clearCow(ctx, onRelease)
            snaps.del(idx)
        if (step and 63) == 0:
          check live.verifySubtreeCounts()

      # Release all remaining snapshots and live tree -> refcounts must hit exact 0!
      for i in 0 ..< snaps.len:
        check snaps[i].tree.len == snaps[i].oracle.len
        snaps[i].tree.clearCow(ctx, onRelease)
      snaps.setLen(0)
      live.clearCow(ctx, onRelease)
      check tracker.liveTotal == 0
      check tracker.refs.len == 0

      # Cursor safety after t.clear(), t.del() merges, and t leaving scope!
      var orphanCur: BTreeCursor[string, int]
      block:
        var tmp = initBTree[string, int]()
        for i in 0 ..< 500:
          discard tmp.put("item-" & $i, i)
        orphanCur = initCursor(tmp)
        check orphanCur.seekFirst()
        # Mutate & clear `tmp` while `orphanCur` is live!
        for i in 0 ..< 250:
          discard tmp.del("item-" & $i)
        tmp.clear()
        check tmp.len == 0
      var seen = 0
      while orphanCur.valid:
        inc seen
        discard orphanCur.next()
      check seen == 500
      orphanCur.close()
      check not orphanCur.valid
    runCowBTreeTest()

  test "Right-biased ascending splits (~97% fill), exact node counters, and mutating forEachRange (P03-08, A01-02)":
    proc runRightBiasedTest() =
      var t = initBTree[string, int]()
      const N = 10_000
      for i in 0 ..< N:
        var key = "k" & $i
        while key.len < 8:
          key.insert("0", 1)
        discard t.put(key, i)
      check t.len == N
      # Right-biased splits pack ~30/31 keys per leaf (~334 leaves vs ~650 at 50% fill).
      check t.leafNodeCount > 0 and t.leafNodeCount < 400
      check t.internalNodeCount > 0 and t.internalNodeCount < 30
      # Delete 5,000 keys and verify exact live len & non-negative counters.
      for i in 0 ..< N:
        if (i and 1) == 0:
          var key = "k" & $i
          while key.len < 8:
            key.insert("0", 1)
          check t.del(key)
      check t.len == N div 2
      check t.leafNodeCount > 0
      # Mutating the tree inside forEachRange must iterate a pinned snapshot safely.
      var seen = 0
      let tp = addr t
      let sp = addr seen
      t.forEachRange(
        proc(k: string, v: int): bool {.gcsafe, raises: [].} =
          inc sp[]
          discard tp[].del(k)
          true,
        hasStart = true,
        startKey = "k0000000",
        hasStop = true,
        stopKey = "k0000100",
      )
      check seen == 50
      check t.len == (N div 2) - 50
      t.clear()
      check t.len == 0 and t.leafNodeCount == 0 and t.internalNodeCount == 0
    runRightBiasedTest()

  test "B01-01: descending groups of ascending keys do not make one leaf per group":
    proc runDescendingGroups() =
      const
        Lows = 30
        Groups = 1_000
      var t = initBTree[string, int]()
      for i in 0 ..< Lows:
        check not t.put("a" & $(10 + i), i)
      for g in 0 ..< Groups:
        let group = "s" & $(99_999 - g)
        check not t.put(group & "/a", g)
        check not t.put(group & "/b", g)
      check t.len == Lows + 2 * Groups
      check t.leafNodeCount < 200

      var prev = ""
      var seen = 0
      for k in t.keys:
        check prev < k
        prev = k
        inc seen
      check seen == t.len

      for g in 0 ..< Groups:
        check t.del("s" & $(99_999 - g) & "/a")
        check t.del("s" & $(99_999 - g) & "/b")
      for i in 0 ..< Lows:
        check t.del("a" & $(10 + i))
      check t.len == 0 and t.leafNodeCount == 0 and t.internalNodeCount == 0
      check t.verifySubtreeCounts()
    runDescendingGroups()

  test "P03-18: O(log N) subtree count boundaries across multi-level tree (internal keys, missing keys, snapshots)":
    proc runSubtreeRankBoundaries() =
      var t = initBTree[string, int]()
      const N = 4_000
      for i in 0 ..< N:
        var k = "k" & $i
        while k.len < 6:
          k.insert("0", 1)
        check not t.put(k, i)
      check t.verifySubtreeCounts()
      let snap = t.cloneShallow()

      # Exact matches at every index (exercises both leaf keys and internal separator keys!),
      # keys strictly between existing keys, and out-of-range bounds.
      for i in [0, 1, 15, 16, 30, 31, 32, 255, 512, 1024, 2000, 3999]:
        var k = "k" & $i
        while k.len < 6:
          k.insert("0", 1)
        check t.countRange(hasStop = true, stopKey = k) == i
        check t.countRange(hasStart = true, startKey = k) == N - i
        check t.countRange(hasStart = true, startKey = k, hasStop = true, stopKey = k) == 0
        check t.countRange(hasStart = true, startKey = k, hasStop = true, stopKey = k & "\x00") == 1
        check t.countRange(hasStart = true, startKey = k & "\x00", hasStop = true, stopKey = "k99999") == N - i - 1

      check t.countRange(hasStop = true, stopKey = "k00000") == 0
      check t.countRange(hasStart = true, startKey = "k03999") == 1
      check t.countRange(hasStart = true, startKey = "k04000") == 0
      check t.countRange(hasStart = true, startKey = "k01000", hasStop = true, stopKey = "k03000") == 2000
      check t.countRange(hasStart = true, startKey = "k03000", hasStop = true, stopKey = "k01000") == 0

      # Overwrites and deletes must keep live and snapshot subtree counts independent and exact.
      for i in 0 ..< N:
        var k = "k" & $i
        while k.len < 6:
          k.insert("0", 1)
        if (i mod 3) == 0:
          check t.del(k)
        else:
          check t.put(k, i * 10) # overwrite must NOT change subtreeCount
      check t.verifySubtreeCounts()
      check snap.verifySubtreeCounts()
      check snap.countRange(hasStart = true, startKey = "k01000", hasStop = true, stopKey = "k03000") == 2000
      check t.countRange(hasStart = true, startKey = "k01000", hasStop = true, stopKey = "k03000") == 1334
      check t.countRange(hasStart = true, startKey = "k01000", hasStop = true, stopKey = "k03000") ==
        t.scanRange(hasStart = true, startKey = "k01000", hasStop = true, stopKey = "k03000").len
    runSubtreeRankBoundaries()
