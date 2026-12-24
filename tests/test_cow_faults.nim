## Fault-injection & deterministic fuzzing tests for `nim-cow`:
## crash() dropping unflushed writes + torn tails, bit-rot CRC32 detection,
## ENOSPC quota enforcement, and 50-seed shadow-model fuzzing.

import std/[os, strutils, tables, unittest]
import ../cow
import ../cow/testing

type MiniRng = object
  state: uint64

func nextU64(r: var MiniRng): uint64 =
  r.state += 0x9E3779B97F4A7C15'u64
  var z = r.state
  z = (z xor (z shr 30)) * 0xBF58476D1CE4E5B9'u64
  z = (z xor (z shr 27)) * 0x94D049BB133111EB'u64
  z xor (z shr 31)

func nextInt(r: var MiniRng, hi: int): int =
  int(r.nextU64() mod uint64(hi))

suite "nim-cow deterministic fault injection (crash, bit-rot, ENOSPC, chaos fuzz)":
  test "crash() drops unflushed ops & RAM snapshots, truncates torn tail, invalidates pre-crash handles":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()

    let hDurable = vol.putRef(1'u64, "safe").get()
    check vol.flush().get() == 1'u64

    # Unflushed overwrite + RAM snapshot
    vol.put(1'u64, "unflushed-overwrite").get()
    vol.put(2'u64, "unflushed-new").get()
    let snap = vol.snapshot().get()

    let rec = vol.crash(corruptTail = true).get()
    check:
      rec.recoveredSeq == 1'u64
      rec.truncatedTail == true
      vol.crashesSimulated() == 1'u64
      vol.stats().pendingOps == 0
      vol.stats().liveSnapshots == 0
      # Pre-crash handles MUST fail cleanly as stale!
      vol.readString(hDurable).isErr
      vol.lookupAt(snap, 1'u64).isErr
      # Durable state recovered intact!
      vol.readString(vol.lookup(1'u64).get()).get() == "safe"
      not vol.exists(2'u64).get()

  test "injectBitRot is caught immediately on readView/readBytes by per-block CRC32C":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual, verifyOnRead: true)).get()
    defer: vol.close()

    let h = vol.putRef("critical", "integrity-checked-payload").get()
    check vol.readString(h).get() == "integrity-checked-payload"

    check vol.injectBitRot(h).isOk
    let corrupted = vol.readString(h)
    check:
      corrupted.isErr
      "bit-rot" in $corrupted.error
      vol.stats().bitRotDetected == 1'u64

  test "compaction refuses to certify bit rot and keeps the good WAL":
    for payload in ["hello", ""]:
      let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: vol.close()
      let h = vol.putRef("k", payload).get()
      discard vol.clone("k", "alias").get()
      discard vol.flush().get()
      let wal = vol.exportFrames().get().bytes
      vol.injectBitRot(h).get()

      let saved = vol.compact()
      check:
        saved.isErr and saved.error.kind == cowBitRot
        vol.stats().bitRotDetected == 1
        # The live image of `exportSnapshot` also checks every block CRC32.
        vol.exportSnapshot().error.kind == cowBitRot
        vol.exportFrames().get().bytes == wal
      discard vol.crash().get()
      check vol.readString("alias").get() == payload

  test "patch rejects a damaged base before in-place and copy-on-write updates":
    for shared in [false, true]:
      let vol = openMemoryVolume(VolumeConfig(durability: durManual, verifyOnRead: false)).get()
      defer: vol.close()
      let h = vol.putRef("k", "hello").get()
      if shared:
        discard vol.clone("k", "alias").get()
      discard vol.flush().get()
      let meta = vol.stat("k").get()
      vol.injectBitRot(h).get()
      let patched = vol.patch("k", 4, "!")
      check:
        patched.isErr and patched.error.kind == cowBitRot
        vol.stat("k").get() == meta
        vol.stats().pendingOps == 0
        vol.stats().bitRotDetected == 1
        vol.stats().inPlacePatches == 0
        vol.stats().cowCopies == 0
      discard vol.crash().get()
      check vol.readString("k").get() == "hello"

  test "batch validates patch sources through clones before any write or flush":
    for flushNow in [false, true]:
      let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: vol.close()
      let h = vol.putRef("k", "hello").get()
      vol.injectBitRot(h).get()
      var batch: WriteBatch
      batch.put("first", "uncommitted")
      batch.clone("k", "alias")
      batch.put("k", "replacement")
      batch.patch("alias", 4, cowBytes("!"))
      let committed = vol.commit(batch, flushNow = flushNow)
      check:
        committed.isErr and committed.error.kind == cowBitRot
        not vol.exists("first").get()
        not vol.exists("alias").get()
        vol.lookup("k").get() == h
        vol.stats().bitRotDetected == 1
        vol.stats().pendingOps == 1
        vol.stats().walBytes == 0

      # Earlier writes and deletions in the batch can remove the bad base.
      var repair: WriteBatch
      repair.clone("k", "alias")
      repair.delPrefix("a")
      repair.patch("alias", 0, cowBytes("new"))
      repair.put("k", "hello")
      repair.patch("k", 4, cowBytes("!"))
      vol.commit(repair, flushNow = true).get()
      check vol.readString("k").get() == "hell!"
      check vol.readString("alias").get() == "new"

  test "replication checks damaged patch bases before persisting the first frame":
    let leader = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    let follower = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer:
      leader.close()
      follower.close()
    leader.put("k", "hello").get()
    discard leader.flush().get()
    let first = leader.exportFrames().get().bytes
    discard follower.applyFrames(first).get()
    follower.injectBitRot(follower.lookup("k").get()).get()
    discard leader.clone("k", "alias").get()
    discard leader.flush().get()
    discard leader.patch("alias", 4, "!").get()
    discard leader.flush().get()
    let tail = leader.exportFrames(1).get().bytes
    let applied = follower.applyFrames(tail)
    check:
      applied.isErr and applied.error.kind == cowBitRot
      not follower.exists("alias").get()
      follower.stats().bitRotDetected == 1
      follower.exportFrames().get().bytes == first
    discard follower.crash().get()
    check follower.applyFrames(tail).get() == 2
    check follower.readString("alias").get() == "hell!"

  test "maxBytes enforces ENOSPC without corrupting live state or leaking partial batches":
    let vol = openMemoryVolume(VolumeConfig(durability: durMemory, maxBytes: 3000'u64)).get()
    defer: vol.close()

    vol.put("a", repeat('a', 1000)).get()
    check vol.stats().estimatedRamBytes <= 3000'u64
    let tooBig = vol.put("b", repeat('b', 500)) # exceeds 3000 B estimatedRamBytes
    check:
      tooBig.isErr
      "ENOSPC" in $tooBig.error
      not vol.exists("b").get()
      vol.stats().liveBytes == 1000'u64
      vol.stats().estimatedRamBytes <= 3000'u64

    # Atomic batch exceeding quota leaves nothing applied!
    var batch: WriteBatch
    batch.put("b", repeat('b', 200))
    batch.put("c", repeat('c', 200))
    let bRes = vol.commit(batch)
    check:
      bRes.isErr
      "ENOSPC" in $bRes.error
      not vol.exists("b").get()
      not vol.exists("c").get()
      vol.stats().estimatedRamBytes <= 3000'u64

  test "maxBytes caps estimatedRamBytes including B-tree nodes and metadata on 32-byte values":
    const Limit = 32'u64 * 1024'u64
    for dur in [durMemory, durManual]:
      let vol = openMemoryVolume(VolumeConfig(durability: dur, maxBytes: Limit)).get()
      defer: vol.close()
      let val32 = repeat('x', 32)
      var inserted = 0
      var hitFull = false
      for i in 0 ..< 1000:
        let r = vol.put("k:" & align($i, 5, '0'), val32)
        if r.isErr:
          check r.error.kind == cowFull
          hitFull = true
          break
        inc inserted
        check vol.stats().estimatedRamBytes <= Limit
      check hitFull
      check inserted > 0 and inserted < 500
      check vol.stats().estimatedRamBytes <= Limit

  test "W01-01: a batch that splits many leaves stays in maxBytes and the volume opens again":
    let dir = getTempDir() / ("nim_cow_w0101_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    var load: WriteBatch
    for i in 0'u64 ..< 3100'u64:
      load.put(i * 10'u64, "")
    var split: WriteBatch
    for j in 0'u64 ..< 99'u64:
      let mid = (31'u64 * j + 15'u64) * 10'u64
      split.put(mid + 1'u64, "")
      split.put(mid + 2'u64, "")
    block:
      let v = openVolume(dir).get()
      v.commit(load).get()
      v.closeChecked().get()
    var limit = 0'u64
    block:
      let v = openVolume(dir).get()
      limit = v.stats().estimatedRamBytes + 32'u64 * 1024'u64
      v.closeChecked().get()
    block:
      let v = openVolume(dir, VolumeConfig(maxBytes: limit)).get()
      let r = v.commit(split)
      check r.isOk or r.error.kind == cowFull
      check v.stats().estimatedRamBytes <= limit
      v.closeChecked().get()
    let again = openVolume(dir, VolumeConfig(maxBytes: limit))
    check again.isOk
    if again.isOk:
      again.value.close()

  test "W01-03: flush and compact on a durManual RAM volume stay in maxBytes and release buffers":
    const Quota = 1024'u64 * 1024'u64
    let vol = openMemoryVolume(VolumeConfig(durability: durManual, maxBytes: Quota)).get()
    defer: vol.close()
    vol.put("k", repeat('v', 300_000)).get()
    check vol.stats().estimatedRamBytes <= Quota
    discard vol.flush().get()
    check vol.stats().estimatedRamBytes <= Quota
    check vol.put("x", "y").isOk
    check vol.del("k").get()
    discard vol.del("x").get()
    discard vol.compact().get()
    check vol.stats().liveKeys == 0
    check vol.stats().estimatedRamBytes < 64'u64 * 1024'u64
    check vol.put("x", "y").isOk

  test "batch and replication quotas follow peak live bytes across operations":
    let big1 = "hello" & repeat('x', 4091)
    let big2 = "world" & repeat('y', 4091)
    let big3 = "works" & repeat('z', 4091)
    # 1 live 4 KiB block + tree/arena + WAL buffers fits 36 KiB,
    # whereas holding 2 simultaneous 4 KiB blocks would grow past tight quota.
    const Quota = 36'u64 * 1024'u64
    let vol = openMemoryVolume(VolumeConfig(durability: durManual, maxBytes: Quota)).get()
    let follower = openMemoryVolume(VolumeConfig(durability: durManual, maxBytes: Quota)).get()
    defer:
      vol.close()
      follower.close()
    vol.put("k", big1).get()
    discard vol.flush().get()
    var batch: WriteBatch
    batch.clone("k", "alias")
    batch.del("k")
    batch.patch("alias", 4, cowBytes("!"))
    batch.patch("alias", 0, cowBytes("H"))
    check vol.commit(batch, flushNow = true).isOk
    check vol.readString("alias").get("").startsWith("Hell!")
    var replace: WriteBatch
    replace.delPrefix("a")
    replace.put("b", big2)
    replace.clone("b", "c")
    replace.delRange("b", "d")
    replace.put("final", big3)
    check vol.commit(replace).isOk
    discard vol.flush().get()
    let applied = follower.applyFrames(vol.exportFrames().get().bytes)
    check applied.isOk and applied.get() == 3
    discard follower.crash().get()
    check follower.readString("final").get("") == big3
    check follower.stats().liveBytes == 4096'u64
    check follower.stats().estimatedRamBytes <= Quota

  test "batch quota respects clones, snapshot paths, and pinned readers":
    # >4096 B so readView pins the block instead of using the 4 KiB inline fast path.
    # 1 x 5000 B block + pendingOps + ramWal + tree/arena fits 25 KiB (~23.8 KiB),
    # while any CoW copy of the 5000 B block (+5.0 KiB) exceeds 25 KiB.
    let bigVal = "hello" & repeat('x', 4995)
    let vol = openMemoryVolume(VolumeConfig(durability: durManual, maxBytes: 25'u64 * 1024'u64)).get()
    defer: vol.close()
    let h = vol.putRef("k", bigVal).get()
    vol.put("hold", "x").get()
    var batch: WriteBatch
    batch.put("marker", "")
    batch.patch("k", 4, cowBytes("!"))
    let snap = vol.snapshot().get()
    let snapResult = vol.commit(batch, flushNow = true)
    check snapResult.isErr and snapResult.error.kind == cowFull
    check vol.readString(vol.lookupAt(snap, "k").get()).get() == bigVal
    vol.releaseSnapshot(snap).get()
    var blocked = false
    vol.readView(h, proc(data: openArray[byte]) {.gcsafe, raises: [].} =
      var whilePinned: WriteBatch
      whilePinned.patch("k", 4, cowBytes("!"))
      let r = vol.commit(whilePinned, flushNow = true)
      blocked = r.isErr and r.error.kind == cowFull
    ).get()
    check blocked
    var shared: WriteBatch
    shared.clone("k", "alias")
    shared.patch("k", 4, cowBytes("!"))
    let r = vol.commit(shared, flushNow = true)
    check:
      r.isErr and r.error.kind == cowFull
      not vol.exists("marker").get()
      not vol.exists("alias").get()
      vol.stats().pendingOps == 2
      vol.stats().walBytes == 0
    discard vol.del("hold").get()
    check vol.commit(batch, flushNow = true).isOk

  test "maxKeys enforces key-count quota across 0-byte values, WriteBatch, Collection indexes, applySnapshot, and reopen":
    block:
      let vol = openMemoryVolume(VolumeConfig(durability: durManual, maxKeys: 3)).get()
      defer: vol.close()
      check vol.stats().maxKeys == 3'u64

      # 0-byte values bypass maxBytes payload quota, so maxKeys caps metadata growth.
      vol.put("a", "").get()
      vol.put("b", "").get()
      vol.put("c", "").get()
      check vol.stats().liveBytes == 0'u64 and vol.stats().liveKeys == 3

      # Overwriting or patching existing keys stays within quota.
      vol.put("a", "hi").get()
      discard vol.patch("a", 0, "HI").get()
      discard vol.clone("a", "b").get()

      # Every new-key path rejects the 4th key with cowFull.
      check vol.put("d", "").error.kind == cowFull
      check vol.patch("d", 0, "x").error.kind == cowFull
      check vol.clone("a", "d").error.kind == cowFull
      vol.put("c", "sc").get()
      check vol.readString("c").get() == "sc"

      # WriteBatch: replacing a deleted key in the same batch succeeds; exceeding peak fails atomically.
      var swapBatch: WriteBatch
      swapBatch.del("c")
      swapBatch.put("d", "")
      check vol.commit(swapBatch).isOk
      check not vol.exists("c").get() and vol.exists("d").get()

      var overPeak: WriteBatch
      overPeak.put("e", "")
      overPeak.del("a")
      check vol.commit(overPeak).error.kind == cowFull
      check vol.exists("a").get() and not vol.exists("e").get()

      # WriteBatch delRange reclaims key slots for subsequent puts in the same batch.
      var rangeReplace: WriteBatch
      rangeReplace.delRange("a", "c") # deletes "a", "b"
      rangeReplace.put("x", "1")
      rangeReplace.put("y", "2")
      check vol.commit(rangeReplace).isOk
      check vol.stats().liveKeys == 3

      # applySnapshot rejects snapshots exceeding maxKeys without altering follower state.
      discard vol.flush().get()
      let src = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: src.close()
      for k in ["s1", "s2", "s3", "s4"]:
        src.put(k, "").get()
      discard src.compact().get()
      let snapBytes = src.exportSnapshot().get().bytes
      check vol.applySnapshot(snapBytes).error.kind == cowFull
      check vol.stats().liveKeys == 3 and vol.readString("x").get() == "1"

    # Collection[T]: secondary index entries are 0-byte keys counted by maxKeys!
    block:
      type NoteRec = object
        tag: string
      let vol = openMemoryVolume(VolumeConfig(durability: durManual, maxKeys: 4)).get()
      defer: vol.close()
      # Catalog takes 1 key; each record takes 1 primary + 1 secondary = 2 keys.
      let col = openCollection[NoteRec](
        vol,
        "notes",
        indexes = @[indexDef[NoteRec]("by_tag", func(r: NoteRec): seq[string] = @[r.tag])],
      ).get()
      col.put("n1", NoteRec(tag: "t1")).get() # 1 + 2 = 3 keys <= 4
      check vol.stats().liveKeys == 3
      let r2 = col.put("n2", NoteRec(tag: "t2")) # 3 + 2 = 5 > 4 -> cowFull!
      check r2.isErr and r2.error.kind == cowFull
      check col.verifyCollection().get() == 1

    # Disk reopen enforces maxKeys against both snapshot.cow and wal.cow replay.
    let dir = getTempDir() / ("nim_cow_maxkeys_reopen_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    block:
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: v.close()
      v.put("k1", "").get()
      v.put("k2", "").get()
      discard v.compact().get()
      v.put("k3", "").get()
      discard v.flush(sync = true).get()
    # Snapshot alone has 2 keys, WAL adds 3rd -> maxKeys = 2 fails during WAL replay.
    let rWal = openVolume(dir, VolumeConfig(durability: durManual, maxKeys: 2))
    check rWal.isErr and rWal.error.kind == cowFull
    # Snapshot alone has 2 keys -> maxKeys = 1 fails immediately while loading snapshot.
    let rSnap = openVolume(dir, VolumeConfig(durability: durManual, maxKeys: 1))
    check rSnap.isErr and rSnap.error.kind == cowFull
    # Exact quota = 3 reopens cleanly.
    let rOk = openVolume(dir, VolumeConfig(durability: durManual, maxKeys: 3)).get()
    check rOk.stats().liveKeys == 3
    rOk.close()

  test "G02-01: WriteBatch, VolumeTx, and Collection writes over maxKeys name the maxKeys quota":
    block:
      let vol = openMemoryVolume(VolumeConfig(durability: durManual, maxKeys: 2)).get()
      defer: vol.close()
      vol.put("a", "1").get()
      vol.put("b", "2").get()
      let snap = vol.snapshot().get()
      defer: discard vol.releaseSnapshot(snap)

      let direct = vol.put("c", "3").error
      check direct.kind == cowFull and "maxKeys" in direct.msg

      var putBatch: WriteBatch
      putBatch.put("c", "3")
      let viaPut = vol.commit(putBatch).error
      check viaPut.kind == cowFull and "maxKeys" in viaPut.msg and "snapshot" notin viaPut.msg

      var patchBatch: WriteBatch
      patchBatch.patch("c", 0, "3")
      let viaPatch = vol.commit(patchBatch).error
      check viaPatch.kind == cowFull and "maxKeys" in viaPatch.msg

      let tx = vol.beginTx().get()
      tx.put("c", "3")
      let viaTx = tx.commit().error
      check viaTx.kind == cowFull and "maxKeys" in viaTx.msg
      check vol.stats().liveKeys == 2

    block:
      type TagRec = object
        tag: string
      let vol = openMemoryVolume(VolumeConfig(durability: durManual, maxKeys: 4)).get()
      defer: vol.close()
      let col = openCollection[TagRec](
        vol, "tags",
        indexes = @[indexDef[TagRec]("by_tag", func(r: TagRec): seq[string] = @[r.tag])],
      ).get()
      col.put("n1", TagRec(tag: "t1")).get()
      let over = col.put("n2", TagRec(tag: "t2"))
      check over.isErr and over.error.kind == cowFull and "maxKeys" in over.error.msg

    block:
      let vol = openMemoryVolume(
        VolumeConfig(durability: durManual, maxBytes: 4'u64, maxKeys: 10)
      ).get()
      defer: vol.close()
      var big: WriteBatch
      big.put("k", "12345")
      let r = vol.commit(big)
      check r.isErr and r.error.kind == cowFull and "maxKeys" notin r.error.msg

  test "50-seed randomized chaos fuzz against shadow reference model (put/patch/clone/del/snap/flush/save/crash)":
    for seed in 1'u64 .. 50'u64:
      var rng = MiniRng(state: seed * 9973'u64 + 17'u64)
      let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      var liveModel = initTable[uint64, seq[byte]]()
      var durableModel = initTable[uint64, seq[byte]]()
      var snapModels: seq[tuple[id: SnapId, state: Table[uint64, seq[byte]]]]

      for step in 0 ..< 80:
        let op = rng.nextInt(10)
        let k = uint64(rng.nextInt(8))
        case op
        of 0, 1: # put
          let n = rng.nextInt(24)
          var buf = newSeq[byte](n)
          for i in 0 ..< n:
            buf[i] = byte(rng.nextInt(256))
          check vol.put(k, buf).isOk
          liveModel[k] = buf
        of 2: # patch
          let off = rng.nextInt(12)
          let dn = rng.nextInt(8)
          var delta = newSeq[byte](dn)
          for i in 0 ..< dn:
            delta[i] = byte(rng.nextInt(256))
          check vol.patch(k, off, delta).isOk
          var cur = liveModel.getOrDefault(k)
          let newLen = max(cur.len, off + dn)
          if newLen > cur.len:
            cur.setLen(newLen)
          for i in 0 ..< dn:
            cur[off + i] = delta[i]
          liveModel[k] = cur
        of 3: # clone
          let dst = uint64(rng.nextInt(8))
          if k in liveModel:
            check vol.clone(k, dst).isOk
            liveModel[dst] = liveModel[k]
        of 4: # del
          check vol.del(k).isOk
          liveModel.del(k)
        of 5: # snapshot
          let sid = vol.snapshot().get()
          snapModels.add((sid, liveModel))
        of 6: # release oldest snapshot & verify it was 100% frozen!
          if snapModels.len > 0:
            let item = snapModels[0]
            snapModels.delete(0)
            for sk, sval in item.state.pairs:
              let sh = vol.lookupAt(item.id, sk).get()
              check vol.readBytes(sh).get() == sval
            check vol.releaseSnapshot(item.id).isOk
        of 7: # flush
          check vol.flush().isOk
          durableModel = liveModel
        of 8: # save
          check vol.compact().isOk
          durableModel = liveModel
        else: # crash with torn tail!
          let cr = vol.crash(corruptTail = (rng.nextInt(2) == 1))
          check cr.isOk
          liveModel = durableModel
          snapModels.setLen(0)

      # Release remaining snapshots and verify zero leaked blocks!
      for item in snapModels:
        check vol.releaseSnapshot(item.id).isOk
      check vol.stats().liveKeys == liveModel.len
      for k, expected in liveModel.pairs:
        check vol.readBytes(vol.lookup(k).get()).get() == expected
      vol.close()
      check vol.stats().liveBlocks == 0
