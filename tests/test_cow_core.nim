## Core tests for `nim-cow`: binary keys, POD handles, CoW patch/clone,
## MVCC snapshots, generation UAF protection, CAS, batches, and volatile->durable link.

import std/[os, strutils, typetraits, unittest]
import ../cow
import ../cow/[crc32, testing]

type PodRecord = object
  magic: uint32
  seqNo: uint64
  score: int32

suite "nim-cow core: binary handles, CoW, snapshots, CAS, volatile promotion":
  test "BlockRef and SnapId are compact copyable binary POD structs":
    check:
      supportsCopyMem(BlockRef)
      sizeof(BlockRef) == 24
      supportsCopyMem(SnapId)
      sizeof(SnapId) == 16

  test "binary keys (uint64, [32, byte], embedded NULs) and POD putVal/readVal":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()

    # 1) uint64 binary key (8 raw bytes)
    let h1 = vol.putRef(0x0102030405060708'u64, "inode-payload").get()
    check:
      vol.exists(0x0102030405060708'u64).get()
      vol.readString(h1).get() == "inode-payload"
      readString(h1).get() == "inode-payload" # handle-only lookup via volId!

    # 2) 32-byte raw hash key
    var hashKey: array[32, byte]
    for i in 0 ..< 32:
      hashKey[i] = byte(i * 7)
    let h2 = vol.putRef(cowKey(hashKey), @[byte(0), byte(255), byte(128)]).get()
    check vol.readBytes(h2).get() == @[byte(0), byte(255), byte(128)]

    # 3) Binary key with embedded NUL bytes
    let nulKey = "a\0b\0c"
    let h3 = vol.putRef(nulKey, "nul-safe").get()
    check vol.readString(vol.lookup(nulKey).get()).get() == "nul-safe"
    check h3 == vol.lookup(nulKey).get()

    # 4) Zero-copy sub-slice
    let sub = h1.slice(6, 13).get()
    check:
      vol.readString(sub).get() == "payload"
      h1.slice(10, 50).isErr
      h1.slice(-1, 2).isErr

    # 5) Typed POD putVal / readVal
    let rec = PodRecord(magic: 0xDEADBEEF'u32, seqNo: 999'u64, score: -42'i32)
    let hPod = vol.putValRef(77'u64, rec).get()
    check:
      readVal[PodRecord](vol, hPod).get() == rec
      readVal[PodRecord](hPod).get() == rec

  test "Copy-on-Write patch mutates in-place when unshared and clones when shared":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()

    let h0 = vol.putRef(1'u64, "aaaaaaaaaa").get()
    # Unshared -> patch mutates IN PLACE (zero allocation, same slot, bumped gen
    # so pre-patch handle h0 stays strictly immutable and fails with cowStaleHandle)!
    let h1 = vol.patch(1'u64, 2, cowBytes("BB")).get()
    check:
      h1.slot == h0.slot
      h1.gen == h0.gen + 1'u64
      vol.readBytes(h0).isErr
      vol.readBytes(h0).error.kind == cowStaleHandle
      vol.readString(h1).get() == "aaBBaaaaaa"
      vol.stats().inPlacePatches == 1
      vol.stats().cowCopies == 0

    # Take an MVCC snapshot -> block is now shared!
    let snap = vol.snapshot().get()
    let h2 = vol.patch(1'u64, 4, cowBytes("CCC")).get()
    check:
      h2.slot != h1.slot # Copy-on-Write allocated a new block!
      vol.stats().cowCopies == 1
      vol.readString(h2).get() == "aaBBCCCaaa"
      # Snapshot still sees the frozen pre-patch bytes!
      vol.readString(vol.lookupAt(snap, 1'u64).get()).get() == "aaBBaaaaaa"

    # Deleting key 1 keeps snapshot block alive until releaseSnapshot!
    check vol.del(1'u64).get() == true
    check:
      not vol.exists(1'u64).get()
      vol.readString(vol.lookupAt(snap, 1'u64).get()).get() == "aaBBaaaaaa"
      vol.stats().liveBlocks == 1

    # Releasing snapshot frees the last block and bumps gen so old handles fail!
    let snapH = vol.lookupAt(snap, 1'u64).get()
    check vol.releaseSnapshot(snap).isOk
    check:
      vol.stats().liveBlocks == 0
      vol.stats().liveBytes == 0'u64
      vol.readBytes(snapH).isErr
      "stale block handle" in $vol.readBytes(snapH).error

  test "O(1) reflink clone shares physical block until mutated":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()

    let src = vol.putRef("orig", "0123456789").get()
    let cloned = vol.clone("orig", "copy").get()
    check:
      cloned.slot == src.slot
      vol.stats().liveKeys == 2
      vol.stats().liveBlocks == 1 # Physical block shared zero-copy!

    # Patching `copy` triggers CoW, leaving `orig` completely untouched!
    let patched = vol.patch("copy", 0, cowBytes("XXXX")).get()
    check:
      patched.slot != src.slot
      vol.stats().liveBlocks == 2
      vol.readString(vol.lookup("orig").get()).get() == "0123456789"
      vol.readString(vol.lookup("copy").get()).get() == "XXXX456789"

  test "O(1) reflink clone() shares physical block without scratch alloc/link/release":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()

    check:
      not compiles(vol.alloc("x"))
      not compiles(vol.release(default(BlockRef)))
    let orig = vol.putRef(99'u64, "promote-me").get()
    let cloned = vol.clone(99'u64, 100'u64).get()
    check:
      cloned.slot == orig.slot
      cloned.gen == orig.gen
      vol.stats().liveBlocks == 1
      vol.stats().pendingOps == 2
      vol.readString(vol.lookup(100'u64).get()).get() == "promote-me"

  test "optimistic CAS putIfVersion and atomic WriteBatch":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()

    # Create-if-absent (expectedVersion = 0)
    let m1 = vol.putIfVersion(10'u64, 0'u64, cowBytes("v1")).get()
    check m1.version == 1'u64
    # Conflicting CAS fails cleanly!
    let bad = vol.putIfVersion(10'u64, 0'u64, cowBytes("v1-race"))
    check bad.isErr and "version conflict" in $bad.error
    # Matching CAS advances version!
    let m2 = vol.putIfVersion(10'u64, 1'u64, cowBytes("v2")).get()
    check m2.version == 2'u64

    var batch: WriteBatch
    batch.put("k1", "one")
    batch.put("k2", "two")
    batch.patch("k1", 0, cowBytes("O"))
    batch.del(10'u64)
    check vol.commit(batch, flushNow = true).isOk
    check:
      vol.readString(vol.lookup("k1").get()).get() == "One"
      vol.readString(vol.lookup("k2").get()).get() == "two"
      not vol.exists(10'u64).get()
      vol.stats().durableFrameSeq == 1'u64
      vol.stats().pendingOps == 0

  test "direct atomic key reads (readString, readBytes, readVal) and lookup":
    type PointPod = object
      x, y: int32
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()

    let hEggs = vol.putRef("eggs", "6").get()
    let hNum = vol.putRef(42'u64, "forty-two").get()
    vol.putVal("pt", PointPod(x: 3, y: 7)).get()
    vol.putVal(7'u64, PointPod(x: -1, y: 9)).get()

    check:
      vol.lookup("eggs").get() == hEggs
      vol.lookup(42'u64).get() == hNum
      vol.readString("eggs").get() == "6"
      vol.readString(42'u64).get() == "forty-two"
      vol.readBytes("eggs").get() == cowBytes("6")
      vol.readBytes(42'u64).get() == cowBytes("forty-two")
      readVal[PointPod](vol, "pt").get() == PointPod(x: 3, y: 7)
      readVal[PointPod](vol, 7'u64).get() == PointPod(x: -1, y: 9)
      vol.readString("missing").error.kind == cowNotFound
      vol.readBytes(999'u64).error.kind == cowNotFound
      readVal[PointPod](vol, "eggs").error.kind == cowCodec

    check vol.injectBitRot(hEggs).isOk
    check vol.readString("eggs").error.kind == cowBitRot
    check vol.readBytes("eggs").error.kind == cowBitRot

  test "put/putVal/putEncoded give Result[void], the *Ref forms give the block, and typedesc reads match generic reads":
    type PointPod = object
      x, y: int32
    type Note = object
      title: string
      tags: seq[string]
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()
    check:
      typeof(vol.put("a", "1")) is Result[void, CowError]
      typeof(vol.putVal("a", 1'u64)) is Result[void, CowError]
      typeof(vol.putEncoded("a", Note())) is Result[void, CowError]
      typeof(vol.putRef("a", "1")) is Result[BlockRef, CowError]
      typeof(vol.putValRef("a", 1'u64)) is Result[BlockRef, CowError]
      typeof(vol.putEncodedRef("a", Note())) is Result[BlockRef, CowError]
    # Each key type of each put form writes the key that the read finds.
    vol.put("s", "str").get()
    vol.put(1'u64, cowBytes("u")).get()
    vol.put(cowKey(-1'i64), "i").get()
    vol.putVal("p", PointPod(x: 3, y: 7)).get()
    vol.putVal(2'u64, PointPod(x: 4, y: 8)).get()
    vol.putVal(cowKey(-2'i64), PointPod(x: 5, y: 9)).get()
    vol.putEncoded("n", Note(title: "t", tags: @["a"])).get()
    vol.putEncoded(3'u64, Note(title: "u")).get()
    vol.putEncoded(cowKey(-3'i64), Note(title: "i")).get()
    check:
      vol.readString("s").get() == "str" and vol.readString(1'u64).get() == "u"
      vol.readString(cowKey(-1'i64)).get() == "i"
    var intVar: int = 1
    check:
      not compiles(vol.put(intVar, "x"))
      not compiles(vol.put(-1'i64, "x"))
      not compiles(vol.get(intVar))
      not compiles(vol.get(-1'i64))
    let hp = vol.putValRef("p2", PointPod(x: 6, y: 1)).get()
    let hn = vol.putEncodedRef("n2", Note(title: "ref")).get()
    let hs = vol.putRef(9'u64, "nine").get()
    check:
      vol.lookup("p2").get() == hp and vol.lookup("n2").get() == hn and vol.lookup(9'u64).get() == hs
      vol.readVal(hp, PointPod).get() == PointPod(x: 6, y: 1)
      readVal[PointPod](hp).get() == PointPod(x: 6, y: 1)
    # The `typedesc` forms give the same results as the generic forms.
    check:
      vol.readVal("p", PointPod).get() == readVal[PointPod](vol, "p").get()
      vol.readVal(2'u64, PointPod).get() == PointPod(x: 4, y: 8)
      vol.readVal(cowKey(-2'i64), PointPod).get() == PointPod(x: 5, y: 9)
      vol.readVal("s", PointPod).error.kind == cowCodec
      vol.readEncoded("n", Note).get() == readEncoded[Note](vol, "n").get()
      vol.readEncoded(3'u64, Note).get().title == "u"
      vol.readEncoded(cowKey(-3'i64), Note).get().title == "i"
      vol.readEncoded("n", Note, maxBytes = 4).error.kind == cowCodec
    let snap = vol.snapshot().get()
    vol.putVal("p", PointPod(x: 0, y: 0)).get()
    vol.putEncoded("n", Note(title: "changed")).get()
    check:
      vol.readValAt(snap, "p", PointPod).get() == PointPod(x: 3, y: 7)
      vol.readValAt(snap, 2'u64, PointPod).get() == PointPod(x: 4, y: 8)
      vol.readValAt(snap, cowKey(-2'i64), PointPod).get() == PointPod(x: 5, y: 9)
      vol.readEncodedAt(snap, "n", Note).get().title == "t"
      vol.readEncodedAt(snap, 3'u64, Note).get().title == "u"
      vol.readEncodedAt(snap, cowKey(-3'i64), Note).get().title == "i"
      snap.volId == vol.id()
    check vol.releaseSnapshot(snap).isOk
    let tx = vol.beginTx().get()
    tx.putVal("txp", PointPod(x: 7, y: 7))
    check:
      tx.readVal("txp", PointPod).get() == PointPod(x: 7, y: 7)
      tx.readVal(2'u64, PointPod).get() == PointPod(x: 4, y: 8)
      tx.readVal(cowKey(-2'i64), PointPod).get() == PointPod(x: 5, y: 9)
      tx.readEncoded("n", Note).get().title == "changed"
      tx.readEncoded(3'u64, Note).get().title == "u"
      tx.readEncoded(cowKey(-3'i64), Note).get().title == "i"
    tx.abort()
    # `sync()` writes the pending writes in one frame and makes it durable.
    check vol.stats().pendingOps > 0
    vol.sync().get()
    let st = vol.stats()
    check st.pendingOps == 0 and st.durableFrameSeq == st.writtenFrameSeq and st.writtenFrameSeq == 1'u64
    vol.sync().get() # nothing pending: a no-op
    check vol.stats().writtenFrameSeq == 1'u64
    let mem = openMemoryVolume().get()
    defer: mem.close()
    check mem.sync().error.kind == cowInvalidArg # durMemory keeps no WAL

  test "serializable OCC VolumeTx: write-skew prevention, delete+recreate ABA detection, RYOW, and transact":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()

    vol.putVal("acct/a", 100'i64).get()
    vol.putVal("acct/b", 100'i64).get()
    vol.put("doc", "hello world").get()

    # 1. Write-skew prevention: tx1 and tx2 both read (a, b); tx1 writes a, tx2 writes b.
    let tx1 = vol.beginTx().get()
    let tx2 = vol.beginTx().get()
    check readVal[int64](tx1, "acct/a").get() == 100'i64
    check readVal[int64](tx1, "acct/b").get() == 100'i64
    check readVal[int64](tx2, "acct/a").get() == 100'i64
    check readVal[int64](tx2, "acct/b").get() == 100'i64
    tx1.putVal("acct/a", 0'i64)
    tx2.putVal("acct/b", 0'i64)
    check tx1.commit().isOk
    let r2 = tx2.commit()
    check r2.isErr and r2.error.kind == cowVersionMismatch
    check readVal[int64](vol, "acct/a").get() == 0'i64
    check readVal[int64](vol, "acct/b").get() == 100'i64
    check vol.stats().liveSnapshots == 0

    # 2. Delete + recreate ABA detection (version resets to 1, but slot/gen differs!):
    vol.put("aba", "v1").get()
    let txAba = vol.beginTx().get()
    check txAba.readString("aba").get() == "v1"
    check vol.del("aba").get() == true
    vol.put("aba", "v1-recreated").get()
    txAba.put("aba", "stale-write")
    let rAba = txAba.commit()
    check rAba.isErr and rAba.error.kind == cowVersionMismatch
    check vol.readString("aba").get() == "v1-recreated"

    # 3. Read-your-own-writes: put, patch, clone, del, delRange, put-after-delRange
    let tx3 = vol.beginTx().get()
    tx3.put("r/1", "one")
    tx3.put("r/2", "two")
    check tx3.readString("r/1").get() == "one"
    check tx3.patch("doc", 6, "nim!!").isOk
    check tx3.readString("doc").get() == "hello nim!!"
    check tx3.clone("doc", "doc_copy").isOk
    check tx3.readString("doc_copy").get() == "hello nim!!"
    tx3.delPrefix("r/")
    check tx3.exists("r/1").get() == false
    tx3.put("r/1", "reborn")
    check tx3.exists("r/1").get() == true
    check tx3.readString("r/1").get() == "reborn"
    check tx3.commit(flushNow = true).isOk
    check vol.readString("doc").get() == "hello nim!!"
    check vol.readString("doc_copy").get() == "hello nim!!"
    check vol.readString("r/1").get() == "reborn"
    check not vol.exists("r/2").get()
    check vol.stats().pendingOps == 0
    check vol.stats().liveSnapshots == 0

    # 4. transact() retries cleanly when a concurrent write conflicts on attempt 1
    var attempts = 0
    let tr = vol.transact(
      proc(tx: VolumeTx): Result[void, CowError] {.gcsafe, raises: [].} =
        inc attempts
        let cur = readVal[int64](tx, "acct/b")
        if cur.isErr:
          return err(cur.error)
        if attempts == 1:
          # Simulate concurrent conflict before first commit
          discard vol.putVal("acct/b", cur.value + 5'i64)
        tx.putVal("acct/b", cur.value + 10'i64)
        ok(),
      maxRetries = 4,
    )
    check tr.isOk
    check attempts == 2
    check readVal[int64](vol, "acct/b").get() == 115'i64
    check vol.stats().liveSnapshots == 0

  test "hardware + slicing-by-8 CRC32C matches 1-byte Castagnoli RFC 3720 reference across all lengths, alignments, and chunk splits":
    proc refCrc32c(data: openArray[byte]): uint32 =
      var c = 0xFFFFFFFF'u32
      for b in data:
        c = c xor uint32(b)
        for _ in 0 ..< 8:
          if (c and 1'u32) != 0'u32:
            c = 0x82F63B78'u32 xor (c shr 1)
          else:
            c = c shr 1
      not c

    # Standard RFC 3720 Castagnoli check vector ("123456789" -> 0xE3069283)
    let stdVec = cowBytes("123456789")
    check crc32c(stdVec) == 0xE3069283'u32
    check crc32c(stdVec) == 0xE3069283'u32
    check (not crc32cSoftwareUpdate(0xFFFFFFFF'u32, stdVec)) == 0xE3069283'u32
    check crc32c(stdVec) == refCrc32c(stdVec)

    # All lengths 0..65 and unaligned start offsets 0..7 (both HW and SW paths)
    var buf = newSeq[byte](128)
    for i in 0 ..< buf.len:
      buf[i] = byte((i * 73 + 19) and 0xFF)
    for n in 0 .. 65:
      for off in 0 .. 7:
        if n == 0:
          var empty: array[0, byte]
          check crc32c(empty) == refCrc32c(empty)
          check (not crc32cSoftwareUpdate(0xFFFFFFFF'u32, empty)) == refCrc32c(empty)
        else:
          let got = crc32c(buf.toOpenArray(off, off + n - 1))
          let sw = not crc32cSoftwareUpdate(0xFFFFFFFF'u32, buf.toOpenArray(off, off + n - 1))
          let exp = refCrc32c(buf.toOpenArray(off, off + n - 1))
          check got == exp
          check sw == exp

    # 8 KiB buffer + arbitrary multi-chunk streaming splits
    var big = newSeq[byte](8192)
    for i in 0 ..< big.len:
      big[i] = byte((i * 131 + (i shr 5) + 7) and 0xFF)
    let bigExpected = refCrc32c(big)
    check crc32c(big) == bigExpected
    check (not crc32cSoftwareUpdate(0xFFFFFFFF'u32, big)) == bigExpected
    for split in [1, 3, 7, 8, 9, 15, 16, 17, 63, 64, 1000, 4095, 4096]:
      var acc = 0xFFFFFFFF'u32
      acc = crc32cUpdate(acc, big.toOpenArray(0, split - 1))
      acc = crc32cUpdate(acc, big.toOpenArray(split, big.len - 1))
      check (not acc) == bigExpected
      var swAcc = 0xFFFFFFFF'u32
      swAcc = crc32cSoftwareUpdate(swAcc, big.toOpenArray(0, split - 1))
      swAcc = crc32cSoftwareUpdate(swAcc, big.toOpenArray(split, big.len - 1))
      check (not swAcc) == bigExpected

suite "nim-cow core: get, atomic inc and numeric key ranges":
  test "get and getAt pair with put for string, uint64 and cowKey(int64) keys":
    let vol = openMemoryVolume().get()
    defer: vol.close()
    vol.put("k", "v1").get()
    vol.put(7'u64, "seven").get()
    vol.put(cowKey(-7'i64), "minus seven").get()
    check:
      vol.get("k").get() == "v1"
      vol.get(7'u64).get() == "seven"
      vol.get(cowKey(-7'i64)).get() == "minus seven"
      vol.get("missing").error.kind == cowNotFound
      vol.get(8'u64).error.kind == cowNotFound
    let snap = vol.snapshot().get()
    vol.put("k", "v2").get()
    discard vol.del(7'u64).get()
    vol.put(cowKey(-7'i64), "changed").get()
    check:
      vol.get("k").get() == "v2"
      vol.getAt(snap, "k").get() == "v1"
      vol.getAt(snap, 7'u64).get() == "seven"
      vol.getAt(snap, cowKey(-7'i64)).get() == "minus seven"
      vol.getAt(snap, "missing").error.kind == cowNotFound
    vol.releaseSnapshot(snap).get()
    check vol.getAt(snap, "k").error.kind == cowStaleHandle

  test "inc starts at 0, adds signed deltas, and stores the 8-byte little-endian int64 of putVal":
    let vol = openMemoryVolume().get()
    defer: vol.close()
    check:
      vol.inc("c").get() == 1
      vol.inc("c").get() == 2
      vol.inc("c", 40).get() == 42
      vol.inc("c", -50).get() == -8
      vol.inc("c", 0).get() == -8
      vol.readVal("c", int64).get() == -8
      vol.inc("fresh", -3).get() == -3
      vol.inc(5'u64, 2).get() == 2
      vol.inc(cowKey(-5'i64), 3).get() == 3
      vol.readVal(5'u64, int64).get() == 2
      vol.readVal(cowKey(-5'i64), int64).get() == 3
    let raw = vol.readBytes("c").get()
    check raw == @[byte 0xF8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
    vol.putVal("pv", 1000'i64).get()
    check vol.inc("pv", 1).get() == 1001

  test "inc refuses a value of another size and an int64 overflow, and changes nothing":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()
    vol.put("s", "hello").get()
    vol.putVal("i32", 5'i32).get()
    vol.putVal("max", high(int64)).get()
    vol.putVal("min", low(int64)).get()
    let before = vol.stats()
    let sMeta = vol.stat("s").get()
    let maxMeta = vol.stat("max").get()
    check:
      vol.inc("s").error.kind == cowInvalidArg
      vol.inc("i32").error.kind == cowInvalidArg
      vol.inc("max").error.kind == cowInvalidArg
      vol.inc("max", high(int64)).error.kind == cowInvalidArg
      vol.inc("min", -1).error.kind == cowInvalidArg
      vol.inc("min", low(int64)).error.kind == cowInvalidArg
      vol.get("s").get() == "hello"
      vol.readVal("max", int64).get() == high(int64)
      vol.readVal("min", int64).get() == low(int64)
      vol.stat("s").get().version == sMeta.version
      vol.stat("max").get().version == maxMeta.version
      vol.stats().pendingOps == before.pendingOps
      vol.stats().liveKeys == before.liveKeys
      # The extremes themselves are valid sums.
      vol.inc("max", -1).get() == high(int64) - 1
      vol.inc("min", 1).get() == low(int64) + 1
      vol.inc("max", 1).get() == high(int64)

  test "inc is one put op per call: durable on a disk volume, versioned, and refused read-only":
    let dir = getTempDir() / ("nim_cow_inc_disk_" & $getCurrentProcessId())
    wipeVolumeDir(dir).get()
    defer: removeDir(dir) # the wipe keeps the directory and its `.lock`
    block:
      let vol = openVolume(dir).get()
      for _ in 0 ..< 10:
        discard vol.inc("hits").get()
      check:
        vol.stat("hits").get().version == 10'u64
        vol.stats().durableFrameSeq == vol.stats().writtenFrameSeq
      discard vol.crash().get() # durSync: every inc is already durable
      check vol.readVal("hits", int64).get() == 10
      vol.close()
    block:
      let vol = openVolume(dir).get()
      check vol.inc("hits", 5).get() == 15
      vol.close()
    block:
      let ro = openVolumeReadOnly(dir).get()
      check:
        ro.readVal("hits", int64).get() == 15
        ro.inc("hits").error.kind == cowReadOnly
      ro.close()
    block:
      let vol = openVolume(dir, VolumeConfig(durability: durManual)).get()
      discard vol.inc("hits").get()
      check vol.stats().pendingOps == 1
      discard vol.crash().get() # not flushed: the increment is lost
      check vol.readVal("hits", int64).get() == 15
      vol.close()

  test "inc respects maxKeys for a new key":
    let vol = openMemoryVolume(VolumeConfig(durability: durMemory, maxKeys: 1)).get()
    defer: vol.close()
    check:
      vol.inc("a").get() == 1
      vol.inc("b").error.kind == cowFull
      vol.inc("a").get() == 2
      not vol.exists("b").get()

  test "delRange with uint64 and int64 bounds deletes numeric key ranges":
    # The two key types share one byte space (`cowKey`), so each volume here
    # holds keys of one type only.
    let u = openMemoryVolume().get()
    defer: u.close()
    for k in 0'u64 ..< 10'u64:
      u.put(k, $k).get()
    check:
      u.delRange(3'u64, 7'u64).get() == 4
      not u.exists(3'u64).get()
      not u.exists(6'u64).get()
      u.exists(2'u64).get()
      u.exists(7'u64).get()
    var ub: WriteBatch
    ub.delRange(0'u64, 3'u64)
    u.commit(ub).get()
    check:
      not u.exists(0'u64).get()
      not u.exists(2'u64).get()
      u.exists(7'u64).get()
      u.countRange(Opt.none(string), Opt.none(string)).get() == 3

    let i = openMemoryVolume().get()
    defer: i.close()
    for k in -5'i64 .. 5'i64:
      i.put(cowKey(k), $k).get()
    check:
      i.delRange(cowKey(-3'i64), cowKey(2'i64)).get() == 5
      i.exists(cowKey(-4'i64)).get()
      not i.exists(cowKey(-3'i64)).get()
      not i.exists(cowKey(1'i64)).get()
      i.exists(cowKey(2'i64)).get()
    var ib: WriteBatch
    ib.delRange(cowKey(low(int64)), cowKey(-4'i64))
    i.commit(ib).get()
    check:
      not i.exists(cowKey(-5'i64)).get()
      i.exists(cowKey(-4'i64)).get()
      i.countRange(Opt.none(string), Opt.none(string)).get() == 5

  test "cowKeyToU64 and cowKeyToI64 invert cowKey and keep the key order":
    for x in [0'u64, 1'u64, 255'u64, 256'u64, high(uint64) - 1, high(uint64)]:
      check cowKeyToU64(cowKey(x)).get() == x
    for x in [low(int64), -256'i64, -1'i64, 0'i64, 1'i64, high(int64)]:
      check cowKeyToI64(cowKey(x)).get() == x
    check:
      cowKeyToU64("short").error.kind == cowInvalidArg
      cowKeyToI64("123456789").error.kind == cowInvalidArg
    let vol = openMemoryVolume().get()
    defer: vol.close()
    let xs = [5'i64, -1'i64, low(int64), 0'i64, high(int64), -100'i64]
    for x in xs:
      vol.put(cowKey(x), "v").get()
    var got: seq[int64]
    for k in vol.keys():
      got.add(cowKeyToI64(k).get())
    check got == @[low(int64), -100'i64, -1'i64, 0'i64, 5'i64, high(int64)]

  test "exists returns cowClosed on closed volume and cowInvalidArg on nil":
    var nilVol: Volume
    check nilVol.exists("k").error.kind == cowInvalidArg
    let vol = openMemoryVolume().get()
    vol.put("k", "v").get()
    check vol.exists("k").get()
    vol.close()
    check vol.exists("k").error.kind == cowClosed
