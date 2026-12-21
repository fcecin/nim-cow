## Behavioral regression tests mirroring every program under `examples/`.
## Keeps the example files short and readable while asserting all invariants
## they demonstrate (snapshot isolation, reopen durability, CBOR case encoding,
## unique secondary indexes, ZigZag intersection, multi-thread optimistic tx
## conservation, zone-map pruning, hot backup verification, and migrations).

import std/[algorithm, json, os, strformat, strutils, unittest]
import ../cow/[hooks, keyenc, sugar, zonemap]

type
  Ex02Species = enum
    exCattle
    exHen

  Ex02Animal = object
    name, earTag, pasture: string
    case species: Ex02Species
    of exCattle: litersPerDay: float64
    of exHen: eggsPerWeek: int

  Ex05PeerInfo = object
    region: string
    latencyMs: int64
    online: bool
    protocols: seq[string]

proc makeEx05Indexes(regionIdxVersion: uint32 = 1'u32): seq[IndexDef[Ex05PeerInfo]] =
  @[
    indexDef[Ex05PeerInfo](
      "by_region_latency",
      proc(p: Ex05PeerInfo): seq[string] {.gcsafe, raises: [].} =
        var e = newKeyEncoder(24)
        e.addString(p.region)
        e.addI64(p.latencyMs)
        @[e.toKey()],
      version = regionIdxVersion,
    ),
    indexDef[Ex05PeerInfo](
      "by_online",
      proc(p: Ex05PeerInfo): seq[string] {.gcsafe, raises: [].} =
        if p.online: @["1"] else: @[],
    ),
    indexDef[Ex05PeerInfo](
      "by_protocol",
      proc(p: Ex05PeerInfo): seq[string] {.gcsafe, raises: [].} =
        p.protocols,
    ),
  ]

when compileOption("threads"):
  const
    Ex03Accounts = 5
    Ex03Workers = 4
    Ex03TransfersPerWorker = 200

  type Ex03Teller = tuple[vol: Volume, seed: int]

  func ex03Acct(i: int): string = "acct:" & $i

  proc ex03TellerProc(t: Ex03Teller) {.thread.} =
    for n in 0 ..< Ex03TransfersPerWorker:
      let src = (t.seed + n) mod Ex03Accounts
      let dst = (src + 1 + n mod (Ex03Accounts - 1)) mod Ex03Accounts
      t.vol.withTx(tx, maxRetries = 1000):
        let a = tx.readVal(ex03Acct(src), int64).unwrapOrRaise()
        let b = tx.readVal(ex03Acct(dst), int64).unwrapOrRaise()
        if a >= 10:
          tx.putVal(ex03Acct(src), a - 10)
          tx.putVal(ex03Acct(dst), b + 10)

suite "example workflows behavioral regressions":
  test "ex01_basic_kv: durability, snapshot isolation, compact, and reopen files":
    let dir = getTempDir() / ("nim_cow_test_ex01_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    check wipeVolumeDir(dir).isOk

    var compactedSeq = 0'u64
    withVolume(vol, dir):
      vol["eggs"] = "6"
      check vol.put("milk", "2").isOk
      vol.withSnapshot(snap):
        vol["eggs"] = "9"
        check vol[snap, "eggs"] == "6"
        check vol.get("eggs").get() == "9"
      compactedSeq = vol.compact().get()
      check compactedSeq >= 3'u64

    withVolume(vol, dir):
      check vol["eggs"] == "9"
      check vol["milk"] == "2"
      check vol.len == 2
      var files: seq[string]
      for _, path in walkDir(dir):
        files.add(path.extractFilename)
      files.sort()
      check ".lock" in files
      check "snapshot.cow" in files
      check "wal.cow" in files
      check vol.verify().isOk

  test "ex02_collections_cbor: case CBOR, unique index, sequence IDs, and ZigZag intersect":
    withMemoryVolume(vol):
      let herd = openCollection[Ex02Animal](
        vol,
        "herd",
        indexes = [
          indexDef[Ex02Animal]("by_tag", func(a: Ex02Animal): seq[string] = @[a.earTag], unique = true),
          indexDef[Ex02Animal]("by_pasture", func(a: Ex02Animal): seq[string] = @[a.pasture]),
          indexDef[Ex02Animal]("by_species", func(a: Ex02Animal): seq[string] = @[$a.species]),
        ],
      ).get()
      let samples = [
        Ex02Animal(name: "Mimosa", earTag: "BR-01", pasture: "north", species: exCattle, litersPerDay: 21.5),
        Ex02Animal(name: "Estrela", earTag: "BR-02", pasture: "south", species: exCattle, litersPerDay: 18.0),
        Ex02Animal(name: "Pintada", earTag: "BR-03", pasture: "north", species: exHen, eggsPerWeek: 6),
        Ex02Animal(name: "Bonita", earTag: "BR-04", pasture: "north", species: exCattle, litersPerDay: 19.2),
      ]
      for i, a in samples:
        let id = herd.nextSequence().get()
        check id == uint64(i + 1)
        herd[id] = a

      let dup = herd.put(herd.nextSequence().get(), Ex02Animal(name: "Copy", earTag: "BR-01"))
      check dup.isErr
      check dup.error.kind == cowAlreadyExists
      check herd.count().get() == 4

      let northCattle = herd.intersect([
        eqTerm("by_pasture", "north"),
        eqTerm("by_species", $exCattle),
      ]).get()
      check northCattle.items.len == 2
      check cowKeyToU64(northCattle.items[0].pk).get() == 1'u64
      check northCattle.items[0].val.name == "Mimosa"
      check northCattle.items[0].val.litersPerDay == 21.5
      check cowKeyToU64(northCattle.items[1].pk).get() == 4'u64
      check northCattle.items[1].val.name == "Bonita"
      check northCattle.items[1].val.litersPerDay == 19.2

      let j = cowCborToJson(cowEncode(herd[3'u64])).get()
      check j["name"].getStr() == "Pintada"
      check j["earTag"].getStr() == "BR-03"
      check j["pasture"].getStr() == "north"
      check j["species"].getStr() == "exHen"
      check j["eggsPerWeek"].getInt() == 6
      check not j.hasKey("litersPerDay")

  when compileOption("threads"):
    test "ex03_transactions_threads: concurrent withTx preserves balance conservation":
      let dir = getTempDir() / ("nim_cow_test_ex03_" & $getCurrentProcessId())
      defer:
        if dirExists(dir): removeDir(dir)
      check wipeVolumeDir(dir).isOk

      withVolume(vol, dir):
        for i in 0 ..< Ex03Accounts:
          check vol.putVal(ex03Acct(i), 1_000'i64).isOk
        var threads: array[Ex03Workers, Thread[Ex03Teller]]
        for w in 0 ..< Ex03Workers:
          createThread(threads[w], ex03TellerProc, (vol, w))
        joinThreads(threads)

        var total = 0'i64
        for i in 0 ..< Ex03Accounts:
          let bal = vol.readVal(ex03Acct(i), int64).get()
          check bal >= 0'i64
          total += bal
        check total == int64(Ex03Accounts * 1_000)
        let st = vol.stats()
        check st.txCommits == uint64(Ex03Workers * Ex03TransfersPerWorker)
        check st.fsyncCount > 0'u64

      withVolume(vol, dir):
        var reopenedTotal = 0'i64
        for i in 0 ..< Ex03Accounts:
          reopenedTotal += vol.readVal(ex03Acct(i), int64).get()
        check reopenedTotal == int64(Ex03Accounts * 1_000)

  test "ex04_cold_archive: appendAuto rotation, CBOR zone maps, pruning, and hot backup":
    const crops = ["oats", "apples", "rye", "pears"]
    let dir = getTempDir() / ("nim_cow_test_ex04_" & $getCurrentProcessId())
    let backup = dir & "_backup"
    defer:
      if dirExists(dir): removeDir(dir)
      if dirExists(backup): removeDir(backup)
    check wipeSegmentStoreDir(dir).isOk
    if dirExists(backup): removeDir(backup)

    var totalSegs = 0
    withSegmentStore(segs, dir, SegmentStoreConfig(targetSegmentBytes: 16 * 1024)):
      var maps: seq[SegmentZoneMap]
      for day in 0 ..< 10 * 365:
        let year = 2015 + day div 365
        let crop = crops[year mod crops.len]
        let loc = segs.appendAuto($year & " day " & $(day mod 365) & ": " & crop & " 42 kg").get()
        if maps.len == 0 or maps[^1].segId != loc.segId:
          maps.add(initZoneMap(loc.segId, [(field: "crop", expectedItems: 8, fpRate: 0.01)]))
        maps[^1].observeLoc(loc)
        maps[^1].observeInt(year)
        maps[^1].observeField("crop", crop)

      check segs.saveZoneMaps(maps).isOk
      let loadedMaps = segs.loadZoneMaps().get()
      totalSegs = segs.listSegments().len
      check totalSegs > 5
      check loadedMaps.len == totalSegs

      var q = ZoneQuery(hasMinInt: true, minInt: 2020, hasMaxInt: true, maxInt: 2024)
      q.addFieldEq("crop", "rye")
      let candidates = segs.pruneSegments(loadedMaps, q)
      check candidates.len > 0
      check candidates.len < totalSegs

      var ryeDays = 0
      for segId in candidates:
        for rec in segs.records(segId):
          let line = cowString(rec.data)
          if parseInt(line[0 .. 3]) >= 2020 and ": rye " in line:
            inc ryeDays
      # Years 2020..2024: only 2022 satisfies year mod 4 == 2 ("rye").
      check ryeDays == 365

      let report = segs.backupTo(backup).get()
      check report.segmentsBackedUp == totalSegs
      check report.totalBytes > 0'u64

    withSegmentStore(copy, backup):
      let vr = copy.verify().get()
      check vr.recordsChecked == 10'u64 * 365'u64
      check copy.listSegments().len == totalSegs

  test "peer_and_archive_query: composite keys, intersect, cursors, v1->v2 migration, and zone maps":
    let baseDir = getTempDir() / ("nim_cow_test_ex05_" & $getCurrentProcessId())
    if dirExists(baseDir): removeDir(baseDir)
    defer:
      if dirExists(baseDir): removeDir(baseDir)

    let volMux = newVolumeMux()
    check volMux.add(coalescedFlush(maxOps = 64, maxBytes = 64 * 1024), name = "flusher", priority = 0).isOk
    let vol = openVolume(
      baseDir / "peers",
      VolumeConfig(
        durability: durManual,
        autoCompactWalBytes: 256 * 1024,
        hooks: volMux.toHooks(),
      ),
    ).get()
    defer: vol.close()

    block v1Collection:
      let peers = openCollection[Ex05PeerInfo](
        vol,
        namespace = "peers",
        indexes = makeEx05Indexes(regionIdxVersion = 1'u32),
      ).get()
      for i in 0 ..< 300:
        let pk = fmt"peer-{i:04d}"
        let reg = if (i mod 3) == 0: "eu" elif (i mod 3) == 1: "us" else: "ap"
        let online = (i mod 2) == 0
        var protos = @["/mesh/relay/2"]
        if i mod 5 == 0: protos.add("/mesh/store/3")
        if i mod 15 == 0: protos.add("/mesh/filter/2")
        check peers.put(
          pk,
          Ex05PeerInfo(region: reg, latencyMs: int64(15 + (i * 7) mod 250), online: online, protocols: protos),
        ).isOk
      check vol.flush(sync = true).isOk

      let eu = tupleRange(encodeTuple("eu"))
      let fastestEu = peers.queryRange("by_region_latency", eu.startKey, eu.stopKey, limit = 3).get()
      check fastestEu.len == 3
      check fastestEu[0].val.region == "eu"
      check fastestEu[0].val.latencyMs <= fastestEu[1].val.latencyMs
      check fastestEu[1].val.latencyMs <= fastestEu[2].val.latencyMs

      let match = peers.intersect(
        @[
          eqTerm("by_online", "1"),
          eqTerm("by_protocol", "/mesh/store/3"),
          eqTerm("by_protocol", "/mesh/filter/2"),
        ],
        filter = proc(_: string, p: Ex05PeerInfo): bool {.gcsafe, raises: [].} =
          p.latencyMs < 120,
      ).get()
      check match.items.len > 0
      for hit in match.items:
        check hit.val.online
        check "/mesh/store/3" in hit.val.protocols
        check "/mesh/filter/2" in hit.val.protocols
        check hit.val.latencyMs < 120

      let cur = peers.openPrimaryCursor().get()
      var streamed = 0
      var onlineCount = 0
      var firstPk = ""
      while cur.valid():
        if streamed == 0:
          firstPk = cur.key()
        if cur.read().get().online:
          inc onlineCount
        inc streamed
        discard cur.next()
      cur.close()
      check streamed == 300
      check onlineCount == 150
      check firstPk == "peer-0000"

      check peers.countExact("by_online", "1").get() == 150
      let page = peers.openIndexCursor("by_protocol", lo = "/mesh/store/3", hi = "/mesh/store/4").get()
      var storePeers = 0
      var lastPk = ""
      while page.valid() and storePeers < 10:
        lastPk = page.pk()
        inc storePeers
        discard page.next()
      page.close()
      let rest = peers.queryExact("by_protocol", "/mesh/store/3", afterPk = lastPk).get()
      check storePeers == 10
      check storePeers + rest.len == 60
      check peers.rebuildIndex("by_online", flushNow = true).get() == 150

    let migrated = openCollection[Ex05PeerInfo](
      vol,
      namespace = "peers",
      indexes = makeEx05Indexes(regionIdxVersion = 2'u32),
      autoSyncIndexes = true,
    ).get()
    check migrated.queryExact("by_online", "1").get().len == 150
    check migrated.forceDelete("peer-0299", flushNow = true).get()
    check migrated.count().get() == 299
    check migrated.verifyCollection().isOk

    let segs = openSegmentStore(
      baseDir / "archive",
      SegmentStoreConfig(hooks: syncOnRotate(syncOnClose = true)),
    ).get()
    defer: segs.close()

    var maps: seq[SegmentZoneMap]
    for segId in 1'u64 .. 40'u64:
      var zm = initZoneMap(segId, @[(field: "topic", expectedItems: 25, fpRate: 0.01)])
      for j in 0 ..< 25:
        let ts = int64(segId) * 1000 + int64(j) * 10
        let topic = fmt"/app/1/room-{segId}/proto"
        let loc = segs.append(segId, cowBytes(fmt"{ts}|{topic}|hello")).get()
        zm.observeLoc(loc)
        zm.observeInt(ts)
        zm.observeField("topic", topic)
      maps.add(zm)
      if segId < 40'u64:
        check segs.sealSegment(segId).isOk

    check segs.syncSegment(40'u64).isOk
    check segs.saveZoneMaps(maps, sync = true).isOk
    let reloaded = segs.loadZoneMaps().get()
    check reloaded.len == 40

    var q = ZoneQuery(hasMinInt: true, minInt: 20_000, hasMaxInt: true, maxInt: 30_000)
    q.addFieldEq("topic", "/app/1/room-25/proto")
    let candidates = pruneSegments(segs, reloaded, q)
    check 25'u64 in candidates
    check candidates.len <= 2

    check segs.closeChecked().isOk
    check vol.closeChecked().isOk
