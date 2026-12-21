## Example 5: P2P peer directory + pruned cold segment archive combining all
## four `nim-cow` query primitives:
##
## 1. `cow/keyenc` composite sortable keys (`(region ASC, latency ASC)`).
## 2. `cow/index` atomic secondary-indexed `Collection` (single, sparse, and
##    multi-value indexes, crash-atomic `rebuildIndex`, `autoSyncIndexes` +
##    `IndexDef.version` migrations, `forceDelete`, and ZigZag `intersect`).
## 3. `CollectionCursor` / `CollectionIndexCursor` lock-free MVCC snapshot
##    scans (`openPrimaryCursor`, `openIndexCursor` keyset pagination) and
##    zero-decode index counts (`countExact`).
## 4. `cow/zonemap` per-segment min/max range and Bloom filter pruning on cold
##    `SegmentStore` archives via `observeLoc` and store-aware `pruneSegments`.
##
## Run with: `nim c -r examples/peer_and_archive_query.nim`

import std/[os, strformat]
import cow
import cow/[hooks, keyenc, zonemap]

# --- 1. Hot peer directory with atomic secondary indexes -----------------------

type PeerInfo = object
  region: string
  latencyMs: int64
  online: bool
  protocols: seq[string]

proc makePeerIndexes(regionIdxVersion: uint32 = 1'u32): seq[IndexDef[PeerInfo]] =
  @[
    indexDef[PeerInfo](
      "by_region_latency",
      proc(p: PeerInfo): seq[string] {.gcsafe, raises: [].} =
        var e = newKeyEncoder(24)
        e.addString(p.region)
        e.addI64(p.latencyMs)
        @[e.toKey()],
      version = regionIdxVersion,
    ),
    indexDef[PeerInfo](
      "by_online",
      proc(p: PeerInfo): seq[string] {.gcsafe, raises: [].} =
        # A sparse index holds only the peers that are online.
        if p.online: @["1"] else: @[],
    ),
    indexDef[PeerInfo](
      "by_protocol",
      proc(p: PeerInfo): seq[string] {.gcsafe, raises: [].} =
        # A multi-value index holds one entry for each protocol of the peer.
        p.protocols,
    ),
  ]

proc main() =
  let baseDir = getTempDir() / ("cow_example_" & $getCurrentProcessId())
  if dirExists(baseDir): removeDir(baseDir)
  defer:
    if dirExists(baseDir): removeDir(baseDir)

  # Open a disk Volume flushing one WAL frame every 64 ops or 64 KiB, with
  # automatic compaction into `snapshot.cow` once `wal.cow` reaches 256 KiB.
  let volMux = newVolumeMux()
  discard volMux.add(coalescedFlush(maxOps = 64, maxBytes = 64 * 1024), name = "flusher", priority = 0).get()
  let vol = openVolume(
    baseDir / "peers",
    VolumeConfig(
      durability: durManual,
      autoCompactWalBytes: 256 * 1024,
      hooks: volMux.toHooks(),
    ),
  ).get()
  defer: vol.close()

  # `openCollection` encodes each record as an RFC 8949 CBOR map keyed by field
  # name, so added defaultable fields, removed fields, and field reordering
  # decode without a migration; changing a field type requires a custom codec.
  var rebuilt = 0
  block v1Collection:
    let peers = openCollection[PeerInfo](
      vol,
      namespace = "peers",
      indexes = makePeerIndexes(regionIdxVersion = 1'u32),
    ).get()

    # Each put writes the record and its 3 index entries in one atomic commit.
    for i in 0 ..< 300:
      let pk = fmt"peer-{i:04d}"
      let reg = if (i mod 3) == 0: "eu" elif (i mod 3) == 1: "us" else: "ap"
      let online = (i mod 2) == 0
      var protos = @["/mesh/relay/2"]
      if i mod 5 == 0: protos.add("/mesh/store/3")
      if i mod 15 == 0: protos.add("/mesh/filter/2")
      peers.put(
        pk,
        PeerInfo(region: reg, latencyMs: int64(15 + (i * 7) mod 250), online: online, protocols: protos),
      ).get()
    discard vol.flush(sync = true).get()

    # Query A: 3 lowest-latency EU peers via `tupleRange` on the composite prefix.
    let eu = tupleRange(encodeTuple("eu"))
    let fastestEu = peers.queryRange("by_region_latency", eu.startKey, eu.stopKey, limit = 3).get()
    doAssert fastestEu.len == 3
    echo fmt"[Composite index] Fastest EU peer: {fastestEu[0].pk} ({fastestEu[0].val.latencyMs}ms)"

    # Query B: ZigZag intersection of online peers supporting store + filter under 120 ms.
    let match = peers.intersect(
      @[
        eqTerm("by_online", "1"),
        eqTerm("by_protocol", "/mesh/store/3"),
        eqTerm("by_protocol", "/mesh/filter/2"),
      ],
      filter = proc(_: string, p: PeerInfo): bool {.gcsafe, raises: [].} =
        p.latencyMs < 120,
    ).get()
    doAssert match.items.len > 0
    echo fmt"[ZigZag intersect] matched={match.items.len} (seeks={match.stats.seeks}, steps={match.stats.steps})"

    # Query C: stream primary records lock-free via MVCC `CollectionCursor`.
    let cur = peers.openPrimaryCursor().get()
    var streamedCount = 0
    var onlineCount = 0
    var firstPk = ""
    while cur.valid():
      if streamedCount == 0:
        firstPk = cur.key()
      if cur.read().get().online:
        inc onlineCount
      inc streamedCount
      discard cur.next()
    cur.close()
    doAssert streamedCount == 300 and onlineCount == 150 and firstPk == "peer-0000"
    echo fmt"[MVCC CollectionCursor] streamed {streamedCount} records lock-free ({onlineCount} online)"

    # Query D: zero-decode index count + keyset-paginated index cursor.
    doAssert peers.countExact("by_online", "1").get() == 150
    let page = peers.openIndexCursor("by_protocol", lo = "/mesh/store/3", hi = "/mesh/store/4").get()
    var storePeers = 0
    var lastPk = ""
    while page.valid() and storePeers < 10:
      lastPk = page.pk()
      inc storePeers
      discard page.next()
    page.close()
    let rest = peers.queryExact("by_protocol", "/mesh/store/3", afterPk = lastPk).get()
    doAssert storePeers + rest.len == 60
    echo fmt"[Index cursor] first page {storePeers} store peers, {rest.len} more after `{lastPk}`"

    # Rebuild one index (crash-atomic, while the volume stays open).
    rebuilt = peers.rebuildIndex("by_online", flushNow = true).get()
    doAssert rebuilt == 150

  # Change the schema from v1 to v2 after the v1 handle is out of scope.
  let migrated = openCollection[PeerInfo](
    vol,
    namespace = "peers",
    indexes = makePeerIndexes(regionIdxVersion = 2'u32),
    autoSyncIndexes = true,
  ).get()
  doAssert migrated.queryExact("by_online", "1").get().len == 150
  doAssert migrated.forceDelete("peer-0299", flushNow = true).get()
  echo fmt"[Index maintenance] rebuilt={rebuilt}, migrated v1->v2, remaining={migrated.count().get()}"

  # --- 2. Cold segment archive with zone maps and Bloom filters ---------------
  let segs = openSegmentStore(
    baseDir / "archive",
    SegmentStoreConfig(
      hooks: syncOnRotate(syncOnClose = true),
    ),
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
    # Seal each full segment so reopens skip scanning historical `.dat` files.
    if segId < 40'u64:
      segs.sealSegment(segId).get()

  # Sync the active segment before saving zone maps.
  segs.syncSegment(40'u64).get()
  segs.saveZoneMaps(maps, sync = true).get()
  let reloaded = segs.loadZoneMaps().get()

  var q = ZoneQuery(hasMinInt: true, minInt: 20_000, hasMaxInt: true, maxInt: 30_000)
  q.addFieldEq("topic", "/app/1/room-25/proto")
  let candidates = pruneSegments(segs, reloaded, q)
  doAssert 25'u64 in candidates
  doAssert candidates.len <= 2
  echo fmt"[ZoneMap pruning] scanned {candidates.len}/{reloaded.len} cold segments ({candidates})"

  # `closeChecked` surfaces any final flush or sync error; deferred `close()` is a no-op.
  segs.closeChecked().get()
  vol.closeChecked().get()

main()
