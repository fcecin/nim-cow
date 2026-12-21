## Reproducible benchmark suite for `nim-cow`, reporting throughput, p50/p99
## latency, and per-key RAM overhead.
##
## Run via `nimble bench`, or:
## `nim c -r -d:release --threads:on --path:. benchmarks/bench_cow.nim [--markdown]`
##
## `--markdown` formats results as Markdown tables.
##
## Disk benchmarks write to a fresh directory under `COW_BENCH_DIR` (defaulting
## to the OS temp directory, `TMPDIR` on POSIX). The header reports the mount's
## filesystem type: on `tmpfs` (e.g., `/dev/shm`), `fsync` performs no storage
## I/O, so disk rows reflect CPU overhead rather than device latency. Point
## `COW_BENCH_DIR` at a real filesystem to measure disk latency.
##
## Each latency sample spans consecutive lap endpoints, so samples sum to the
## total loop time and include one clock read (reported in the header).

import std/[atomics, bitops, math, monotimes, os, osproc, strformat, strutils, times, typedthreads]
from std/unicode import runeLen
import cow

when defined(linux):
  import std/posix

# --- Latency histogram ---------------------------------------------------------

const
  SubBucketBits = 5
  SubBuckets = 1 shl SubBucketBits ## 32 linear steps in each power of two: about 3% resolution.
  BucketCount = (64 - SubBucketBits + 1) * SubBuckets

type
  LatencyHist = object
    ## Log-linear histogram of nanosecond samples. It has a fixed size, so a
    ## worker thread can fill its own histogram and the main thread can merge
    ## it after `joinThread`.
    counts: array[BucketCount, uint64]
    total: uint64

  OpTimer = object
    ## A lap timer. `lap` adds the time since the previous lap to `hist`.
    start, prev: MonoTime
    hist: LatencyHist

func bucketOf(ns: int64): int {.inline.} =
  let v = uint64(max(ns, 0'i64))
  if v < uint64(SubBuckets):
    return int(v)
  let shift = fastLog2(v) - SubBucketBits
  (shift + 1) * SubBuckets + int((v shr shift) and uint64(SubBuckets - 1))

func bucketLow(i: int): uint64 =
  if i < SubBuckets:
    return uint64(i)
  let shift = i div SubBuckets - 1
  uint64(SubBuckets + i mod SubBuckets) shl shift

func bucketWidth(i: int): uint64 =
  if i < SubBuckets: 1'u64 else: 1'u64 shl (i div SubBuckets - 1)

proc add(h: var LatencyHist, ns: int64) {.inline.} =
  inc h.counts[bucketOf(ns)]
  inc h.total

proc merge(h: var LatencyHist, other: LatencyHist) =
  for i in 0 ..< BucketCount:
    h.counts[i] += other.counts[i]
  h.total += other.total

func percentile(h: LatencyHist, q: float64): float64 =
  ## Returns the middle of the bucket that holds the sample of rank `q`.
  if h.total == 0'u64:
    return 0.0
  let rank = max(1'u64, uint64(ceil(q * float64(h.total))))
  var seen = 0'u64
  for i in 0 ..< BucketCount:
    seen += h.counts[i]
    if seen >= rank:
      let w = bucketWidth(i)
      return float64(bucketLow(i)) + (if w > 1'u64: float64(w) / 2.0 else: 0.0)
  0.0

proc startTimer(): OpTimer =
  result.start = getMonoTime()
  result.prev = result.start

proc lap(t: var OpTimer) {.inline.} =
  let now = getMonoTime()
  t.hist.add(inNanoseconds(now - t.prev))
  t.prev = now

func elapsedNs(t: OpTimer): float64 =
  float64(inNanoseconds(t.prev - t.start))

# --- Report ----------------------------------------------------------------------

type
  OpRow = object
    name: string
    opsSec: float64
    p50, p99: float64 ## Nanoseconds. `0` means that the row has no latency.
    mibSec: float64 ## `0` means that the row has no byte rate.
    note: string

  RamRow = object
    name: string
    keys: int
    ramPerKey: float64 ## `CowStats.estimatedRamBytes / keys`.
    dataPerKey: float64 ## Key and value bytes of each key.
    rssPerKey: float64 ## Growth of the process RSS / keys. `-1` means not known.

var
  markdown = false
  opRows: seq[OpRow]
  ramRows: seq[RamRow]

func fmtNs(ns: float64): string =
  if ns <= 0.0: "-"
  elif ns < 1_000.0: $int64(round(ns)) & " ns"
  elif ns < 1_000_000.0: &"{ns / 1e3:.1f} µs"
  else: &"{ns / 1e6:.2f} ms"

func fmtInt(x: float64): string =
  $int64(round(x))

func fmtCount(x: float64): string =
  ## Formats a rounded integer with `,` thousands separators.
  let n = int64(round(x))
  let neg = n < 0'i64
  let s = if neg: $(if n == low(int64): uint64(high(int64)) + 1'u64 else: uint64(-n)) else: $n
  var i = s.len
  while i > 3:
    i -= 3
    result = "," & s[i ..< i + 3] & result
  result = (if neg: "-" else: "") & s[0 ..< i] & result

func padL(s: string, w: int): string =
  repeat(' ', max(0, w - s.runeLen)) & s

func padR(s: string, w: int): string =
  s & repeat(' ', max(0, w - s.runeLen))

proc section(title: string) =
  if not markdown:
    echo "\n--- ", title, " ---"

proc reportRow(
    name: string, ops: int, elapsedNs: float64, hist: LatencyHist, totalBytes = 0'u64, note = ""
) =
  ## Records and prints one benchmark row. Single-call operations report their
  ## duration in `note` without ops/s or percentiles.
  let secs = max(elapsedNs / 1e9, 1e-9)
  var row = OpRow(name: name, note: note)
  if ops > 1:
    row.opsSec = float64(ops) / secs
  else:
    row.note = "one call: " & fmtNs(elapsedNs) & (if note.len > 0: ", " & note else: "")
  if hist.total > 1'u64:
    row.p50 = hist.percentile(0.50)
    row.p99 = hist.percentile(0.99)
  if totalBytes > 0'u64:
    row.mibSec = (float64(totalBytes) / (1024.0 * 1024.0)) / secs
  opRows.add(row)
  if not markdown:
    let mib = if row.mibSec > 0.0: &"{row.mibSec:.1f} MiB/s" else: ""
    let rate = if row.opsSec > 0.0: fmtCount(row.opsSec) else: "-"
    echo padR(name, 46), padL(rate, 13), " ops/s",
      padL(fmtNs(row.p50), 11), " p50", padL(fmtNs(row.p99), 11), " p99",
      padL(mib, 15), (if row.note.len > 0: "  " & row.note else: "")

proc report(name: string, ops: int, t: OpTimer, totalBytes = 0'u64, note = "") =
  reportRow(name, ops, t.elapsedNs, t.hist, totalBytes = totalBytes, note = note)

proc reportReaders(name: string, reads: uint64, hist: LatencyHist, ns: float64, note = "") =
  reportRow(name, int(reads), ns, hist, note = note)

# --- Environment -------------------------------------------------------------------

proc cpuModel(): string =
  when defined(linux):
    try:
      for line in lines("/proc/cpuinfo"):
        if line.startsWith("model name"):
          return line.split(':', 1)[1].strip()
    except IOError, OSError:
      discard
  "unknown CPU"

proc osRelease(): string =
  when defined(linux):
    try:
      return "Linux " & readFile("/proc/sys/kernel/osrelease").strip()
    except IOError, OSError:
      discard
  hostOS

proc fsTypeOf(path: string): string =
  ## Returns the filesystem type of the mount that holds `path` (Linux only).
  when defined(linux):
    var best = ""
    var bestType = "unknown"
    try:
      for line in lines("/proc/mounts"):
        let f = line.split(' ')
        if f.len < 3:
          continue
        let mnt = f[1].replace("\\040", " ")
        let under = path == mnt or path.startsWith(if mnt.endsWith("/"): mnt else: mnt & "/")
        if under and mnt.len >= best.len:
          best = mnt
          bestType = f[2]
    except IOError, OSError:
      discard
    return bestType
  else:
    "unknown"

proc rssBytes(): int64 =
  ## Returns the resident set size of the process, or `-1` when it is not known.
  when defined(linux):
    try:
      let f = readFile("/proc/self/statm").splitWhitespace()
      return parseBiggestInt(f[1]) * int64(sysconf(SC_PAGESIZE))
    except IOError, OSError, ValueError, IndexDefect:
      discard
  -1

const mmName =
  when defined(gcOrc): "orc"
  elif defined(gcAtomicArc): "atomicArc"
  elif defined(gcArc): "arc"
  else: "other"

const threadsFlag = if compileOption("threads"): "on" else: "off"

const buildMode =
  when defined(danger): "-d:danger"
  elif defined(release): "-d:release"
  else: "debug"

proc timerCostNs(): float64 =
  ## Returns the p50 of an empty lap, which is the cost of the clock read in
  ## each latency sample.
  var t = startTimer()
  for _ in 0 ..< 200_000:
    t.lap()
  t.hist.percentile(0.50)

# --- Thread workers ------------------------------------------------------------------

type
  ConcReaderArg = object
    vol: Volume
    go: ptr Atomic[bool]
    stop: ptr Atomic[bool]
    ready: ptr Atomic[int]
    reads: ptr Atomic[uint64]
    hist: ptr LatencyHist

  GroupWriterArg = object
    vol: Volume
    tid: int
    iters: int
    okCount: ptr Atomic[uint64]
    hist: ptr LatencyHist

  SegReaderArg = object
    store: SegmentStore
    locsPtr: ptr UncheckedArray[SegmentLoc]
    locsLen: int
    iters: int
    tid: int
    okCount: ptr Atomic[uint64]
    hist: ptr LatencyHist

  SegConcReaderArg = object
    store: SegmentStore
    locsPtr: ptr UncheckedArray[SegmentLoc]
    locsLen: int
    tid: int
    go: ptr Atomic[bool]
    stop: ptr Atomic[bool]
    ready: ptr Atomic[int]
    reads: ptr Atomic[uint64]
    hist: ptr LatencyHist

# `Volume` and `SegmentStore` are atomic-refcounted handles to libc memory, so
# each thread gets its own copy of the handle through its thread argument.

proc concReaderWorker(a: ConcReaderArg) {.thread, gcsafe.} =
  var n = 0'u64
  discard a.ready[].fetchAdd(1, moRelease)
  while not a.go[].load(moAcquire):
    sleep(0)
  var t = startTimer()
  while not a.stop[].load(moAcquire):
    if a.vol.get("k" & $(n and 1023'u64)).isOk:
      inc n
    t.lap()
  discard a.reads[].fetchAdd(n, moRelaxed)
  a.hist[] = t.hist

proc groupWriterWorker(a: GroupWriterArg) {.thread, gcsafe.} =
  var ok = 0'u64
  var t = startTimer()
  for i in 0 ..< a.iters:
    if a.vol.put("gw" & $a.tid & ":" & $i, "durable-val").isOk:
      inc ok
    t.lap()
  discard a.okCount[].fetchAdd(ok, moRelaxed)
  a.hist[] = t.hist

proc segReaderWorker(a: SegReaderArg) {.thread, gcsafe.} =
  var ok = 0'u64
  var idx = a.tid * 997
  var t = startTimer()
  for _ in 0 ..< a.iters:
    if a.store.read(a.locsPtr[idx mod a.locsLen]).isOk:
      inc ok
    idx += 7
    t.lap()
  discard a.okCount[].fetchAdd(ok, moRelaxed)
  a.hist[] = t.hist

proc segConcReaderWorker(a: SegConcReaderArg) {.thread, gcsafe.} =
  var n = 0'u64
  var idx = a.tid * 997
  discard a.ready[].fetchAdd(1, moRelease)
  while not a.go[].load(moAcquire):
    sleep(0)
  var t = startTimer()
  while not a.stop[].load(moAcquire):
    if a.store.read(a.locsPtr[idx mod a.locsLen]).isOk:
      inc n
    idx += 7
    t.lap()
  discard a.reads[].fetchAdd(n, moRelaxed)
  a.hist[] = t.hist

# --- Benchmarks ------------------------------------------------------------------------

const
  MinWriterOps = 200
  MinWriterNs = 200_000_000'i64 ## The writer of a reader benchmark runs for at least 200 ms.

proc waitReady(ready: var Atomic[int], n: int) =
  ## Waits until `n` reader threads run, so that the writer loop measures
  ## readers that are already in their loop.
  while ready.load(moAcquire) < n:
    sleep(0)

func writerDone(t: OpTimer, ops: int): bool =
  ops >= MinWriterOps and inNanoseconds(t.prev - t.start) >= MinWriterNs

type
  BenchPod = object
    id: uint64
    ts: int64
    score: int32
    flags: uint32

  BenchPeer = object
    region: string
    tier: string
    score: uint32
    note: string

proc peerIndexes(): seq[IndexDef[BenchPeer]] =
  @[
    indexDef[BenchPeer]("by_region", func(p: BenchPeer): seq[string] = @[p.region]),
    indexDef[BenchPeer]("by_tier", func(p: BenchPeer): seq[string] = @[p.tier]),
  ]

const
  regions = ["us", "eu", "ap", "sa"]
  tiers = ["free", "pro", "gold"]

type RamCase = enum
  rcVolumeU64 = "volume-u64"
  rcVolumeString = "volume-string"
  rcCollection = "collection"

proc measureRamCase(c: RamCase): RamRow =
  ## Fills a new RAM volume and returns the RAM that each key or record uses.
  let rss0 = rssBytes()
  let v = openMemoryVolume().get()
  defer: v.close()
  var rows = 0
  case c
  of rcVolumeU64:
    result.name = "Volume: uint64 key (8 B), 32 B value"
    rows = 1_000_000
    let val = repeat('v', 32)
    for i in 0 ..< rows:
      v.put(uint64(i), val).get()
  of rcVolumeString:
    result.name = "Volume: string key (24 B), 128 B value"
    rows = 1_000_000
    let val = repeat('v', 128)
    for i in 0 ..< rows:
      v.put("key:" & align($i, 20, '0'), val).get()
  of rcCollection:
    result.name = "Collection: 4-field record, 2 indexes"
    rows = 200_000
    let col = openCollection[BenchPeer](v, "peers", indexes = peerIndexes()).get()
    for i in 0 ..< rows:
      col.put(
        uint64(i),
        BenchPeer(region: regions[i mod 4], tier: tiers[i mod 3], score: uint32(i), note: "peer"),
      ).get()
  let rss1 = rssBytes()
  let st = v.stats()
  # Count the key bytes of every live key. For a collection, these are the
  # primary keys, the index entries and the catalog.
  var keyBytes = 0
  let cur = v.openCursor().get()
  while cur.valid():
    keyBytes += cur.key().len
    discard cur.next()
  cur.close()
  result.keys = rows
  result.ramPerKey = float64(st.estimatedRamBytes) / float64(rows)
  result.dataPerKey = float64(uint64(keyBytes) + st.liveBytes) / float64(rows)
  result.rssPerKey = if rss0 >= 0 and rss1 >= rss0: float64(rss1 - rss0) / float64(rows) else: -1.0

proc ramRowInChild(c: RamCase): RamRow =
  ## Runs `measureRamCase` in a fresh child process so RSS growth is not masked
  ## by free pages left over from an earlier case.
  let output = execProcess(getAppFilename(), args = ["--ram-case=" & $c], options = {})
  for line in output.splitLines():
    let f = line.split('\t')
    if f.len == 6 and f[0] == "RAMROW":
      return RamRow(
        name: f[1],
        keys: parseInt(f[2]),
        ramPerKey: parseFloat(f[3]),
        dataPerKey: parseFloat(f[4]),
        rssPerKey: parseFloat(f[5]),
      )
  raise newException(ValueError, "RAM case " & $c & " gave no result:\n" & output)

proc benchRamPerKey() =
  section "1. RAM per key (CowStats.estimatedRamBytes and process RSS)"
  for c in RamCase:
    ramRows.add(ramRowInChild(c))
  if not markdown:
    echo padR("", 46), padL("keys", 11), padL("RAM/key", 12), padL("key+value", 12), padL("RSS/key", 12)
    for r in ramRows:
      echo padR(r.name, 46), padL(fmtCount(float64(r.keys)), 11),
        padL(&"{r.ramPerKey:.1f} B", 12), padL(&"{r.dataPerKey:.1f} B", 12),
        padL(if r.rssPerKey >= 0.0: &"{r.rssPerKey:.1f} B" else: "-", 12)

proc benchVolumeRam() =
  section "2. Volume in RAM: writes, reads, snapshots, codec and transactions"
  let v = openMemoryVolume().get()
  defer: v.close()

  let val64 = repeat('a', 64)
  let val4k = repeat('b', 4096)

  block:
    let n = 200_000
    var t = startTimer()
    for i in 0 ..< n:
      v.put(uint64(i and 4095), val64).get()
      t.lap()
    report("Volume.put (64 B)", n, t, uint64(n) * 64'u64)

  block:
    let n = 50_000
    var t = startTimer()
    for i in 0 ..< n:
      v.put(uint64(10_000 + (i and 1023)), val4k).get()
      t.lap()
    report("Volume.put (4 KiB)", n, t, uint64(n) * 4096'u64)

  block:
    let n = 200_000
    var acc = 0
    var t = startTimer()
    for i in 0 ..< n:
      acc += v.get(uint64(i and 4095)).get().len
      t.lap()
    doAssert acc == n * 64
    report("Volume.get (64 B, CRC32C check)", n, t, uint64(n) * 64'u64)

  let h4k = v.lookup(10_000'u64).get()
  block:
    let n = 200_000
    var acc = 0
    var t = startTimer()
    for _ in 0 ..< n:
      v.readView(h4k, proc(d: openArray[byte]) {.gcsafe, raises: [].} =
        acc += d.len
      ).get()
      t.lap()
    doAssert acc == n * 4096
    report("Volume.readView (4 KiB, zero-copy)", n, t, uint64(n) * 4096'u64)

  # In-place patch of an unshared block, then a Copy-on-Write patch of blocks
  # that a snapshot holds.
  block:
    let delta = cowBytes("PATCHED!")
    let n = 100_000
    let beforeInPlace = v.stats().inPlacePatches
    var t = startTimer()
    for _ in 0 ..< n:
      discard v.patch(10_000'u64, 16, delta).get()
      t.lap()
    doAssert v.stats().inPlacePatches - beforeInPlace == uint64(n)
    report("Volume.patch in place (4 KiB block)", n, t)

    let nCow = 5_000
    let baseKey = 200_000'u64
    for i in 0 ..< nCow:
      v.put(baseKey + uint64(i), val4k).get()
    let snap = v.snapshot().get()
    let beforeCow = v.stats().cowCopies
    var tc = startTimer()
    for i in 0 ..< nCow:
      discard v.patch(baseKey + uint64(i), 16, delta).get()
      tc.lap()
    doAssert v.stats().cowCopies - beforeCow == uint64(nCow)
    v.releaseSnapshot(snap).get()
    report("Volume.patch copy-on-write (4 KiB block)", nCow, tc)

  block:
    let n = 200_000
    var t = startTimer()
    for _ in 0 ..< n:
      let s = v.snapshot().get()
      discard v.lookupAt(s, 10_000'u64).get()
      v.releaseSnapshot(s).get()
      t.lap()
    report("Volume.snapshot + lookupAt + release", n, t)

  block:
    let n = 200_000
    var t = startTimer()
    for _ in 0 ..< n:
      discard v.inc("counter").get()
      t.lap()
    doAssert v.get("counter").isOk
    report("Volume.inc (int64 counter)", n, t)

  block:
    let pod = BenchPod(id: 7'u64, ts: 123456'i64, score: 99'i32, flags: 3'u32)
    let n = 100_000
    var t = startTimer()
    for _ in 0 ..< n:
      v.putVal("pod", pod).get()
      doAssert v.readVal("pod", BenchPod).get().id == 7'u64
      t.lap()
    report("Volume.putVal + readVal (24 B POD)", n, t)

    let peer = BenchPeer(region: "eu-west", tier: "gold", score: 420'u32, note: "active-relay")
    var tc = startTimer()
    for _ in 0 ..< n:
      let enc = cowEncode(peer)
      doAssert cowDecode[BenchPeer](enc).get().score == 420'u32
      tc.lap()
    report("cowEncode + cowDecode (4-field CBOR map)", n, tc)

  block:
    v.putVal("acct:a", 100_000'i64).get()
    v.putVal("acct:b", 0'i64).get()
    let n = 50_000
    var t = startTimer()
    for _ in 0 ..< n:
      v.transact(proc(tx: VolumeTx): Result[void, CowError] {.gcsafe.} =
        let a = ?tx.readVal("acct:a", int64)
        let b = ?tx.readVal("acct:b", int64)
        tx.putVal("acct:a", a - 1)
        tx.putVal("acct:b", b + 1)
        ok()
      ).get()
      t.lap()
    report("Volume.transact (2-key transfer)", n, t)

  block:
    let sv = openMemoryVolume().get()
    defer: sv.close()
    for i in 0 ..< 1000:
      sv.put("item:" & align($i, 4, '0'), "v").get()
    let n = 2_000
    var t = startTimer()
    for _ in 0 ..< n:
      doAssert sv.scanRange("item:0000", "item:1000").get().len == 1000
      t.lap()
    report("Volume.scanRange (1,000 keys)", n, t)

proc benchVolumeDisk(baseDir: string) =
  section "3. Volume on disk: durable writes, group commit, compact() and readers"
  # With the default `durSync`, each put writes and syncs its WAL frame before RAM changes.
  block:
    let d = baseDir / "vol_sync"
    let v = openVolume(d).get()
    defer: v.close()
    let n = 1_000
    var t = startTimer()
    for i in 0 ..< n:
      v.put("k" & $(i and 255), "payload-64-bytes-0123456789abcdef0123456789abcdef0123456789ab").get()
      t.lap()
    report("Volume.put durSync (1 thread)", n, t, note = &"fsync calls: {v.stats().fsyncCount}")

  # With `durBuffered`, each put writes its WAL frame before RAM changes, without a sync.
  block:
    let d = baseDir / "vol_buffered"
    let v = openVolume(d, VolumeConfig(durability: durBuffered)).get()
    defer: v.close()
    let n = 20_000
    var t = startTimer()
    for i in 0 ..< n:
      v.put("k" & $(i and 255), "payload-64-bytes-0123456789abcdef0123456789abcdef0123456789ab").get()
      t.lap()
    report("Volume.put durBuffered (1 thread)", n, t)

  # 8 writer threads on one `durSync` volume share each `fsync` (group commit).
  block:
    let d = baseDir / "vol_gc"
    let v = openVolume(d).get()
    defer: v.close()
    const
      GcThreads = 8
      GcPerThread = 250
    var okCount: Atomic[uint64]
    okCount.store(0'u64, moRelease)
    var hists: array[GcThreads, LatencyHist]
    var thrs: array[GcThreads, Thread[GroupWriterArg]]
    let f0 = v.stats().fsyncCount
    var t = startTimer()
    for i in 0 ..< GcThreads:
      createThread(thrs[i], groupWriterWorker, GroupWriterArg(
        vol: v, tid: i, iters: GcPerThread, okCount: addr okCount, hist: addr hists[i]
      ))
    for i in 0 ..< GcThreads:
      joinThread(thrs[i])
    t.prev = getMonoTime()
    doAssert okCount.load(moAcquire) == uint64(GcThreads * GcPerThread)
    for h in hists:
      t.hist.merge(h)
    let fsyncs = v.stats().fsyncCount - f0
    report("Volume.put durSync (8 threads, group commit)", GcThreads * GcPerThread, t,
      note = &"fsync calls: {fsyncs}")

  # A streaming `compact()` of a 10 MiB volume.
  block:
    let d = baseDir / "vol_compact"
    let v = openVolume(d, VolumeConfig(durability: durManual)).get()
    defer: v.close()
    let blk = repeat('z', 1024)
    for i in 0 ..< 10_000:
      v.put("k" & align($i, 5, '0'), blk).get()
    discard v.flush(sync = false).get()
    var t = startTimer()
    discard v.compact().get()
    t.lap()
    report("Volume.compact() (10,000 x 1 KiB)", 1, t, 10_000'u64 * 1024'u64)

  # 4 reader threads while one writer writes durable frames.
  block:
    let d = baseDir / "vol_conc"
    let v = openVolume(d, VolumeConfig(durability: durBuffered)).get()
    defer: v.close()
    for i in 0 ..< 1024:
      v.put("k" & $i, "value-" & $i).get()
    v.sync().get()
    var go, stop: Atomic[bool]
    var reads: Atomic[uint64]
    var ready: Atomic[int]
    go.store(false, moRelease)
    stop.store(false, moRelease)
    reads.store(0'u64, moRelease)
    ready.store(0, moRelease)
    var hists: array[4, LatencyHist]
    var thr: array[4, Thread[ConcReaderArg]]
    for i in 0 ..< 4:
      createThread(thr[i], concReaderWorker, ConcReaderArg(
        vol: v, go: addr go, stop: addr stop, reads: addr reads, ready: addr ready, hist: addr hists[i]
      ))
    waitReady(ready, 4)
    var n = 0
    go.store(true, moRelease)
    var tw = startTimer()
    while not tw.writerDone(n):
      v.put("w" & $(n and 1023), "syncing-val").get()
      v.sync().get()
      tw.lap()
      inc n
    stop.store(true, moRelease)
    for i in 0 ..< 4:
      joinThread(thr[i])
    var readHist: LatencyHist
    for h in hists:
      readHist.merge(h)
    report("Writer put + sync() with 4 readers", n, tw)
    reportReaders("4 readers get() during writer syncs", reads.load(moAcquire), readHist, tw.elapsedNs)

proc benchCollections() =
  section "4. Collection[T]: secondary indexes and ZigZag intersect"
  let v = openMemoryVolume().get()
  defer: v.close()
  let col = openCollection[BenchPeer](v, "peers", indexes = peerIndexes()).get()

  let n = 20_000
  block:
    var t = startTimer()
    for i in 0 ..< n:
      col.put(
        "p" & align($i, 5, '0'),
        BenchPeer(region: regions[i mod 4], tier: tiers[i mod 3], score: uint32(i), note: "peer"),
      ).get()
      t.lap()
    report("Collection.put (2 secondary indexes)", n, t)

  block:
    let bv = openMemoryVolume().get()
    defer: bv.close()
    let bcol = openCollection[BenchPeer](bv, "peers_batch", indexes = peerIndexes()).get()
    let batchSize = 100
    var items = newSeq[(string, BenchPeer)](batchSize)
    var t = startTimer()
    for b in 0 ..< n div batchSize:
      for j in 0 ..< batchSize:
        let idx = b * batchSize + j
        items[j] = (
          "p" & align($idx, 5, '0'),
          BenchPeer(region: regions[idx mod 4], tier: tiers[idx mod 3], score: uint32(idx), note: "peer"),
        )
      bcol.putBatch(items).get()
      t.lap()
    report("Collection.putBatch (100 records, 2 indexes)", n div batchSize, t,
      note = fmtCount(float64(n) / max(t.elapsedNs / 1e9, 1e-9)) & " records/s")

  block:
    let qn = 20_000
    var t = startTimer()
    for i in 0 ..< qn:
      doAssert col.get("p" & align($(i mod n), 5, '0')).isOk
      t.lap()
    report("Collection.get (primary key)", qn, t)

  block:
    let qn = 5_000
    var t = startTimer()
    for _ in 0 ..< qn:
      doAssert col.queryExact("by_region", "eu", limit = 20).get().len == 20
      t.lap()
    report("Collection.queryExact (limit = 20)", qn, t)

    var ti = startTimer()
    for _ in 0 ..< qn:
      let res = col.intersect([
        eqTerm("by_region", "eu"),
        eqTerm("by_tier", "gold"),
      ], limit = 20).get()
      doAssert res.items.len == 20
      ti.lap()
    report("Collection.intersect (2 terms, limit = 20)", qn, ti)

proc benchSegmentStore(baseDir: string) =
  section "5. SegmentStore cold archive on disk"
  let d = baseDir / "segs"
  # This target size gives about 16 segments of 256 B records.
  let s = openSegmentStore(d, SegmentStoreConfig(targetSegmentBytes: 384 * 1024)).get()
  defer: s.close()

  let payload = repeat('x', 256)
  let nApp = 20_000
  var locs = newSeqOfCap[SegmentLoc](nApp)
  block:
    var t = startTimer()
    for _ in 0 ..< nApp:
      locs.add(s.appendAuto(payload).get())
      t.lap()
    report("SegmentStore.appendAuto (256 B)", nApp, t, uint64(nApp) * 256'u64,
      note = &"{s.listSegments().len} segments")
  for segId in s.listSegments():
    if not s.hasIndex(segId):
      s.syncSegment(segId).get()

  block:
    let nRd = 50_000
    var t = startTimer()
    for i in 0 ..< nRd:
      doAssert s.read(locs[(i * 7919) mod locs.len]).isOk
      t.lap()
    report("SegmentStore.read (256 B, 1 thread)", nRd, t, uint64(nRd) * 256'u64)

  block:
    let perThr = 50_000
    var okCount: Atomic[uint64]
    okCount.store(0'u64, moRelease)
    var hists: array[4, LatencyHist]
    var thrs: array[4, Thread[SegReaderArg]]
    var t = startTimer()
    for i in 0 ..< 4:
      createThread(thrs[i], segReaderWorker, SegReaderArg(
        store: s,
        locsPtr: cast[ptr UncheckedArray[SegmentLoc]](addr locs[0]),
        locsLen: locs.len,
        iters: perThr,
        tid: i,
        okCount: addr okCount,
        hist: addr hists[i],
      ))
    for i in 0 ..< 4:
      joinThread(thrs[i])
    t.prev = getMonoTime()
    doAssert okCount.load(moAcquire) == uint64(4 * perThr)
    for h in hists:
      t.hist.merge(h)
    report("SegmentStore.read (256 B, 4 threads)", 4 * perThr, t, uint64(4 * perThr) * 256'u64)

  # 4 reader threads while one writer appends and syncs each record.
  block:
    var go, stop: Atomic[bool]
    var reads: Atomic[uint64]
    var ready: Atomic[int]
    go.store(false, moRelease)
    stop.store(false, moRelease)
    reads.store(0'u64, moRelease)
    ready.store(0, moRelease)
    var hists: array[4, LatencyHist]
    var thrs: array[4, Thread[SegConcReaderArg]]
    for i in 0 ..< 4:
      createThread(thrs[i], segConcReaderWorker, SegConcReaderArg(
        store: s,
        locsPtr: cast[ptr UncheckedArray[SegmentLoc]](addr locs[0]),
        locsLen: locs.len,
        tid: i,
        go: addr go,
        stop: addr stop,
        reads: addr reads,
        ready: addr ready,
        hist: addr hists[i],
      ))
    waitReady(ready, 4)
    var n = 0
    go.store(true, moRelease)
    var tw = startTimer()
    while not tw.writerDone(n):
      discard s.appendAuto(payload, sync = true).get()
      tw.lap()
      inc n
    stop.store(true, moRelease)
    for i in 0 ..< 4:
      joinThread(thrs[i])
    var readHist: LatencyHist
    for h in hists:
      readHist.merge(h)
    report("Writer appendAuto(sync = true), 4 readers", n, tw)
    reportReaders("4 readers read() during writer syncs", reads.load(moAcquire), readHist, tw.elapsedNs)

proc printMarkdown(header: seq[string]) =
  for line in header:
    echo line, "  "
  echo ""
  echo "| Operation | ops/s | p50 | p99 | Note |"
  echo "| --- | ---: | ---: | ---: | --- |"
  for r in opRows:
    var note = r.note
    if r.mibSec > 0.0:
      note = (if note.len > 0: note & ", " else: "") & fmtInt(r.mibSec) & " MiB/s"
    let rate = if r.opsSec > 0.0: fmtCount(r.opsSec) else: "-"
    echo &"| {r.name} | {rate} | {fmtNs(r.p50)} | {fmtNs(r.p99)} | {note} |"
  echo ""
  echo "| Data set | Keys or records | RAM / key (estimate) | Key + value bytes / key | RSS growth / key |"
  echo "| --- | ---: | ---: | ---: | ---: |"
  for r in ramRows:
    let rss = if r.rssPerKey >= 0.0: fmtInt(r.rssPerKey) & " B" else: "-"
    echo &"| {r.name} | {fmtCount(float64(r.keys))} | {fmtInt(r.ramPerKey)} B | {fmtInt(r.dataPerKey)} B | {rss} |"

proc main() =
  for p in commandLineParams():
    if p == "--markdown":
      markdown = true
    elif p.startsWith("--ram-case="):
      let r = measureRamCase(parseEnum[RamCase](p["--ram-case=".len .. ^1]))
      echo "RAMROW\t", r.name, "\t", r.keys, "\t", r.ramPerKey, "\t", r.dataPerKey, "\t", r.rssPerKey
      return
  let root = getEnv("COW_BENCH_DIR", getTempDir())
  let baseDir = absolutePath(root / ("nim_cow_bench_" & $getCurrentProcessId()))
  if dirExists(baseDir):
    removeDir(baseDir)
  createDir(baseDir)
  defer:
    if dirExists(baseDir):
      removeDir(baseDir)

  let header = @[
    &"nim-cow {CowVersion} benchmark, Nim {NimVersion} --mm:{mmName} {buildMode} --threads:{threadsFlag}",
    &"CPU: {cpuModel()} ({countProcessors()} logical CPUs), OS: {osRelease()}",
    &"Disk benchmarks under: {absolutePath(root)} (filesystem: {fsTypeOf(baseDir)})",
    &"Clock read in each latency sample: {fmtNs(timerCostNs())}",
  ]
  if not markdown:
    for line in header:
      echo line
  benchRamPerKey()
  benchVolumeRam()
  benchVolumeDisk(baseDir)
  benchCollections()
  benchSegmentStore(baseDir)
  if markdown:
    printMarkdown(header)

main()
