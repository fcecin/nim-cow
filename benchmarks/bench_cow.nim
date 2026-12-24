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
  proc posixFadvise(fd: cint, offset: Off, len: Off, advice: cint): cint
    {.importc: "posix_fadvise", header: "<fcntl.h>".}
  const PosixFadvDontNeed = 4.cint

proc dropFileCache(path: string) =
  ## Evicts `path` from the Linux kernel page cache so subsequent reads measure
  ## cold storage latency rather than warm RAM hits.
  when defined(linux):
    let fd = posix.open(path.cstring, posix.O_RDONLY)
    if fd >= 0:
      discard posix.fsync(fd)
      discard posixFadvise(fd, Off(0), Off(0), PosixFadvDontNeed)
      discard posix.close(fd)

proc dropDirFilesCache(dir: string) =
  for kind, path in walkDir(dir):
    if kind == pcFile:
      dropFileCache(path)

func splitMix64(x: uint64): uint64 {.inline.} =
  var z = x + 0x9E3779B97F4A7C15'u64
  z = (z xor (z shr 30)) * 0xBF58476D1CE4E5B9'u64
  z = (z xor (z shr 27)) * 0x94D049BB133111EB'u64
  z xor (z shr 31)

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
    maxNs: int64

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
  if ns > h.maxNs:
    h.maxNs = ns

proc merge(h: var LatencyHist, other: LatencyHist) =
  for i in 0 ..< BucketCount:
    h.counts[i] += other.counts[i]
  h.total += other.total
  if other.maxNs > h.maxNs:
    h.maxNs = other.maxNs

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
    workingSet: string
    opsSec: float64
    p50, p99, maxNs: float64 ## Nanoseconds. `0` means that the row has no latency.
    sampleCount: uint64
    mibSec: float64 ## `0` means that the row has no byte rate.
    isDisk: bool
    note: string

  RamRow = object
    name: string
    keys: int
    ramPerKey: float64 ## `CowStats.estimatedRamBytes / keys`.
    dataPerKey: float64 ## Key and value bytes of each key.
    rssPerKey: float64 ## Growth of the process RSS / keys. `-1` means not known.

const ExpectedBenchOpNames* = [
  "Volume.put (64 B)",
  "Volume.put (4 KiB)",
  "Volume.get (64 B, CRC32C check)",
  "Volume.readView (4 KiB, zero-copy)",
  "Volume.patch in place (4 KiB block)",
  "Volume.patch copy-on-write (4 KiB block)",
  "Volume.snapshot + lookupAt + release",
  "Volume.inc (int64 counter)",
  "Volume.putVal + readVal (24 B POD)",
  "cowEncode + cowDecode (4-field CBOR map)",
  "Volume.transact (2-key transfer)",
  "Volume.scanRange (1,000 keys)",
  "Volume.readView (4 KiB, 50k random blocks)",
  "Volume.patch in place (4 KiB, 50k random)",
  "Volume.put (64 B, 500k random keys)",
  "Volume.put (64 B, 500k random, snap open)",
  "Volume.commit (255 random puts, 500k keys)",
  "Volume.commit (1,000 random puts, 500k keys)",
  "Volume.get (64 B, 500k random, 1 thread)",
  "Volume.get (64 B, 500k random, 2 threads)",
  "Volume.get (64 B, 500k random, 4 threads)",
  "Volume.get (64 B, 500k random, 8 threads)",
  "Volume.releaseSnapshot (M = 10k, +1 reader)",
  "Volume.delRange (50k of 500k keys)",
  "Volume.put durSync (1 thread)",
  "Volume.put durBuffered (1 thread)",
  "Volume.put durSync (8 threads, group commit)",
  "Volume.commit durSync (255 puts, 8 threads)",
  "Volume.commit durSync (256 puts, 8 threads)",
  "Volume.commit durSync (255 random puts, 8T, 500k keys)",
  "Volume.commit durSync (256 random puts, 8T, 500k keys)",
  "Collection.put durSync (unique idx, 8T)",
  "Volume.compact() (10k x 1 KiB, +rw threads)",
  "openVolume (100k keys, snapshot, warm)",
  "openVolume (100k keys, snapshot, cold)",
  "openVolume (WAL replay, 1M frames)",
  "openVolume (WAL replay, 1M frames, post-crash)",
  "Writer put + sync() with 4 readers",
  "4 readers get() during writer syncs",
  "4 readers get() during 4 MiB durBuffered commits",
  "Collection.put (2 secondary indexes)",
  "Collection.putBatch (100 ascending records, 2 indexes)",
  "Collection.get (primary key)",
  "Collection.count() (20k records)",
  "Collection.queryExact (limit = 20)",
  "Collection.intersect (2 terms, limit = 20)",
  "Collection.put overwrite (2 indexes)",
  "Collection.intersect (1-entry term, 0 matches)",
  "Collection.intersect (interleaved 0-match, 20k)",
  "Collection.verifyCollection (20k, O(1) RAM)",
  "SegmentStore.appendAuto (256 B)",
  "SegmentStore.read (256 B, 1 thread)",
  "SegmentStore.read (256 B, 4 threads)",
  "SegmentStore.read (64 KiB, 1 thread)",
  "SegmentStore.read (64 KiB, 4 threads)",
  "SegmentStore.read (64 KiB, cold disk)",
  "Writer appendAuto (durSync), 4 readers",
  "4 readers read() during writer syncs",
  "SegmentCursor full scan (64 KiB read-ahead)",
  "SegmentStore.read (hot seg, 64-slot cache)",
  "SegmentStore.read (64 segs, 100% FD hit)",
  "SegmentStore.read (128 segs, 100% FD miss)",
  "SegmentStore.preadIndexBody (128 segs)",
  "SegmentStore.dropSegments (16 segs, batch)",
]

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
    name: string,
    ops: int,
    elapsedNs: float64,
    hist: LatencyHist,
    totalBytes = 0'u64,
    note = "",
    ws = "",
    isDisk = false,
) =
  ## Records and prints one benchmark row. Single-call operations report their
  ## duration in `note` without ops/s or percentiles.
  let secs = max(elapsedNs / 1e9, 1e-9)
  var row = OpRow(name: name, workingSet: ws, isDisk: isDisk, note: note)
  if ops > 1:
    row.opsSec = float64(ops) / secs
  else:
    row.note = "one call: " & fmtNs(elapsedNs) & (if note.len > 0: ", " & note else: "")
  if hist.total > 1'u64:
    row.sampleCount = hist.total
    row.p50 = hist.percentile(0.50)
    row.p99 = hist.percentile(0.99)
    row.maxNs = float64(hist.maxNs)
  if totalBytes > 0'u64:
    row.mibSec = (float64(totalBytes) / (1024.0 * 1024.0)) / secs
  opRows.add(row)
  if not markdown:
    let mib = if row.mibSec > 0.0: &"{row.mibSec:.1f} MiB/s" else: ""
    let rate = if row.opsSec > 0.0: fmtCount(row.opsSec) else: "-"
    let tailStr =
      if row.sampleCount >= 100'u64: fmtNs(row.p99) & " p99"
      elif row.sampleCount > 1'u64: "max " & fmtNs(row.maxNs) & " (N=" & $row.sampleCount & ")"
      else: "- p99"
    echo padR(name, 48), padL(rate, 13), " ops/s",
      padL(fmtNs(row.p50), 11), " p50", padL(tailStr, 22),
      padL(mib, 15), (if row.note.len > 0: "  " & row.note else: "")

proc report(
    name: string,
    ops: int,
    t: OpTimer,
    totalBytes = 0'u64,
    note = "",
    ws = "",
    isDisk = false,
) =
  reportRow(name, ops, t.elapsedNs, t.hist, totalBytes = totalBytes, note = note, ws = ws, isDisk = isDisk)

proc reportReaders(
    name: string,
    reads: uint64,
    hist: LatencyHist,
    ns: float64,
    note = "",
    ws = "",
    isDisk = false,
) =
  reportRow(name, int(reads), ns, hist, note = note, ws = ws, isDisk = isDisk)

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

  GroupBatchWriterArg = object
    vol: Volume
    tid: int
    iters: int
    batchOps: int
    randKeys: uint64 ## `0` writes adjacent new keys; >0 writes random keys mod `randKeys`.
    ready: ptr Atomic[int]
    go: ptr Atomic[bool]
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

  GetScalingArg = object
    vol: Volume
    keysN: uint64
    iters: int
    tid: int
    okCount: ptr Atomic[uint64]
    hist: ptr LatencyHist

  RandReaderArg = object
    vol: Volume
    keysN: uint64
    go: ptr Atomic[bool]
    stop: ptr Atomic[bool]
    ready: ptr Atomic[int]
    reads: ptr Atomic[uint64]
    hist: ptr LatencyHist

  RandWriterArg = object
    vol: Volume
    keysN: uint64
    go: ptr Atomic[bool]
    stop: ptr Atomic[bool]
    ready: ptr Atomic[int]
    writes: ptr Atomic[uint64]

  UniqueColWriterArg = object
    vol: Volume
    tid: int
    iters: int
    ready: ptr Atomic[int]
    go: ptr Atomic[bool]
    okCount: ptr Atomic[uint64]
    hist: ptr LatencyHist

  UniquePeer = object
    email: string
    tag: uint32

proc uniquePeerIndexes(): seq[IndexDef[UniquePeer]] =
  @[
    indexDef[UniquePeer]("by_email", func(p: UniquePeer): seq[string] = @[p.email], unique = true),
  ]

proc getScalingWorker(a: GetScalingArg) {.thread, gcsafe.} =
  var state = 0x9E3779B97F4A7C15'u64 xor uint64(a.tid + 1) * 0xBF58476D1CE4E5B9'u64
  var ok = 0'u64
  var t = startTimer()
  for _ in 0 ..< a.iters:
    state = state xor (state shl 13)
    state = state xor (state shr 7)
    state = state xor (state shl 17)
    let k = state mod a.keysN
    let r = a.vol.get(k)
    if r.isOk and r.value.len == 64:
      inc ok
    t.lap()
  discard a.okCount[].fetchAdd(ok, moRelaxed)
  a.hist[] = t.hist

proc randReaderWorker(a: RandReaderArg) {.thread, gcsafe.} =
  var state = 0xD1B54A32D192ED03'u64
  var n = 0'u64
  discard a.ready[].fetchAdd(1, moRelease)
  while not a.go[].load(moAcquire):
    sleep(0)
  var t = startTimer()
  while not a.stop[].load(moAcquire):
    state = state xor (state shl 13)
    state = state xor (state shr 7)
    state = state xor (state shl 17)
    if a.vol.get(state mod a.keysN).isOk:
      inc n
    t.lap()
  discard a.reads[].fetchAdd(n, moRelaxed)
  a.hist[] = t.hist

proc randWriterWorker(a: RandWriterArg) {.thread, gcsafe.} =
  var state = 0x94D049BB133111EB'u64
  var n = 0'u64
  let val = repeat('w', 1024)
  discard a.ready[].fetchAdd(1, moRelease)
  while not a.go[].load(moAcquire):
    sleep(0)
  while not a.stop[].load(moAcquire):
    state = state xor (state shl 13)
    state = state xor (state shr 7)
    state = state xor (state shl 17)
    if a.vol.put(state mod a.keysN, val).isOk:
      inc n
  discard a.writes[].fetchAdd(n, moRelaxed)

proc uniqueColWriterWorker(a: UniqueColWriterArg) {.thread, gcsafe.} =
  # Open the Collection handle BEFORE synchronizing on the start barrier so
  # `openCollection`'s exclusive catalog check is never excluded from lock contention.
  let col = openCollection[UniquePeer](a.vol, "uniq", indexes = uniquePeerIndexes()).get()
  discard a.ready[].fetchAdd(1, moRelease)
  while not a.go[].load(moAcquire):
    sleep(0)
  var ok = 0'u64
  var t = startTimer()
  for i in 0 ..< a.iters:
    let id = "u" & $a.tid & ":" & $i
    if col.put(id, UniquePeer(email: id & "@x", tag: uint32(i))).isOk:
      inc ok
    t.lap()
  discard a.okCount[].fetchAdd(ok, moRelaxed)
  a.hist[] = t.hist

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

proc groupBatchWriterWorker(a: GroupBatchWriterArg) {.thread, gcsafe.} =
  var batches = newSeq[WriteBatch](a.iters)
  for r in 0 ..< a.iters:
    for j in 0 ..< a.batchOps:
      if a.randKeys > 0'u64:
        let x = splitMix64(uint64(a.tid) * 1_000_003'u64 + uint64(r * a.batchOps + j) + 1'u64)
        batches[r].put(x mod a.randKeys, "durable-val")
      else:
        batches[r].put("gb" & $a.tid & ":" & $r & ":" & $j, "durable-val")
  discard a.ready[].fetchAdd(1, moRelease)
  while not a.go[].load(moAcquire):
    sleep(0)
  var ok = 0'u64
  var t = startTimer()
  for r in 0 ..< a.iters:
    if a.vol.commit(batches[r]).isOk:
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
  rcVolumeU64Asc = "volume-u64-asc"
  rcVolumeU64Rand = "volume-u64-rand"
  rcVolumeU64Desc = "volume-u64-desc"
  rcVolumeString = "volume-string"
  rcCollection = "collection"
  rcVolumePostDelete = "volume-post-delete"

proc measureRamCase(c: RamCase): RamRow =
  ## Fills a new volume and returns the RAM that each key or record uses.
  let rss0 = rssBytes()
  let v = openMemoryVolume().get()
  defer: v.close()
  var rows = 0
  case c
  of rcVolumeU64Asc:
    result.name = "Volume: uint64 (8 B), 32 B val (ascending)"
    rows = 1_000_000
    let val = repeat('v', 32)
    for i in 0 ..< rows:
      v.put(uint64(i), val).get()
  of rcVolumeU64Rand:
    result.name = "Volume: uint64 (8 B), 32 B val (random)"
    rows = 1_000_000
    let val = repeat('v', 32)
    for i in 0 ..< rows:
      # Odd multiplier mod 2^64 is a bijection -> 1,000,000 distinct pseudorandom keys.
      v.put(uint64(i) * 0x9E3779B97F4A7C15'u64, val).get()
  of rcVolumeU64Desc:
    result.name = "Volume: uint64 (8 B), 32 B val (descending)"
    rows = 1_000_000
    let val = repeat('v', 32)
    for i in countdown(rows - 1, 0):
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
  of rcVolumePostDelete:
    result.name = "Volume: 1M -> 90% random del + compact"
    let tmpDir = getTempDir() / ("nim_cow_ram_postdel_" & $getCurrentProcessId())
    if dirExists(tmpDir): removeDir(tmpDir)
    defer:
      if dirExists(tmpDir): removeDir(tmpDir)
    # Use a disk `durBuffered` volume so `compact()` writes `snapshot.cow` on
    # disk without retaining an in-RAM `ramSnap` buffer.
    let dv = openVolume(tmpDir, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
    defer: dv.close()
    const InitRows = 1_000_000
    let val = repeat('v', 32)
    for i in 0 ..< InitRows:
      dv.put(uint64(i), val).get()
    var survivors = 0
    for i in 0 ..< InitRows:
      if (splitMix64(uint64(i)) mod 10'u64) != 0'u64:
        discard dv.del(uint64(i)).get()
      else:
        inc survivors
    discard dv.compact().get()
    let rss1 = rssBytes()
    let st = dv.stats()
    var keyBytes = 0
    let cur = dv.openCursor().get()
    while cur.valid():
      keyBytes += cur.key().len
      discard cur.next()
    cur.close()
    result.keys = survivors
    result.ramPerKey = float64(st.estimatedRamBytes) / float64(survivors)
    result.dataPerKey = float64(uint64(keyBytes) + st.liveBytes) / float64(survivors)
    result.rssPerKey = if rss0 >= 0 and rss1 >= rss0: float64(rss1 - rss0) / float64(survivors) else: -1.0
    return result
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
    report("Volume.put (64 B)", n, t, uint64(n) * 64'u64, ws = "4k keys (~1 MiB, L2)")

  block:
    let n = 50_000
    var t = startTimer()
    for i in 0 ..< n:
      v.put(uint64(10_000 + (i and 1023)), val4k).get()
      t.lap()
    report("Volume.put (4 KiB)", n, t, uint64(n) * 4096'u64, ws = "1k keys (4 MiB, L3)")

  block:
    let n = 200_000
    var acc = 0
    var t = startTimer()
    for i in 0 ..< n:
      acc += v.get(uint64(i and 4095)).get().len
      t.lap()
    doAssert acc == n * 64
    report("Volume.get (64 B, CRC32C check)", n, t, uint64(n) * 64'u64, ws = "4k keys (~1 MiB, L2)")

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
    report("Volume.readView (4 KiB, zero-copy)", n, t, uint64(n) * 4096'u64, ws = "1 block (4 KiB, L1)")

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
    report("Volume.patch in place (4 KiB block)", n, t, ws = "1 block (4 KiB, L1)")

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
    report("Volume.patch copy-on-write (4 KiB block)", nCow, tc, ws = "5k blocks (20 MiB)")

  block:
    let n = 200_000
    var t = startTimer()
    for _ in 0 ..< n:
      let s = v.snapshot().get()
      discard v.lookupAt(s, 10_000'u64).get()
      v.releaseSnapshot(s).get()
      t.lap()
    report("Volume.snapshot + lookupAt + release", n, t, ws = "1 key, M=0 (L1)")

  block:
    let n = 200_000
    var t = startTimer()
    for _ in 0 ..< n:
      discard v.inc("counter").get()
      t.lap()
    doAssert v.get("counter").isOk
    report("Volume.inc (int64 counter)", n, t, ws = "1 key (L1)")

  block:
    let pod = BenchPod(id: 7'u64, ts: 123456'i64, score: 99'i32, flags: 3'u32)
    let n = 100_000
    var t = startTimer()
    for _ in 0 ..< n:
      v.putVal("pod", pod).get()
      doAssert v.readVal("pod", BenchPod).get().id == 7'u64
      t.lap()
    report("Volume.putVal + readVal (24 B POD)", n, t, ws = "1 key (L1)")

    let peer = BenchPeer(region: "eu-west", tier: "gold", score: 420'u32, note: "active-relay")
    var tc = startTimer()
    for _ in 0 ..< n:
      let enc = cowEncode(peer)
      doAssert cowDecode[BenchPeer](enc).get().score == 420'u32
      tc.lap()
    report("cowEncode + cowDecode (4-field CBOR map)", n, tc, ws = "1 record (L1)")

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
    report("Volume.transact (2-key transfer)", n, t, ws = "2 keys, 1T (L1)")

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
    report("Volume.scanRange (1,000 keys)", n, t, ws = "1k keys (L2)")

  # Cold working set exceeding L3 cache: 50,000 x 4 KiB blocks (200 MiB).
  block:
    let cv = openMemoryVolume().get()
    defer: cv.close()
    const ColdN = 50_000
    var handles = newSeqOfCap[BlockRef](ColdN)
    for i in 0 ..< ColdN:
      handles.add(cv.putRef(uint64(i), val4k).get())
    var state = 0xA5A5A5A5DEADBEEF'u64
    template nextR(): uint64 =
      state = state xor (state shl 13)
      state = state xor (state shr 7)
      state = state xor (state shl 17)
      state
    let nRv = 100_000
    var acc = 0
    var trv = startTimer()
    for _ in 0 ..< nRv:
      let h = handles[int(nextR() mod uint64(ColdN))]
      cv.readView(h, proc(d: openArray[byte]) {.gcsafe, raises: [].} =
        acc += d.len
      ).get()
      trv.lap()
    doAssert acc == nRv * 4096
    report("Volume.readView (4 KiB, 50k random blocks)", nRv, trv, uint64(nRv) * 4096'u64,
      ws = "50k blocks (200 MiB, >L3)")

    let delta = cowBytes("PATCHED!")
    let nP = 50_000
    let beforeIp = cv.stats().inPlacePatches
    var tp = startTimer()
    for _ in 0 ..< nP:
      discard cv.patch(nextR() mod uint64(ColdN), 16, delta).get()
      tp.lap()
    doAssert cv.stats().inPlacePatches - beforeIp == uint64(nP)
    report("Volume.patch in place (4 KiB, 50k random)", nP, tp,
      ws = "50k blocks (200 MiB, >L3)")

  # Adversarial large working set exceeding L3 cache (500,000 random keys),
  # multi-thread get scaling (1/2/4/8 threads), snapshot teardown with reader,
  # and large unlocked delRange.
  block:
    let lv = openMemoryVolume().get()
    defer: lv.close()
    const LargeN = 500_000
    var state = 0x9E3779B97F4A7C15'u64
    template nextRand(): uint64 =
      state = state xor (state shl 13)
      state = state xor (state shr 7)
      state = state xor (state shl 17)
      state
    for i in 0 ..< LargeN:
      lv.put(uint64(i), val64).get()
    let nPut = 100_000
    var tp = startTimer()
    for _ in 0 ..< nPut:
      let k = nextRand() mod uint64(LargeN)
      lv.put(k, val64).get()
      tp.lap()
    report("Volume.put (64 B, 500k random keys)", nPut, tp, uint64(nPut) * 64'u64,
      ws = "500k keys (~140 MiB, >L3)")

    # Write cost while a snapshot is pinned (forces CoW path-copying on touched leaves).
    let pinnedSnap = lv.snapshot().get()
    let nSnapPut = 50_000
    var tsp = startTimer()
    for _ in 0 ..< nSnapPut:
      let k = nextRand() mod uint64(LargeN)
      lv.put(k, val64).get()
      tsp.lap()
    doAssert lv.stats().liveBytes > uint64(LargeN) * 64'u64
    lv.releaseSnapshot(pinnedSnap).get()
    report("Volume.put (64 B, 500k random, snap open)", nSnapPut, tsp, uint64(nSnapPut) * 64'u64,
      ws = "500k keys, CoW path copies")

    # Random WriteBatch commits right below (255 ops, in-place locked) vs above
    # (1,000 ops, unlocked CoW leaf-copy) the 256-op unlocked-tree threshold.
    for (batchOps, lbl, noteStr) in [
      (255, "Volume.commit (255 random puts, 500k keys)", "in-place under st.lock (<256 ops)"),
      (1000, "Volume.commit (1,000 random puts, 500k keys)", "unlocked CoW tree (>=256 ops)"),
    ]:
      let rounds = 40
      var batches = newSeq[WriteBatch](rounds)
      for r in 0 ..< rounds:
        for _ in 0 ..< batchOps:
          batches[r].put(nextRand() mod uint64(LargeN), val64)
      var tb = startTimer()
      for r in 0 ..< rounds:
        lv.commit(batches[r]).get()
        tb.lap()
      let totalPuts = rounds * batchOps
      let putRate = float64(totalPuts) / max(tb.elapsedNs / 1e9, 1e-9)
      report(lbl, rounds, tb, uint64(totalPuts) * 64'u64,
        note = fmtCount(putRate) & " puts/s, " & noteStr,
        ws = "500k keys (~140 MiB, >L3)")

    # Multi-thread Volume.get scaling on 500k random keys (1, 2, 4, 8 threads, no writer).
    var base1tOps = 0.0
    for nThr in [1, 2, 4, 8]:
      let perThr = 100_000 div (if nThr == 8: 2 else: 1)
      var okCount: Atomic[uint64]
      okCount.store(0'u64, moRelease)
      var hists = newSeq[LatencyHist](nThr)
      var thrs = newSeq[Thread[GetScalingArg]](nThr)
      var tg = startTimer()
      for i in 0 ..< nThr:
        createThread(thrs[i], getScalingWorker, GetScalingArg(
          vol: lv, keysN: uint64(LargeN), iters: perThr, tid: i,
          okCount: addr okCount, hist: addr hists[i],
        ))
      for i in 0 ..< nThr:
        joinThread(thrs[i])
      tg.prev = getMonoTime()
      let totalOps = nThr * perThr
      doAssert okCount.load(moAcquire) == uint64(totalOps)
      for h in hists:
        tg.hist.merge(h)
      let opsSec = float64(totalOps) / max(tg.elapsedNs / 1e9, 1e-9)
      if nThr == 1:
        base1tOps = opsSec
      let noteStr =
        if nThr == 1: "baseline (1.00x)"
        else: &"{opsSec / max(base1tOps, 1.0):.2f}x vs 1T"
      let lbl =
        if nThr == 1: "Volume.get (64 B, 500k random, 1 thread)"
        else: &"Volume.get (64 B, 500k random, {nThr} threads)"
      report(lbl, totalOps, tg, uint64(totalOps) * 64'u64,
        note = noteStr, ws = "500k keys (~140 MiB, >L3)")

    # Snapshot release (M = 10,000 mutated) with a concurrent reader measuring tail latency.
    block:
      var go, stop: Atomic[bool]
      var reads: Atomic[uint64]
      var ready: Atomic[int]
      go.store(false, moRelease)
      stop.store(false, moRelease)
      reads.store(0'u64, moRelease)
      ready.store(0, moRelease)
      var rHist: LatencyHist
      var rThr: Thread[RandReaderArg]
      createThread(rThr, randReaderWorker, RandReaderArg(
        vol: lv, keysN: uint64(LargeN), go: addr go, stop: addr stop,
        ready: addr ready, reads: addr reads, hist: addr rHist,
      ))
      waitReady(ready, 1)
      go.store(true, moRelease)
      const RelIters = 5
      var tr = startTimer()
      var sumRelNs = 0'i64
      for iter in 0 ..< RelIters:
        let snap = lv.snapshot().get()
        for i in 0 ..< 10_000:
          lv.put(uint64((i * 47 + iter) mod LargeN), val64).get()
        let t0 = getMonoTime()
        lv.releaseSnapshot(snap).get()
        let dt = inNanoseconds(getMonoTime() - t0)
        tr.hist.add(dt)
        sumRelNs += dt
      tr.prev = getMonoTime()
      stop.store(true, moRelease)
      joinThread(rThr)
      doAssert reads.load(moAcquire) > 0'u64
      reportRow("Volume.releaseSnapshot (M = 10k, +1 reader)", RelIters,
        float64(sumRelNs), tr.hist,
        note = &"reader p99.9 {fmtNs(rHist.percentile(0.999))}, max {fmtNs(float64(rHist.maxNs))}",
        ws = "500k keys, M=10k")

    # Bulk delRange deleting 50,000 keys (keys 450,000 ..< 500,000) via unlocked CoW workTree.
    block:
      var td = startTimer()
      let deleted = lv.delRange(450_000'u64, 500_000'u64).get()
      td.lap()
      doAssert deleted == 50_000
      report("Volume.delRange (50k of 500k keys)", 1, td,
        note = "50,000 keys removed", ws = "500k keys (~140 MiB)")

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
    report("Volume.put durSync (1 thread)", n, t,
      note = &"fsync calls: {v.stats().fsyncCount}", ws = "256 keys (64 B)", isDisk = true)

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
    report("Volume.put durBuffered (1 thread)", n, t, ws = "256 keys (64 B)", isDisk = true)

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
      note = &"fsync calls: {fsyncs}, max {fmtNs(float64(t.hist.maxNs))}", ws = "2k keys, 8T", isDisk = true)

  # 8 writer threads committing 255-op vs 256-op durSync WriteBatches:
  # (a) adjacent keys into an empty volume, and (b) random keys on a 500k-key volume
  # (proves S02-02 + T02-01 + T03-05 honestly across both best-case and random trees).
  for (batchOps, randKeys, lbl, wsLabel) in [
    (255, 0'u64, "Volume.commit durSync (255 puts, 8 threads)",
      "160 x 255 adjacent puts, 8T, empty vol"),
    (256, 0'u64, "Volume.commit durSync (256 puts, 8 threads)",
      "160 x 256 adjacent puts, 8T, empty vol"),
    (255, 500_000'u64, "Volume.commit durSync (255 random puts, 8T, 500k keys)",
      "160 x 255 random puts, 8T, 500k keys"),
    (256, 500_000'u64, "Volume.commit durSync (256 random puts, 8T, 500k keys)",
      "160 x 256 random puts, 8T, 500k keys"),
  ]:
    let d = baseDir / ("vol_gc_batch_" & $batchOps & "_" & $randKeys)
    if randKeys > 0'u64:
      let seedV = openVolume(d, VolumeConfig(durability: durManual, autoCompactWalBytes: 0)).get()
      let val = "durable-val"
      var i = 0'u64
      while i < randKeys:
        var sb: WriteBatch
        let stop = min(randKeys, i + 10_000'u64)
        while i < stop:
          sb.put(i, val)
          inc i
        seedV.commit(sb).get()
      discard seedV.compact().get()
      seedV.closeChecked().get()
    let v = openVolume(d, VolumeConfig(autoCompactWalBytes: 0)).get()
    defer: v.close()
    const
      BThreads = 8
      BPerThread = 20
    var ready: Atomic[int]
    var go: Atomic[bool]
    var okCount: Atomic[uint64]
    ready.store(0, moRelease)
    go.store(false, moRelease)
    okCount.store(0'u64, moRelease)
    var hists: array[BThreads, LatencyHist]
    var thrs: array[BThreads, Thread[GroupBatchWriterArg]]
    for i in 0 ..< BThreads:
      createThread(thrs[i], groupBatchWriterWorker, GroupBatchWriterArg(
        vol: v, tid: i, iters: BPerThread, batchOps: batchOps, randKeys: randKeys,
        ready: addr ready, go: addr go, okCount: addr okCount, hist: addr hists[i],
      ))
    waitReady(ready, BThreads)
    let f0 = v.stats().fsyncCount
    var t = startTimer()
    go.store(true, moRelease)
    for i in 0 ..< BThreads:
      joinThread(thrs[i])
    t.prev = getMonoTime()
    doAssert okCount.load(moAcquire) == uint64(BThreads * BPerThread)
    for h in hists:
      t.hist.merge(h)
    let fsyncs = v.stats().fsyncCount - f0
    let totalPuts = BThreads * BPerThread * batchOps
    let putRate = float64(totalPuts) / max(t.elapsedNs / 1e9, 1e-9)
    report(lbl, BThreads * BPerThread, t,
      note = &"{fmtCount(putRate)} puts/s, fsyncs: {fsyncs}, max {fmtNs(float64(t.hist.maxNs))}",
      ws = wsLabel, isDisk = true)

  # 8 writer threads on a `durSync` Collection with a `unique` index (serializes on nsLock).
  block:
    let d = baseDir / "vol_uniq_col"
    let v = openVolume(d).get()
    defer: v.close()
    discard openCollection[UniquePeer](v, "uniq", indexes = uniquePeerIndexes()).get()
    const
      UThreads = 8
      UPerThread = 100
    var ready: Atomic[int]
    var go: Atomic[bool]
    var okCount: Atomic[uint64]
    ready.store(0, moRelease)
    go.store(false, moRelease)
    okCount.store(0'u64, moRelease)
    var hists: array[UThreads, LatencyHist]
    var thrs: array[UThreads, Thread[UniqueColWriterArg]]
    for i in 0 ..< UThreads:
      createThread(thrs[i], uniqueColWriterWorker, UniqueColWriterArg(
        vol: v, tid: i, iters: UPerThread, ready: addr ready, go: addr go,
        okCount: addr okCount, hist: addr hists[i]
      ))
    waitReady(ready, UThreads)
    let f0 = v.stats().fsyncCount
    var t = startTimer()
    go.store(true, moRelease)
    for i in 0 ..< UThreads:
      joinThread(thrs[i])
    t.prev = getMonoTime()
    doAssert okCount.load(moAcquire) == uint64(UThreads * UPerThread)
    for h in hists:
      t.hist.merge(h)
    let fsyncs = v.stats().fsyncCount - f0
    report("Collection.put durSync (unique idx, 8T)", UThreads * UPerThread, t,
      note = &"fsync calls: {fsyncs}, max {fmtNs(float64(t.hist.maxNs))}", ws = "800 recs, 8T", isDisk = true)

  # Streaming `compact()` of a 10 MiB volume under concurrent reader + random writer.
  block:
    let d = baseDir / "vol_compact"
    let v = openVolume(d, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
    defer: v.close()
    const CompKeys = 10_000
    let blk = repeat('z', 1024)
    for i in 0 ..< CompKeys:
      v.put(uint64(i), blk).get()
    var go, stop: Atomic[bool]
    var reads, writes: Atomic[uint64]
    var ready: Atomic[int]
    go.store(false, moRelease)
    stop.store(false, moRelease)
    reads.store(0'u64, moRelease)
    writes.store(0'u64, moRelease)
    ready.store(0, moRelease)
    var rHist: LatencyHist
    var rThr: Thread[RandReaderArg]
    var wThr: Thread[RandWriterArg]
    createThread(rThr, randReaderWorker, RandReaderArg(
      vol: v, keysN: uint64(CompKeys), go: addr go, stop: addr stop,
      ready: addr ready, reads: addr reads, hist: addr rHist,
    ))
    createThread(wThr, randWriterWorker, RandWriterArg(
      vol: v, keysN: uint64(CompKeys), go: addr go, stop: addr stop,
      ready: addr ready, writes: addr writes,
    ))
    waitReady(ready, 2)
    go.store(true, moRelease)
    const CompIters = 5
    var cHist: LatencyHist
    var sumCompNs = 0'i64
    for _ in 0 ..< CompIters:
      let t0 = getMonoTime()
      discard v.compact().get()
      let dt = inNanoseconds(getMonoTime() - t0)
      cHist.add(dt)
      sumCompNs += dt
    stop.store(true, moRelease)
    joinThread(rThr)
    joinThread(wThr)
    doAssert reads.load(moAcquire) > 0'u64 and writes.load(moAcquire) > 0'u64
    reportRow("Volume.compact() (10k x 1 KiB, +rw threads)", CompIters, float64(sumCompNs), cHist,
      totalBytes = uint64(CompIters) * uint64(CompKeys) * 1024'u64,
      note = &"reader p99.9 {fmtNs(rHist.percentile(0.999))}, max {fmtNs(float64(rHist.maxNs))}",
      ws = "10k x 1 KiB (10 MiB)", isDisk = true)

  # Warm (page-cache) and cold (POSIX_FADV_DONTNEED) snapshot openVolume, plus
  # true 1,000,000-frame WAL replay without compaction.
  block:
    let d = baseDir / "vol_open"
    const OpenKeys = 100_000
    block:
      let v0 = openVolume(d, VolumeConfig(durability: durManual, autoCompactWalBytes: 0)).get()
      let val = repeat('o', 64)
      for i in 0 ..< OpenKeys:
        v0.put(uint64(i), val).get()
      discard v0.compact().get()
      v0.close()
    var tw = startTimer()
    let v1 = openVolume(d).get()
    tw.lap()
    doAssert v1.stats().liveKeys == OpenKeys
    let snapBytes = uint64(max(0'i64, v1.stats().snapshotBytes))
    v1.close()
    report("openVolume (100k keys, snapshot, warm)", 1, tw, totalBytes = snapBytes,
      ws = "100k keys (~9 MiB, page cache)", isDisk = true)

    dropDirFilesCache(d)
    var tc = startTimer()
    let v2 = openVolume(d).get()
    tc.lap()
    doAssert v2.stats().liveKeys == OpenKeys
    v2.close()
    report("openVolume (100k keys, snapshot, cold)", 1, tc, totalBytes = snapBytes,
      note = "POSIX_FADV_DONTNEED", ws = "100k keys (~9 MiB, cold)", isDisk = true)

  block:
    let dWal = baseDir / "vol_open_wal"
    const WalFrames = 1_000_000
    const LiveKeySpace = 100_000
    var walBytes = 0'u64
    block:
      let v0 = openVolume(dWal, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
      let val = repeat('w', 64)
      for i in 0 ..< WalFrames:
        v0.put(uint64(i mod LiveKeySpace), val).get()
      v0.closeChecked().get()
      walBytes = uint64(getFileSize(dWal / "wal.cow"))
    var tr = startTimer()
    let v1 = openVolume(dWal, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
    tr.lap()
    doAssert v1.stats().liveKeys == LiveKeySpace
    doAssert v1.stats().writtenFrameSeq == uint64(WalFrames)
    v1.close()
    report("openVolume (WAL replay, 1M frames)", 1, tr, totalBytes = walBytes,
      note = "clean-close marker (osSync only)", ws = "1M frames (~127 MiB, page cache)", isDisk = true)
    # Simulate an unclean stop (remove clean= marker from .lock) to measure full A03-01 WAL rewrite + fsync.
    writeFile(dWal / ".lock", "pid=0\n")
    var trUnclean = startTimer()
    let v2 = openVolume(dWal, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
    trUnclean.lap()
    doAssert v2.stats().liveKeys == LiveKeySpace
    doAssert v2.stats().writtenFrameSeq == uint64(WalFrames)
    v2.close()
    report("openVolume (WAL replay, 1M frames, post-crash)", 1, trUnclean, totalBytes = walBytes,
      note = "no clean-close marker (full WAL rewrite + fsync)", ws = "1M frames (~127 MiB, page cache)", isDisk = true)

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
    report("Writer put + sync() with 4 readers", n, tw, ws = "1k keys (L2)", isDisk = true)
    reportReaders("4 readers get() during writer syncs", reads.load(moAcquire), readHist, tw.elapsedNs,
      ws = "1k keys (L2)", isDisk = true)

  # 4 reader threads while one writer commits 4 MiB values on `durBuffered`
  # (proves S03-01 / S02-04: <256-op commits pre-copy and hash values unlocked).
  block:
    let d = baseDir / "vol_conc_big"
    let v = openVolume(d, VolumeConfig(durability: durBuffered, autoCompactWalBytes: 0)).get()
    defer: v.close()
    for i in 0 ..< 1024:
      v.put("k" & $i, "value-" & $i).get()
    v.sync().get()
    let bigVal = repeat('B', 4 * 1024 * 1024)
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
    const BigCommits = 20
    go.store(true, moRelease)
    var tw = startTimer()
    for i in 0 ..< BigCommits:
      var wb: WriteBatch
      wb.put("big-" & $(i and 3), bigVal)
      v.commit(wb).get()
      tw.lap()
    stop.store(true, moRelease)
    for i in 0 ..< 4:
      joinThread(thr[i])
    var readHist: LatencyHist
    for h in hists:
      readHist.merge(h)
    reportReaders("4 readers get() during 4 MiB durBuffered commits", reads.load(moAcquire), readHist, tw.elapsedNs,
      note = &"20 x 4 MiB commits, max {fmtNs(float64(readHist.maxNs))}",
      ws = "1k keys + 4 MiB vals", isDisk = true)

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
    report("Collection.put (2 secondary indexes)", n, t, ws = "20k recs (~16 MiB)")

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
    report("Collection.putBatch (100 ascending records, 2 indexes)", n div batchSize, t,
      note = fmtCount(float64(n) / max(t.elapsedNs / 1e9, 1e-9)) & " records/s",
      ws = "20k recs (~16 MiB)")

  block:
    let qn = 20_000
    var t = startTimer()
    for i in 0 ..< qn:
      doAssert col.get("p" & align($(i mod n), 5, '0')).isOk
      t.lap()
    report("Collection.get (primary key)", qn, t, ws = "20k recs (~16 MiB)")

  block:
    let cn = 50_000
    var t = startTimer()
    for _ in 0 ..< cn:
      doAssert col.count().get() == n
      t.lap()
    report("Collection.count() (20k records)", cn, t,
      note = "O(log N) subtree count, zero decodes", ws = "20k recs (~16 MiB)")

  block:
    let qn = 5_000
    var t = startTimer()
    for _ in 0 ..< qn:
      doAssert col.queryExact("by_region", "eu", limit = 20).get().len == 20
      t.lap()
    report("Collection.queryExact (limit = 20)", qn, t, ws = "20k recs (~16 MiB)")

    var ti = startTimer()
    for _ in 0 ..< qn:
      let res = col.intersect([
        eqTerm("by_region", "eu"),
        eqTerm("by_tier", "gold"),
      ], limit = 20).get()
      doAssert res.items.len == 20
      ti.lap()
    report("Collection.intersect (2 terms, limit = 20)", qn, ti, ws = "20k recs (~16 MiB)")

    # Adversarial Collection rows: overwrites (read + decode + index diff),
    # 1-entry 0-match intersection, true interleaved 0-match intersection
    # (O(min * log max) ZigZag seeks), and O(1)-RAM verifyCollection.
    let nOw = 10_000
    var tow = startTimer()
    for i in 0 ..< nOw:
      col.put(
        "p" & align($(i mod n), 5, '0'),
        BenchPeer(
          region: regions[(i + 1) mod 4],
          tier: tiers[(i + 1) mod 3],
          score: uint32(i + n),
          note: "updated",
        ),
      ).get()
      tow.lap()
    report("Collection.put overwrite (2 indexes)", nOw, tow, ws = "20k recs (~16 MiB)")

    col.put("p_rare", BenchPeer(region: "antarctica", tier: "free", score: 1'u32, note: "rare")).get()
    let nSkew = 1_000
    var ts = startTimer()
    for _ in 0 ..< nSkew:
      let res = col.intersect([
        eqTerm("by_region", "antarctica"),
        eqTerm("by_tier", "gold"),
      ], limit = 20).get()
      doAssert res.items.len == 0
      ts.lap()
    report("Collection.intersect (1-entry term, 0 matches)", nSkew, ts,
      note = "1 seek (min term = 1)", ws = "20k recs (~16 MiB)")

    # True worst-case interleaved 0-match intersection: 10k even vs 10k odd keys.
    block:
      let iv = openMemoryVolume().get()
      defer: iv.close()
      let icol = openCollection[BenchPeer](iv, "interleaved", indexes = @[
        indexDef[BenchPeer]("by_even", func(p: BenchPeer): seq[string] =
          (if (p.score and 1'u32) == 0'u32: @["y"] else: @[])),
        indexDef[BenchPeer]("by_odd", func(p: BenchPeer): seq[string] =
          (if (p.score and 1'u32) == 1'u32: @["y"] else: @[])),
      ]).get()
      for i in 0 ..< n:
        icol.put("p" & align($i, 5, '0'),
          BenchPeer(region: "eu", tier: "gold", score: uint32(i), note: "x")).get()
      const InterIters = 100
      var lastSeeks = 0
      var til = startTimer()
      for _ in 0 ..< InterIters:
        let res = icol.intersect([
          eqTerm("by_even", "y"),
          eqTerm("by_odd", "y"),
        ], limit = 20).get()
        doAssert res.items.len == 0
        doAssert res.stats.seeks >= n div 2
        lastSeeks = res.stats.seeks
        til.lap()
      report("Collection.intersect (interleaved 0-match, 20k)", InterIters, til,
        note = &"{lastSeeks} ZigZag seeks/query", ws = "20k recs (10k vs 10k)")

    var tv = startTimer()
    doAssert col.verifyCollection().get() == n + 1
    tv.lap()
    report("Collection.verifyCollection (20k, O(1) RAM)", 1, tv, ws = "20k recs (~16 MiB)")

proc benchSegmentStore(baseDir: string) =
  section "5. SegmentStore cold archive on disk"
  let d = baseDir / "segs"
  # This target size gives about 16 segments of 256 B records.
  var s = openSegmentStore(d, SegmentStoreConfig(targetSegmentBytes: 384 * 1024)).get()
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
      note = &"{s.listSegments().len} segments", ws = "20k x 256 B (5 MiB)", isDisk = true)
  for segId in s.listSegments():
    if not s.hasIndex(segId):
      s.syncSegment(segId).get()

  block:
    let nRd = 50_000
    var t = startTimer()
    for i in 0 ..< nRd:
      doAssert s.read(locs[(i * 7919) mod locs.len]).isOk
      t.lap()
    report("SegmentStore.read (256 B, 1 thread)", nRd, t, uint64(nRd) * 256'u64,
      ws = "15 segs (5 MiB, page cache)", isDisk = true)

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
    report("SegmentStore.read (256 B, 4 threads)", 4 * perThr, t, uint64(4 * perThr) * 256'u64,
      ws = "15 segs (5 MiB, page cache)", isDisk = true)

  # Larger 64 KiB segment reads: 1 thread vs 4 threads (measured, not claimed).
  block:
    let d64 = baseDir / "segs64k"
    let s64 = openSegmentStore(d64, SegmentStoreConfig(targetSegmentBytes: 16 * 1024 * 1024)).get()
    defer: s64.close()
    let big = repeat('M', 64 * 1024)
    const BigRecs = 512
    var bigLocs = newSeqOfCap[SegmentLoc](BigRecs)
    for _ in 0 ..< BigRecs:
      bigLocs.add(s64.appendAuto(big).get())
    for segId in s64.listSegments():
      if not s64.hasIndex(segId):
        s64.syncSegment(segId).get()

    let n1 = 8_000
    var t1 = startTimer()
    for i in 0 ..< n1:
      doAssert s64.read(bigLocs[(i * 131) mod bigLocs.len]).isOk
      t1.lap()
    let ops1 = float64(n1) / max(t1.elapsedNs / 1e9, 1e-9)
    report("SegmentStore.read (64 KiB, 1 thread)", n1, t1, uint64(n1) * 65536'u64,
      note = "baseline (1.00x)", ws = "512 x 64 KiB (32 MiB, page cache)", isDisk = true)

    let perThr = 4_000
    var okCount: Atomic[uint64]
    okCount.store(0'u64, moRelease)
    var hists: array[4, LatencyHist]
    var thrs: array[4, Thread[SegReaderArg]]
    var t4 = startTimer()
    for i in 0 ..< 4:
      createThread(thrs[i], segReaderWorker, SegReaderArg(
        store: s64,
        locsPtr: cast[ptr UncheckedArray[SegmentLoc]](addr bigLocs[0]),
        locsLen: bigLocs.len,
        iters: perThr,
        tid: i,
        okCount: addr okCount,
        hist: addr hists[i],
      ))
    for i in 0 ..< 4:
      joinThread(thrs[i])
    t4.prev = getMonoTime()
    doAssert okCount.load(moAcquire) == uint64(4 * perThr)
    for h in hists:
      t4.hist.merge(h)
    let ops4 = float64(4 * perThr) / max(t4.elapsedNs / 1e9, 1e-9)
    report("SegmentStore.read (64 KiB, 4 threads)", 4 * perThr, t4, uint64(4 * perThr) * 65536'u64,
      note = &"{ops4 / max(ops1, 1.0):.2f}x vs 1T", ws = "512 x 64 KiB (32 MiB, page cache)", isDisk = true)

    # Cold disk read: evict all .dat files from the Linux page cache, then read
    # 1 record in every 4 in a shuffled order across 128 MiB so the 192 KiB gap
    # exceeds Linux's default 128 KiB read-ahead window (zero read-ahead warming).
    const ColdStride = 4
    let warmP50Ns = t1.hist.percentile(0.50)
    var coldLocs = newSeqOfCap[SegmentLoc](BigRecs * ColdStride)
    for loc in bigLocs:
      coldLocs.add(loc)
    while coldLocs.len < BigRecs * ColdStride:
      coldLocs.add(s64.appendAuto(big).get())
    discard s64.syncAll().get()
    var order = newSeq[int](BigRecs)
    for i in 0 ..< order.len:
      order[i] = i * ColdStride
    for i in countdown(order.len - 1, 1):
      swap(order[i], order[int(splitMix64(uint64(i)) mod uint64(i + 1))])
    dropDirFilesCache(d64)
    var tc = startTimer()
    for idx in order:
      doAssert s64.read(coldLocs[idx]).isOk
      tc.lap()
    let coldRatio = tc.hist.percentile(0.50) / max(warmP50Ns, 1.0)
    report("SegmentStore.read (64 KiB, cold disk)", BigRecs, tc, uint64(BigRecs) * 65536'u64,
      note = &"POSIX_FADV_DONTNEED, 192 KiB stride ({coldRatio:.1f}x warm p50)",
      ws = "512 x 64 KiB (128 MiB file, cold)", isDisk = true)

  # 4 reader threads while one writer appends and syncs each record.
  block:
    s.closeChecked().get()
    s = openSegmentStore(
      d, SegmentStoreConfig(targetSegmentBytes: 384 * 1024, durability: durSync)
    ).get()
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
      discard s.appendAuto(payload).get()
      tw.lap()
      inc n
    stop.store(true, moRelease)
    for i in 0 ..< 4:
      joinThread(thrs[i])
    var readHist: LatencyHist
    for h in hists:
      readHist.merge(h)
    report("Writer appendAuto (durSync), 4 readers", n, tw,
      ws = "15 segs (5 MiB)", isDisk = true)
    reportReaders("4 readers read() during writer syncs", reads.load(moAcquire), readHist, tw.elapsedNs,
      ws = "15 segs (5 MiB, page cache)", isDisk = true)

  # SegmentCursor sequential scan with 64 KiB read-ahead + lock-free epoch fast path.
  block:
    let segIds = s.listSegments()
    var scanned = 0
    var t = startTimer()
    for segId in segIds:
      let cur = s.openSegmentCursor(segId).get()
      while cur.valid():
        inc scanned
        discard cur.next()
      cur.close()
    t.prev = getMonoTime()
    report("SegmentCursor full scan (64 KiB read-ahead)", scanned, t, uint64(scanned) * 256'u64,
      note = &"{segIds.len} segments", ws = "20k+ x 256 B (page cache)", isDisk = true)

  # Adversarial read-FD LRU comparison: hot segment in full 64-slot cache,
  # random 64-seg (100% cache hit), cyclic 128-seg (100% miss), and uncached .idx pread.
  block:
    let dMany = baseDir / "segs_many"
    let sm = openSegmentStore(dMany).get()
    defer: sm.close()
    const NumSegs = 128
    var manyLocs = newSeqOfCap[SegmentLoc](NumSegs * 4)
    let idxBody = repeat('I', 256)
    for segId in 1'u64 .. uint64(NumSegs):
      for _ in 0 ..< 4:
        manyLocs.add(sm.append(segId, payload).get())
      sm.sealIndex(segId, cowBytes(idxBody), sync = false).get()

    # Warm all 64 slots of the LRU with segments 1..64.
    for segIdx in 0 ..< 64:
      doAssert sm.read(manyLocs[segIdx * 4]).isOk
    doAssert sm.stats().openReadFds == 64

    # Hot single segment inside a full 64-slot cache (newest-first LRU hit = O(1)).
    let nHot = 20_000
    var thot = startTimer()
    for i in 0 ..< nHot:
      doAssert sm.read(manyLocs[63 * 4 + (i and 3)]).isOk
      thot.lap()
    report("SegmentStore.read (hot seg, 64-slot cache)", nHot, thot, uint64(nHot) * 256'u64,
      note = "newest-first LRU O(1) hit", ws = "1 hot seg / 64 cached (page cache)", isDisk = true)

    # Random reads across all 64 cached segments (100% hit, average LRU depth).
    let nHit = 20_000
    var thit = startTimer()
    for i in 0 ..< nHit:
      let r = splitMix64(uint64(i))
      let segIdx = int(r and 63'u64)
      let recIdx = int((r shr 6) and 3'u64)
      doAssert sm.read(manyLocs[segIdx * 4 + recIdx]).isOk
      thit.lap()
    report("SegmentStore.read (64 segs, 100% FD hit)", nHit, thit, uint64(nHit) * 256'u64,
      note = "random across 64-slot LRU", ws = "64 segs (64 KiB, page cache)", isDisk = true)

    # Cyclic scan over 128 segments defeats the 64-entry LRU on every single read (100% miss).
    let nMiss = 20_000
    var tr = startTimer()
    for i in 0 ..< nMiss:
      let segIdx = i mod NumSegs
      let recIdx = (i div NumSegs) mod 4
      doAssert sm.read(manyLocs[segIdx * 4 + recIdx]).isOk
      tr.lap()
    doAssert sm.stats().openReadFds == 64
    report("SegmentStore.read (128 segs, 100% FD miss)", nMiss, tr, uint64(nMiss) * 256'u64,
      note = "cyclic >64 LRU, unlocked evict", ws = "128 segs (128 KiB, page cache)", isDisk = true)

    var ti = startTimer()
    for i in 0 ..< nMiss:
      let segId = uint64((i mod NumSegs) + 1)
      doAssert sm.preadIndexBody(segId, 0'i64, 64).get().len == 64
      ti.lap()
    report("SegmentStore.preadIndexBody (128 segs)", nMiss, ti, uint64(nMiss) * 64'u64,
      note = "open+pread+close per call", ws = "128 .idx files (page cache)", isDisk = true)

    var dropIds: seq[uint64]
    for segId in 1'u64 .. 16'u64:
      dropIds.add(segId)
    var td = startTimer()
    sm.dropSegments(dropIds, syncDir = true).get()
    td.lap()
    report("SegmentStore.dropSegments (16 segs, batch)", 1, td,
      ws = "16 segs", isDisk = true)

proc printMarkdown(header: seq[string], fsKind: string) =
  for line in header:
    echo line, "  "
  echo ""
  echo "| Operation | Working set | ops/s | p50 | p99 | Note |"
  echo "| --- | --- | ---: | ---: | ---: | --- |"
  for r in opRows:
    var note = r.note
    if r.isDisk and fsKind == "tmpfs":
      note = (if note.len > 0: note & ", " else: "") & "tmpfs (no disk I/O)"
    if r.mibSec > 0.0:
      note = (if note.len > 0: note & ", " else: "") & fmtInt(r.mibSec) & " MiB/s"
    let rate = if r.opsSec > 0.0: fmtCount(r.opsSec) else: "-"
    let tailStr =
      if r.sampleCount >= 100'u64: fmtNs(r.p99)
      elif r.sampleCount > 1'u64: "max " & fmtNs(r.maxNs) & " (N=" & $r.sampleCount & ")"
      else: "-"
    echo &"| {r.name} | {r.workingSet} | {rate} | {fmtNs(r.p50)} | {tailStr} | {note} |"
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
    elif p == "--list":
      for name in ExpectedBenchOpNames:
        echo name
      return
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

  let fsKind = fsTypeOf(baseDir)
  let fsWarn =
    if fsKind == "tmpfs": " — WARNING: tmpfs fsync performs no storage I/O!"
    else: ""
  let header = @[
    &"nim-cow {CowVersion} benchmark, Nim {NimVersion} --mm:{mmName} {buildMode} --threads:{threadsFlag}",
    &"CPU: {cpuModel()} ({countProcessors()} logical CPUs), OS: {osRelease()}",
    &"Disk benchmarks under: {absolutePath(root)} (filesystem: {fsKind}{fsWarn})",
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
  doAssert opRows.len == ExpectedBenchOpNames.len,
    "ExpectedBenchOpNames drift: got " & $opRows.len & " rows vs " & $ExpectedBenchOpNames.len
  for i in 0 ..< opRows.len:
    doAssert opRows[i].name == ExpectedBenchOpNames[i],
      "ExpectedBenchOpNames[" & $i & "] mismatch: " & opRows[i].name & " != " & ExpectedBenchOpNames[i]
  if markdown:
    printMarkdown(header, fsKind)

main()
