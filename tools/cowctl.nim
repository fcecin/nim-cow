## `cowctl` — inspect, verify, and maintain `nim-cow` directories from the shell.
##
## Requires no schema and no application code. Displays FoundationDB tuple keys
## (`cow/keyenc`) as tuples and CBOR values (`cow/codec`) as JSON or CBOR
## diagnostic notation so output pipes cleanly into `jq` and `grep`. Depends
## only on the Nim standard library and `nim-cow`.
##
## Build with `nimble cowctl` (outputs `build/cowctl`) or
## `nim c -d:release tools/cowctl.nim`. Run `cowctl help` for subcommands.
##
## Exit codes: `0` on success / clean scrub, `1` on scrub defect or runtime
## error, and `2` on invalid CLI usage.

import std/[algorithm, json, os, parseopt, strutils, tables, times]
import cow
import cow/[crc32, keyenc, zonemap]
from cow/volume import applySnapshotFromFileNoCache, copySnapshotImage
from cow/segments import dropSegmentOffline
from cow/private/endian import Crc32Init, loadU32LE, loadU64LE
from cow/private/errors import ScrubDefectKinds
from cow/private/fsops import
  OsFile, OsOpenMode, omRead, DirLock, openOsFile, closeOsFile, osFileSize, osPreadExact,
  acquireDirLockShared, releaseDirLock
from cow/private/layout import
  TupleTagString, TupleTagStringStop, ColDataTag, ColCatalogTag,
  LockFileName, SnapFileName, SnapTmpFileName, WalFileName, WalTmpFileName, RollbackFileName,
  SegFilePrefix, SegMetaPrefix, SegDatExt, SegIdxExt, SegMetaExt, SegHexLen
from cow/private/prefix import prefixOptBounds
from cow/private/utf8 import nil
from cow/private/wal import
  WalMagic, WalHeaderSize, WalHdrCrcSpan, WalHeader, WalHeaderCheck, WalOpsCheck,
  WalMaxPayloadBytes, checkWalHeader, frameCrcMatches, decodeWalFrameOps,
  delRangeHasStop, delRangeStopKey, cloneDstKey,
  SnapHeaderSize, SnapV1HeaderSize, SnapMinSize, SnapEntryWireOverhead, SnapshotHeader,
  checkSnapshotHeader, snapCrcSeed, storedSnapshotCrc

const
  ExitOk = 0
  ExitIssue = 1
  ExitUsage = 2
  MaxMetaPreview = 4096 ## Maximum preview bytes shown per metadata entry without `--full`.

  Usage = """cowctl - inspect, verify, and maintain nim-cow directories

Usage:
  cowctl info <dir|image.cow>
  cowctl verify [--volume | --segments] <dir>
  cowctl keys <dir|image.cow> [--prefix <text>] [--hex-prefix <hex>] [--limit <n>]
  cowctl dump <dir|image.cow> [--prefix <text>] [--hex-prefix <hex>] [--limit <n>]
              [--format jsonl|json|diag]
  cowctl wal <dir|file>
  cowctl backup <dir> <out.cow>
  cowctl compact <dir>
  cowctl recover-wal <dir> [--accept-data-loss]
  cowctl restore <image.cow> <dir>
  cowctl seg-info <dir> [--full]   (--full: complete metadata, zone maps as JSON)
  cowctl seg-verify <dir>
  cowctl seg-drop <dir> <segId>
  cowctl help

<dir> is a Volume directory (wal.cow, snapshot.cow) or a SegmentStore directory
(seg_*.dat, meta_*.meta). <image.cow> is a CSNP snapshot written by
`vol.backupTo` or `cowctl backup`.

info, keys, dump, and backup open the volume read-only. If a live writer holds
the exclusive directory lock, call `vol.backupTo(path)` in that process and
inspect the snapshot image instead. verify and seg-verify scrub files offline
without opening a store, even if openVolume rejects the directory. compact,
recover-wal --accept-data-loss, restore, and seg-drop modify a stopped directory.

Keys render as FoundationDB tuples, quoted UTF-8 strings, or 0x hex. Values
render as UTF-8 text, CBOR (JSON or diagnostic notation), or {"$bytes": "<hex>"}.

Exit status: 0 success, 1 issue or error, 2 usage error.
"""

type
  Options = object
    cmd: string
    args: seq[string]
    prefix: string
    limit: int ## `-1` means no limit.
    format: string
    forceVolume: bool
    forceSegments: bool
    full: bool
    acceptDataLoss: bool

# --- Text, JSON and diagnostic forms of keys and values ----------------------

proc toHexLower(data: openArray[byte]): string =
  const digits = "0123456789abcdef"
  result = newStringOfCap(data.len * 2)
  for b in data:
    result.add(digits[int(b shr 4)])
    result.add(digits[int(b and 0x0F)])

proc toHexLower(s: string): string =
  toHexLower(s.toOpenArrayByte(0, s.len - 1))

proc validUtf8(s: string): bool {.inline.} =
  utf8.validUtf8(s.toOpenArrayByte(0, s.len - 1), 0, s.len)

proc isText(s: string): bool =
  ## Returns `true` for UTF-8 text without control characters (a tab, a line
  ## feed and a carriage return are permitted).
  for ch in s:
    if (ch < ' ' and ch notin {'\t', '\n', '\r'}) or ch == '\x7F':
      return false
  validUtf8(s)

proc keyText(key: string): string =
  ## The form of a key in `keys`, `wal` and `dump --format diag`.
  if isText(key):
    return escapeJson(key)
  let formatted = formatTuple(key)
  if formatted.isOk:
    return formatted.value
  "0x" & toHexLower(key)

proc bytesNode(data: openArray[byte]): JsonNode =
  %*{"$bytes": toHexLower(data)}

proc jsonFloat(f: float64): JsonNode {.inline.} =
  if f != f or f == Inf or f == NegInf: newJString($f) else: newJFloat(f)

proc atomNode(a: TupleAtom): JsonNode =
  result =
    case a.kind
    of tkNull: newJNull()
    of tkBytes: bytesNode(a.bytesVal)
    of tkString:
      if validUtf8(a.strVal): newJString(a.strVal)
      else: %*{"$text-bytes": toHexLower(a.strVal)}
    of tkInt: newJInt(a.intVal)
    of tkUint: %*{"$bigint": $a.uintVal}
    of tkFloat32: jsonFloat(float64(a.f32Val))
    of tkFloat64: jsonFloat(a.f64Val)
    of tkBool: newJBool(a.boolVal)
  if a.descending:
    result = %*{"$desc": result}

proc keyNode(key: string): JsonNode =
  ## The JSON form of a key in `dump`.
  if isText(key):
    return newJString(key)
  let atoms = inspectTuple(key)
  if atoms.isOk:
    var arr = newJArray()
    for a in atoms.value:
      arr.add(atomNode(a))
    return %*{"$tuple": arr}
  bytesNode(key.toOpenArrayByte(0, key.len - 1))

proc valueNode(data: openArray[byte]): JsonNode =
  ## The JSON form of a value in `dump`: text, a CBOR item, or bytes. Text
  ## comes first, because a raw text value such as "ab" is also a valid CBOR
  ## item. A CBOR map, array or tag never starts with a valid UTF-8 byte.
  let s = cowString(data)
  if isText(s):
    return newJString(s)
  let cbor = cowCborToJson(data)
  if cbor.isOk:
    return cbor.value
  bytesNode(data)

proc valueDiag(data: openArray[byte]): string =
  ## The CBOR diagnostic form of a value in `dump --format diag`.
  let s = cowString(data)
  if isText(s):
    return escapeJson(s)
  let diag = cowCborToDiag(data)
  if diag.isOk:
    return diag.value
  "h'" & toHexLower(data) & "'"

proc formatBytes(n: uint64): string =
  ## A size in bytes, with KiB, MiB or GiB for a large size.
  const units = ["KiB", "MiB", "GiB", "TiB"]
  if n < 1024'u64:
    return $n & " B"
  var v = float64(n)
  var u = -1
  while v >= 1024.0 and u < units.high:
    v /= 1024.0
    inc u
  formatFloat(v, ffDecimal, 1) & " " & units[u] & " (" & $n & " B)"

proc isoUtc(ns: int64): string =
  ## An ISO 8601 UTC time with nanoseconds, or `none` for `0`.
  if ns == 0'i64:
    return "none"
  var sec = ns div 1_000_000_000'i64
  var nsec = ns mod 1_000_000_000'i64
  if nsec < 0'i64:
    nsec += 1_000_000_000'i64
    dec sec
  try:
    fromUnix(sec).utc.format("yyyy-MM-dd'T'HH:mm:ss") & "." & align($nsec, 9, '0') & "Z"
  except CatchableError:
    $ns & " ns"

# --- Messages ------------------------------------------------------------------

proc fail(msg: string): int =
  stderr.writeLine("cowctl: " & msg)
  ExitIssue

proc lockHolder(dir: string): string =
  ## The first line (`pid=<n>`) of `<dir>/.lock`, or `""`. Ignores any second
  ## `clean=<walSize>,<lastFrameSeq>` line. Windows does not let another
  ## process read the file of a running writer.
  try:
    let raw = readFile(dir / LockFileName)
    let nl = raw.find('\n')
    let firstLine = (if nl >= 0: raw[0 ..< nl] else: raw).strip()
    if firstLine.startsWith("pid="):
      return " (" & firstLine & ")"
  except CatchableError:
    discard
  ""

proc openFailure(path: string, e: CowError): int =
  ## Shows an open error. For a locked directory, it tells the operator how
  ## to get a copy from the running writer.
  if e.kind == cowAlreadyLocked:
    return fail(
      $e & "\n  A running writer" & lockHolder(path) & " holds the directory. cowctl reads a stopped directory only." &
        "\n  In the writer process, call `vol.backupTo(\"/path/image.cow\")` (or `segs.backupTo(dir)`)," &
        "\n  then run cowctl on the image or the copy."
    )
  if e.kind in ScrubDefectKinds and dirExists(path):
    return fail($e & "\n  Run `cowctl verify " & path & "` to list each defect.")
  fail($e)

proc openTarget(path: string): Result[tuple[vol: Volume, isImage: bool], CowError] =
  ## Opens a volume directory read-only, or loads a `CSNP` snapshot image into
  ## a RAM volume without keeping a duplicate raw `ramSnap` copy.
  if fileExists(path):
    let v = ?openMemoryVolume(VolumeConfig(durability: durManual))
    let r = v.applySnapshotFromFileNoCache(path)
    if r.isErr:
      v.close()
      return err(r.error)
    return ok((v, true))
  let v = ?openVolumeReadOnly(path)
  ok((v, false))

# --- Commands ------------------------------------------------------------------

proc collectionsOf(v: Volume): seq[tuple[ns: string, records: int, indexes: string]] =
  ## Finds each `Collection` without a schema. Its keys are tuples that start
  ## with the namespace string (typecode `0x02`), and its catalog is
  ## `(ns, "m")`. The scan skips each namespace with one seek.
  let cur = v.openCursor($char(TupleTagString), $char(TupleTagStringStop)).valueOr:
    return
  defer: cur.close()
  while cur.valid:
    var d = newKeyDecoder(cur.key())
    let nsRes = d.readString()
    if nsRes.isErr:
      if not cur.next():
        break
      continue
    let ns = nsRes.value
    let catKey = encodeTuple(ns, ColCatalogTag)
    if v.exists(catKey).get(false):
      let dataRange = tupleRange(encodeTuple(ns, ColDataTag))
      let records = v.countRange(dataRange.startKey, dataRange.stopKey).get(0)
      var indexes = ""
      let cat = v.readBytes(catKey)
      if cat.isOk:
        let node = cowCborToJson(cat.value)
        if node.isOk:
          indexes = $node.value
      result.add((ns, records, indexes))
    if not cur.seek(tupleRange(encodeTuple(ns)).stopKey):
      break

proc canStreamDirSnapshot(dir: string, snapFile: var string): bool
proc streamSnapshotInfo(
  snapFile, displayPath: string, isImage: bool
): Result[void, CowError]

proc cmdInfo(o: Options): int =
  if o.args.len != 1:
    return fail("info needs one <dir|image.cow>")
  let path = o.args[0]
  if fileExists(path):
    let sr = streamSnapshotInfo(path, "image " & absolutePath(path), isImage = true)
    if sr.isOk:
      return ExitOk
    if sr.error.kind != cowInvalidArg:
      return openFailure(path, sr.error)
  elif dirExists(path):
    block tryStreamInfoDir:
      var dlock: DirLock
      var hasLock = false
      if fileExists(path / LockFileName):
        let lr = acquireDirLockShared(path)
        if lr.isErr:
          return openFailure(path, lr.error)
        dlock = lr.value
        hasLock = true
      defer:
        if hasLock:
          releaseDirLock(dlock)
      var snapFile = ""
      if canStreamDirSnapshot(path, snapFile):
        let sr = streamSnapshotInfo(snapFile, absolutePath(path), isImage = false)
        if sr.isOk:
          return ExitOk
        if sr.error.kind != cowInvalidArg:
          return openFailure(path, sr.error)

  let (v, isImage) = openTarget(path).valueOr:
    return openFailure(path, error)
  defer: v.close()
  let st = v.stats()
  echo "volume            ", (if isImage: "image " & absolutePath(path) else: v.dir())
  echo "format            nim-cow ", CowVersion, " (CWAL v1, CSNP v2)"
  echo "lineage           0x", toHex(st.lineageId, 16).toLowerAscii()
  # A read-only open syncs nothing, so its durable sequence and WAL state
  # tell nothing about the files.
  echo "frames            last #", st.writtenFrameSeq, ", snapshot base #", st.walBaseSeq
  echo "keys              ", st.liveKeys
  echo "blocks            ", st.liveBlocks
  echo "live RAM          ", formatBytes(st.liveBytes)
  echo "estimated RAM     ", formatBytes(st.estimatedRamBytes)
  if not isImage:
    echo "snapshot.cow      ", formatBytes(uint64(max(0'i64, st.snapshotBytes)))
    echo "wal.cow           ", formatBytes(uint64(max(0'i64, st.walBytes))), " (valid frames)"
    echo "disk              ", formatBytes(st.diskBytes)
  let cols = collectionsOf(v)
  if cols.len == 0:
    echo "collections       none"
  for c in cols:
    echo "collection        ", escapeJson(c.ns), ": ", c.records, " records, catalog ", c.indexes
  ExitOk

proc printVolumeReport(path: string, r: VolumeVerifyReport) =
  echo "volume            ", path
  if r.rollbackPending:
    echo "rollback.cow      verified, a committed snapshot install (the next writable open finishes it)"
  else:
    # A volume that never compacted has no `snapshot.cow`, and its WAL starts
    # at frame 1, so a missing snapshot is only an issue when the scrub reports one.
    var hasSnapshotIssue = false
    for e in r.issues:
      if SnapFileName in e.msg or ("continuity gap" in e.msg and "follows frame #0" in e.msg):
        hasSnapshotIssue = true
        break
    let snapshotText =
      if r.snapshotVerified: "verified"
      elif fileExists(path / SnapFileName): "not verified (see the issues)"
      elif hasSnapshotIssue: "missing (see the issues)"
      else: "none (no compaction yet, the WAL holds every write)"
    echo "snapshot.cow      ", snapshotText
    echo "wal.cow           ", r.walFramesVerified, " intact frames, ", formatBytes(uint64(r.walBytesVerified))
    if r.tornTailBytes > 0'i64:
      echo "torn tail         ", r.tornTailBytes, " bytes after the last intact frame (a writable open cuts them)"

proc printSegmentReport(path: string, r: SegmentVerifyReport) =
  echo "segment store     ", path
  echo "segments          ", r.segmentsChecked, " (", r.recordsChecked, " records)"
  echo "indexes           ", r.indexesChecked
  echo "metadata          ", r.metasChecked
  echo "bytes read        ", formatBytes(r.totalBytesChecked)
  if r.tornTailBytes > 0'u64:
    echo "torn tails        ", r.tornTailBytes, " bytes in unsealed segments (a writable open cuts them)"

proc printIssues(issues: openArray[CowError]): int =
  if issues.len == 0:
    echo "issues            none"
    return ExitOk
  echo "issues            ", issues.len
  for e in issues:
    echo "  - ", e.kind, ": ", e.msg
  ExitIssue

proc hasVolumeFiles(dir: string): bool =
  for name in [WalFileName, SnapFileName, RollbackFileName, SnapTmpFileName, WalTmpFileName]:
    if fileExists(dir / name):
      return true
  false

proc hasSegmentFiles(dir: string): bool =
  try:
    for kind, path in walkDir(dir):
      if kind != pcFile:
        continue
      let name = extractFilename(path)
      if (name.startsWith(SegFilePrefix) and (name.endsWith(SegDatExt) or name.endsWith(SegIdxExt))) or
          (name.startsWith(SegMetaPrefix) and name.endsWith(SegMetaExt)):
        return true
  except CatchableError:
    discard
  false

proc parseSegIdArg(raw: string, outId: var uint64): bool =
  ## Accepts decimal (`42`), `0x`-prefixed hex (`0x2a`), or 16-char zero-padded
  ## hex (`000000000000002a`, matching `seg-info` and `seg_*.dat` filenames).
  if raw.len == 0:
    return false
  try:
    if raw.startsWith("0x") or raw.startsWith("0X"):
      if raw.len <= 2:
        return false
      outId = fromHex[uint64](raw)
      return true
    if raw.len == SegHexLen:
      outId = fromHex[uint64](raw)
      return true
    outId = parseBiggestUInt(raw)
    true
  except ValueError:
    false

proc extractDamagedSegIds(issues: openArray[CowError]): seq[uint64] =
  ## Extracts deduplicated segment IDs referenced in scrub issue messages so
  ## `cowctl seg-verify` can print exact `cowctl seg-drop` commands.
  proc addUnique(dst: var seq[uint64], id: uint64) =
    if id notin dst:
      dst.add(id)

  for e in issues:
    if e.kind == cowUnsupportedFormat:
      continue
    let msg = e.msg
    var idx = 0
    while idx < msg.len:
      let p = msg.find("seg_", idx)
      if p < 0 or p + 4 + SegHexLen > msg.len:
        break
      var id = 0'u64
      if parseSegIdArg(msg[p + 4 ..< p + 4 + SegHexLen], id):
        result.addUnique(id)
      idx = p + 4
    idx = 0
    while idx < msg.len:
      let p = msg.find("segment ", idx)
      if p < 0:
        break
      var j = p + 8
      while j < msg.len and msg[j] in {'0' .. '9'}:
        inc j
      if j > p + 8:
        # Error messages always format segment IDs in decimal (`parseSegIdArg`
        # interprets 16-char strings as hex).
        try:
          result.addUnique(parseBiggestUInt(msg[p + 8 ..< j]))
        except ValueError:
          discard
      idx = p + 8

proc segIssueBlocksOpen(dir: string, e: CowError): bool =
  ## Returns `false` for defects that `openSegmentStore` repairs or tolerates
  ## (single bad header slot, bad record inside a sealed segment, or bad
  ## metadata file), so `cowctl seg-verify` never advises `seg-drop` on them.
  if "a writable open repairs it" in e.msg or "segment metadata" in e.msg:
    return false
  if " at byte " in e.msg:
    for id in extractDamagedSegIds([e]):
      let idxName = SegFilePrefix & toHex(id, SegHexLen).toLowerAscii() & SegIdxExt
      if fileExists(dir / idxName):
        return false
  true

func needsRestore(e: CowError): bool =
  ## Returns `true` for volume defects that truncating `wal.cow` cannot repair:
  ## a damaged/missing snapshot or a WAL that does not continue the snapshot.
  SnapFileName in e.msg or RollbackFileName in e.msg or
    "continuity gap" in e.msg or "another database history" in e.msg

proc printVolumeNextSteps(dir: string, issues: openArray[CowError]) =
  var hasSnapErr = false
  var hasWalErr = false
  var hasUnsupported = false
  for e in issues:
    if e.kind == cowUnsupportedFormat:
      hasUnsupported = true
    elif needsRestore(e):
      hasSnapErr = true
    elif WalFileName in e.msg or "WAL" in e.msg or "frame" in e.msg:
      hasWalErr = true
  if hasUnsupported:
    echo "next step         upgrade nim-cow before opening this directory (do not truncate newer format files)"
  elif hasSnapErr:
    echo "next step         restore from a healthy backup: cowctl restore <image.cow> <new-dir>"
  elif hasWalErr:
    echo "next step         inspect cut point: cowctl recover-wal ", dir
    echo "                  or truncate and compact: cowctl recover-wal ", dir, " --accept-data-loss"

proc runVolumeScrub(dir: string): int =
  let r = scrubVolumeDir(dir).valueOr:
    return openFailure(dir, error)
  printVolumeReport(absolutePath(dir), r)
  let code = printIssues(r.issues)
  if code != ExitOk:
    printVolumeNextSteps(dir, r.issues)
  code

proc runSegmentScrub(dir: string): int =
  let r = scrubSegmentStoreDir(dir).valueOr:
    return openFailure(dir, error)
  printSegmentReport(absolutePath(dir), r)
  let code = printIssues(r.issues)
  if code != ExitOk:
    var blocking: seq[CowError]
    var tolerated = 0
    for e in r.issues:
      if segIssueBlocksOpen(dir, e):
        blocking.add(e)
      else:
        inc tolerated
    for id in extractDamagedSegIds(blocking):
      echo "next step         drop damaged segment and all its records: cowctl seg-drop ", dir, " ",
        toHex(id, SegHexLen).toLowerAscii()
    if tolerated > 0:
      echo "note              ", tolerated, " of the issues do not stop openSegmentStore; keep these segments."
      echo "                  A writable open repairs a damaged header slot; intact records stay readable."
  code

proc cmdVerify(o: Options): int =
  if o.args.len != 1:
    return fail("verify needs one <dir>")
  let dir = o.args[0]
  if not dirExists(dir):
    return fail("directory does not exist: " & dir)
  var doVolume = o.forceVolume
  var doSegments = o.forceSegments
  if not doVolume and not doSegments:
    doVolume = hasVolumeFiles(dir)
    doSegments = hasSegmentFiles(dir)
    if not doVolume and not doSegments:
      return fail("no nim-cow files in " & dir & " (use --volume or --segments)")
  var code = ExitOk
  if doVolume:
    code = max(code, runVolumeScrub(dir))
  if doSegments:
    code = max(code, runSegmentScrub(dir))
  code

const
  SnapStreamBufCap = 64 * 1024
  SnapBlockAnchorStride = 1024'u32

type CtlSnapReader = object
  f: OsFile
  fileOff: int64
  limit: int64
  buf: seq[byte]
  bufPos: int
  bufLen: int
  trackCrc: bool
  crc: uint32

proc initCtlSnapReader(f: OsFile, startOff, limit: int64, trackCrc = false): CtlSnapReader =
  CtlSnapReader(
    f: f, fileOff: startOff, limit: limit,
    buf: newSeq[byte](SnapStreamBufCap), bufPos: 0, bufLen: 0,
    trackCrc: trackCrc, crc: Crc32Init,
  )

func rem(r: CtlSnapReader): int64 {.inline.} =
  (r.limit - r.fileOff) + int64(r.bufLen - r.bufPos)

func pos(r: CtlSnapReader): int64 {.inline.} =
  r.fileOff - int64(r.bufLen - r.bufPos)

proc readExact(r: var CtlSnapReader, dst: ptr byte, n: int): Result[void, CowError] =
  if n < 0 or int64(n) > r.rem():
    return err(cowErr(cowCorrupt, "truncated snapshot body"))
  if n == 0:
    return ok()
  let dstArr = cast[ptr UncheckedArray[byte]](dst)
  var got = 0
  let avail = r.bufLen - r.bufPos
  if avail > 0:
    let take = min(avail, n)
    copyMem(addr dstArr[0], addr r.buf[r.bufPos], take)
    r.bufPos += take
    got += take
  while got < n:
    let need = n - got
    if need >= SnapStreamBufCap:
      ?osPreadExact(r.f, addr dstArr[got], need, r.fileOff)
      r.fileOff += int64(need)
      got += need
    else:
      let want = int(min(int64(SnapStreamBufCap), r.limit - r.fileOff))
      if want <= 0:
        return err(cowErr(cowCorrupt, "truncated snapshot body"))
      ?osPreadExact(r.f, addr r.buf[0], want, r.fileOff)
      r.fileOff += int64(want)
      r.bufPos = 0
      r.bufLen = want
      let take = min(want, need)
      copyMem(addr dstArr[got], addr r.buf[0], take)
      r.bufPos = take
      got += take
  if r.trackCrc:
    r.crc = crc32cUpdate(r.crc, dstArr, n)
  ok()

proc skipBytes(r: var CtlSnapReader, n: int64): Result[void, CowError] =
  if n < 0'i64 or n > r.rem():
    return err(cowErr(cowCorrupt, "truncated snapshot body"))
  if not r.trackCrc:
    let avail = int64(r.bufLen - r.bufPos)
    if n <= avail:
      r.bufPos += int(n)
    else:
      r.fileOff += n - avail
      r.bufPos = 0
      r.bufLen = 0
    return ok()
  var left = n
  let avail = r.bufLen - r.bufPos
  if avail > 0:
    let take = int(min(int64(avail), left))
    r.crc = crc32cUpdate(r.crc, r.buf.toOpenArray(r.bufPos, r.bufPos + take - 1))
    r.bufPos += take
    left -= int64(take)
  while left > 0'i64:
    let want = int(min(int64(SnapStreamBufCap), r.limit - r.fileOff))
    if want <= 0:
      return err(cowErr(cowCorrupt, "truncated snapshot body"))
    ?osPreadExact(r.f, addr r.buf[0], want, r.fileOff)
    r.fileOff += int64(want)
    let take = int(min(int64(want), left))
    r.crc = crc32cUpdate(r.crc, r.buf.toOpenArray(0, take - 1))
    r.bufPos = take
    r.bufLen = want
    left -= int64(take)
  ok()

proc readU32(r: var CtlSnapReader): Result[uint32, CowError] =
  var tmp: array[4, byte]
  ?r.readExact(addr tmp[0], 4)
  ok(loadU32LE(tmp, 0))

type SnapBlockPos = object
  ## File offset `off` of block `idx`, immediately after the highest block read
  ## so far, plus O(1) caches for the shared empty block (all Collection
  ## secondary index entries) and the last block read (repeated clones).
  idx: uint32
  off: int64
  hasEmpty: bool
  emptyIdx: uint32
  hasLast: bool
  lastIdx: uint32
  lastOff: int64

proc readBlockByIndex(
    f: OsFile, blockAnchors: seq[int64], blkIdx: uint32, ahead: var SnapBlockPos
): Result[seq[byte], CowError] =
  if ahead.hasEmpty and blkIdx == ahead.emptyIdx:
    return ok(newSeq[byte](0))
  let anchorIdx = int(blkIdx div SnapBlockAnchorStride)
  var idx = uint32(anchorIdx) * SnapBlockAnchorStride
  var off = blockAnchors[anchorIdx]
  if ahead.idx > idx and ahead.idx <= blkIdx:
    idx = ahead.idx
    off = ahead.off
  if ahead.hasLast and ahead.lastIdx > idx and ahead.lastIdx <= blkIdx:
    idx = ahead.lastIdx
    off = ahead.lastOff
  var lenBuf: array[4, byte]
  for _ in idx ..< blkIdx:
    ?osPreadExact(f, addr lenBuf[0], 4, off)
    let blen = loadU32LE(lenBuf, 0)
    off += 4'i64 + int64(blen)
  ?osPreadExact(f, addr lenBuf[0], 4, off)
  let blen = loadU32LE(lenBuf, 0)
  if uint64(blen) > uint64(high(int)):
    return err(cowErr(cowUnsupportedFormat, "snapshot block exceeds platform size limit"))
  var data = newSeq[byte](int(blen))
  if blen > 0'u32:
    ?osPreadExact(f, addr data[0], int(blen), off + 4'i64)
  else:
    ahead.hasEmpty = true
    ahead.emptyIdx = blkIdx
  ahead.hasLast = true
  ahead.lastIdx = blkIdx
  ahead.lastOff = off
  if blkIdx >= ahead.idx:
    ahead.idx = blkIdx + 1'u32
    ahead.off = off + 4'i64 + int64(blen)
  ok(data)

proc streamSnapshotKeysOrDump(
    snapFile: string,
    startKey, stopKey: Opt[string],
    limit: int,
    dump: bool,
    format: string,
): Result[void, CowError] =
  ## O(1)-RAM streaming `keys` / `dump` over a `CSNP` snapshot file. Verifies
  ## header + full-file CRC32C before emitting any line, records one offset
  ## anchor per 1,024 blocks for `dump` value reads, and stops at `--limit`.
  var f = ?openOsFile(snapFile, omRead)
  defer: closeOsFile(f)
  let fileLen = ?osFileSize(f)
  if fileLen < int64(SnapMinSize):
    if fileLen >= int64(SnapV1HeaderSize):
      var shortBytes: array[SnapHeaderSize, byte]
      let n = min(int(fileLen), SnapHeaderSize)
      ?osPreadExact(f, addr shortBytes[0], n, 0'i64)
      var shortHdr: SnapshotHeader
      ?checkSnapshotHeader(shortBytes.toOpenArray(0, n - 1), shortHdr)
    return err(cowErr(cowCorrupt, "snapshot is truncated"))
  let bodyEnd = fileLen - 4'i64
  var rd = initCtlSnapReader(f, 0'i64, bodyEnd, trackCrc = true)
  var hdrBytes: array[SnapHeaderSize, byte]
  ?rd.readExact(addr hdrBytes[0], SnapHeaderSize)
  var hdr: SnapshotHeader
  ?checkSnapshotHeader(hdrBytes, hdr)
  rd.crc = snapCrcSeed(hdrBytes)

  let blockCount = ?rd.readU32()
  if int64(blockCount) > rd.rem() div 4'i64:
    return err(cowErr(cowCorrupt, "snapshot block count exceeds payload size"))
  var blockAnchors = newSeqOfCap[int64](int(blockCount div SnapBlockAnchorStride) + 1)
  for bi in 0'u32 ..< blockCount:
    if (bi mod SnapBlockAnchorStride) == 0'u32:
      blockAnchors.add(rd.pos())
    let vLen = ?rd.readU32()
    if int64(vLen) > rd.rem():
      return err(cowErr(cowCorrupt, "corrupted snapshot block"))
    ?rd.skipBytes(int64(vLen))

  let entryCount = ?rd.readU32()
  if int64(entryCount) > rd.rem() div int64(SnapEntryWireOverhead):
    return err(cowErr(cowCorrupt, "snapshot entry count exceeds payload size"))
  let entriesStart = rd.pos()

  # Finish rolling CRC over entry section and verify footer BEFORE printing.
  var prevKey = ""
  var sorted = true
  for ei in 0'u32 ..< entryCount:
    let kLen = ?rd.readU32()
    if int64(kLen) > rd.rem() or uint64(kLen) > uint64(high(int)):
      return err(cowErr(cowCorrupt, "corrupted snapshot entry"))
    var key = newString(int(kLen))
    if kLen > 0'u32:
      ?rd.readExact(cast[ptr byte](addr key[0]), int(kLen))
    if ei > 0'u32 and key <= prevKey:
      sorted = false
    prevKey = key
    ?rd.skipBytes(8'i64) # version
    let blkIdx = ?rd.readU32()
    if blkIdx >= blockCount:
      return err(cowErr(cowCorrupt, "corrupted snapshot entry"))
  if rd.rem() != 0'i64:
    return err(cowErr(cowCorrupt, "snapshot trailing bytes"))
  var footer: array[4, byte]
  ?osPreadExact(f, addr footer[0], 4, bodyEnd)
  if (not rd.crc) != storedSnapshotCrc(footer):
    return err(cowErr(cowBitRot, "snapshot checksum mismatch"))

  if not sorted:
    # Unsorted non-nim-cow snapshot: let `openTarget` sort and check duplicates.
    return err(cowErr(cowInvalidArg, "unsorted"))

  var er = initCtlSnapReader(f, entriesStart, bodyEnd, trackCrc = false)
  var count = 0
  var ahead: SnapBlockPos
  if dump and format == "json":
    stdout.write("[")
  for _ in 0'u32 ..< entryCount:
    if limit >= 0 and count >= limit:
      break
    let kLen = ?er.readU32()
    var key = newString(int(kLen))
    if kLen > 0'u32:
      ?er.readExact(cast[ptr byte](addr key[0]), int(kLen))
    ?er.skipBytes(8'i64)
    let blkIdx = ?er.readU32()
    if startKey.isSome and key < startKey.get():
      continue
    if stopKey.isSome and key >= stopKey.get():
      break
    if not dump:
      echo keyText(key)
    else:
      let data = ?readBlockByIndex(f, blockAnchors, blkIdx, ahead)
      case format
      of "diag":
        echo keyText(key), "\t", valueDiag(data)
      else:
        let line = $(%*{"key": keyNode(key), "value": valueNode(data)})
        if format == "json":
          stdout.write((if count > 0: ",\n" else: "\n"), line)
        else:
          echo line
    inc count
  if dump and format == "json":
    stdout.write("\n]\n")
  ok()

proc canStreamDirSnapshot(dir: string, snapFile: var string): bool =
  let sf = dir / SnapFileName
  if not fileExists(sf) or fileExists(dir / RollbackFileName):
    return false
  let wf = dir / WalFileName
  if fileExists(wf):
    try:
      if getFileSize(wf) > 0'i64:
        return false
    except CatchableError:
      return false
  snapFile = sf
  true

proc streamSnapshotInfo(
    snapFile, displayPath: string, isImage: bool
): Result[void, CowError] =
  ## O(1)-RAM streaming `info` over a `CSNP` snapshot image or compacted
  ## directory with an empty WAL. Verifies header, layout, and full-file CRC32C
  ## before printing any line.
  var f = ?openOsFile(snapFile, omRead)
  defer: closeOsFile(f)
  let fileLen = ?osFileSize(f)
  if fileLen < int64(SnapMinSize):
    if fileLen >= int64(SnapV1HeaderSize):
      var shortBytes: array[SnapHeaderSize, byte]
      let n = min(int(fileLen), SnapHeaderSize)
      ?osPreadExact(f, addr shortBytes[0], n, 0'i64)
      var shortHdr: SnapshotHeader
      ?checkSnapshotHeader(shortBytes.toOpenArray(0, n - 1), shortHdr)
    return err(cowErr(cowCorrupt, "snapshot is truncated"))
  let bodyEnd = fileLen - 4'i64
  var rd = initCtlSnapReader(f, 0'i64, bodyEnd, trackCrc = true)
  var hdrBytes: array[SnapHeaderSize, byte]
  ?rd.readExact(addr hdrBytes[0], SnapHeaderSize)
  var hdr: SnapshotHeader
  ?checkSnapshotHeader(hdrBytes, hdr)
  rd.crc = snapCrcSeed(hdrBytes)

  let blockCount = ?rd.readU32()
  if int64(blockCount) > rd.rem() div 4'i64:
    return err(cowErr(cowCorrupt, "snapshot block count exceeds payload size"))
  var blockAnchors = newSeqOfCap[int64](int(blockCount div SnapBlockAnchorStride) + 1)
  var liveBytes = 0'u64
  for bi in 0'u32 ..< blockCount:
    if (bi mod SnapBlockAnchorStride) == 0'u32:
      blockAnchors.add(rd.pos())
    let vLen = ?rd.readU32()
    if int64(vLen) > rd.rem():
      return err(cowErr(cowCorrupt, "corrupted snapshot block"))
    liveBytes += uint64(vLen)
    ?rd.skipBytes(int64(vLen))

  let entryCount = ?rd.readU32()
  if int64(entryCount) > rd.rem() div int64(SnapEntryWireOverhead):
    return err(cowErr(cowCorrupt, "snapshot entry count exceeds payload size"))

  type ColAcc = object
    catBlk: int64
    records: int
  var cols = initTable[string, ColAcc]()
  var totalKeyBytes = 0'u64
  var prevKey = ""
  var sorted = true
  for ei in 0'u32 ..< entryCount:
    let kLen = ?rd.readU32()
    if int64(kLen) > rd.rem() or uint64(kLen) > uint64(high(int)):
      return err(cowErr(cowCorrupt, "corrupted snapshot entry"))
    totalKeyBytes += uint64(kLen)
    var key = newString(int(kLen))
    if kLen > 0'u32:
      ?rd.readExact(cast[ptr byte](addr key[0]), int(kLen))
    if ei > 0'u32 and key <= prevKey:
      sorted = false
    prevKey = key
    ?rd.skipBytes(8'i64)
    let blkIdx = ?rd.readU32()
    if blkIdx >= blockCount:
      return err(cowErr(cowCorrupt, "corrupted snapshot entry"))
    if key.len > 0 and key[0] == char(TupleTagString):
      var d = newKeyDecoder(key)
      let nsRes = d.readString()
      if nsRes.isOk:
        let tagRes = d.readString()
        if tagRes.isOk:
          let ns = nsRes.value
          let tag = tagRes.value
          if tag == ColCatalogTag and d.atEnd:
            var acc = cols.getOrDefault(ns, ColAcc(catBlk: -1'i64, records: 0))
            acc.catBlk = int64(blkIdx)
            cols[ns] = acc
          elif tag == ColDataTag and not d.atEnd:
            var acc = cols.getOrDefault(ns, ColAcc(catBlk: -1'i64, records: 0))
            inc acc.records
            cols[ns] = acc

  if rd.rem() != 0'i64:
    return err(cowErr(cowCorrupt, "snapshot trailing bytes"))
  var footer: array[4, byte]
  ?osPreadExact(f, addr footer[0], 4, bodyEnd)
  if (not rd.crc) != storedSnapshotCrc(footer):
    return err(cowErr(cowBitRot, "snapshot checksum mismatch"))
  if not sorted:
    return err(cowErr(cowInvalidArg, "unsorted"))

  var colNames: seq[string]
  for ns, acc in cols:
    if acc.catBlk >= 0'i64:
      colNames.add(ns)
  colNames.sort()
  var colInfos = newSeqOfCap[(string, int, string)](colNames.len)
  var ahead: SnapBlockPos
  for ns in colNames:
    let acc = cols[ns]
    var indexes = ""
    let raw = readBlockByIndex(f, blockAnchors, uint32(acc.catBlk), ahead)
    if raw.isOk:
      let node = cowCborToJson(raw.value)
      if node.isOk:
        indexes = $node.value
    colInfos.add((ns, acc.records, indexes))

  # Structural estimate matching live arena + B-tree node share without loading RAM.
  let estRam = liveBytes + totalKeyBytes + uint64(blockCount) * 80'u64 + uint64(entryCount) * 64'u64
  echo "volume            ", displayPath
  echo "format            nim-cow ", CowVersion, " (CWAL v1, CSNP v2)"
  echo "lineage           0x", toHex(hdr.lineageId, 16).toLowerAscii()
  echo "frames            last #", hdr.lastFrameSeq, ", snapshot base #", hdr.lastFrameSeq
  echo "keys              ", entryCount
  echo "blocks            ", blockCount
  echo "live RAM          ", formatBytes(liveBytes)
  echo "estimated RAM     ", formatBytes(estRam), " (streamed estimate)"
  if not isImage:
    let snapSz = uint64(max(0'i64, fileLen))
    echo "snapshot.cow      ", formatBytes(snapSz)
    echo "wal.cow           ", formatBytes(0'u64), " (valid frames)"
    echo "disk              ", formatBytes(snapSz)
  if colInfos.len == 0:
    echo "collections       none"
  for c in colInfos:
    echo "collection        ", escapeJson(c[0]), ": ", c[1], " records, catalog ", c[2]
  ok()

proc cmdKeysOrDump(o: Options, dump: bool): int =
  if o.args.len != 1:
    return fail(o.cmd & " needs one <dir|image.cow>")
  let format = if o.format.len == 0: "jsonl" else: o.format
  if dump and format notin ["jsonl", "json", "diag"]:
    stderr.writeLine("cowctl: --format must be jsonl, json or diag")
    return ExitUsage
  let path = o.args[0]
  let (startKey, stopKey) = prefixOptBounds(o.prefix)

  # Streaming O(1)-RAM fast path for `.cow` snapshot images and directories
  # with no pending WAL frames (avoids loading millions of keys into RAM).
  if fileExists(path):
    let sr = streamSnapshotKeysOrDump(path, startKey, stopKey, o.limit, dump, format)
    if sr.isOk:
      return ExitOk
    if sr.error.kind != cowInvalidArg:
      return openFailure(path, sr.error)
  elif dirExists(path):
    block tryStreamDir:
      var dlock: DirLock
      var hasLock = false
      if fileExists(path / LockFileName):
        let lr = acquireDirLockShared(path)
        if lr.isErr:
          return openFailure(path, lr.error)
        dlock = lr.value
        hasLock = true
      defer:
        if hasLock:
          releaseDirLock(dlock)
      var snapFile = ""
      if canStreamDirSnapshot(path, snapFile):
        let sr = streamSnapshotKeysOrDump(snapFile, startKey, stopKey, o.limit, dump, format)
        if sr.isOk:
          return ExitOk
        if sr.error.kind != cowInvalidArg:
          return openFailure(path, sr.error)

  let (v, _) = openTarget(path).valueOr:
    return openFailure(path, error)
  defer: v.close()
  let cur = v.openCursor(startKey, stopKey).valueOr:
    return fail($error)
  defer: cur.close()
  var count = 0
  if dump and format == "json":
    stdout.write("[")
  while cur.valid and (o.limit < 0 or count < o.limit):
    let key = cur.key()
    if not dump:
      echo keyText(key)
    else:
      let data = v.readBytes(cur.handle()).valueOr:
        return fail("cannot read the value of " & keyText(key) & ": " & $error)
      case format
      of "diag":
        echo keyText(key), "\t", valueDiag(data)
      else:
        let line = $(%*{"key": keyNode(key), "value": valueNode(data)})
        if format == "json":
          stdout.write((if count > 0: ",\n" else: "\n"), line)
        else:
          echo line
    inc count
    discard cur.next()
  if dump and format == "json":
    stdout.write("\n]\n")
  ExitOk

proc opText(op: WalOp): string =
  case op.kind
  of CowOpKind.Put:
    "put       " & keyText(op.key) & "  " & $op.data.len & " bytes"
  of CowOpKind.Del:
    "del       " & keyText(op.key)
  of CowOpKind.Patch:
    "patch     " & keyText(op.key) & "  at byte " & $op.offset & ", " & $op.data.len & " bytes"
  of CowOpKind.DelRange:
    "delRange  " & keyText(op.key) & " .. " &
      (if delRangeHasStop(op): keyText(delRangeStopKey(op)) else: "end")
  of CowOpKind.Clone:
    "clone     " & keyText(op.key) & " -> " & keyText(cloneDstKey(op))

proc intactFrameFollows(f: File, start, fileLen: int64, lastSeq: uint64): bool =
  ## Streaming bounded-RAM forward scan for an intact CWAL frame at `start` or
  ## later, matching `openVolume`'s mid-WAL check.
  if start > fileLen - int64(WalHeaderSize):
    return false
  let minSeq =
    if lastSeq == 0'u64: 1'u64
    elif lastSeq >= high(uint64) - 1'u64: high(uint64)
    else: lastSeq + 2'u64
  const ChunkBytes = 1024 * 1024
  let rem = fileLen - start
  var budget = max(65536'i64, rem * 2'i64)
  let bufCap = int(min(rem, int64(ChunkBytes)))
  var chunk = newSeq[byte](bufCap)
  var payloadBuf: seq[byte]
  var ops: seq[WalOp]
  var off = start
  while off <= fileLen - int64(WalHeaderSize):
    let want = int(min(fileLen - off, int64(bufCap)))
    try:
      f.setFilePos(off)
    except CatchableError:
      return false
    let got = f.readBuffer(addr chunk[0], want)
    if got < WalHeaderSize:
      break
    let limit = got - WalHeaderSize
    for i in 0 .. limit:
      if chunk[i] != WalMagic[0] or chunk[i + 1] != WalMagic[1] or
          chunk[i + 2] != WalMagic[2] or chunk[i + 3] != WalMagic[3]:
        continue
      let candOff = off + int64(i)
      var hdr: WalHeader
      case checkWalHeader(chunk.toOpenArray(i, i + WalHeaderSize - 1), hdr)
      of whcUnsupported:
        return true
      of whcBad:
        continue
      of whcValid:
        discard
      if hdr.seqNo < minSeq:
        continue
      let frameEnd = candOff + int64(WalHeaderSize) + int64(hdr.payloadLen)
      if frameEnd > fileLen:
        continue
      if uint64(hdr.payloadLen) > WalMaxPayloadBytes:
        return true
      let work = int64(WalHdrCrcSpan) + int64(hdr.payloadLen)
      if work > budget:
        return true
      budget -= work
      let pLen = int(hdr.payloadLen)
      payloadBuf.setLen(pLen)
      if pLen > 0:
        try:
          f.setFilePos(candOff + int64(WalHeaderSize))
        except CatchableError:
          return false
        if f.readBuffer(addr payloadBuf[0], pLen) != pLen:
          continue
      if frameCrcMatches(chunk.toOpenArray(i, i + WalHeaderSize - 1), payloadBuf, hdr.frameCrc):
        ops.setLen(0)
        if decodeWalFrameOps(payloadBuf, 0, pLen, ops) != wocMalformed:
          return true
    if got < bufCap or off + int64(got) >= fileLen:
      break
    off += int64(bufCap - (WalHeaderSize - 1))
  false

proc cmdWal(o: Options): int =
  if o.args.len != 1:
    return fail("wal needs one <dir|file>")
  let path = if dirExists(o.args[0]): o.args[0] / WalFileName else: o.args[0]
  var f: File
  if not open(f, path, fmRead):
    return fail("cannot read " & path)
  defer: close(f)
  var fileLen: int64
  try:
    fileLen = getFileSize(f)
  except CatchableError as e:
    return fail("cannot inspect " & path & ": " & e.msg)

  var used = 0'i64
  # First offset where a later frame may start after a bad frame. Remains -1
  # when a valid header proves the file ends inside the last frame's payload.
  var scanFrom = -1'i64
  var frameCount = 0
  var firstSeq = 0'u64
  var lastSeq = 0'u64
  var lineage = 0'u64
  var hdrBuf: array[WalHeaderSize, byte]
  var payloadBuf: seq[byte]
  var ops: seq[WalOp]

  while used < fileLen:
    let rem = fileLen - used
    if rem < int64(WalHeaderSize):
      break
    if f.readBuffer(addr hdrBuf[0], WalHeaderSize) != WalHeaderSize:
      break
    var hdr: WalHeader
    case checkWalHeader(hdrBuf, hdr)
    of whcUnsupported:
      return fail(
        "WAL frame at byte " & $used & " has unsupported format (version " &
        $hdr.version & ", flags " & $hdr.flags & ")"
      )
    of whcBad:
      scanFrom = used + 1'i64
      break
    of whcValid:
      discard
    if uint64(hdr.payloadLen) > WalMaxPayloadBytes:
      return fail(
        "WAL frame #" & $hdr.seqNo & " payload of " & $hdr.payloadLen &
        " bytes exceeds this platform's limit"
      )
    let frameBytes = int64(WalHeaderSize) + int64(hdr.payloadLen)
    if frameBytes > rem:
      break
    let pLen = int(hdr.payloadLen)
    payloadBuf.setLen(pLen)
    if pLen > 0 and f.readBuffer(addr payloadBuf[0], pLen) != pLen:
      break
    if not frameCrcMatches(hdrBuf, payloadBuf, hdr.frameCrc):
      scanFrom = used + frameBytes
      break
    if hdr.lineageId != 0'u64:
      if lineage != 0'u64 and hdr.lineageId != lineage:
        return fail(
          "WAL frame #" & $hdr.seqNo & " belongs to another database history\n" &
          "  Run `cowctl verify` on the directory to list each defect."
        )
      lineage = hdr.lineageId
    ops.setLen(0)
    case decodeWalFrameOps(payloadBuf, 0, pLen, ops)
    of wocUnsupported:
      return fail("WAL frame #" & $hdr.seqNo & " has an unsupported op kind")
    of wocMalformed:
      scanFrom = used + frameBytes
      break
    of wocValid:
      discard
    echo "frame #", hdr.seqNo, "  ", isoUtc(hdr.timestampNs), "  lineage 0x",
      toHex(hdr.lineageId, 16).toLowerAscii(), "  ", ops.len, " ops  ", frameBytes, " bytes"
    for op in ops:
      echo "  ", opText(op)
    if frameCount == 0:
      firstSeq = hdr.seqNo
    lastSeq = hdr.seqNo
    inc frameCount
    used += frameBytes

  if frameCount == 0:
    echo "no frames"
  else:
    echo frameCount, " frames, #", firstSeq, " .. #", lastSeq
  if used < fileLen:
    if scanFrom >= 0'i64 and intactFrameFollows(f, scanFrom, fileLen, lastSeq):
      echo "damaged frame at byte ", used, ", and an intact frame follows it"
      echo "  A writable open refuses this log, unless snapshot.cow already holds the later frames."
      echo "  Run `cowctl verify` on the directory to list each defect."
      return ExitIssue
    echo "torn tail: ", fileLen - used, " bytes at byte ", used, " (a writable open cuts them)"
  ExitOk

proc cmdBackup(o: Options): int =
  if o.args.len != 2:
    return fail("backup needs <dir> <out.cow>")
  let src = o.args[0]
  let dst = o.args[1]
  if fileExists(src):
    let r = copySnapshotImage(src, dst, volDir = "", sync = true)
    if r.isErr:
      return openFailure(src, r.error)
    echo "wrote ", absolutePath(dst), " at frame #", r.value
    return ExitOk
  elif dirExists(src):
    block tryStreamBackupDir:
      var dlock: DirLock
      var hasLock = false
      if fileExists(src / LockFileName):
        let lr = acquireDirLockShared(src)
        if lr.isErr:
          return openFailure(src, lr.error)
        dlock = lr.value
        hasLock = true
      defer:
        if hasLock:
          releaseDirLock(dlock)
      var snapFile = ""
      if canStreamDirSnapshot(src, snapFile):
        let r = copySnapshotImage(snapFile, dst, volDir = src, sync = true)
        if r.isErr:
          return openFailure(src, r.error)
        echo "wrote ", absolutePath(dst), " at frame #", r.value
        return ExitOk

  let (v, _) = openTarget(src).valueOr:
    return openFailure(src, error)
  defer: v.close()
  let seqNo = v.backupTo(dst).valueOr:
    return fail($error)
  echo "wrote ", absolutePath(dst), " at frame #", seqNo
  ExitOk

proc cmdCompact(o: Options): int =
  if o.args.len != 1:
    return fail("compact needs one <dir>")
  let dir = o.args[0]
  if not dirExists(dir):
    return fail("directory does not exist: " & dir)
  if not hasVolumeFiles(dir):
    return fail("no volume files in " & dir)
  let v = openVolume(dir, VolumeConfig(createDir: false)).valueOr:
    return openFailure(dir, error)
  let before = v.stats()
  let seqNo = v.compact()
  if seqNo.isErr:
    discard v.closeChecked()
    return fail($seqNo.error)
  let after = v.stats()
  let closed = v.closeChecked()
  if closed.isErr:
    return fail($closed.error)
  echo "compacted ", absolutePath(dir), " at frame #", seqNo.value
  echo "disk              ", formatBytes(before.diskBytes), " -> ", formatBytes(after.diskBytes)
  ExitOk

proc zoneMapText(zm: SegmentZoneMap): string =
  result = "segment " & $zm.segId & ": " & $zm.recordCount & " records"
  if zm.hasIntRange:
    result.add(", ints [" & $zm.minInt & ", " & $zm.maxInt & "]")
  if zm.hasKeyRange:
    result.add(", keys [" & keyText(zm.minKey) & ", " & keyText(zm.maxKey) & "]")
  for b in zm.blooms:
    result.add(", bloom " & escapeJson(b.field) & " (" & $b.filter.numBits & " bits)")
  result.add(if zm.stale: ", stale" else: ", current")

proc metaPreviewText(raw: openArray[byte], full: bool): string =
  let asStr = cowString(raw)
  result =
    if isText(asStr):
      escapeJson(asStr)
    else:
      let node = cowCborToJson(raw)
      if node.isOk: $node.value
      else: "0x" & toHexLower(raw)
  if not full and result.len > MaxMetaPreview:
    var cut = MaxMetaPreview
    while cut > 0 and (ord(result[cut]) and 0xC0) == 0x80:
      dec cut
    result = result[0 ..< cut] & " ... (" & $(result.len - cut) & " more bytes, use --full)"

proc cmdSegInfo(o: Options): int =
  if o.args.len != 1:
    return fail("seg-info needs one <dir>")
  let dir = o.args[0]
  let s = openSegmentStoreReadOnly(dir).valueOr:
    return openFailure(dir, error)
  defer: s.close()
  let st = s.stats()
  echo "segment store     ", s.dir()
  echo "segments          ", st.totalSegments, " (", st.sealedSegments, " sealed, ",
    st.unsealedSegments, " unsealed)"
  echo "data              ", formatBytes(st.datBytes)
  echo "indexes           ", formatBytes(st.idxBytes)
  echo "metadata          ", formatBytes(st.metaBytes)
  for id in s.listSegments():
    echo "segment ", toHex(id, 16).toLowerAscii(), "  ", formatBytes(s.segmentDataBytes(id)), "  ",
      (if s.hasIndex(id): "sealed" else: "unsealed")
  let metas = s.listMeta().valueOr:
    return fail($error)
  for name in metas:
    let raw = s.readMeta(name).valueOr:
      echo "meta ", escapeJson(name), "  cannot read: ", error
      continue
    let zones = loadZoneMaps(s, name)
    if zones.isOk:
      echo "meta ", escapeJson(name), "  ", formatBytes(uint64(raw.len)), "  zone map manifest, ",
        zones.value.len, " maps"
      for zm in zones.value:
        echo "  ", zoneMapText(zm)
      if o.full:
        let node = cowCborToJson(raw)
        if node.isOk:
          echo "  ", $node.value
      continue
    echo "meta ", escapeJson(name), "  ", formatBytes(uint64(raw.len)), "  ", metaPreviewText(raw, o.full)
  ExitOk

proc walCutPoint(walFile: string): Result[tuple[frames: int, bytes: int64], CowError] =
  ## Measures the exact intact prefix of `wal.cow` up to the first damaged
  ## frame (`recoverCorruptWal` truncates here). Unlike `VolumeVerifyReport`,
  ## this does not count intact frames that appear *after* mid-WAL corruption.
  if not fileExists(walFile):
    return ok((0, 0'i64))
  var f = ?openOsFile(walFile, omRead)
  defer: closeOsFile(f)
  let fileLen = ?osFileSize(f)
  var frames = 0
  var pos = 0'i64
  var hdrBytes: array[WalHeaderSize, byte]
  var payload: seq[byte]
  var ops: seq[WalOp]
  while pos <= fileLen - int64(WalHeaderSize):
    ?osPreadExact(f, addr hdrBytes[0], WalHeaderSize, pos)
    var hdr: WalHeader
    if checkWalHeader(hdrBytes, hdr) != whcValid or
        uint64(hdr.payloadLen) > WalMaxPayloadBytes:
      break
    let frameEnd = pos + int64(WalHeaderSize) + int64(hdr.payloadLen)
    if frameEnd > fileLen:
      break
    payload.setLen(int(hdr.payloadLen))
    if payload.len > 0:
      ?osPreadExact(f, addr payload[0], payload.len, pos + int64(WalHeaderSize))
    if not frameCrcMatches(hdrBytes, payload, hdr.frameCrc) or
        decodeWalFrameOps(payload, 0, payload.len, ops) != wocValid:
      break
    inc frames
    pos = frameEnd
  ok((frames, pos))

proc cmdRecoverWal(o: Options): int =
  if o.args.len != 1:
    return fail("recover-wal needs one <dir> [--accept-data-loss]")
  let dir = o.args[0]
  if not dirExists(dir):
    return fail("directory does not exist: " & dir)
  if not hasVolumeFiles(dir):
    return fail("no volume files in " & dir)
  let r = scrubVolumeDir(dir).valueOr:
    return openFailure(dir, error)
  var hasSnapErr = false
  var hasUnsupported = false
  for e in r.issues:
    if e.kind == cowUnsupportedFormat:
      hasUnsupported = true
    elif needsRestore(e):
      hasSnapErr = true
  if hasUnsupported:
    return fail("cannot recover-wal: directory contains an unsupported newer format version")
  if hasSnapErr:
    return fail(
      "cannot recover-wal: snapshot.cow or rollback.cow is damaged, missing, or does not match wal.cow; " &
      "restore from a backup with `cowctl restore <image.cow> <new-dir>`"
    )
  if r.issues.len == 0 and r.tornTailBytes == 0'i64:
    echo "volume            ", absolutePath(dir)
    echo "wal.cow           healthy (", r.walFramesVerified, " intact frames, ",
      formatBytes(uint64(max(0'i64, r.walBytesVerified))), "); nothing to recover"
    return ExitOk
  let walFile = dir / WalFileName
  let walFileSize = if fileExists(walFile): getFileSize(walFile) else: 0'i64
  let cut = walCutPoint(walFile).valueOr:
    return fail("cannot read " & walFile & ": " & $error)
  let cutOffset = cut.bytes
  let lostBytes = max(0'i64, walFileSize - cutOffset)
  if not o.acceptDataLoss:
    echo "volume            ", absolutePath(dir)
    echo "dry-run           no files modified"
    echo "surviving frames  ", cut.frames
    echo "cut offset        ", cutOffset, " bytes"
    echo "bytes lost        ", lostBytes, " bytes (of ", walFileSize, " bytes in wal.cow)"
    echo "next step         re-run with --accept-data-loss to truncate wal.cow and compact:"
    echo "                  cowctl recover-wal ", dir, " --accept-data-loss"
    return ExitOk
  let v = recoverCorruptWal(dir, VolumeConfig(createDir: false)).valueOr:
    return openFailure(dir, error)
  let compRes = v.compact()
  if compRes.isErr:
    discard v.closeChecked()
    return fail("recovery opened volume but compact failed: " & $compRes.error)
  let finalSeq = compRes.value
  let finalKeys = v.stats().liveKeys
  let closed = v.closeChecked()
  if closed.isErr:
    return fail("recovery compacted volume but close failed: " & $closed.error)
  echo "recovered         ", absolutePath(dir)
  echo "cut offset        ", cutOffset, " bytes (", lostBytes, " bytes removed from wal.cow)"
  echo "compacted         last frame #", finalSeq, " (", finalKeys, " live keys)"
  ExitOk

proc cmdRestore(o: Options): int =
  if o.args.len != 2:
    return fail("restore needs <image.cow> <dir>")
  let imgPath = o.args[0]
  let dstDir = o.args[1]
  if not fileExists(imgPath):
    return fail("snapshot image does not exist: " & imgPath)
  if dirExists(dstDir) and hasVolumeFiles(dstDir):
    return fail(
      "destination directory already contains volume files: " & dstDir &
      " (restore into an empty or new directory)"
    )
  let existedBefore = dirExists(dstDir)
  let v = openVolume(dstDir, VolumeConfig(createDir: true)).valueOr:
    return openFailure(dstDir, error)
  let ar = v.applySnapshotFromFile(imgPath, sync = true, allowRollback = true)
  if ar.isErr:
    v.closeDiscard()
    discard wipeVolumeDir(dstDir)
    if not existedBefore:
      try: removeDir(dstDir) except CatchableError: discard
    return fail("cannot restore snapshot `" & imgPath & "`: " & $ar.error)
  let snapSeq = ar.value
  let keysCount = v.stats().liveKeys
  let closed = v.closeChecked()
  if closed.isErr:
    return fail("restore applied snapshot but close failed: " & $closed.error)
  echo "restored          ", absolutePath(imgPath), " -> ", absolutePath(dstDir)
  echo "frame             #", snapSeq, " (", keysCount, " keys)"
  ExitOk

proc cmdSegDrop(o: Options): int =
  if o.args.len != 2:
    return fail("seg-drop needs <dir> <segId>")
  let dir = o.args[0]
  if not dirExists(dir):
    return fail("directory does not exist: " & dir)
  var segId = 0'u64
  if not parseSegIdArg(o.args[1], segId):
    stderr.writeLine("cowctl: invalid segment ID `" & o.args[1] & "` (pass decimal, 0x hex, or 16-digit hex)")
    return ExitUsage
  let freed = dropSegmentOffline(dir, segId).valueOr:
    return openFailure(dir, error)
  echo "dropped           segment ", toHex(segId, SegHexLen).toLowerAscii(),
    " from ", absolutePath(dir), " (", formatBytes(freed), " removed)"
  ExitOk

proc cmdSegVerify(o: Options): int =
  if o.args.len != 1:
    return fail("seg-verify needs one <dir>")
  if not dirExists(o.args[0]):
    return fail("directory does not exist: " & o.args[0])
  runSegmentScrub(o.args[0])

# --- Main ----------------------------------------------------------------------

proc parseOptions(params: seq[string], o: var Options): string =
  ## Fills `o` from the command line. Returns a usage error, or `""`.
  o.limit = -1
  var p = initOptParser(
    params, longNoVal = @["volume", "segments", "full", "accept-data-loss", "help"]
  )
  for kind, key, val in p.getopt():
    case kind
    of cmdArgument:
      if o.cmd.len == 0:
        o.cmd = key
      else:
        o.args.add(key)
    of cmdLongOption, cmdShortOption:
      case key
      of "prefix":
        o.prefix = val
      of "hex-prefix":
        try:
          o.prefix = parseHexStr(val)
        except ValueError:
          return "--hex-prefix needs hexadecimal digits"
      of "limit":
        try:
          o.limit = parseInt(val)
        except ValueError:
          return "--limit needs a number"
        if o.limit < 0:
          return "--limit needs a number of 0 or more"
      of "format":
        o.format = val
      of "volume":
        o.forceVolume = true
      of "segments":
        o.forceSegments = true
      of "full":
        o.full = true
      of "accept-data-loss":
        o.acceptDataLoss = true
      of "help", "h":
        o.cmd = "help"
      else:
        return "unknown option --" & key
    of cmdEnd:
      discard
  ""

proc main(): int =
  var o: Options
  let bad = parseOptions(commandLineParams(), o)
  if bad.len > 0:
    stderr.writeLine("cowctl: " & bad & "\n\n" & Usage)
    return ExitUsage
  case o.cmd
  of "info": cmdInfo(o)
  of "verify": cmdVerify(o)
  of "keys": cmdKeysOrDump(o, dump = false)
  of "dump": cmdKeysOrDump(o, dump = true)
  of "wal": cmdWal(o)
  of "backup": cmdBackup(o)
  of "compact": cmdCompact(o)
  of "recover-wal": cmdRecoverWal(o)
  of "restore": cmdRestore(o)
  of "seg-info": cmdSegInfo(o)
  of "seg-verify": cmdSegVerify(o)
  of "seg-drop": cmdSegDrop(o)
  of "help", "":
    stdout.write(Usage)
    if o.cmd.len == 0: ExitUsage else: ExitOk
  else:
    stderr.writeLine("cowctl: unknown command `" & o.cmd & "`\n\n" & Usage)
    ExitUsage

when isMainModule:
  quit(main())
