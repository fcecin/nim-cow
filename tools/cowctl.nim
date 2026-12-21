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

import std/[json, os, parseopt, strutils, times]
import cow
import cow/[keyenc, zonemap]
from cow/private/errors import ScrubDefectKinds
from cow/private/layout import
  TupleTagString, TupleTagStringStop, ColDataTag, ColCatalogTag,
  LockFileName, SnapFileName, WalFileName, RollbackFileName,
  SegFilePrefix, SegMetaPrefix, SegDatExt, SegIdxExt, SegMetaExt
from cow/private/prefix import prefixOptBounds
from cow/private/utf8 import nil
from cow/private/wal import delRangeHasStop, delRangeStopKey, cloneDstKey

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
  cowctl seg-info <dir> [--full]   (--full: complete metadata, zone maps as JSON)
  cowctl seg-verify <dir>
  cowctl help

<dir> is a Volume directory (wal.cow, snapshot.cow) or a SegmentStore directory
(seg_*.dat, meta_*.meta). <image.cow> is a CSNP snapshot written by
`vol.backupTo` or `cowctl backup`.

info, keys, dump, and backup open the volume read-only. If a live writer holds
the exclusive directory lock, call `vol.backupTo(path)` in that process and
inspect the snapshot image instead. verify and seg-verify scrub files offline
without opening a store, even if openVolume rejects the directory. compact opens
the volume read-write.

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
  ## The `pid=<n>` text in `<dir>/.lock`, or `""`. Windows does not let
  ## another process read the file of a running writer.
  try:
    let text = readFile(dir / LockFileName).strip()
    if text.startsWith("pid="):
      return " (" & text & ")"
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
  if e.kind in ScrubDefectKinds:
    return fail($e & "\n  Run `cowctl verify " & path & "` to list each defect.")
  fail($e)

proc openTarget(path: string): Result[tuple[vol: Volume, isImage: bool], CowError] =
  ## Opens a volume directory read-only, or loads a `CSNP` snapshot image into
  ## a RAM volume.
  if fileExists(path):
    let v = ?openMemoryVolume(VolumeConfig(durability: durManual))
    let r = v.applySnapshotFromFile(path)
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
    if v.exists(catKey):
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

proc cmdInfo(o: Options): int =
  if o.args.len != 1:
    return fail("info needs one <dir|image.cow>")
  let path = o.args[0]
  let (v, isImage) = openTarget(path).valueOr:
    return openFailure(path, error)
  defer: v.close()
  let st = v.stats()
  echo "volume            ", (if isImage: "image " & absolutePath(path) else: v.dir())
  echo "format            nim-cow ", CowVersion, " (CWAL and CSNP format v1)"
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
  for name in [WalFileName, SnapFileName, RollbackFileName]:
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

proc runVolumeScrub(dir: string): int =
  let r = scrubVolumeDir(dir).valueOr:
    return openFailure(dir, error)
  printVolumeReport(absolutePath(dir), r)
  printIssues(r.issues)

proc runSegmentScrub(dir: string): int =
  let r = scrubSegmentStoreDir(dir).valueOr:
    return openFailure(dir, error)
  printSegmentReport(absolutePath(dir), r)
  printIssues(r.issues)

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

proc cmdKeysOrDump(o: Options, dump: bool): int =
  if o.args.len != 1:
    return fail(o.cmd & " needs one <dir|image.cow>")
  let format = if o.format.len == 0: "jsonl" else: o.format
  if dump and format notin ["jsonl", "json", "diag"]:
    stderr.writeLine("cowctl: --format must be jsonl, json or diag")
    return ExitUsage
  let path = o.args[0]
  let (v, _) = openTarget(path).valueOr:
    return openFailure(path, error)
  defer: v.close()
  let (startKey, stopKey) = prefixOptBounds(o.prefix)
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

proc cmdWal(o: Options): int =
  if o.args.len != 1:
    return fail("wal needs one <dir|file>")
  let path = if dirExists(o.args[0]): o.args[0] / WalFileName else: o.args[0]
  var raw: string
  try:
    raw = readFile(path)
  except CatchableError as e:
    return fail("cannot read " & path & ": " & e.msg)
  let frames = decodeFrames(raw.toOpenArrayByte(0, raw.len - 1), allowTornTail = true).valueOr:
    return fail($error & "\n  Run `cowctl verify` on the directory to list each defect.")
  var used = 0
  for fr in frames:
    echo "frame #", fr.frameSeq, "  ", isoUtc(fr.timestampNs), "  lineage 0x",
      toHex(fr.lineageId, 16).toLowerAscii(), "  ", fr.ops.len, " ops  ", fr.frameBytes, " bytes"
    for op in fr.ops:
      echo "  ", opText(op)
    used += fr.frameBytes
  if frames.len == 0:
    echo "no frames"
  else:
    echo frames.len, " frames, #", frames[0].frameSeq, " .. #", frames[^1].frameSeq
  if used < raw.len:
    echo "torn tail: ", raw.len - used, " bytes at byte ", used, " (a writable open cuts them)"
  ExitOk

proc cmdBackup(o: Options): int =
  if o.args.len != 2:
    return fail("backup needs <dir> <out.cow>")
  let (v, _) = openTarget(o.args[0]).valueOr:
    return openFailure(o.args[0], error)
  defer: v.close()
  let seqNo = v.backupTo(o.args[1]).valueOr:
    return fail($error)
  echo "wrote ", absolutePath(o.args[1]), " at frame #", seqNo
  ExitOk

proc cmdCompact(o: Options): int =
  if o.args.len != 1:
    return fail("compact needs one <dir>")
  let dir = o.args[0]
  if not dirExists(dir):
    return fail("directory does not exist: " & dir)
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
  var p = initOptParser(params, longNoVal = @["volume", "segments", "full", "help"])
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
  of "seg-info": cmdSegInfo(o)
  of "seg-verify": cmdSegVerify(o)
  of "help", "":
    stdout.write(Usage)
    if o.cmd.len == 0: ExitUsage else: ExitOk
  else:
    stderr.writeLine("cowctl: unknown command `" & o.cmd & "`\n\n" & Usage)
    ExitUsage

when isMainModule:
  quit(main())
