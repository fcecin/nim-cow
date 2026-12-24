## End-to-end tests of the `tools/cowctl.nim` command-line tool. The suite
## compiles `cowctl` into the temporary directory with the compiler that
## compiled it, makes a volume and a segment store with the library, and runs
## each command on clean, damaged and locked directories.

import std/[json, os, osproc, strutils, unittest]
import ../cow
import ../cow/[keyenc, zonemap]

type User = object
  name: string
  age: int

let repoDir = currentSourcePath().parentDir().parentDir()
let baseDir = getTempDir() / ("nim_cow_cowctl_" & $getCurrentProcessId())
let exe = baseDir / addFileExt("cowctl", ExeExt)

proc run(args: varargs[string]): tuple[output: string, code: int] =
  var cmd = quoteShell(exe)
  for a in args:
    cmd.add(' ')
    cmd.add(quoteShell(a))
  let (output, code) = execCmdEx(cmd)
  checkpoint("$ cowctl " & args.join(" ") & " -> " & $code & "\n" & output)
  (output, code)

proc outLines(s: string): seq[string] =
  for l in s.splitLines():
    let t = l.strip(leading = false)
    if t.len > 0:
      result.add(t)

proc byAge(u: User): seq[string] {.gcsafe, raises: [].} =
  @[encodeTuple(u.age)]

proc makeVolume(dir: string) =
  let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
  v.put("hello", "world").get()
  v.put(encodeTuple("raw", 7'i64), cowBytes("\x00\x01\xff")).get()
  v.put("bin\x00key", "ab").get()
  let col = openCollection[User](v, "users", @[indexDef[User]("by_age", byAge)]).get()
  col.put("alice", User(name: "alice", age: 30)).get()
  col.put("bob", User(name: "bob", age: 41)).get()
  discard v.flush().get()
  discard v.compact().get()
  v.put("after", "compact").get()
  discard v.flush().get()
  var b: WriteBatch
  b.del("after")
  b.clone("hello", "hello2")
  v.commit(b).get()
  discard v.flush().get()
  v.close()

proc makeStore(dir: string) =
  let s = openSegmentStore(dir).get()
  var zm = initZoneMap(1'u64)
  for i in 0 ..< 5:
    zm.observeLoc(s.append(1'u64, "rec-" & $i).get())
    zm.observeInt(int64(i))
  s.sealIndex(1'u64, cowBytes("index-body")).get()
  discard s.append(2'u64, "open-seg").get()
  s.saveZoneMaps([zm]).get()
  s.writeMeta("note", "plain text meta").get()
  s.writeMeta("ver", "6").get()
  s.writeMeta("tag", "ab").get()
  s.writeMeta("longutf8", repeat("é", 2500)).get()
  s.close()

proc flipByte(path: string, pos: int) =
  var b = readFile(path)
  b[pos] = char(uint8(b[pos]) xor 0x5A'u8)
  writeFile(path, b)

suite "tools/cowctl end to end":
  if dirExists(baseDir):
    removeDir(baseDir)
  createDir(baseDir)
  let build = execCmdEx(
    quoteShell(getCurrentCompilerExe()) & " c --hints:off" &
      " --path:" & quoteShell(repoDir) &
      " --nimcache:" & quoteShell(baseDir / "nimcache") &
      " -o:" & quoteShell(exe) & " " & quoteShell(repoDir / "tools" / "cowctl.nim")
  )
  let volDir = baseDir / "vol"
  let segDir = baseDir / "segs"
  makeVolume(volDir)
  makeStore(segDir)

  test "cowctl compiles with no new dependency":
    checkpoint(build.output)
    check build.exitCode == 0 and fileExists(exe)

  test "help and usage errors":
    check run("help").code == 0
    check run().code == 2
    check run("bogus").code == 2
    check run("dump", volDir, "--format", "xml").code == 2
    check run("keys", volDir, "--limit", "x").code == 2
    check run("keys", volDir, "--no-such-option").code == 2
    check run("info").code == 1

  test "info shows the frames, the sizes and the collections":
    let r = run("info", volDir)
    check r.code == 0
    check "lineage           0x" in r.output
    check "keys              9" in r.output
    check "snapshot base #1" in r.output and "last #3" in r.output
    check "estimated RAM" in r.output and "disk" in r.output
    check "collection        \"users\": 2 records" in r.output and "by_age" in r.output

  test "verify passes a clean volume and a clean segment store":
    let v = run("verify", volDir)
    check v.code == 0 and "issues            none" in v.output and "2 intact frames" in v.output
    check "snapshot.cow      verified" in v.output
    # A volume that never compacted has no `snapshot.cow`, and that is not damage.
    let fresh = baseDir / "fresh"
    block:
      let fv = openVolume(fresh).get()
      fv.put("eggs", "6").get()
      fv.close()
    let f = run("verify", fresh)
    check f.code == 0 and "issues            none" in f.output
    check "snapshot.cow      none (no compaction yet" in f.output
    let s = run("verify", segDir)
    check s.code == 0 and "segment store" in s.output and "issues            none" in s.output
    check run("seg-verify", segDir).code == 0
    check run("verify", "--segments", volDir).code == 0
    let empty = baseDir / "empty"
    createDir(empty)
    check run("verify", empty).code == 1
    check run("verify", baseDir / "missing").code == 1

  test "keys shows tuples, text and hex, with --prefix, --hex-prefix and --limit":
    let r = run("keys", volDir)
    check r.code == 0
    let ls = outLines(r.output)
    check ls.len == 9
    check "(\"users\", \"d\", \"alice\")" in ls and "(\"raw\", 7)" in ls
    check "\"hello\"" in ls and "\"hello2\"" in ls and "0x62696e006b6579" in ls
    check outLines(run("keys", volDir, "--prefix", "hel").output) == @["\"hello\"", "\"hello2\""]
    check outLines(run("keys", volDir, "--limit", "2").output).len == 2
    check outLines(run("keys", volDir, "--hex-prefix", "62696e").output) == @["0x62696e006b6579"]

  test "dump writes schema-free JSON lines, a JSON array and diagnostic notation":
    let r = run("dump", volDir, "--format", "jsonl")
    check r.code == 0
    var found = 0
    var count = 0
    for line in outLines(r.output):
      let node = parseJson(line)
      inc count
      let key = node["key"]
      if key.kind == JObject and key.hasKey("$tuple") and key["$tuple"] == %*["users", "d", "alice"]:
        check node["value"]["name"].getStr() == "alice" and node["value"]["age"].getInt() == 30
        inc found
      elif key.kind == JString and key.getStr() == "hello":
        check node["value"].getStr() == "world"
        inc found
      elif key.kind == JObject and key.hasKey("$tuple") and key["$tuple"] == %*["raw", 7]:
        check node["value"]["$bytes"].getStr() == "0001ff"
        inc found
      elif key.kind == JObject and key.hasKey("$bytes"):
        check key["$bytes"].getStr() == "62696e006b6579" and node["value"].getStr() == "ab"
        inc found
    check count == 9 and found == 4
    let arr = parseJson(run("dump", volDir, "--format", "json").output)
    check arr.kind == JArray and arr.len == 9
    let one = parseJson(run("dump", volDir, "--format", "json", "--prefix", "zz").output)
    check one.kind == JArray and one.len == 0
    let diag = run("dump", volDir, "--format", "diag", "--hex-prefix", toHex(encodeTuple("users", "d")))
    check diag.code == 0 and "{\"name\": \"alice\", \"age\": 30}" in diag.output

  test "wal shows each frame with its UTC time and its operations":
    let r = run("wal", volDir)
    check r.code == 0
    check "frame #2  20" in r.output and "Z  lineage 0x" in r.output
    check "put       \"after\"" in r.output
    check "del       \"after\"" in r.output and "clone     \"hello\" -> \"hello2\"" in r.output
    check "2 frames, #2 .. #3" in r.output
    # A torn tail does not stop the listing.
    let tornDir = baseDir / "waltorn"
    copyDir(volDir, tornDir)
    let f = open(tornDir / "wal.cow", fmAppend)
    f.write("CWAL-torn")
    f.close()
    let t = run("wal", tornDir / "wal.cow")
    check t.code == 0 and "torn tail: 9 bytes" in t.output and "2 frames" in t.output

  test "B05-04: damaged snapshot image reports error without verify-dir hint":
    let badImg = baseDir / "bad_image.cow"
    check run("backup", volDir, badImg).code == 0
    flipByte(badImg, int(getFileSize(badImg)) - 1)
    for cmd in ["info", "keys", "dump"]:
      let r = run(cmd, badImg)
      check r.code == 1 and "checksum" in r.output
      check "cowctl verify" notin r.output

  test "backup writes an image that info, keys and dump read":
    let img = baseDir / "image.cow"
    let r = run("backup", volDir, img)
    check r.code == 0 and fileExists(img) and "at frame #3" in r.output
    let i = run("info", img)
    check i.code == 0 and "volume            image" in i.output and "keys              9" in i.output
    check outLines(run("keys", img).output).len == 9
    check outLines(run("dump", img, "--format", "jsonl").output).len == 9

  test "compact moves the WAL into the snapshot":
    let compactDir = baseDir / "compact"
    copyDir(volDir, compactDir)
    let r = run("compact", compactDir)
    check r.code == 0 and "compacted" in r.output
    check getFileSize(compactDir / "wal.cow") == 0
    let rep = verifyVolumeDir(compactDir).get()
    check rep.snapshotVerified and rep.walFramesVerified == 0
    check run("compact", baseDir / "missing").code == 1

  test "seg-info shows the segments, the zone maps and the metadata":
    let r = run("seg-info", segDir)
    check r.code == 0
    check "2 (1 sealed, 1 unsealed)" in r.output
    check "segment 0000000000000001" in r.output and "sealed" in r.output
    check "zone map manifest, 1 maps" in r.output and "segment 1: 5 records, ints [0, 4], current" in r.output
    check "meta \"note\"" in r.output and "\"plain text meta\"" in r.output
    check "meta \"ver\"" in r.output and "  \"6\"" in r.output and "-23" notin r.output
    check "meta \"tag\"" in r.output and "  \"ab\"" in r.output
    check "meta \"longutf8\"" in r.output and "more bytes, use --full" in r.output
    # Preview truncation must never split a multi-byte UTF-8 sequence.
    for line in r.output.splitLines():
      if "meta \"longutf8\"" in line:
        check not line.contains("\xC3 ...")
    check "\"format\":\"cow-zonemap\"" notin r.output
    let full = run("seg-info", segDir, "--full")
    check full.code == 0 and "\"format\":\"cow-zonemap\"" in full.output
    check repeat("é", 2500) in full.output

  test "verify lists every defect and exits 1, and info points to verify":
    let bad = baseDir / "badvol"
    copyDir(volDir, bad)
    flipByte(bad / "snapshot.cow", 40)
    flipByte(bad / "wal.cow", 48 + 3)
    let r = run("verify", bad)
    check r.code == 1
    check "issues            2" in r.output
    check "  - cowBitRot: `snapshot.cow`" in r.output and "  - cowBitRot: `wal.cow`: frame #2" in r.output
    check "snapshot.cow      not verified (see the issues)" in r.output
    # A `snapshot.cow` that is gone after a compaction leaves a WAL gap.
    let gone = baseDir / "gone"
    copyDir(volDir, gone)
    removeFile(gone / "snapshot.cow")
    let g = run("verify", gone)
    check g.code == 1 and "snapshot.cow      missing (see the issues)" in g.output
    check "continuity gap" in g.output
    # W02-03: recover-wal refuses missing snapshot and points to cowctl restore.
    let gr = run("recover-wal", gone)
    check gr.code == 1 and "cowctl restore" in gr.output
    check "--accept-data-loss" notin gr.output
    # A never-compacted volume with a damaged WAL frame must not report snapshot.cow as missing.
    let uncomp = baseDir / "uncompbad"
    block:
      let uv = openVolume(uncomp, VolumeConfig(durability: durManual)).get()
      uv.put("a", "1").get()
      discard uv.flush().get()
      uv.put("b", "2").get()
      discard uv.flush().get()
      uv.close()
    flipByte(uncomp / "wal.cow", 48 + 3)
    let u = run("verify", uncomp)
    check u.code == 1
    check "snapshot.cow      none (no compaction yet, the WAL holds every write)" in u.output
    check "missing (see the issues)" notin u.output
    let i = run("info", bad)
    check i.code == 1 and "cowctl verify" in i.output
    let badSegs = baseDir / "badsegs"
    copyDir(segDir, badSegs)
    flipByte(badSegs / "seg_0000000000000001.dat", 56 + 24 + 1)
    flipByte(badSegs / "meta_note.meta", 14)
    let s = run("seg-verify", badSegs)
    check s.code == 1 and "issues            2" in s.output

  test "a running writer gives a clear message and exit 1":
    let v = openVolume(volDir, VolumeConfig(durability: durManual)).get()
    let r = run("verify", volDir)
    let i = run("info", volDir)
    v.close()
    check r.code == 1 and "backupTo" in r.output
    check i.code == 1 and "backupTo" in i.output
    when defined(posix):
      check ("pid=" & $getCurrentProcessId()) in i.output
    let s = openSegmentStore(segDir).get()
    let sr = run("seg-verify", segDir)
    s.close()
    check sr.code == 1 and "backupTo" in sr.output

  test "mid-WAL damage exits 1, compact on empty dir exits 1, and streaming info/keys/dump work on compacted dir and image (A05-05, A05-06, P02-11, P03-15)":
    # A05-06: cowctl compact on an empty existing directory must fail with exit 1, not create files.
    let emptyDir = baseDir / "empty_compact"
    createDir(emptyDir)
    let ec = run("compact", emptyDir)
    check ec.code == 1 and not fileExists(emptyDir / "snapshot.cow")

    # A05-05: mid-WAL damage followed by an intact frame must make `cowctl wal` exit 1.
    let midBad = baseDir / "midwal_bad"
    copyDir(volDir, midBad)
    flipByte(midBad / "wal.cow", 48 + 4)
    let mw = run("wal", midBad / "wal.cow")
    check mw.code == 1 and "damaged frame" in mw.output

    # P02-11 / P03-15: streaming info, keys --limit 1, and dump on a compacted dir (empty WAL) and image.
    let compDir = baseDir / "stream_dir"
    copyDir(volDir, compDir)
    check run("compact", compDir).code == 0
    let si = run("info", compDir)
    check si.code == 0 and "(streamed estimate)" in si.output and "keys              9" in si.output
    check "collection        \"users\": 2 records" in si.output
    check outLines(run("keys", compDir, "--limit", "1").output).len == 1
    let sd = run("dump", compDir, "--format", "json", "--limit", "2")
    check sd.code == 0 and parseJson(sd.output).len == 2

  test "B05-02 & B05-03: streamed dump across block anchors + clones, and wal torn tail with embedded frames":
    # B05-02: >2 anchor strides + clones pointing backward to earlier blocks.
    let manyDir = baseDir / "many_blocks"
    block:
      let mv = openVolume(manyDir, VolumeConfig(durability: durManual)).get()
      for i in 0 ..< 2500:
        mv.put("k" & align($i, 5, '0'), "value-" & $i).get()
      discard mv.clone("k00003", "k00003x").get()
      discard mv.clone("k00003", "k01500x").get()
      discard mv.clone("k01100", "k02400x").get()
      discard mv.compact().get()
      mv.close()
    let d = run("dump", manyDir, "--format", "json")
    check d.code == 0
    let arr = parseJson(d.output)
    check arr.len == 2503
    for node in arr:
      let k = node["key"].getStr()
      let expected =
        case k
        of "k00003x", "k01500x": "value-3"
        of "k02400x": "value-1100"
        else: "value-" & $parseInt(k[1 .. ^1])
      if node["value"].getStr() != expected:
        checkpoint(k & " -> " & node["value"].getStr())
        fail()

    # B05-03: torn tail payload containing intact CWAL frames is still a torn tail.
    let srcDir = baseDir / "embed_src"
    block:
      let sv = openVolume(srcDir).get()
      for i in 1 .. 4:
        sv.put("s" & $i, "x").get()
      sv.close()
    let inner = readFile(srcDir / "wal.cow")
    let dstDir = baseDir / "embed_dst"
    block:
      let dv = openVolume(dstDir).get()
      dv.put("a", "1").get()
      dv.put("outbox", inner).get()
      dv.close()
    let dstWal = dstDir / "wal.cow"
    let whole = readFile(dstWal)
    writeFile(dstWal, whole[0 ..< whole.len - 1])
    let w = run("wal", dstDir)
    check w.code == 0
    check "torn tail" in w.output and "damaged frame" notin w.output
    let rv = openVolume(dstDir).get()
    check rv.get("a").get() == "1" and not rv.exists("outbox").get()
    rv.close()

  test "Q03-17: cowctl backup streams compacted snapshot.cow byte-identically and cleans staging on damage":
    let compDir = baseDir / "backup_stream"
    copyDir(volDir, compDir)
    check run("compact", compDir).code == 0
    let outImg = baseDir / "stream_out.cow"
    let r = run("backup", compDir, outImg)
    check r.code == 0 and "at frame #3" in r.output
    check readFile(outImg) == readFile(compDir / "snapshot.cow")
    # Self-target on owned file refused cleanly.
    check run("backup", compDir, compDir / "snapshot.cow").code == 1
    # Damaged snapshot.cow fails cleanly without leaving output or staging files.
    flipByte(compDir / "snapshot.cow", int(getFileSize(compDir / "snapshot.cow")) - 1)
    let badOut = baseDir / "bad_stream_out.cow"
    let br = run("backup", compDir, badOut)
    check br.code == 1 and not fileExists(badOut)
    for _, p in walkDir(baseDir):
      check ".tmp." notin extractFilename(p)

  test "R02-01 & R03-04: cowctl dump of compacted indexed Collection emits all record and shared-empty index rows":
    type IdxRec = object
      tag: string
      score: int

    let idxDir = baseDir / "indexed_dump"
    block:
      let v = openVolume(idxDir, VolumeConfig(durability: durManual, autoCompactWalBytes: 0)).get()
      let col = openCollection[IdxRec](
        v, "items",
        @[
          indexDef[IdxRec]("by_tag", proc(r: IdxRec): seq[string] {.gcsafe, raises: [].} = @[r.tag]),
          indexDef[IdxRec]("by_score", proc(r: IdxRec): seq[string] {.gcsafe, raises: [].} = @[encodeTuple(r.score)]),
        ],
      ).get()
      const N = 1500
      var batch = newSeq[(string, IdxRec)](N)
      for i in 0 ..< N:
        batch[i] = ("k" & align($i, 4, '0'), IdxRec(tag: "t" & $(i mod 7), score: i))
      col.putBatch(batch).get()
      discard v.flush().get()
      discard v.compact().get()
      v.closeChecked().get()
    let d = run("dump", "--format", "json", idxDir)
    check d.code == 0
    let rows = parseJson(d.output)
    var recRows = 0
    var idxRows = 0
    for row in rows:
      let kObj = row["key"]
      if kObj.kind == JObject and kObj.hasKey("$tuple"):
        let kt = kObj["$tuple"]
        if kt.kind == JArray and kt.len >= 2 and kt[0].getStr() == "items":
          if kt[1].getStr() == "d":
            inc recRows
            check row["value"]["score"].getInt() >= 0
          elif kt[1].getStr() == "i":
            inc idxRows
            check row["value"].getStr() == ""
    check recRows == 1500
    check idxRows == 3000

  test "D03-01: cowctl backup refuses a snapshot that holds only its 40-byte header and keeps the old backup":
    let src = baseDir / "header_only_dir"
    copyDir(volDir, src)
    check run("compact", src).code == 0
    let good = baseDir / "header_only_out.cow"
    check run("backup", src, good).code == 0
    let before = readFile(good)
    let cut = baseDir / "header_only.cow"
    writeFile(cut, readFile(src / "snapshot.cow")[0 ..< 40])
    let r = run("backup", cut, good)
    check r.code == 1 and "truncated" in r.output
    check readFile(good) == before
    writeFile(src / "snapshot.cow", readFile(cut))
    check run("backup", src, good).code == 1
    check readFile(good) == before

  test "P02-10 & P02-01: cowctl recover-wal (dry-run and --accept-data-loss), restore, seg-drop, and verify next-step hints":
    # 1. Mid-WAL corruption -> verify prints recover-wal hint; dry-run changes nothing; --accept-data-loss recovers & compacts.
    let walDir = baseDir / "recover_wal_dir"
    var cutAt = 0'i64
    block:
      let v = openVolume(walDir, VolumeConfig(durability: durSync, autoCompactWalBytes: 0)).get()
      v.put("f1", "one").get()
      cutAt = v.stats().walBytes
      v.put("f2", "two").get()
      v.put("f3", "three").get()
      v.closeChecked().get()
      # Corrupt payload byte inside frame #2 while frame #3 stays intact.
      flipByte(walDir / "wal.cow", int(cutAt) + 48)
    let vBad = run("verify", walDir)
    check vBad.code == 1
    check "cowctl recover-wal" in vBad.output
    let walBefore = readFile(walDir / "wal.cow")
    let lost = int64(walBefore.len) - cutAt
    let dry = run("recover-wal", walDir)
    check dry.code == 0
    # W02-01: frame 3 is intact, but truncation at frame 2 discards frames 2 and 3.
    check "dry-run" in dry.output
    check "surviving frames  1" in dry.output
    check ("cut offset        " & $cutAt & " bytes") in dry.output
    check ("bytes lost        " & $lost & " bytes") in dry.output
    check readFile(walDir / "wal.cow") == walBefore
    let rec = run("recover-wal", walDir, "--accept-data-loss")
    check rec.code == 0 and "last frame #1" in rec.output
    check ("cut offset        " & $cutAt & " bytes (" & $lost & " bytes removed") in rec.output
    check run("verify", walDir).code == 0
    block:
      let v = openVolumeReadOnly(walDir).get()
      defer: v.close()
      check v.get("f1").get() == "one" and not v.exists("f2").get()

    # 2. cowctl restore refuses existing volume dir and restores cleanly into a fresh dir.
    let img = baseDir / "restore_src.cow"
    check run("backup", volDir, img).code == 0
    check run("restore", img, volDir).code == 1 # existing volume files refused
    let restoredDir = baseDir / "restored_vol"
    let rr = run("restore", img, restoredDir)
    check rr.code == 0 and "frame             #3" in rr.output
    check run("verify", restoredDir).code == 0
    block:
      let rv = openVolumeReadOnly(restoredDir).get()
      defer: rv.close()
      check rv.get("hello").get() == "world" and rv.get("hello2").get() == "world"

    # 3. Damaged segment -> seg-verify prints seg-drop hint; seg-drop repairs offline and refuses locked dir.
    let segBadDir = baseDir / "seg_drop_dir"
    block:
      let s = openSegmentStore(segBadDir).get()
      discard s.append(1'u64, "good-1").get()
      s.sealIndex(1'u64, cowBytes("idx-1")).get()
      discard s.append(2'u64, "bad-2").get()
      s.sealIndex(2'u64, cowBytes("idx-2")).get()
      s.closeChecked().get()
    flipByte(segBadDir / "seg_0000000000000002.idx", 34)
    let sv = run("seg-verify", segBadDir)
    check sv.code == 1 and "cowctl seg-drop" in sv.output and "0000000000000002" in sv.output
    let sd = run("seg-drop", segBadDir, "0000000000000002")
    check sd.code == 0 and "dropped" in sd.output
    check run("seg-verify", segBadDir).code == 0
    block:
      let s = openSegmentStore(segBadDir).get()
      defer: s.close()
      check s.listSegments() == @[1'u64]
      # Live writer holds .lock -> seg-drop must refuse with exit code 1.
      let locked = run("seg-drop", segBadDir, "1")
      check locked.code == 1 and "backupTo" in locked.output and "clean=" notin locked.output
      when defined(posix):
        check "pid=" in locked.output

  test "W02-02 & W02-04: seg-verify avoids seg-drop on tolerated defects and formats 16-digit decimal IDs accurately":
    # A. One bad record in sealed segment 1 (openSegmentStore accepts; other records stay readable).
    let rot = baseDir / "hint_record"
    copyDir(segDir, rot)
    flipByte(rot / "seg_0000000000000001.dat", 56 + 24 + 1)
    let a = run("seg-verify", rot)
    check a.code == 1 and "record checksum mismatch" in a.output
    check "cowctl seg-drop" notin a.output

    # B. One bad header slot in segment 2 (writable open repairs with zero loss).
    let slot = baseDir / "hint_slot"
    copyDir(segDir, slot)
    flipByte(slot / "seg_0000000000000002.dat", 28 + 13)
    let b = run("seg-verify", slot)
    check b.code == 1 and "header slot 1" in b.output
    check "cowctl seg-drop" notin b.output
    openSegmentStore(slot).get().close()
    check run("seg-verify", slot).code == 0

    # C. Damaged metadata file whose name contains a healthy segment's ID.
    let meta = baseDir / "hint_meta"
    copyDir(segDir, meta)
    block:
      let s = openSegmentStore(meta).get()
      s.writeMeta("seg_0000000000000001", "per-segment note").get()
      s.close()
    flipByte(meta / "meta_seg_0000000000000001.meta", 13)
    let c = run("seg-verify", meta)
    check c.code == 1 and "cowctl seg-drop" notin c.output

    # D. W02-04: 16-digit decimal segment ID prints exact hex ID for seg-drop.
    let usDir = baseDir / "seg_us_ids"
    const usId = 1766150000000000'u64
    block:
      let s = openSegmentStore(usDir).get()
      discard s.append(usId, "rec").get()
      s.sealSegment(usId).get()
      s.closeChecked().get()
    removeFile(usDir / "seg_0006464dd75ebc00.dat")
    let v = run("seg-verify", usDir)
    check v.code == 1 and "0006464dd75ebc00" in v.output
    check run("seg-drop", usDir, "0006464dd75ebc00").code == 0
    check run("seg-verify", usDir).code == 0

  removeDir(baseDir)
