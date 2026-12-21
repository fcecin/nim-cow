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

  removeDir(baseDir)
