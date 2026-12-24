## Pressure tests for `cow/keyenc`, `BTreeCursor`, `VolumeCursor`, `cow/index`
## (`Collection` + ZigZag intersection), and `cow/zonemap` (Zone Maps + Bloom filters).

import std/[algorithm, json, os, sequtils, sets, strutils, tables, unittest]
import ../cow/sugar
import ../cow/[codec, keyenc, testing, zonemap]
import ../cow/private/btree
import ./tuple_oracle

type Prng = object
  state: uint64

func nextU64(r: var Prng): uint64 =
  r.state += 0x9E3779B97F4A7C15'u64
  var z = r.state
  z = (z xor (z shr 30)) * 0xBF58476D1CE4E5B9'u64
  z = (z xor (z shr 27)) * 0x94D049BB133111EB'u64
  z xor (z shr 31)

func nextInt(r: var Prng, n: int): int =
  int(r.nextU64() mod uint64(n))

# --- Test record codec for Collection pressure tests -------------------------

type PeerRec = object
  region: string
  status: string
  score: int64
  lastSeen: int64
  shard: string # empty -> sparse index omits it
  tags: seq[string]

proc encodePeer(p: PeerRec): seq[byte] {.gcsafe, raises: [].} =
  var e = newKeyEncoder(64)
  e.addString(p.region)
  e.addString(p.status)
  e.addI64(p.score)
  e.addI64(p.lastSeen)
  e.addString(p.shard)
  e.addU32(uint32(p.tags.len))
  for t in p.tags:
    e.addString(t)
  cowBytes(e.toKey())

proc decodePeer(data: openArray[byte]): Result[PeerRec, CowError] {.gcsafe, raises: [].} =
  var d = newKeyDecoder(cowString(data))
  let region = d.readString().valueOr: return err(error)
  let status = d.readString().valueOr: return err(error)
  let score = d.readI64().valueOr: return err(error)
  let lastSeen = d.readI64().valueOr: return err(error)
  let shard = d.readString().valueOr: return err(error)
  let tagLen = d.readU32().valueOr: return err(error)
  var tags = newSeqOfCap[string](int(tagLen))
  for _ in 0'u32 ..< tagLen:
    let t = d.readString().valueOr: return err(error)
    tags.add(t)
  ok(PeerRec(
    region: region, status: status, score: score,
    lastSeen: lastSeen, shard: shard, tags: tags,
  ))

proc makePeerIndexes(): seq[IndexDef[PeerRec]] =
  @[
    indexDef[PeerRec](
      "by_region",
      proc(p: PeerRec): seq[string] {.gcsafe, raises: [].} =
        @[p.region],
    ),
    indexDef[PeerRec](
      "by_status",
      proc(p: PeerRec): seq[string] {.gcsafe, raises: [].} =
        @[p.status],
    ),
    indexDef[PeerRec](
      "by_seen",
      proc(p: PeerRec): seq[string] {.gcsafe, raises: [].} =
        @[encodeI64(p.lastSeen)],
    ),
    indexDef[PeerRec](
      "by_region_score_desc",
      proc(p: PeerRec): seq[string] {.gcsafe, raises: [].} =
        var e = newKeyEncoder(24)
        e.addString(p.region)
        e.addDescI64(p.score)
        @[e.toKey()],
    ),
    indexDef[PeerRec](
      "by_shard_sparse",
      proc(p: PeerRec): seq[string] {.gcsafe, raises: [].} =
        if p.shard.len == 0: @[] else: @[p.shard],
    ),
    indexDef[PeerRec](
      "by_tag",
      proc(p: PeerRec): seq[string] {.gcsafe, raises: [].} =
        p.tags,
    ),
  ]

type CatalogFault = object
  armed: bool
  previous: BlockRef

proc failAfterCatalogWrite(
    ctx: pointer, vol: Volume, ev: VolumeWriteEvent
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let fault = cast[ptr CatalogFault](ctx)
  if fault.armed:
    let h = vol.lookup(encodeTuple("catalog-test", "m"))
    if h.isOk and h.value != fault.previous:
      fault.armed = false
      return err(cowErr(cowIo, "hook failed after catalog write"))
  ok()

suite "nim-cow query stack (keyenc, cursors, secondary indexes, ZigZag, zone maps)":

  test "cleanup after a write hook error keeps newly published indexes":
    for operation in ["rebuild", "all", "migrate", "missing"]:
      var fault: CatalogFault
      let vol = openMemoryVolume(
        VolumeConfig(
          durability: durManual,
          hooks: VolumeHooks(ctx: addr fault, onWrite: failAfterCatalogWrite),
        ),
      ).get()
      defer: vol.close()
      var idx = makePeerIndexes()[0]
      let col = openCollection[PeerRec](vol, "catalog-test", [idx]).get()
      col.put("peer", PeerRec(region: "eu")).get()
      let catalog = encodeTuple("catalog-test", "m")
      if operation == "missing":
        discard vol.del(catalog).get()
      else:
        fault.previous = vol.lookup(catalog).get()
      discard vol.flush().get()
      fault.armed = true
      case operation
      of "rebuild":
        let r = col.rebuildIndex(idx.name, flushNow = true)
        check r.isErr and r.error.kind == cowIo
      of "all":
        let r = col.rebuildAllIndexes()
        check r.isErr and r.error.kind == cowIo
      else:
        inc idx.version
        let r = openCollection[PeerRec](vol, "catalog-test", [idx], autoSyncIndexes = true)
        check r.isErr and r.error.kind == cowIo
      check not fault.armed
      for recover in [false, true]:
        if recover:
          discard vol.flush().get()
          discard vol.crash().get()
        let active = openCollection[PeerRec](vol, "catalog-test", [idx]).get()
        check active.count().get() == 1
        check active.queryExact(idx.name, "eu").get().mapIt(it.pk) == @["peer"]

  test "1) cow/keyenc strict order isomorphism & round-trip across adversarial binary inputs":
    # Signed int64 / int32 ascending and descending order
    let i64Vals = @[low(int64), low(int64) + 1, -1_000_000'i64, -1'i64, 0'i64, 1'i64, 1_000_000'i64, high(int64) - 1, high(int64)]
    for i in 0 ..< i64Vals.len - 1:
      check encodeI64(i64Vals[i]) < encodeI64(i64Vals[i + 1])
      check encodeDescI64(i64Vals[i]) > encodeDescI64(i64Vals[i + 1])

    let i32Vals = @[low(int32), -42'i32, -1'i32, 0'i32, 1'i32, 42'i32, high(int32)]
    for i in 0 ..< i32Vals.len - 1:
      check encodeI32(i32Vals[i]) < encodeI32(i32Vals[i + 1])

    # IEEE-754 float64 order + -0.0 canonicalization
    let f64Vals = @[-Inf, -1e100, -1.5, -1e-300, 0.0, 1e-300, 1.5, 1e100, Inf]
    for i in 0 ..< f64Vals.len - 1:
      check encodeF64(f64Vals[i]) < encodeF64(f64Vals[i + 1])
    check encodeF64(-0.0) == encodeF64(0.0)

    # Adversarial strings containing NULs, 0x01, 0xFF followed by arbitrary trailing bytes!
    let strs = @[
      "", "\x00", "\x00\x00", "\x00\x01", "\x00\xFF", "\x01", "a",
      "a\x00", "a\x00\x00", "a\x00\x01", "a\x00b", "a\x01", "ab", "\xFF", "\xFF\x00", "\xFF\xFF",
    ]
    let tails = @[0x00'u8, 0x01'u8, 0x7F'u8, 0xFE'u8, 0xFF'u8]
    for a in strs:
      for b in strs:
        for ta in tails:
          for tb in tails:
            var ea = newKeyEncoder()
            ea.addString(a)
            ea.addU8(ta)
            var eb = newKeyEncoder()
            eb.addString(b)
            eb.addU8(tb)
            let expectedLt = (a < b) or (a == b and ta < tb)
            check (ea.toKey() < eb.toKey()) == expectedLt

            # Descending string order check
            var da = newKeyEncoder()
            da.addDescString(a)
            da.addU8(ta)
            var db = newKeyEncoder()
            db.addDescString(b)
            db.addU8(tb)
            let expectedDescLt = (a > b) or (a == b and ta < tb)
            check (da.toKey() < db.toKey()) == expectedDescLt

    # Full composite tuple round-trip decode
    var enc = newKeyEncoder()
    enc.addRaw("ns:")
    enc.addBool(true)
    enc.addU8(0xAB'u8)
    enc.addU16(0x1234'u16)
    enc.addU32(0xDEAD_BEEF'u32)
    enc.addU64(0x0102_0304_0506_0708'u64)
    enc.addDescU64(999'u64)
    enc.addI32(-12345'i32)
    enc.addI64(-9876543210'i64)
    enc.addDescI64(-77'i64)
    enc.addF64(-3.14159265)
    enc.addDescF64(42.5)
    enc.addString("hello\x00world\x00")
    enc.addDescString("rev\x00str")
    enc.addFixed([1'u8, 2'u8, 3'u8, 4'u8])
    let rawKey = enc.toKey()

    var dec = newKeyDecoder(rawKey)
    check dec.skipRaw("ns:").isOk
    check dec.readBool().get() == true
    check dec.readU8().get() == 0xAB'u8
    check dec.readU16().get() == 0x1234'u16
    check dec.readU32().get() == 0xDEAD_BEEF'u32
    check dec.readU64().get() == 0x0102_0304_0506_0708'u64
    check dec.readDescU64().get() == 999'u64
    check dec.readI32().get() == -12345'i32
    check dec.readI64().get() == -9876543210'i64
    check dec.readDescI64().get() == -77'i64
    check dec.readF64().get() == -3.14159265
    check dec.readDescF64().get() == 42.5
    check dec.readString().get() == "hello\x00world\x00"
    check dec.readDescString().get() == "rev\x00str"
    check dec.readFixed(4).get() == @[1'u8, 2'u8, 3'u8, 4'u8]
    check dec.atEnd()

    # Reject corrupted escape sequences cleanly
    var bad = newKeyDecoder("abc\x00\x02")
    check bad.readString().isErr
    var bad2 = newKeyDecoder("abc")
    check bad2.readString().isErr

  test "1b) cow/keyenc FoundationDB tuple bytes, descending wrapper, randomized order oracle, and canonical decoding":
    # Byte vectors of the FoundationDB Tuple Layer specification.
    check encodeBytes(cowBytes("foo\x00bar")) == "\x01foo\x00\xFFbar\x00"
    check encodeString("F\xC3\x94O\x00bar") == "\x02F\xC3\x94O\x00\xFFbar\x00"
    check encodeI64(-5551212'i64) == "\x11\xAB\x4B\x93"
    check encodeF64(-42.0) == "\x21\x3F\xBA\xFF\xFF\xFF\xFF\xFF\xFF"
    check encodeBool(false) == "\x26" and encodeBool(true) == "\x27"
    var nullEnc = newKeyEncoder()
    nullEnc.addNull()
    check nullEnc.toKey() == "\x00"
    check encodeI64(0) == "\x14"
    check encodeI64(1) == "\x15\x01" and encodeI64(255) == "\x15\xFF" and encodeI64(256) == "\x16\x01\x00"
    check encodeI64(-1) == "\x13\xFE" and encodeI64(-255) == "\x13\x00" and encodeI64(-256) == "\x12\xFE\xFF"
    check encodeI64(low(int64)) == "\x0C\x7F\xFF\xFF\xFF\xFF\xFF\xFF\xFF"
    check encodeI64(high(int64)) == "\x1C\x7F\xFF\xFF\xFF\xFF\xFF\xFF\xFF"
    check encodeU64(high(uint64)) == "\x1C\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF"
    check encodeF32(-1.5'f32) == "\x20\x40\x3F\xFF\xFF"
    # The width of the Nim type does not change the bytes.
    check encodeU8(7) == encodeI64(7) and encodeU32(7) == encodeI8(7) and encodeU64(7) == encodeI16(7)
    check encodeTuple("a", 1, 2'u8, -3'i16, 1.5, 2.5'f32, true, cowBytes("z")) ==
      encodeString("a") & encodeI64(1) & encodeU8(2) & encodeI16(-3) & encodeF64(1.5) &
      encodeF32(2.5'f32) & encodeBool(true) & encodeBytes(cowBytes("z"))
    # The descending wrapper inverts the element, and a byte or text string gets one more 0xFF byte.
    check encodeDescU64(5) == "\xFE\xEA\xFA"
    check encodeDescString("a\x00b") == "\xFE\xFD\x9E\xFF\x00\x9D\xFF\xFF"
    check encodeTuple(desc(5'u64), desc("a\x00b")) == encodeDescU64(5) & encodeDescString("a\x00b")
    # The order of the integers across all lengths.
    let ints = @[
      encodeI64(low(int64)), encodeI64(-65536), encodeI64(-256), encodeI64(-255), encodeI64(-1),
      encodeI64(0), encodeI64(1), encodeI64(255), encodeI64(256), encodeI64(high(int64)),
      encodeU64(uint64(high(int64)) + 1), encodeU64(high(uint64)),
    ]
    for i in 0 ..< ints.len - 1:
      check ints[i] < ints[i + 1]

    # A descending text string followed by a null element is not the start of
    # a descending "a\x00", and both decode without a schema.
    var withNull = newKeyEncoder()
    withNull.addDescString("a")
    withNull.addNull()
    let atomsNull = inspectTuple(withNull.toKey()).get()
    check atomsNull.len == 2 and atomsNull[0].strVal == "a" and atomsNull[0].descending and
      atomsNull[1].kind == tkNull
    let atomsZero = inspectTuple(encodeDescString("a\x00")).get()
    check atomsZero.len == 1 and atomsZero[0].strVal == "a\x00"
    check encodeDescString("a\x00") < withNull.toKey()

    # Randomized differential oracle: the byte order of two keys is the order
    # of their tuples, and each key decodes and encodes again to the same bytes.
    var rng = Prng(state: 0x0FDB_7091_E5EE_D001'u64)
    var lastTuple: seq[TupleAtom]
    for iter in 0 ..< 4000:
      var src = AtomSource()
      for _ in 0 ..< 96:
        src.data.add(byte(rng.nextU64() and 0xFF'u64))
      var ta = src.genTuple()
      var tb =
        if rng.nextInt(2) == 0 and lastTuple.len > 0:
          var t = lastTuple
          let cut = rng.nextInt(t.len + 1)
          t.setLen(cut)
          t.add(src.genTuple())
          t
        else:
          src.genTuple()
      if iter mod 3 == 0:
        ta = tb[0 ..< rng.nextInt(tb.len + 1)] & ta
      lastTuple = ta
      let ka = encodeAtoms(ta)
      let kb = encodeAtoms(tb)
      let want = cmpTuples(ta, tb)
      let got = cmp(ka, kb)
      check (got < 0) == (want < 0) and (got > 0) == (want > 0)
      for (key, tup) in [(ka, ta), (kb, tb)]:
        let back = inspectTuple(key)
        check back.isOk
        if back.isOk:
          check cmpTuples(back.value, tup) == 0
          check encodeAtoms(back.value) == key
        check formatTuple(key).isOk

    # Typed readers refuse values outside their type and keep `pos`.
    template refuses(key: string, reader: untyped) =
      var d = newKeyDecoder("\x14" & key, offset = 1)
      let r = d.reader()
      check r.isErr and r.error.kind == cowCodec and d.pos == 1
    refuses(encodeU64(256), readU8)
    refuses(encodeU64(65536), readU16)
    refuses(encodeU64(1'u64 shl 32), readU32)
    refuses(encodeI64(-1), readU64)
    refuses(encodeI64(128), readI8)
    refuses(encodeI64(-129), readI8)
    refuses(encodeI64(32768), readI16)
    refuses(encodeI64(int64(low(int32)) - 1), readI32)
    refuses(encodeU64(uint64(high(int64)) + 1), readI64)
    refuses(encodeDescU64(1), readU64)
    refuses(encodeU64(1), readDescU64)
    refuses(encodeString("x"), readBytes)
    refuses(encodeBytes(cowBytes("x")), readString)
    refuses(encodeF32(1.0'f32), readF64)
    refuses(encodeI64(0), readNull)
    refuses(encodeTuple(desc(true)), readBool)
    var fixedDec = newKeyDecoder(encodeBytes(@[1'u8, 2, 3]))
    check fixedDec.readFixed(4).isErr and fixedDec.pos == 0
    check fixedDec.readFixed(3).get() == @[1'u8, 2, 3] and fixedDec.atEnd()
    var u8Dec = newKeyDecoder(encodeTuple(255'u64, -128, desc(true)))
    check u8Dec.readU8().get() == 255'u8 and u8Dec.readI8().get() == -128'i8
    check u8Dec.readDescBool().get() == true and u8Dec.atEnd()

    # The decoder refuses bytes that `KeyEncoder` never writes.
    for bad in [
      "\x16\x00\x05",              # non-minimal positive integer
      "\x13\xFF",                  # non-minimal negative integer (magnitude 0)
      "\x0C\x00\x00\x00\x00\x00\x00\x00\x00", # below low(int64)
      "\x15",                      # truncated integer
      "\x30",                      # unknown typecode
      "\xFE\x01\x00",              # descending inside descending
      "\xFE\xFD\x9E\xFF",          # descending string with one end byte
      "\xFE\xFD\x9E\xFF\x01",      # descending string with a bad end byte
      "\xFE",                      # truncated descending element
      "\x02abc",                   # unterminated text string
      "\x21\x7F\xFF\xFF\xFF\xFF\xFF\xFF\xFF", # -0.0
      "\x21\xFF\xF0\x00\x00\x00\x00\x00\x01", # NaN that is not canonical
    ]:
      check inspectTuple(bad).isErr
      var d = newKeyDecoder(bad)
      check d.readAtom().isErr and d.pos == 0

    # Schema-free display.
    check formatTuple(encodeTuple("users", "i", "by_score", 0'u64, desc(42), "pk1")).get() ==
      "(\"users\", \"i\", \"by_score\", 0, desc(42), \"pk1\")"
    var shown = newKeyEncoder()
    shown.addNull()
    shown.addDescNull()
    shown.add(@[0'u8, 0x41, 0xFF])
    shown.add("z\xC3\xA9\"\\\n")
    shown.add("\xFF\x01")
    shown.add(high(uint64))
    shown.add(-1.5'f32)
    shown.add(desc(-0.25))
    shown.add(desc(false))
    check formatTuple(shown.toKey()).get() ==
      "(null, desc(null), b\"\\x00A\\xff\", \"z\xC3\xA9\\\"\\\\\\n\", \"\\xff\\x01\", " &
      "18446744073709551615, -1.5'f32, desc(-0.25), desc(false))"
    check formatTuple("").get() == "()"
    var rawPrefixed = newKeyEncoder()
    rawPrefixed.addRaw("feed:")
    rawPrefixed.add(7)
    check formatTuple(rawPrefixed.toKey()).error.kind == cowCodec
    var afterRaw = newKeyDecoder(rawPrefixed.toKey())
    check afterRaw.skipRaw("feed:").isOk
    check afterRaw.readAtom().get().intVal == 7 and afterRaw.atEnd()

    # A byte prefix scan of a text element also gets "a\x00...". A tuple range does not.
    let tupA = encodeString("a")
    let r = tupleRange(tupA)
    let bounds = prefixBounds(tupA)
    for (key, inTuple) in [
      (encodeTuple("a"), true), (encodeTuple("a", 1), true), (encodeTuple("a", desc("x")), true),
      (encodeTuple("a\x00"), false), (encodeTuple("a\x00b", 1), false), (encodeTuple("b"), false),
    ]:
      check (key >= r.startKey and key < r.stopKey) == inTuple
      if not inTuple and key.startsWith("\x02a\x00"):
        check key >= bounds.startKey and key < bounds.stopKey
    # `encodeStringPrefix(s)` is a byte prefix of `encodeString(t)` exactly when `t` starts with `s`.
    let words = @["", "\x00", "\x00\xFF", "a", "a\x00", "a\x00b", "a\xFF", "ab", "\xFF", "\xFF\x00"]
    for s in words:
      for t in words:
        check encodeString(t).startsWith(encodeStringPrefix(s)) == t.startsWith(s)

  test "1c) Collection keys are pure FoundationDB tuples, and tuple ranges keep namespaces, index names, values and primary keys apart":
    type TagRec = object
      tag: string
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()
    proc byTag(r: TagRec): seq[string] {.gcsafe, raises: [].} = @[r.tag]
    let colA = openCollection[TagRec](
      vol, "ns", [indexDef[TagRec]("t", byTag), indexDef[TagRec]("t\x00x", byTag)]
    ).get()
    let colB = openCollection[TagRec](vol, "ns\x00x", [indexDef[TagRec]("t", byTag)]).get()
    colA.put("\xFF\xFF", TagRec(tag: "a")).get()
    colA.put("a\x00", TagRec(tag: "a")).get()
    colA.put("p", TagRec(tag: "a\x00")).get()
    colA.put("a", TagRec(tag: "b")).get()
    colB.put("q", TagRec(tag: "a")).get()

    proc pks(items: seq[tuple[pk: string, val: TagRec]]): seq[string] =
      items.mapIt(it.pk)
    check colA.keys().get() == @["a", "a\x00", "p", "\xFF\xFF"]
    check colB.keys().get() == @["q"]
    check colA.count().get() == 4 and colB.count().get() == 1
    check colA.queryExact("t", "a").get().pks == @["a\x00", "\xFF\xFF"]
    check colA.queryExact("t", "a", reverse = true).get().pks == @["\xFF\xFF", "a\x00"]
    check colA.queryExact("t", "a", afterPk = "a\x00").get().pks == @["\xFF\xFF"]
    check colA.queryExact("t", "a\x00").get().pks == @["p"]
    check colA.countExact("t", "a").get() == 2
    check colA.queryPrefix("t", "a").get().pks == @["a\x00", "\xFF\xFF", "p"]
    check colA.intersect([eqTerm("t", "a"), eqTerm("t\x00x", "a")]).get().items.pks ==
      @["a\x00", "\xFF\xFF"]
    check colB.queryExact("t", "a").get().pks == @["q"]
    check colA.scanPrimary(startPk = "a\x00", stopPk = "p").get().pks == @["a\x00"]
    var pfx: seq[string]
    for pk, _ in colA.prefix("a"):
      pfx.add(pk)
    check pfx == @["a", "a\x00"]
    var ffPfx: seq[string]
    for pk, _ in colA.prefix("\xFF"):
      ffPfx.add(pk)
    check ffPfx == @["\xFF\xFF"]
    let ic = colA.openIndexCursor("t").get()
    var entries: seq[(string, string)]
    while ic.valid():
      entries.add((ic.indexValue(), ic.pk()))
      discard ic.next()
    ic.close()
    check entries == @[("a", "a\x00"), ("a", "\xFF\xFF"), ("a\x00", "p"), ("b", "a")]
    check colA.verifyCollection().get() == 4 and colB.verifyCollection().get() == 1

    # Each key in the volume is a pure tuple.
    for item in vol.scanRange().get():
      check formatTuple(item.key).isOk
    check formatTuple(encodeTuple("ns", "d", "p")).get() == "(\"ns\", \"d\", \"p\")"
    check vol.exists(encodeTuple("ns", "d", "p")).get()
    check vol.exists(encodeTuple("ns", "m")).get()

    # Dropping index "t" keeps index "t\x00x", and dropping namespace "ns" keeps "ns\x00x".
    let colA2 = openCollection[TagRec](
      vol, "ns", [indexDef[TagRec]("t\x00x", byTag)], autoSyncIndexes = true
    ).get()
    check colA2.queryExact("t\x00x", "a").get().pks == @["a\x00", "\xFF\xFF"]
    check colA2.verifyCollection().get() == 4
    vol.put(encodeTuple("ns", "i", "t", 99'u64, "a", "ghost"), "").get()
    check colA2.dropIndex("t").get() == 1
    check colA2.verifyCollection().get() == 4
    colA2.dropCollection().get()
    check colB.keys().get() == @["q"]
    check colB.verifyCollection().get() == 1
    # The keys that remain are the record, the index entry and the catalog of "ns\x00x".
    check vol.countPrefix(encodeString("ns")).get() == 3

    # A record key that is not a `(ns, "d", pk)` tuple stops the cursor with `cowCorrupt`.
    let junk = encodeTuple("ns\x00x", "d") & "raw"
    vol.put(junk, "").get()
    let pc = colB.openPrimaryCursor().get()
    check pc.valid() and pc.key() == "q" and pc.status().isOk
    check not pc.next()
    check not pc.valid() and pc.status().error.kind == cowCorrupt
    pc.close()
    check colB.keys().error.kind == cowCorrupt
    check colB.verifyCollection().error.kind == cowCorrupt
    expect CowException:
      for kv in colB.pairs():
        discard kv
    check vol.del(junk).get()
    check colB.verifyCollection().get() == 1

  test "2) BTreeCursor & VolumeCursor randomized differential test + MVCC pin lifecycle":
    var bt = initBTree[string, int]()
    var oracle = initTable[string, int]()
    var rng = Prng(state: 0xC077_BEEF'u64)

    for step in 0 ..< 2500:
      let k = "k" & align($(rng.nextInt(1500)), 4, '0')
      if rng.nextInt(10) < 3:
        var dummy: int
        discard bt.del(k, dummy)
        oracle.del(k)
      else:
        bt[k] = step
        oracle[k] = step

    var expected: seq[(string, int)]
    for k, v in oracle.pairs:
      expected.add((k, v))
    expected.sort(proc(a, b: (string, int)): int = cmp(a[0], b[0]))

    # Forward full walk
    var cur = bt.initCursor()
    var fwd: seq[(string, int)]
    if cur.seekFirst():
      while cur.valid:
        fwd.add((cur.key(), cur.val()))
        discard cur.next()
    check fwd == expected

    # Reverse full walk
    var rev: seq[(string, int)]
    if cur.seekLast():
      while cur.valid:
        rev.add((cur.key(), cur.val()))
        discard cur.prev()
    rev.reverse()
    check rev == expected

    # 300 random seek & seekLt probes (hits, gaps, before-first, after-last)
    for _ in 0 ..< 300:
      let probe = "k" & align($(rng.nextInt(1600) - 50), 4, '0')
      let okSeek = cur.seek(probe)
      var expIdx = -1
      for idx, item in expected:
        if item[0] >= probe:
          expIdx = idx
          break
      check okSeek == (expIdx >= 0)
      if okSeek:
        check cur.key() == expected[expIdx][0]
        check cur.val() == expected[expIdx][1]

      let okLt = cur.seekLt(probe)
      var expLt = -1
      for idx in countdown(expected.len - 1, 0):
        if expected[idx][0] < probe:
          expLt = idx
          break
      check okLt == (expLt >= 0)
      if okLt:
        check cur.key() == expected[expLt][0]
        check cur.val() == expected[expLt][1]

    # VolumeCursor MVCC isolation + deferred snapshot release + close-while-open safety
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()
    for i in 0 ..< 40:
      vol.put("item/" & align($i, 3, '0'), cowBytes("v" & $i)).get()

    let snap = vol.snapshot().get()
    let cAt = vol.openCursorAt(
      snap,
      startKey = "item/010",
      stopKey = "item/025",
      reverse = false,
    ).get()
    let cRev = vol.openPrefixCursor("item/", reverse = true).get()

    # Wipe live volume AND release user snap handle while both cursors are still open!
    discard vol.delPrefix("item/").get()
    check vol.countPrefix("item/").get() == 0
    check vol.releaseSnapshot(snap).isOk
    # Snapshot stays pinned because cAt is still open!
    check vol.stats().liveSnapshots == 2

    # cAt reads its full frozen range cleanly
    var seenKeys: seq[string]
    while cAt.valid():
      let payload = vol.readString(cAt.handle()).get()
      check payload == "v" & $parseInt(cAt.key()[5 .. ^1])
      seenKeys.add(cAt.key())
      discard cAt.next()
    check seenKeys.len == 15
    check seenKeys[0] == "item/010"
    check seenKeys[^1] == "item/024"

    # Bounded seek clamping on cAt
    check cAt.seek("item/000") # clamps to startKey "item/010"
    check cAt.key() == "item/010"
    check not cAt.seek("item/025") # outside exclusive stopKey

    # Reverse cursor seek + walk
    check cRev.seek("item/005")
    check cRev.key() == "item/005"
    check cRev.next()
    check cRev.key() == "item/004"

    # Closing both cursors reclaims all pinned snapshots and old CoW blocks!
    cAt.close()
    cRev.close()
    check vol.stats().liveSnapshots == 0
    check vol.stats().liveBlocks == 0

    # Safety: closing volume while a cursor is open must never UAF!
    let vol2 = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    vol2.put("a", cowBytes("1")).get()
    let cDangle = vol2.openCursor().get()
    vol2.close()
    check cDangle.valid() # frozen BTree still safe in RAM
    check vol2.readBytes(cDangle.handle()).isErr # volume is closed
    cDangle.close()

  test "3) Collection atomic secondary indexes: 500-op oracle differential + torn-tail crash + rebuildIndex":
    let dir = getTempDir() / ("cow_test_idx_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)

    let vol = openVolume(dir, VolumeConfig(durability: durManual, createDir: true)).get()
    defer: vol.close()

    let col = openCollection[PeerRec](
      vol, "peers", encodePeer, decodePeer, makePeerIndexes()
    ).get()
    var oracle = initTable[string, PeerRec]()
    var rng = Prng(state: 0x1D3_5EED'u64)

    let regions = @["us", "eu", "ap", "sa"]
    let statuses = @["online", "offline", "degraded"]
    let shards = @["", "", "s0", "s1", "s2"]
    let tagPool = @["relay", "store", "filter", "lightpush", "mix"]

    for step in 0 ..< 500:
      let pk = "p" & align($(rng.nextInt(120)), 3, '0')
      if rng.nextInt(10) < 2:
        let deleted = col.del(pk, flushNow = (step mod 7 == 0), sync = false).get()
        check deleted == (pk in oracle)
        oracle.del(pk)
      else:
        var tags: seq[string]
        let nTags = rng.nextInt(4)
        for _ in 0 ..< nTags:
          # Intentionally allow duplicate tags to verify dedup!
          tags.add(tagPool[rng.nextInt(tagPool.len)])
        let rec = PeerRec(
          region: regions[rng.nextInt(regions.len)],
          status: statuses[rng.nextInt(statuses.len)],
          score: int64(rng.nextInt(200)) - 100'i64,
          lastSeen: int64(rng.nextInt(10_000)) - 5_000'i64,
          shard: shards[rng.nextInt(shards.len)],
          tags: tags,
        )
        col.put(pk, rec, flushNow = (step mod 7 == 0), sync = false).get()
        oracle[pk] = rec

    discard vol.flush(sync = true).get()

    proc verifyAgainstOracle(c: Collection[PeerRec], expected: Table[string, PeerRec]) =
      check c.count().get() == expected.len
      # 1) Exact region query
      for reg in regions:
        let got = c.queryExact("by_region", reg).get()
        var expPks: seq[string]
        for pk, r in expected.pairs:
          if r.region == reg: expPks.add(pk)
        expPks.sort()
        check got.mapIt(it.pk) == expPks

      # 2) Signed int64 range query on `by_seen` in [-2000, 1500)
      let gotSeen = c.queryRange(
        "by_seen",
        encodeI64(-2000'i64),
        encodeI64(1500'i64),
      ).get()
      var expSeen: seq[(int64, string)]
      for pk, r in expected.pairs:
        if r.lastSeen >= -2000'i64 and r.lastSeen < 1500'i64:
          expSeen.add((r.lastSeen, pk))
      expSeen.sort()
      check gotSeen.mapIt(it.pk) == expSeen.mapIt(it[1])

      # 3) Composite prefix query: region == "eu" ordered by score DESC!
      let gotEuDesc = c.queryPrefix("by_region_score_desc", encodeString("eu")).get()
      var expEu: seq[(int64, string)]
      for pk, r in expected.pairs:
        if r.region == "eu":
          expEu.add((-r.score, pk))
      expEu.sort()
      check gotEuDesc.mapIt(it.pk) == expEu.mapIt(it[1])

      # 4) Sparse index check: empty shard must NOT be indexed
      let gotSparse = c.queryRange("by_shard_sparse").get()
      var expSparseCount = 0
      for _, r in expected.pairs:
        if r.shard.len > 0: inc expSparseCount
      check gotSparse.len == expSparseCount

      # 5) Multi-value tag index check
      for tg in tagPool:
        let gotTag = c.queryExact("by_tag", tg).get()
        var expTag: seq[string]
        for pk, r in expected.pairs:
          if tg in r.tags: expTag.add(pk)
        expTag.sort()
        check gotTag.mapIt(it.pk) == expTag

    verifyAgainstOracle(col, oracle)

    # Buffer an UNFLUSHED mutation, then simulate hard power loss with torn WAL tail!
    col.put("p_unflushed", PeerRec(region: "eu", status: "online", score: 999, tags: @["relay"])).get()
    let cr = vol.crash(corruptTail = true).get()
    check cr.truncatedTail

    # Reopen Collection after crash: primary + EVERY secondary index matches fsynced oracle!
    let colAfter = openCollection[PeerRec](
      vol, "peers", encodePeer, decodePeer, makePeerIndexes()
    ).get()
    check not colAfter.exists("p_unflushed").get()
    verifyAgainstOracle(colAfter, oracle)

    # Schema upgrade: add a brand-new index `by_score` and call `rebuildIndex`!
    var upgradedIndexes = makePeerIndexes()
    upgradedIndexes.add(
      indexDef[PeerRec](
        "by_score",
        proc(p: PeerRec): seq[string] {.gcsafe, raises: [].} =
          @[encodeI64(p.score)],
      )
    )
    # Default open rejects schema mismatch loudly until autoSyncIndexes = true!
    let mismatchRes = openCollection[PeerRec](
      vol, "peers", encodePeer, decodePeer, upgradedIndexes
    )
    check mismatchRes.isErr and mismatchRes.error.kind == cowSchemaMismatch

    let colUpgraded = openCollection[PeerRec](
      vol, "peers", encodePeer, decodePeer, upgradedIndexes, autoSyncIndexes = true
    ).get()
    check colUpgraded.queryRange("by_score").get().len == oracle.len
    let rebuilt = colUpgraded.rebuildIndex("by_score", flushNow = true).get()
    check rebuilt == oracle.len
    let top5 = colUpgraded.queryRange("by_score", reverse = true, limit = 5).get()
    var expScores: seq[int64]
    for _, r in oracle.pairs: expScores.add(r.score)
    expScores.sort(SortOrder.Descending)
    check top5.mapIt(it.val.score) == expScores[0 ..< min(5, expScores.len)]

  test "4) ZigZag / leapfrog multi-index intersection proves sub-linear skipping over 5,000 records":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()

    let col = openCollection[PeerRec](
      vol, "peers", encodePeer, decodePeer, makePeerIndexes()
    ).get()

    var expectedPks: seq[string]
    const Total = 5000
    for i in 0 ..< Total:
      let pk = "peer_" & align($i, 5, '0')
      let isSpecial = (i mod 417 == 13) # 12 special peers spread across all 5,000 PKs!
      let reg = if isSpecial or (i mod 2 == 0): "eu" else: "us"
      let st = if isSpecial or (i mod 2 == 1): "online" else: "offline"
      var tags: seq[string]
      if isSpecial or (i mod 3 == 0):
        tags.add("relay")
      if isSpecial:
        tags.add("store")
        expectedPks.add(pk)
      col.put(
        pk,
        PeerRec(region: reg, status: st, score: int64(i), lastSeen: int64(i * 10), tags: tags),
      ).get()
    expectedPks.sort()
    check expectedPks.len == 12

    # Intersect 4 indexes simultaneously:
    #   by_region("eu")      -> ~2506 entries
    #   by_status("online")  -> ~2506 entries
    #   by_tag("relay")      -> ~1674 entries
    #   by_tag("store")      -> 12 entries
    let res = col.intersect(
      @[
        eqTerm("by_region", "eu"),
        eqTerm("by_status", "online"),
        eqTerm("by_tag", "relay"),
        eqTerm("by_tag", "store"),
      ]
    ).get()
    check:
      res.items.mapIt(it.pk) == expectedPks
      res.stats.matches == 12
      res.stats.returned == 12
      # Sub-linear leapfrog proof: must skip thousands of rows in < 150 total seeks+steps!
      res.stats.seeks > 0
      res.stats.seeks + res.stats.steps < 150

    # With Nim filter + limit
    let filtered = col.intersect(
      @[eqTerm("by_region", "eu"), eqTerm("by_tag", "store")],
      filter = proc(pk: string, r: PeerRec): bool {.gcsafe, raises: [].} =
        r.score >= 2000,
      limit = 3,
    ).get()
    check:
      filtered.items.len == 3
      filtered.items.allIt(it.val.score >= 2000)

    # Disjoint intersection terminates immediately
    let emptyRes = col.intersect(
      @[eqTerm("by_region", "us"), eqTerm("by_tag", "store")]
    ).get()
    check:
      emptyRes.items.len == 0
      emptyRes.stats.seeks + emptyRes.stats.steps < 60

  test "store-aware pruning scans segments added since the last zone map save":
    let dir = getTempDir() / ("nim_cow_unmapped_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    for location in ["", dir]:
      let store = (if location.len > 0: openSegmentStore(location) else: openMemorySegmentStore()).get()
      defer: store.close()
      var zm = initZoneMap(1)
      zm.observeLoc(store.append(1, "low").get())
      zm.observeInt(1)
      store.saveZoneMaps([zm]).get()
      discard store.append(2, "high").get()
      store.sealIndex(2, []).get()
      discard store.append(0, "high").get()
      let loaded = store.loadZoneMaps().get()
      let q = ZoneQuery(hasMinInt: true, minInt: 10)
      check:
        pruneSegments(loaded, q).len == 0
        store.pruneSegments(loaded, q) == @[0'u64, 2]
        store.pruneSegments([], q) == @[0'u64, 1, 2]
      store.dropSegment(0).get()
      store.dropSegment(1).get()
      check store.pruneSegments(loaded, q) == @[2'u64]

  test "observing a later record cannot hide gaps in a zone map":
    let dir = getTempDir() / ("nim_cow_zone_gaps_" & $getCurrentProcessId())
    defer:
      if dirExists(dir): removeDir(dir)
    let q = ZoneQuery(hasMinInt: true, minInt: 10)
    for location in ["", dir]:
      let store = (if location.len > 0: openSegmentStore(location) else: openMemorySegmentStore()).get()
      defer: store.close()
      var original = initZoneMap(1)
      original.observeLoc(store.append(1, "1").get())
      original.observeInt(1)
      store.saveZoneMaps([original]).get()
      check store.pruneSegments([original], q).len == 0

      discard store.append(1, "10").get()
      let loaded = store.loadZoneMaps().get()[0]
      check loaded.stale
      let last = store.append(1, "2").get()
      for start in [original, loaded, initZoneMap(1)]:
        var zm = start
        zm.observeLoc(last)
        zm.observeInt(2)
        check zm.stale
        check store.pruneSegments([zm], q) == @[1'u64]
        check pruneSegments(decodeZoneMaps(encodeZoneMaps([zm])).get(), q) == @[1'u64]
        store.saveZoneMaps([zm]).get()
        let saved = store.loadZoneMaps().get()
        check saved[0].stale
        check pruneSegments(saved, q) == @[1'u64]
        check store.pruneSegments(saved, q) == @[1'u64]

  test "adjacent locations must belong to the same segment incarnation":
    let store = openMemorySegmentStore().get()
    defer: store.close()
    let q = ZoneQuery(hasMinInt: true, minInt: 10)
    var zm = initZoneMap(0)
    zm.observeLoc(store.append(0, "01").get())
    zm.observeInt(1)
    store.saveZoneMaps([zm]).get()
    var contiguous = store.loadZoneMaps().get()[0]
    contiguous.observeLoc(store.append(0, "").get())
    contiguous.observeInt(2)
    check not contiguous.stale
    check store.pruneSegments([contiguous], q).len == 0

    store.dropSegment(0).get()
    discard store.append(0, "10").get()
    let next = store.append(0, "02").get()
    check uint64(next.offset) == zm.segByteLen
    zm.observeLoc(next)
    zm.observeInt(2)
    check zm.stale
    check store.pruneSegments([zm], q) == @[0'u64]
    store.saveZoneMaps([zm]).get()
    check store.pruneSegments(store.loadZoneMaps().get(), q) == @[0'u64]

  test "5) cow/zonemap per-segment zone maps + Bloom filters: zero false negatives & >90% pruning":
    let dir = getTempDir() / ("cow_test_zm_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)

    let store = openSegmentStore(dir, SegmentStoreConfig(createDir: true)).get()
    type ColdEvent = object
      segId: uint64
      ts: int64
      topic: string
      sender: string

    var allEvents: seq[ColdEvent]
    var maps: seq[SegmentZoneMap]
    const NumSegs = 100
    const RecsPerSeg = 50

    for s in 1 .. NumSegs:
      let segId = uint64(s)
      var zm = initZoneMap(
        segId,
        @[
          (field: "topic", expectedItems: RecsPerSeg, fpRate: 0.01),
          (field: "sender", expectedItems: RecsPerSeg, fpRate: 0.01),
        ],
      )
      for j in 0 ..< RecsPerSeg:
        let ts = int64((s - 1) * 1000 + j * 10)
        # Localized topics per segment-band so selective queries prune heavily
        let topic = "topic_" & $(s * 3 + (j mod 3))
        let sender = "sender_" & $((s * 7 + j) mod 500)
        let payload = cowBytes($ts & "|" & topic & "|" & sender)
        discard store.append(segId, payload).get()
        zm.observeRecord()
        zm.observeInt(ts)
        zm.observeKey(encodeI64(ts))
        zm.observeField("topic", topic)
        zm.observeField("sender", sender)
        allEvents.add(ColdEvent(segId: segId, ts: ts, topic: topic, sender: sender))
      maps.add(zm)

    # Persist atomically via SegmentStore.saveZoneMaps -> close -> reopen -> reload!
    store.saveZoneMaps(maps, sync = true).get()
    store.close()

    let store2 = openSegmentStore(dir, SegmentStoreConfig(createDir: false)).get()
    defer: store2.close()
    let loaded = store2.loadZoneMaps().get()
    check loaded.len == NumSegs

    # Run 100 selective ad-hoc queries: verify 0 false negatives + high pruning ratio
    var totalCandidateSegs = 0
    for qIdx in 0 ..< 100:
      let targetSeg = (qIdx mod NumSegs) + 1
      let loTs = int64(max(0, (targetSeg - 3) * 1000))
      let hiTs = int64((targetSeg + 2) * 1000)
      let targetTopic = "topic_" & $(targetSeg * 3 + 1)

      var q = ZoneQuery(
        hasMinInt: true, minInt: loTs,
        hasMaxInt: true, maxInt: hiTs,
      )
      q.addFieldEq("topic", targetTopic)
      let candidates = pruneSegments(loaded, q)
      totalCandidateSegs += candidates.len
      let candSet = candidates.toHashSet()

      # Ground-truth check: ZERO false negatives allowed!
      for ev in allEvents:
        if ev.ts >= loTs and ev.ts <= hiTs and ev.topic == targetTopic:
          check ev.segId in candSet

    # Average candidates should be ~1-2 out of 100 segments (>95% pruned!)
    check totalCandidateSegs < 400 # out of 10,000 total segment checks (>96% pruned!)

    # Multi-value `IN` clause check
    var qIn = ZoneQuery()
    qIn.addFieldIn("topic", @["topic_30", "topic_150"])
    let inCands = pruneSegments(loaded, qIn)
    check 10'u64 in inCands
    check 50'u64 in inCands
    check inCands.len < 15

    # Bloom merge + corrupt payload rejection
    var bfA = initBloom(512)
    var bfB = initBloom(512)
    bfA.add("alpha")
    bfB.add("beta")
    check bfA.merge(bfB).isOk
    check bfA.mightContain("alpha")
    check bfA.mightContain("beta")
    check decodeZoneMaps(@[byte(1), byte(2), byte(3)]).error.kind == cowCorrupt
    var badEncoded = encodeZoneMaps(loaded)
    badEncoded.setLen(badEncoded.len - 5)
    check decodeZoneMaps(badEncoded).error.kind == cowCorrupt

  test "5b) xxHash64 gives the reference XXH64 values for each tail length and seed":
    # The values come from `XXH64` of the reference xxHash C library (0.8.3).
    const strings = [
      ("", 0xEF46DB3751D8E999'u64),
      ("a", 0xD24EC4F1A98C6E5B'u64),
      ("abc", 0x44BC2CF5AD770999'u64),
      ("123456789", 0x8CB841DB40E6AE83'u64),
      ("message digest", 0x066ED728FCEEB3BE'u64),
      ("abcdefghijklmnopqrstuvwxyz", 0xCFE1F278FA89835C'u64),
      ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 0xAAA46907D3047814'u64),
      ("12345678901234567890123456789012345678901234567890123456789012345678901234567890", 0xE04A477F19EE145D'u64),
      ("Nobody inspects the spammish repetition", 0xFBCEA83C8A378BF1'u64),
    ]
    for (s, want) in strings:
      check xxHash64(cowBytes(s)) == want
      check xxHash64(cowBytes(s), 0'u64) == want
    # The sanity buffer of `xxhsum`, with the seeds 0, PRIME32_1 and PRIME64_1.
    const seeds = [0'u64, 2654435761'u64, 11400714785074694797'u64]
    const sanity = [
      (0, [0xEF46DB3751D8E999'u64, 0xAC75FDA2929B17EF'u64, 0x0B303D920EC349DF'u64]),
      (1, [0xE934A84ADB052768'u64, 0x5014607643A9B4C3'u64, 0x9C6678669FCD2E6D'u64]),
      (3, [0xFF7E1959CB50794A'u64, 0xAA8584E83660F7D1'u64, 0x281B7CBB86CC6A05'u64]),
      (4, [0x9136A0DCA57457EE'u64, 0xCAAB286BD8E9FDB5'u64, 0xCCFE4EAD7E01983C'u64]),
      (7, [0x6C83909A9F01ED25'u64, 0xF98D03B1AD6F9293'u64, 0x3C18DF70E6EF9D24'u64]),
      (8, [0xCDBCF538E71D1348'u64, 0xFE0C047A5353CDAC'u64, 0x768161B4E5A58DFA'u64]),
      (9, [0x554B1AE991EDA6B6'u64, 0x7908265248F6D73F'u64, 0x6A7EF24927B938A0'u64]),
      (14, [0x8282DCC4994E35C8'u64, 0xC3BD6BF63DEB6DF0'u64, 0x12DCD5DB160CC92B'u64]),
      (15, [0x180719316D622D84'u64, 0xD61105C20E91F99F'u64, 0xAC31EE102E5CF442'u64]),
      (16, [0x98C90B57FDFCB55C'u64, 0xC900AD2D536B607E'u64, 0x85446BBA49CB7DF1'u64]),
      (17, [0x0D39A2D051A30C2C'u64, 0x495CD68A647C7A22'u64, 0x1DD902D73122EDA0'u64]),
      (31, [0x299B39A290E6D783'u64, 0xDA673D5FEB5C1D79'u64, 0x51AAF1A336575F00'u64]),
      (32, [0x18B216492BB44B70'u64, 0xB3F33BDF93ADE409'u64, 0x21D817283F4B6283'u64]),
      (33, [0x55C8DC3E578F5B59'u64, 0xE92C292F64BC3071'u64, 0xB09782549294DF85'u64]),
      (35, [0xCB0AA8E2A7A29707'u64, 0xECE3515C236504C7'u64, 0x1CD1F162EECED979'u64]),
      (36, [0x0AE67584084DC6A4'u64, 0x57C73F9E3A6FC2C6'u64, 0x56483C25E30E4031'u64]),
      (39, [0xB888CAF07592B1B3'u64, 0x602E74D43465AC3D'u64, 0x52A40953813FCAFA'u64]),
      (40, [0x23B3810D7D8B1731'u64, 0x5A57F246772BC540'u64, 0xADFD792CA853C064'u64]),
      (63, [0xA9EFBE0FA0F3F4E7'u64, 0x6C911FADB05B6FC2'u64, 0x34C3933DC0040446'u64]),
      (64, [0xEF558F8ACAC2B5CD'u64, 0xB5EEBA99264CC44F'u64, 0xF90D26FED8023D61'u64]),
      (65, [0xDE0F20DC2631AF7A'u64, 0xD3F6FF3941E310CA'u64, 0x7814174CD6405BEE'u64]),
      (100, [0x4BFE019CD91D9EA4'u64, 0x4853706DC9625CAE'u64, 0x38F1D4AABFD12D0F'u64]),
      (222, [0xB641AE8CB691C174'u64, 0x20CB8AB7AE10C14A'u64, 0xCCB064AC93EBB562'u64]),
      (1024, [0x4775BF7CACE4D177'u64, 0x238CF9296898B465'u64, 0xCFBC5E785FF33CCD'u64]),
      (2367, [0xA82418DDEC0EA581'u64, 0xA36A93C18052673A'u64, 0x363B532C35E01E25'u64]),
    ]
    var buf = newSeq[byte](2367)
    var gen = 2654435761'u64
    for i in 0 ..< buf.len:
      buf[i] = byte(gen shr 56)
      gen = gen * 11400714785074694797'u64
    for (n, wants) in sanity:
      for i, seed in seeds:
        check xxHash64(buf.toOpenArray(0, n - 1), seed) == wants[i]
    # An unaligned slice gives the same hash as an aligned copy.
    check xxHash64(buf.toOpenArray(3, 3 + 99)) == xxHash64(buf[3 .. 3 + 99])

  test "5c) BloomFilter is the Parquet split-block Bloom filter: reference bitset, geometry, sizing, and merge":
    # The bitset of `data/bloom_filter.xxhash.bin` in the `apache/parquet-testing`
    # repository: 32 blocks that hold "hello", "parquet", "bloom" and "filter".
    # The blocks that are not in this list are zero.
    const parquetBlocks = [
      (4, [0x00100000'u32, 0x00000200'u32, 0x00000400'u32, 0x00000080'u32, 0x00000200'u32, 0x80000000'u32, 0x10000000'u32, 0x08000000'u32]),
      (5, [0x00800000'u32, 0x10000000'u32, 0x00000001'u32, 0x10000000'u32, 0x00000020'u32, 0x00200000'u32, 0x40000000'u32, 0x00080000'u32]),
      (7, [0x00000004'u32, 0x00400000'u32, 0x00400000'u32, 0x00080000'u32, 0x04000000'u32, 0x00002000'u32, 0x00000010'u32, 0x00000002'u32]),
      (10, [0x00200000'u32, 0x00000800'u32, 0x00000100'u32, 0x20000000'u32, 0x00800000'u32, 0x08000000'u32, 0x00000100'u32, 0x00001000'u32]),
    ]
    var pq = initBloom(1024 * 8)
    check pq.numBlocks == 32 and pq.numBits == 8192 and pq.bits.len == 1024
    for v in ["hello", "parquet", "bloom", "filter"]:
      pq.add(v)
    var expected = newSeq[byte](1024)
    for (blk, words) in parquetBlocks:
      for i, w in words:
        for j in 0 ..< 4:
          expected[blk * BloomBlockBytes + i * 4 + j] = byte((w shr (8 * j)) and 0xFF'u32)
    check pq.bits == expected
    check pq.setBits == 32
    for v in ["hello", "parquet", "bloom", "filter"]:
      check pq.mightContain(v)
      check pq.mightContain(cowBytes(v))

    # Geometry: whole 256-bit blocks from 1 block to MaxBloomBlocks.
    check BloomBlockBits == 256 and MaxBloomBits == 1 shl 28
    check initBloom().numBits == 1024
    check initBloom(-1).numBits == 256 and initBloom(1).numBits == 256
    check initBloom(256).numBits == 256 and initBloom(257).numBits == 512
    check initBloom(high(int)).numBlocks == MaxBloomBlocks
    check initBloom(high(int)).bits.len == MaxBloomBlocks * BloomBlockBytes

    # Sizing: the exact split-block rate, as in the table of the Parquet
    # specification (6.0, 10.5 and 16.9 bits for each value at 10%, 1% and 0.1%).
    for (fp, lo, hi) in [(0.1, 5.95, 6.1), (0.01, 10.5, 10.6), (0.001, 16.85, 17.0)]:
      let bitsPerItem = initBloomFor(100_000, fp).numBits / 100_000
      check bitsPerItem >= lo and bitsPerItem <= hi
    check initBloomFor(1).numBlocks == 1
    check initBloomFor(-5).numBlocks == 1
    check initBloomFor(high(int)).numBlocks == 1 shl 16
    check initBloomFor(1000, NaN).numBlocks == initBloomFor(1000).numBlocks
    check initBloomFor(1000, Inf).numBlocks == initBloomFor(1000).numBlocks
    check initBloomFor(1000, 0.0).numBlocks == initBloomFor(1000, 1e-6).numBlocks
    check initBloomFor(1000, 0.9).numBlocks == initBloomFor(1000, 0.5).numBlocks

    # Zero false negatives, and the measured rate stays near the 1% target.
    var f = initBloomFor(10_000, 0.01)
    for i in 0 ..< 10_000:
      f.add("item-" & $i)
    var falseNegatives = 0
    for i in 0 ..< 10_000:
      if not f.mightContain("item-" & $i):
        inc falseNegatives
    check falseNegatives == 0
    var falsePositives = 0
    for i in 0 ..< 100_000:
      if f.mightContain("absent-" & $i):
        inc falsePositives
    check falsePositives < 1_250

    # A block count that is not a power of 2 reaches each block.
    var odd = initBloomFor(50)
    check odd.numBlocks == 3
    for i in 0 ..< 50:
      odd.add("v" & $i)
    for blk in 0 ..< odd.numBlocks:
      var used = false
      for b in odd.bits[blk * BloomBlockBytes ..< (blk + 1) * BloomBlockBytes]:
        if b != 0'u8: used = true
      check used

    # Merge: same block count only, and the union keeps each value.
    var a = initBloom(512)
    var b = initBloom(512)
    for i in 0 ..< 20:
      a.add("a" & $i)
      b.add("b" & $i)
    let before = a
    var wider = initBloom(1024)
    check a.merge(wider).error.kind == cowInvalidArg
    check a == before
    check a.merge(b).isOk
    for i in 0 ..< 20:
      check a.mightContain("a" & $i) and a.mightContain("b" & $i)
    var notValid = BloomFilter(bits: newSeq[byte](31))
    check notValid.merge(BloomFilter(bits: newSeq[byte](31))).error.kind == cowInvalidArg

    # A filter that is not valid adds nothing and finds everything.
    for n in [0, 31, 33]:
      var bad = BloomFilter(bits: newSeq[byte](n))
      bad.add("x")
      check bad.setBits == 0
      check bad.mightContain("y")

  test "5d) zone map manifests are RFC 8949 CBOR: round trip, JSON inspection, versions, and hostile payloads":
    var a = initZoneMap(3'u64, @[(field: "topic", expectedItems: 100, fpRate: 0.01)])
    a.segByteLen = 4096
    a.segFingerprint = 0xDEADBEEF_00C0FFEE'u64
    for v in [-7'i64, 42, 0]:
      a.observeRecord()
      a.observeInt(v)
    a.observeKey("k\xff\x00")
    a.observeKey("a")
    a.observeField("topic", "alpha")
    a.stale = true
    let b = initZoneMap(4'u64)
    let enc = encodeZoneMaps([a, b])
    let dec = decodeZoneMaps(enc).get()
    check dec == @[a, b]
    check encodeZoneMaps(dec) == enc
    check decodeZoneMaps(encodeZoneMaps([])).get().len == 0

    let js = cowCborToJson(enc).get()
    check js["format"].getStr() == "cow-zonemap"
    check js["version"].getInt() == 1
    check js["maps"].len == 2
    let j0 = js["maps"][0]
    check j0["segId"].getInt() == 3
    check j0["segByteLen"].getInt() == 4096
    check j0["recordCount"].getInt() == 3
    check j0["minInt"].getInt() == -7 and j0["maxInt"].getInt() == 42
    check j0["minKey"].getStr() == "a"
    check j0["maxKey"]["$bytes"].getStr() == "6bff00"
    check j0["stale"].getBool()
    check j0["blooms"][0]["field"].getStr() == "topic"
    check j0["blooms"][0]["filter"]["bits"]["$bytes"].getStr().len == 2 * a.blooms[0].filter.bits.len
    check not js["maps"][1]["stale"].getBool()
    check cowCborToDiag(enc).get().startsWith(
      "{\"format\": \"cow-zonemap\", \"version\": 1, \"maps\": [{\"segId\": 3, \"segByteLen\": 4096,")

    type
      ManifestHead = object
        format: string
        version: uint64
      ManifestV2 = object
        format: string
        version: uint64
        maps: string # A map layout that version 1 cannot read.
      NewerMap = object
        segId: uint64
        hasIntRange: bool
        minInt: int64
        maxInt: int64
        columns: seq[string]
      NewerManifest = object
        format: string
        version: uint64
        maps: seq[NewerMap]
        writer: string
      SparseMap = object
        segId: uint64
      BadTypeMap = object
        segId: string
      BadTypeManifest = object
        format: string
        version: uint64
        maps: seq[BadTypeMap]

    # A newer or an older version gives cowUnsupportedFormat, also when its
    # maps have a different layout.
    for v in [0'u64, 2, high(uint64)]:
      check decodeZoneMaps(cowEncode(ManifestV2(format: "cow-zonemap", version: v, maps: "x"))).error.kind ==
        cowUnsupportedFormat
      check decodeZoneMaps(cowEncode(ManifestHead(format: "cow-zonemap", version: v))).error.kind ==
        cowUnsupportedFormat

    # A version 1 writer can add fields that a reader skips.
    let newer = NewerManifest(
      format: "cow-zonemap", version: 1, writer: "next",
      maps: @[NewerMap(segId: 5, hasIntRange: true, minInt: 1, maxInt: 9, columns: @["c"])],
    )
    let fromNewer = decodeZoneMaps(cowEncode(newer)).get()
    check fromNewer.len == 1
    check fromNewer[0].segId == 5 and fromNewer[0].hasIntRange
    check fromNewer[0].minInt == 1 and fromNewer[0].maxInt == 9
    check fromNewer[0].blooms.len == 0 and not fromNewer[0].stale

    # Corrupt and hostile payloads give cowCorrupt.
    let prefix = block:
      var p = encodeZoneMaps([])
      check p[^1] == 0x80'u8 # The empty `maps` array closes the manifest.
      p.setLen(p.len - 1)
      p
    proc corrupt(payload: openArray[byte]): bool =
      let r = decodeZoneMaps(payload)
      r.isErr and r.error.kind == cowCorrupt
    check corrupt(newSeq[byte]())
    check corrupt(@[byte('C'), byte('Z'), byte('M'), byte('1'), 1, 0, 0, 0, 0, 0, 0, 0])
    check corrupt(cowEncode(ManifestHead(format: "other", version: 1)))
    check corrupt(cowEncode((format: "cow-zonemap", version: 1'u64))) # An array, not a map.
    check corrupt(cowEncode(BadTypeManifest(format: "cow-zonemap", version: 1, maps: @[BadTypeMap(segId: "1")])))
    check corrupt(enc & @[0x00'u8])
    for cut in [1, 2, enc.len div 2, enc.len - 1]:
      check corrupt(enc[0 ..< enc.len - cut])
    # A count of 2^32 - 1 maps fails before any allocation.
    check corrupt(prefix & @[0x9A'u8, 0xFF, 0xFF, 0xFF, 0xFF])
    # Two million valid sparse maps (`{"segId": i}`, about 12 bytes each, and
    # about 100 bytes each in RAM) exceed the memory budget.
    var sparse = newSeq[SparseMap](2_000_000)
    for i in 0 ..< sparse.len:
      sparse[i].segId = uint64(i)
    check corrupt(prefix & cowEncode(sparse))
    check decodeZoneMaps(prefix & cowEncode(sparse[0 ..< 1000])).get().len == 1000
    # One empty map decodes to a map with no statistics, which never skips.
    let emptyMap = decodeZoneMaps(prefix & @[0x81'u8, 0xA0]).get()
    check emptyMap.len == 1 and emptyMap[0].matches(ZoneQuery(hasMinInt: true, minInt: 5))

    # The checks of saveZoneMaps also run on decode, with cowCorrupt.
    check corrupt(encodeZoneMaps([a, a]))
    var badInt = initZoneMap(1'u64)
    badInt.hasIntRange = true
    badInt.minInt = 2
    badInt.maxInt = 1
    check corrupt(encodeZoneMaps([badInt]))
    var badKey = initZoneMap(1'u64)
    badKey.hasKeyRange = true
    badKey.minKey = "b"
    badKey.maxKey = "a"
    check corrupt(encodeZoneMaps([badKey]))
    var dupField = initZoneMap(1'u64)
    dupField.blooms = @[FieldBloom(field: "f", filter: initBloom()), FieldBloom(field: "f", filter: initBloom())]
    check corrupt(encodeZoneMaps([dupField]))
    for n in [0, 31, 33, (MaxBloomBlocks + 1) * BloomBlockBytes]:
      var badBloom = initZoneMap(1'u64)
      badBloom.blooms = @[FieldBloom(field: "f", filter: BloomFilter(bits: newSeq[byte](n)))]
      check corrupt(encodeZoneMaps([badBloom]))
    # Two filters of the maximum size decode. Their payload is larger than
    # DefaultMaxCodecBytes, so the payload term of the budget must cover it.
    var largest = initZoneMap(1'u64)
    largest.blooms = @[
      FieldBloom(field: "f", filter: initBloom(MaxBloomBits)),
      FieldBloom(field: "g", filter: initBloom(MaxBloomBits)),
    ]
    let largestEnc = encodeZoneMaps([largest])
    check largestEnc.len > DefaultMaxCodecBytes
    let largestDec = decodeZoneMaps(largestEnc).get()
    check largestDec[0].blooms.len == 2
    check largestDec[0].blooms[1].filter.numBlocks == MaxBloomBlocks

    # decodeZoneMaps has a memory budget of DefaultMaxCodecBytes plus 2 times
    # the payload size. Each item of an encodeZoneMaps payload charges less
    # than 2 times its bytes, also in the worst cases (empty maps and
    # 1-block filters), so each payload of encodeZoneMaps decodes.
    let emptyMaps = cowEncode(newSeq[SegmentZoneMap](1000))
    check cowDecode[seq[SegmentZoneMap]](emptyMaps, maxBytes = 2 * emptyMaps.len).isOk
    var smallBlooms = SegmentZoneMap(blooms: newSeq[FieldBloom](1000))
    for fb in smallBlooms.blooms.mitems:
      fb.filter = initBloom(1)
    let bloomMaps = cowEncode(@[smallBlooms])
    check cowDecode[seq[SegmentZoneMap]](bloomMaps, maxBytes = 2 * bloomMaps.len).isOk

  test "6) cow/codec default binary serializer (nested structs/enums/seqs/arrays) & bounded Volume.scanRange":
    type
      Role {.pure.} = enum
        Edge
        Relay
        Store

      NestedMeta = object
        role: Role
        roles: set[Role]
        flags: set[char]
        hash: array[4, byte]
        weight: float64
        blob: seq[byte]

      RichRec = object
        id: int
        active: bool
        name: string
        tags: seq[string]
        meta: NestedMeta

    let sample = RichRec(
      id: -42,
      active: true,
      name: "node\x00alpha",
      tags: @["eu", "quic"],
      meta: NestedMeta(
        role: Role.Store,
        roles: {Role.Edge, Role.Store},
        flags: {'a', 'z'},
        hash: [0xDE'u8, 0xAD'u8, 0xBE'u8, 0xEF'u8],
        weight: -12.75,
        blob: @[1'u8, 2'u8, 3'u8],
      ),
    )
    let enc = cowEncode(sample)
    check cowDecode[RichRec](enc).get() == sample

    # Corrupt/truncated/trailing-garbage rejection
    check cowDecode[RichRec](enc[0 .. ^2]).isErr
    var trailing = enc
    trailing.add(0xFF'u8)
    check cowDecode[RichRec](trailing).isErr

    # Zero-boilerplate Collection using default cow/codec + bounded scanRange!
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()
    let col = openCollection[RichRec](
      vol,
      "rich",
      indexes = @[
        indexDef[RichRec](
          "by_role",
          proc(r: RichRec): seq[string] {.gcsafe, raises: [].} =
            @[encodeU8(uint8(ord(r.meta.role)))],
        )
      ],
    ).get()
    col.put("r1", sample).get()
    check col.get("r1").get() == sample
    check col.queryExact("by_role", encodeU8(uint8(ord(Role.Store)))).get().len == 1

    # Bounded scanRange / countRange / openCursor
    for k in ["a", "b", "c", "d", "e"]:
      vol.put("rng/" & k, cowBytes(k)).get()
    let between = vol.scanRange("rng/b", "rng/e").get()
    check between.mapIt(it.key) == @["rng/b", "rng/c", "rng/d"]
    check vol.countRange("rng/b", "rng/e").get() == 3
    let bc = vol.openCursor("rng/b", "rng/d").get()
    var bKeys: seq[string]
    while bc.valid():
      bKeys.add(bc.key())
      discard bc.next()
    bc.close()
    check bKeys == @["rng/b", "rng/c"]

  test "Collection.dropIndex with flushNow=true rolls back RAM atomically when WAL flush fails":
    # Regression (M2): dropIndex previously called delPrefix (mutating RAM) before
    # calling flush(), leaving index entries deleted in RAM when flush failed.
    let dir = getTempDir() / ("nim_cow_dropidx_m2_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    type Item = object
      tag: string
    wipeVolumeDir(dir).get()
    let vol = openVolume(dir, VolumeConfig(durability: durManual, verifyExternalChanges: true)).get()
    defer: vol.close()
    let col = openCollection[Item](vol, "items", indexes = @[]).get()
    let orphanKey = encodeTuple("items", "i", "retired_idx", 1'u64, "v", "k1")
    vol.put(orphanKey, cowBytes("x")).get()
    discard vol.flush(sync = true).get()
    # Remove wal.cow so the next WAL append fails and poisons WAL.
    removeFile(dir / "wal.cow")
    let dropRes = col.dropIndex("retired_idx", flushNow = true, sync = true)
    check dropRes.isErr
    # WAL-before-RAM: orphanKey must STILL exist in RAM and pendingOps must stay 0!
    check:
      vol.exists(orphanKey).get()
      vol.stats().pendingOps == 0

  test "self-evolving cow/codec schema evolution, H1 empty-table budget, M3 bool subrange, cowInspectObject, and verifyCollection":
    # 1. Self-evolving named-field object encoding: add, reorder, and remove fields
    #    without manual migrations, while rejecting missing non-default range/holey-enum fields.
    type
      PlotV1 = object
        valley: string
        crop: string
        legacyNote: string

      PlotV2 = object
        crop: string           # reordered
        valley: string         # reordered
        distanceKm: uint32     # added (defaults to 0)
        tags: seq[string]      # added (defaults to @[])
        extra: Opt[int]        # added (defaults to Opt.none)
        # legacyNote removed -> skipped cleanly in O(1)!

      PlotNeedsPos = object
        valley: string
        qty: range[1..100]     # non-zero range: no valid zero default -> MUST reject if missing!

    let v1Bytes = cowEncode(PlotV1(valley: "north", crop: "apples", legacyNote: "old"))
    let v2 = cowDecode[PlotV2](v1Bytes).get()
    check:
      v2.valley == "north"
      v2.crop == "apples"
      v2.distanceKm == 0'u32
      v2.tags.len == 0
      v2.extra.isNone

    # Reverse compatibility: V2 encoded bytes decode into V1 (skipping new V2 fields, defaulting legacyNote)
    let v2Bytes = cowEncode(PlotV2(crop: "oats", valley: "south", distanceKm: 7, tags: @["bio"], extra: Opt.some(42)))
    let backV1 = cowDecode[PlotV1](v2Bytes).get()
    check:
      backV1.valley == "south"
      backV1.crop == "oats"
      backV1.legacyNote == ""

    # Regression (decodeFrom into reused struct): decoding an evolved V1 payload
    # into a pre-populated V2 variable MUST reset omitted defaultable fields
    # instead of leaking stale values from the previous record!
    var reusedV2 = PlotV2(
      crop: "stale-crop",
      valley: "stale-valley",
      distanceKm: 999'u32,
      tags: @["stale"],
      extra: Opt.some(777),
    )
    var posReused = 0
    decodeFrom(v1Bytes, posReused, reusedV2).get()
    check:
      posReused == v1Bytes.len
      reusedV2.valley == "north"
      reusedV2.crop == "apples"
      reusedV2.distanceKm == 0'u32
      reusedV2.tags.len == 0
      reusedV2.extra.isNone

    # Missing required non-zero range field must fail loudly (never silently invent low(T))
    let missingReq = cowDecode[PlotNeedsPos](v1Bytes)
    check missingReq.isErr and missingReq.error.kind == cowCodec

    # Regression (range spanning zero): omitted schema-evolution range fields that
    # include 0 / 0.0 must default to 0 / 0.0, NEVER low(T)!
    type PlotWithSignedRange = object
      valley: string
      delta: range[-5 .. 5]
      ratio: range[-1.0 .. 1.0]
    let evolvedZero = cowDecode[PlotWithSignedRange](v1Bytes).get()
    check:
      evolvedZero.valley == "north"
      evolvedZero.delta == 0
      evolvedZero.ratio == 0.0

    # Regression (codec budget on >32 unknown long field names & cowInspectObject wireCount):
    # a CBOR map (0xB8 0x28 = 40 entries) of 500-byte unknown keys with "" values.
    var bigUnknown = @[0xB8'u8, 40'u8]
    for i in 0 ..< 40:
      let nm = "u" & $i & "_" & repeat('x', 500)
      bigUnknown.add(@[0x79'u8, byte(nm.len shr 8), byte(nm.len and 0xFF)])
      for ch in nm: bigUnknown.add(byte(ch))
      bigUnknown.add(0x60'u8)
    check cowInspectObject(bigUnknown).get().len == 40
    check cowDecode[PlotV1](bigUnknown, maxBytes = 8_000).error.kind == cowCodec
    # Isolate upfront wireCount budget in cowInspectObject: 40 tiny 2-byte fields
    # with 1-byte values have per-field name sum 40*18=720 < 1000, so only the
    # upfront fieldsOut + seen HashSet charge rejects it under maxBytes=1000.
    var manyTiny = @[0xB8'u8, 40'u8]
    for i in 0 ..< 40:
      let nm = align($i, 2, '0')
      manyTiny.add(@[0x62'u8, byte(nm[0]), byte(nm[1]), 0x60'u8])
    check cowInspectObject(manyTiny).get().len == 40
    check cowInspectObject(manyTiny, maxBytes = 1_000).error.kind == cowCodec

    # Schema-free inspection works without the Nim struct definition
    let inspected = cowInspectObject(v1Bytes).get()
    check:
      inspected.len == 3
      inspected[0].name == "valley"
      inspected[1].name == "crop"
      inspected[2].name == "legacyNote"
      inspected[0].kind == cckText
      cowDecode[string](inspected[0].raw).get() == "north"
      cowCborToDiag(v1Bytes).get() == "{\"valley\": \"north\", \"crop\": \"apples\", \"legacyNote\": \"old\"}"

    # Reject duplicate wire field names: {"a": true, "a": true}
    let dupObj = @[0xA2'u8, 0x61, byte('a'), 0xF5, 0x61, byte('a'), 0xF5]
    check cowInspectObject(dupObj).error.kind == cowCodec
    check cowDecode[PlotV1](dupObj).error.kind == cowCodec
    check cowCborToJson(dupObj).error.kind == cowCodec
    check cowCborToDiag(dupObj).error.kind == cowCodec

    # 2. Regression: bool decoding accepts only CBOR false (0xF4) and true (0xF5).
    check cowEncode(true) == @[0xF5'u8]
    check cowEncode(false) == @[0xF4'u8]
    check cowDecode[bool](cowEncode(true)).get() == true
    check cowDecode[bool](cowEncode(false)).get() == false
    for bad in [@[2'u8], @[0x01'u8], @[0xF6'u8], @[0xF7'u8]]:
      let badBool = cowDecode[bool](bad)
      check badBool.isErr and badBool.error.kind == cowCodec

    # 3. Regression (H1): empty Table/OrderedTable/HashSet/OrderedSet allocate 0 heap
    #    buckets via `default(...)` (preventing 4-slot OOM amplification on 100k empty tables),
    #    and small n > 0 matches Nim's `slotsNeeded(n) = nextPow2(n + n div 2 + 4)` budget.
    type BigSlot = array[4096, byte]
    # A CBOR array head of 20,000 items (0x99 0x4E 0x20), each an empty map (0xA0).
    var manyEmpty = @[0x99'u8, 0x4E'u8, 0x20'u8]
    for _ in 0 ..< 20_000:
      manyEmpty.add(0xA0'u8)
    let decEmptyTbls = cowDecode[seq[Table[int, BigSlot]]](manyEmpty).get()
    check decEmptyTbls.len == 20_000 and decEmptyTbls[0].len == 0
    # Verify decoded empty table is still usable on insert (lazy init in Nim 2.x)
    var tMut = decEmptyTbls[0]
    tMut[1] = default(BigSlot)
    check tMut.len == 1
    # n = 5 allocates 16 slots (16 * (8+4096+16) = 65,920 bytes > 40,000 budget!) -> rejected!
    var fiveTbl = initTable[int, BigSlot]()
    for i in 0 ..< 5:
      fiveTbl[i] = default(BigSlot)
    let fiveBytes = cowEncode(fiveTbl)
    let tightRes = cowDecode[Table[int, BigSlot]](fiveBytes, maxBytes = 40_000)
    check tightRes.isErr and tightRes.error.kind == cowCodec

    # 4. End-to-end Collection schema evolution + verifyCollection drift detection
    let dir = getTempDir() / ("nim_cow_evolve_verify_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    block:
      wipeVolumeDir(dir).get()
      let vol = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: vol.close()
      let c1 = openCollection[PlotV1](
        vol, "plots",
        indexes = @[indexDef[PlotV1]("by_valley", func(p: PlotV1): seq[string] = @[p.valley])],
      ).get()
      c1.put("p1", PlotV1(valley: "north", crop: "apples", legacyNote: "v1")).get()
      c1.put("p2", PlotV1(valley: "south", crop: "oats", legacyNote: "v1")).get()
      check c1.verifyCollection().get() == 2
      discard vol.flush(sync = true).get()
    block:
      let vol = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: vol.close()
      let c2 = openCollection[PlotV2](
        vol, "plots",
        indexes = @[
          indexDef[PlotV2]("by_valley", func(p: PlotV2): seq[string] = @[p.valley]),
          indexDef[PlotV2]("by_crop", func(p: PlotV2): seq[string] = @[p.crop]),
        ],
        autoSyncIndexes = true,
      ).get()
      check c2.verifyCollection().get() == 2
      let p1 = c2.get("p1").get()
      check p1.valley == "north" and p1.crop == "apples" and p1.distanceKm == 0'u32
      check c2.queryExact("by_crop", "apples").get().len == 1
      # Plant an orphan secondary index entry -> verifyCollection detects cowCorrupt!
      let idxKeys = vol.scanPrefix(encodeTuple("plots", "i")).get()
      check idxKeys.len > 0
      # Each primary key here has 2 bytes ("p1", "p2"), so its element has 4 bytes.
      let samplePrefix = idxKeys[0].key[0 ..< idxKeys[0].key.len - encodeString("p1").len]
      let orphanIdx = samplePrefix & encodeString("ghost_pk")
      vol.put(orphanIdx, cowBytes("")).get()
      let badOrphan = c2.verifyCollection()
      check badOrphan.isErr and badOrphan.error.kind == cowCorrupt
      discard vol.del(orphanIdx).get()
      check c2.verifyCollection().get() == 2
      # Delete a legitimate secondary index entry -> verifyCollection detects missing index entry!
      discard vol.del(idxKeys[0].key).get()
      let badMissing = c2.verifyCollection()
      check badMissing.isErr and badMissing.error.kind == cowCorrupt

    # Regression (verifyCollection extra catalog index): handle declaring a strict
    # subset of live catalog indexes must fail verifyCollection with cowSchemaMismatch!
    block:
      wipeVolumeDir(dir).get()
      let vol = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: vol.close()
      let cFull = openCollection[PlotV2](
        vol, "plots_sub",
        indexes = @[
          indexDef[PlotV2]("by_valley", func(p: PlotV2): seq[string] = @[p.valley]),
          indexDef[PlotV2]("by_crop", func(p: PlotV2): seq[string] = @[p.crop]),
        ],
      ).get()
      cFull.put("p1", PlotV2(valley: "north", crop: "apples")).get()
      let cSubset = openCollection[PlotV2](
        vol, "plots_sub",
        indexes = @[
          indexDef[PlotV2]("by_valley", func(p: PlotV2): seq[string] = @[p.valley]),
        ],
        autoSyncIndexes = false,
      )
      # Opening a strict subset is rejected upfront, and an existing handle whose
      # catalog grew via another handle with autoSyncIndexes=true fails verifyCollection!
      check cSubset.isErr and cSubset.error.kind == cowSchemaMismatch
      let cOld = openCollection[PlotV1](
        vol, "plots_grow",
        indexes = @[indexDef[PlotV1]("by_valley", func(p: PlotV1): seq[string] = @[p.valley])],
      ).get()
      cOld.put("p1", PlotV1(valley: "north", crop: "apples")).get()
      discard openCollection[PlotV2](
        vol, "plots_grow",
        indexes = @[
          indexDef[PlotV2]("by_valley", func(p: PlotV2): seq[string] = @[p.valley]),
          indexDef[PlotV2]("by_crop", func(p: PlotV2): seq[string] = @[p.crop]),
        ],
        autoSyncIndexes = true,
      ).get()
      check cOld.verifyCollection().error.kind == cowSchemaMismatch

    # Regression (Slice 2): ABA-free IndexCatalog cache stays coherent across two
    # Collection handles on rebuildIndex, schema growth (autoSyncIndexes), dropIndex,
    # and pinned snapshot queries across generations.
    block:
      let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: vol.close()
      let idxValley = @[indexDef[PlotV2]("by_valley", func(p: PlotV2): seq[string] = @[p.valley])]
      let idxBoth = @[
        indexDef[PlotV2]("by_valley", func(p: PlotV2): seq[string] = @[p.valley]),
        indexDef[PlotV2]("by_crop", func(p: PlotV2): seq[string] = @[p.crop]),
      ]
      let c1 = openCollection[PlotV2](vol, "cache_coh", indexes = idxValley).get()
      let c2 = openCollection[PlotV2](vol, "cache_coh", indexes = idxValley).get()

      c1.put("p1", PlotV2(valley: "north", crop: "apples")).get()
      # Populate c1's catalog cache on query + write.
      check c1.queryExact("by_valley", "north").get().len == 1
      let snapGen1 = vol.snapshot().get()
      defer: discard vol.releaseSnapshot(snapGen1)

      # c2 rebuilds "by_valley" -> new catalog generation (same key, same size, new version/gen!).
      discard c2.rebuildIndex("by_valley").get()

      # c1 MUST detect the catalog version/block change, invalidate cache, and write/query gen 2!
      c1.put("p2", PlotV2(valley: "north", crop: "pears")).get()
      let liveNorth = c1.queryExact("by_valley", "north").get()
      check liveNorth.len == 2
      check c1.queryPrefix("by_valley", "nor").get().len == 2
      check c1.verifyCollection().get() == 2

      # Even after c1's cache moved to gen 2, snapGen1 still sees only p1!
      check c1.getAt(snapGen1, "p1").get().crop == "apples"
      check c1.getAt(snapGen1, "p2").error.kind == cowNotFound

      # c3 grows schema via autoSyncIndexes = true -> c1 MUST reject writes with cowSchemaMismatch,
      # while read queries on the unchanged "by_valley" index continue to see valid data.
      discard openCollection[PlotV2](
        vol, "cache_coh", indexes = idxBoth, autoSyncIndexes = true
      ).get()
      check c1.put("p3", PlotV2(valley: "south", crop: "oats")).error.kind == cowSchemaMismatch
      check c1.queryExact("by_valley", "north").get().len == 2

      # Reopening with idxValley + autoSyncIndexes=true removes "by_crop" -> c1 writes succeed again!
      let c3Back = openCollection[PlotV2](
        vol, "cache_coh", indexes = idxValley, autoSyncIndexes = true
      ).get()
      discard c3Back.dropIndex("by_crop").get()
      c1.put("p3", PlotV2(valley: "south", crop: "oats")).get()
      check c1.queryExact("by_valley", "south").get().len == 1
      check c1.verifyCollection().get() == 3

      # c4 bumps "by_valley" to version = 2 -> even read-only query on c1 MUST fail with cowSchemaMismatch!
      let c4 = openCollection[PlotV2](
        vol,
        "cache_coh",
        indexes = @[indexDef[PlotV2]("by_valley", func(p: PlotV2): seq[string] = @[p.valley], version = 2'u32)],
        autoSyncIndexes = true,
      ).get()
      check c1.queryExact("by_valley", "south").error.kind == cowSchemaMismatch
      check c4.queryExact("by_valley", "south").get().len == 1
      check c4.verifyCollection().get() == 3

  test "Collection.putBatch and delBatch: atomic index diffs, duplicate PKs, budget & WAL rollback":
    let dir = getTempDir() / ("nim_cow_col_batch_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)

    type Doc = object
      region: string
      tags: seq[string]
      body: string

    let idxs = [
      indexDef[Doc]("by_region", func(d: Doc): seq[string] = @[d.region]),
      indexDef[Doc]("by_tag", func(d: Doc): seq[string] = d.tags),
    ]

    wipeVolumeDir(dir).get()
    let vol = openVolume(dir, VolumeConfig(durability: durManual, verifyExternalChanges: true)).get()
    defer: vol.close()
    let col = openCollection[Doc](vol, "docs", indexes = idxs, maxRecordBytes = 256).get()

    # 1. Empty batch succeeds cleanly (and honors flushNow).
    col.putBatch(newSeq[(string, Doc)]()).get()
    check col.delBatch(newSeq[string]()).get() == 0

    # 2. Initial putBatch with duplicate PK ("d2" appears twice -> last-write-wins!)
    col.putBatch([
      ("d1", Doc(region: "us", tags: @["nim", "cow"], body: "one")),
      ("d2", Doc(region: "eu", tags: @["old"], body: "v1")),
      ("d3", Doc(region: "us", tags: @["zig"], body: "three")),
      ("d2", Doc(region: "ap", tags: @["new", "cow"], body: "v2")),
    ], flushNow = true, sync = true).get()
    check:
      col.count().get() == 3
      col.get("d2").get().region == "ap"
      col.get("d2").get().body == "v2"
      col.queryExact("by_region", "eu").get().len == 0
      col.queryExact("by_region", "ap").get().len == 1
      col.queryExact("by_tag", "old").get().len == 0
      col.queryExact("by_tag", "cow").get().len == 2
      col.verifyCollection().get() == 3
      vol.stats().pendingOps == 0
      vol.stats().durableFrameSeq == 1'u64

    # 3. Updating existing records + inserting new in ONE batch diffs indexes cleanly.
    col.putBatch([
      ("d1", Doc(region: "eu", tags: @["rust"], body: "one-updated")),
      ("d4", Doc(region: "eu", tags: @["cow"], body: "four")),
    ]).get()
    check:
      col.count().get() == 4
      col.queryExact("by_region", "us").get().len == 1 # only d3 left
      col.queryExact("by_region", "eu").get().len == 2 # d1, d4
      col.queryExact("by_tag", "nim").get().len == 0
      col.queryExact("by_tag", "rust").get().len == 1
      col.queryExact("by_tag", "cow").get().len == 2 # d2, d4
      col.verifyCollection().get() == 4

    # 4. maxRecordBytes violation on an earlier shadowed duplicate PK rejects ENTIRE batch!
    let huge = repeat('x', 512)
    let badRes = col.putBatch([
      ("d5", Doc(region: "sa", tags: @["ok"], body: "small")),
      ("d5", Doc(region: "sa", tags: @["big"], body: huge)),
      ("d5", Doc(region: "sa", tags: @["ok2"], body: "small2")),
    ])
    check badRes.isErr and badRes.error.kind == cowCodec
    check not col.exists("d5").get()
    check col.verifyCollection().get() == 4

    # 5. delBatch handles duplicate PKs + missing PKs cleanly and returns exact deleted count.
    let delCount = col.delBatch(["d1", "missing", "d1", "d3"], flushNow = true, sync = true).get()
    check:
      delCount == 2
      col.count().get() == 2
      not col.exists("d1").get()
      not col.exists("d3").get()
      col.queryExact("by_region", "us").get().len == 0
      col.queryExact("by_tag", "rust").get().len == 0
      col.verifyCollection().get() == 2

    # 6. WAL-before-RAM rollback on putBatch(flushNow=true) and delBatch(flushNow=true)
    #    when wal.cow fails: RAM and indexes MUST remain completely unchanged!
    removeFile(dir / "wal.cow")
    let putFail = col.putBatch([("d9", Doc(region: "sa", tags: @["x"], body: "9"))], flushNow = true, sync = true)
    check putFail.isErr
    check not col.exists("d9").get()
    let delFail = col.delBatch(["d2"], flushNow = true, sync = true)
    check delFail.isErr
    check col.exists("d2").get()
    check col.verifyCollection().get() == 2

# --- Milestone 2: Collection day-1 completeness -------------------------------

type M2Peer = object
  region: string
  score: int64
  tags: seq[string]

var m2DecodeCalls = 0

proc m2EncPeer(p: M2Peer): seq[byte] {.gcsafe, raises: [].} =
  cowEncode(p)

proc m2DecPeer(data: openArray[byte]): Result[M2Peer, CowError] {.gcsafe, raises: [].} =
  {.cast(gcsafe).}:
    inc m2DecodeCalls
  cowDecode[M2Peer](data)

proc m2PeerIndexes(): seq[IndexDef[M2Peer]] =
  @[
    indexDef[M2Peer]("by_region", proc(p: M2Peer): seq[string] {.gcsafe, raises: [].} = @[p.region]),
    indexDef[M2Peer]("by_tag", proc(p: M2Peer): seq[string] {.gcsafe, raises: [].} = p.tags),
  ]

proc m2Pk(i: int): string =
  "p" & align($i, 3, '0')

proc m2Peer(i: int): M2Peer =
  M2Peer(
    region: if i mod 2 == 0: "eu" else: "us",
    score: int64(i),
    tags: if i mod 3 == 0: @["fast", "store"] elif i mod 3 == 1: @["fast"] else: @[],
  )

proc m2Fill(n: int): tuple[v: Volume, col: Collection[M2Peer]] =
  let v = openMemoryVolume(VolumeConfig(durability: durManual)).get()
  let col = openCollection[M2Peer](v, "peers", m2EncPeer, m2DecPeer, m2PeerIndexes()).get()
  for i in 0 ..< n:
    col.put(m2Pk(i), m2Peer(i)).get()
  (v, col)

proc m2Pks(items: seq[tuple[pk: string, val: M2Peer]]): seq[string] =
  for it in items:
    result.add(it.pk)

suite "Collection cursors, conditional writes, counts, snapshot queries, pagination, and read-only handles":
  test "CollectionCursor streams stripped primary keys and decoded records, with next, prev, seek, reverse, prefix and snapshot cursors":
    let (v, col) = m2Fill(10)
    defer: v.close()
    let other = openCollection[M2Peer](v, "other", m2EncPeer, m2DecPeer, m2PeerIndexes()).get()
    other.put("p000", m2Peer(99)).get()
    let cur = col.openPrimaryCursor().get()
    check cur.valid() and cur.key() == "p000" and cur.read().get() == m2Peer(0)
    check v.readString(cur.handle()).isOk
    var keys: seq[string]
    while cur.valid():
      keys.add(cur.key())
      discard cur.next()
    check keys.len == 10 and keys[^1] == "p009"
    check cur.seek("p005") and cur.key() == "p005"
    check cur.prev() and cur.key() == "p004"
    check cur.seek("p0055") and cur.key() == "p006"
    check not cur.seek("p999")
    check cur.read().error.kind == cowInvalidArg
    cur.close()
    cur.close()
    check not cur.valid()
    let rev = col.openPrimaryCursor(reverse = true).get()
    check rev.key() == "p009" and rev.seek("p0055") and rev.key() == "p005"
    check rev.next() and rev.key() == "p004" and rev.prev() and rev.key() == "p005"
    rev.close()
    let pre = col.openPrimaryPrefixCursor("p00").get()
    var n = 0
    while pre.valid():
      inc n
      discard pre.next()
    check n == 10
    pre.close()
    let snap = v.snapshot().get()
    col.put("p000", M2Peer(region: "ap", score: -1)).get()
    let sc = col.openPrimaryCursorAt(snap).get()
    check sc.key() == "p000" and sc.read().get() == m2Peer(0)
    sc.close()
    check v.releaseSnapshot(snap).isOk
    check col.openPrimaryCursorAt(snap).error.kind == cowStaleHandle

  test "stat, update, putIfAbsent and putIfVersion are atomic under the namespace lock and keep indexes exact":
    let (v, col) = m2Fill(6)
    defer: v.close()
    let st0 = col.stat("p001").get()
    check st0.version > 0'u64 and st0.size > 0'u32
    check col.stat("nope").error.kind == cowNotFound
    check col.countExact("by_region", "us").get() == 3
    let upd = col.update("p001", proc(p: var M2Peer) {.gcsafe, raises: [].} =
      p.region = "eu"
      p.tags.add("store")
    ).get()
    check upd.region == "eu" and upd.tags == @["fast", "store"]
    check col.get("p001").get() == upd
    check col.stat("p001").get().version > st0.version
    check col.countExact("by_region", "us").get() == 2
    check col.countExact("by_tag", "store").get() == 3
    check col.update("nope", proc(p: var M2Peer) {.gcsafe, raises: [].} = discard).error.kind == cowNotFound
    check col.putIfAbsent("new", M2Peer(region: "ap")).get()
    check not col.putIfAbsent("new", M2Peer(region: "zz")).get()
    check col.get("new").get().region == "ap"
    check col.countExact("by_region", "ap").get() == 1
    let ver = col.stat("new").get().version
    col.putIfVersion("new", ver, M2Peer(region: "sa")).get()
    check col.get("new").get().region == "sa"
    check col.countExact("by_region", "ap").get() == 0 and col.countExact("by_region", "sa").get() == 1
    check col.putIfVersion("new", ver, M2Peer(region: "xx")).error.kind == cowVersionMismatch
    check col.putIfVersion("ghost", 1'u64, M2Peer()).error.kind == cowNotFound
    check col.get("new").get().region == "sa"
    check col.verifyCollection().get() == 7

  test "clear wipes records and every index generation but keeps the catalog; dropCollection wipes the namespace":
    let (v, col) = m2Fill(12)
    defer: v.close()
    let other = openCollection[M2Peer](v, "other", m2EncPeer, m2DecPeer, m2PeerIndexes()).get()
    other.put("x", m2Peer(1)).get()
    check col.clear().get() == 12
    check col.count().get() == 0
    check col.countExact("by_region", "eu").get() == 0
    check col.countPrefix("by_tag", "").get() == 0
    check col.verifyCollection().get() == 0
    col.put("again", m2Peer(2)).get()
    check col.queryExact("by_region", "eu").get().len == 1
    check other.count().get() == 1
    col.dropCollection().get()
    check v.countPrefix(encodeString("peers")).get() == 0
    check col.put("x", m2Peer(1)).error.kind == cowSchemaMismatch
    check other.get("x").get() == m2Peer(1)
    let reopened = openCollection[M2Peer](v, "peers", m2EncPeer, m2DecPeer, m2PeerIndexes()).get()
    check reopened.count().get() == 0
    reopened.put("fresh", m2Peer(4)).get()
    check reopened.countExact("by_region", "eu").get() == 1

  test "countExact, countPrefix and countRange read no record (zero decode) and their At variants see the snapshot":
    let (v, col) = m2Fill(30)
    defer: v.close()
    m2DecodeCalls = 0
    check col.countExact("by_region", "eu").get() == 15
    check col.countExact("by_tag", "fast").get() == 20
    check col.countExact("by_tag", "none").get() == 0
    check col.countPrefix("by_tag", "st").get() == 10
    check col.countPrefix("by_region", "").get() == 30
    check col.countRange("by_region", "a", "f").get() == 15
    check col.countRange("by_tag", "fast", "store").get() == 20
    check m2DecodeCalls == 0
    check col.countExact("missing_index", "x").error.kind == cowNotFound
    let snap = v.snapshot().get()
    for i in 0 ..< 10:
      check col.del(m2Pk(i)).get()
    check col.countExact("by_region", "eu").get() == 10
    check col.countExactAt(snap, "by_region", "eu").get() == 15
    check col.countPrefixAt(snap, "by_tag", "st").get() == 10
    check col.countRangeAt(snap, "by_region", "a", "f").get() == 15
    check col.countAt(snap).get() == 30 and col.count().get() == 20
    check v.releaseSnapshot(snap).isOk
    check col.countExactAt(snap, "by_region", "eu").error.kind == cowStaleHandle

  test "snapshot-pinned At queries return exactly what the live queries returned at snapshot time":
    let (v, col) = m2Fill(24)
    defer: v.close()
    let snap = v.snapshot().get()
    let liveKeys = col.keys().get()
    let liveScan = col.scanPrimary(Opt.some("p005"), Opt.some("p015")).get()
    let liveExact = col.queryExact("by_region", "eu").get()
    let livePrefix = col.queryPrefix("by_tag", "st").get()
    let liveRange = col.queryRange("by_region", "a", "f").get()
    let liveInter = col.intersect(@[eqTerm("by_region", "eu"), eqTerm("by_tag", "fast")]).get()
    for i in 0 ..< 24:
      if i mod 4 == 0:
        check col.del(m2Pk(i)).get()
      else:
        col.put(m2Pk(i), M2Peer(region: "zz", score: -1)).get()
    col.put("late", m2Peer(0)).get()
    check col.existsAt(snap, "p000").get() and not col.exists("p000").get()
    check not col.existsAt(snap, "late").get()
    check col.countAt(snap).get() == 24
    check col.keysAt(snap).get() == liveKeys
    check col.scanPrimaryAt(snap, Opt.some("p005"), Opt.some("p015")).get() == liveScan
    check col.scanPrimaryAt(snap, "p005", "p015").get() == liveScan
    check col.queryExactAt(snap, "by_region", "eu").get() == liveExact
    check col.queryPrefixAt(snap, "by_tag", "st").get() == livePrefix
    check col.queryRangeAt(snap, "by_region", "a", "f").get() == liveRange
    let inter = col.intersectAt(snap, @[eqTerm("by_region", "eu"), eqTerm("by_tag", "fast")]).get()
    check inter.items == liveInter.items
    var visited = 0
    discard col.eachPrimaryAt(snap, proc(pk: string, val: M2Peer): bool {.gcsafe, raises: [].} =
      {.cast(gcsafe).}:
        inc visited
      true).get()
    check visited == 24
    var byIdx = 0
    discard col.eachByIndexAt(snap, "by_region", proc(pk: string, val: M2Peer): bool {.gcsafe, raises: [].} =
      {.cast(gcsafe).}:
        inc byIdx
      val.region == "eu"
    , startVal = Opt.some("eu"), stopVal = Opt.some("ev")).get()
    check byIdx == 12
    check m2Pks(col.queryExact("by_region", "eu").get()) == @["late"]
    check v.releaseSnapshot(snap).isOk
    check col.queryExactAt(snap, "by_region", "eu").error.kind == cowStaleHandle

  test "keyset pagination with afterPk on queryExact(At) and intersect(At), forward and reverse":
    let (v, col) = m2Fill(60)
    defer: v.close()
    let all = m2Pks(col.queryExact("by_region", "eu").get())
    check all.len == 30
    var paged: seq[string]
    var after = ""
    while true:
      let page = col.queryExact("by_region", "eu", limit = 7, afterPk = after).get()
      if page.len == 0: break
      paged.add(m2Pks(page))
      after = page[^1].pk
    check paged == all
    var revPaged: seq[string]
    after = ""
    while true:
      let page = col.queryExact("by_region", "eu", limit = 4, reverse = true, afterPk = after).get()
      if page.len == 0: break
      revPaged.add(m2Pks(page))
      after = page[^1].pk
    check revPaged == reversed(all)
    # An afterPk that is not in the index starts at the next key.
    check col.queryExact("by_region", "eu", limit = 1, afterPk = "p0011").get()[0].pk == "p002"
    check col.queryExact("by_region", "eu", limit = 1, afterPk = "p011").get()[0].pk == "p012"
    let snap = v.snapshot().get()
    check m2Pks(col.queryExactAt(snap, "by_region", "eu", limit = 3, afterPk = "p010").get()) == @["p012", "p014", "p016"]
    let terms = @[eqTerm("by_region", "eu"), eqTerm("by_tag", "store")]
    let allInter = m2Pks(col.intersect(terms).get().items)
    check allInter.len == 10
    var interPaged: seq[string]
    after = ""
    while true:
      let page = col.intersect(terms, limit = 3, afterPk = after).get().items
      if page.len == 0: break
      interPaged.add(m2Pks(page))
      after = page[^1].pk
    check interPaged == allInter
    check m2Pks(col.intersectAt(snap, terms, limit = 2, afterPk = allInter[4]).get().items) == allInter[5 .. 6]
    check v.releaseSnapshot(snap).isOk

  test "CollectionIndexCursor walks (value, pk) entries with bounds, reverse, seek, prev, afterValue/afterPk pages, and releases its snapshot":
    let (v, col) = m2Fill(9)
    defer: v.close()
    check v.stats().liveSnapshots == 0
    let ic = col.openIndexCursor("by_tag").get()
    check v.stats().liveSnapshots == 1
    var entries: seq[(string, string)]
    while ic.valid():
      entries.add((ic.indexValue(), ic.pk()))
      discard ic.next()
    check ic.status().isOk
    check entries.len == 9
    check entries[0] == ("fast", "p000") and entries[5] == ("fast", "p007")
    check entries[6] == ("store", "p000") and entries[^1] == ("store", "p006")
    check ic.seek("fast", "p004") and ic.pk() == "p004"
    check ic.read().get() == m2Peer(4)
    check ic.prev() and ic.pk() == "p003"
    check ic.seek("store") and ic.indexValue() == "store" and ic.pk() == "p000"
    ic.close()
    ic.close()
    check v.stats().liveSnapshots == 0 and not ic.valid()
    let bounded = col.openIndexCursor("by_tag", lo = "g", hi = "t").get()
    check bounded.indexValue() == "store" and bounded.pk() == "p000"
    var bcount = 0
    while bounded.valid():
      inc bcount
      discard bounded.next()
    check bcount == 3
    bounded.close()
    let rev = col.openIndexCursor("by_tag", reverse = true).get()
    check rev.indexValue() == "store" and rev.pk() == "p006"
    rev.close()
    # Pages: start strictly after the last (value, pk) of the previous page.
    var pagedEntries: seq[(string, string)]
    var lastValue = ""
    var lastPk = ""
    while true:
      let page = col.openIndexCursor("by_tag", afterValue = lastValue, afterPk = lastPk).get()
      var got = 0
      while page.valid() and got < 4:
        pagedEntries.add((page.indexValue(), page.pk()))
        lastValue = page.indexValue()
        lastPk = page.pk()
        inc got
        discard page.next()
      page.close()
      if got == 0: break
    check pagedEntries == entries
    # A snapshot cursor reads the records of its snapshot.
    let snap = v.snapshot().get()
    col.put("p000", M2Peer(region: "ap", score: 7)).get()
    let sc = col.openIndexCursorAt(snap, "by_region", lo = "eu", hi = "ev").get()
    check sc.pk() == "p000" and sc.read().get() == m2Peer(0)
    sc.close()
    check v.releaseSnapshot(snap).isOk
    check col.openIndexCursor("no_such_index").error.kind == cowNotFound
    # Destruction without close() releases the snapshot too.
    block:
      let leaked = col.openIndexCursor("by_region").get()
      check leaked.valid()
    check v.stats().liveSnapshots == 0

  test "read-only collections never write, on a read-only Volume and as a writable follower handle":
    let dir = getTempDir() / ("cow_m2_rocol_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    block:
      wipeVolumeDir(dir).get()
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      let col = openCollection[M2Peer](v, "peers", indexes = m2PeerIndexes()).get()
      for i in 0 ..< 6:
        col.put(m2Pk(i), m2Peer(i)).get()
      v.closeChecked().get()
    block:
      let v = openVolumeReadOnly(dir).get()
      defer: v.close()
      let col = openCollection[M2Peer](v, "peers", indexes = m2PeerIndexes()).get()
      check col.isReadOnly()
      check col.get("p001").get() == m2Peer(1)
      check col.queryExact("by_region", "eu").get().len == 3
      check col.countExact("by_tag", "fast").get() == 4
      check col.verifyCollection().get() == 6
      check col.put("x", m2Peer(1)).error.kind == cowReadOnly
      check col.putBatch([("x", m2Peer(1))]).error.kind == cowReadOnly
      check col.update("p001", proc(p: var M2Peer) {.gcsafe, raises: [].} = discard).error.kind == cowReadOnly
      check col.putIfAbsent("x", m2Peer(1)).error.kind == cowReadOnly
      check col.putIfVersion("p001", 1'u64, m2Peer(1)).error.kind == cowReadOnly
      check col.del("p001").error.kind == cowReadOnly
      check col.delBatch(["p001"]).error.kind == cowReadOnly
      check col.forceDelete("p001").error.kind == cowReadOnly
      check col.clear().error.kind == cowReadOnly
      check col.dropCollection().error.kind == cowReadOnly
      check col.dropIndex("old").error.kind == cowReadOnly
      check col.rebuildIndex("by_region").error.kind == cowReadOnly
      check col.rebuildAllIndexes().error.kind == cowReadOnly
      check col.cleanupOrphanGenerations().error.kind == cowReadOnly
      check openCollection[M2Peer](v, "absent", indexes = m2PeerIndexes()).error.kind == cowNotFound
      let fewer = @[m2PeerIndexes()[0]]
      check openCollection[M2Peer](v, "peers", indexes = fewer).error.kind == cowSchemaMismatch
      check openCollection[M2Peer](v, "peers", indexes = fewer, autoSyncIndexes = true).error.kind == cowReadOnly
    block:
      let v = openVolume(dir, VolumeConfig(durability: durManual)).get()
      defer: v.close()
      let st0 = v.stats()
      let col = openCollection[M2Peer](v, "peers", indexes = m2PeerIndexes(), readOnly = true).get()
      check col.isReadOnly() and not v.isReadOnly()
      check col.put("x", m2Peer(1)).error.kind == cowReadOnly
      check openCollection[M2Peer](v, "absent", indexes = m2PeerIndexes(), readOnly = true).error.kind == cowNotFound
      let st1 = v.stats()
      check st1.pendingOps == st0.pendingOps and st1.writtenFrameSeq == st0.writtenFrameSeq
      check st1.liveKeys == st0.liveKeys

  test "a plain openCollection of a matching catalog never writes; orphan cleanup runs only on request":
    let (v, col) = m2Fill(5)
    defer: v.close()
    discard v.flush().get()
    # An orphan index generation, as an interrupted rebuild leaves it.
    let orphan = encodeTuple("peers", "i", "by_region", 999'u64, "eu", "p000")
    v.put(orphan, "").get()
    discard v.flush().get()
    let st0 = v.stats()
    let plain = openCollection[M2Peer](v, "peers", m2EncPeer, m2DecPeer, m2PeerIndexes()).get()
    let st1 = v.stats()
    check st1.pendingOps == st0.pendingOps and st1.writtenFrameSeq == st0.writtenFrameSeq
    check v.exists(orphan).get()
    check plain.cleanupOrphanGenerations().get() == 1
    check not v.exists(orphan).get()
    check plain.cleanupOrphanGenerations().get() == 0
    v.put(orphan, "").get()
    discard openCollection[M2Peer](v, "peers", m2EncPeer, m2DecPeer, m2PeerIndexes(), autoSyncIndexes = true).get()
    check not v.exists(orphan).get()
    check col.verifyCollection().get() == 5

  test "ZoneMap binary field overloads match the string forms, and one-shot key decoders round-trip and refuse extra bytes":
    var zm = initZoneMap(1'u64, @[(field: "hash", expectedItems: 64, fpRate: 0.0001)])
    let h1 = @[0x00'u8, 0xFF, 0x10, 0x20]
    let h2 = @[0x01'u8, 0x02, 0x03]
    zm.observeField("hash", h1)
    zm.observeKey("k")
    check zm.mightHaveField("hash", h1)
    check zm.mightHaveField("hash", cowString(h1))
    check zm.mightHaveField("unregistered", h2)
    var q1: ZoneQuery
    q1.addFieldEq("hash", h1)
    check zm.matches(q1)
    var q2: ZoneQuery
    q2.addFieldIn("hash", @[h2, h1])
    check zm.matches(q2)
    var q3: ZoneQuery
    q3.addFieldEq("hash", cowString(h1))
    check q3.clauses == q1.clauses
    check decodeBool(encodeBool(true)).get()
    check decodeU8(encodeU8(200'u8)).get() == 200'u8
    check decodeDescU8(encodeDescU8(7'u8)).get() == 7'u8
    check decodeU16(encodeU16(60000'u16)).get() == 60000'u16
    check decodeDescU16(encodeDescU16(3'u16)).get() == 3'u16
    check decodeU32(encodeU32(4_000_000_000'u32)).get() == 4_000_000_000'u32
    check decodeDescU32(encodeDescU32(9'u32)).get() == 9'u32
    check decodeU64(encodeU64(high(uint64))).get() == high(uint64)
    check decodeDescU64(encodeDescU64(11'u64)).get() == 11'u64
    check decodeI8(encodeI8(-100'i8)).get() == -100'i8
    check decodeDescI8(encodeDescI8(-1'i8)).get() == -1'i8
    check decodeI16(encodeI16(-30000'i16)).get() == -30000'i16
    check decodeDescI16(encodeDescI16(5'i16)).get() == 5'i16
    check decodeI32(encodeI32(low(int32))).get() == low(int32)
    check decodeDescI32(encodeDescI32(-77'i32)).get() == -77'i32
    check decodeI64(encodeI64(low(int64))).get() == low(int64)
    check decodeDescI64(encodeDescI64(123'i64)).get() == 123'i64
    check decodeF32(encodeF32(-1.5'f32)).get() == -1.5'f32
    check decodeDescF32(encodeDescF32(2.25'f32)).get() == 2.25'f32
    check decodeF64(encodeF64(3.14)).get() == 3.14
    check decodeDescF64(encodeDescF64(-0.5)).get() == -0.5
    check decodeString(encodeString("a\x00b")).get() == "a\x00b"
    check decodeDescString(encodeDescString("zz\x00")).get() == "zz\x00"
    check decodeBytes(encodeBytes(@[0'u8, 1, 255])).get() == @[0'u8, 1, 255]
    check decodeDescBytes(encodeDescBytes(@[9'u8, 0])).get() == @[9'u8, 0]
    check decodeU64(encodeU64(1'u64) & "x").error.kind == cowCodec
    check decodeU64(encodeU64(high(uint64))[0 ..< 8]).error.kind == cowCodec
    check decodeString(encodeString("a") & encodeString("b")).error.kind == cowCodec
    check decodeString("unterminated").error.kind == cowCodec
    check decodeBool("\x02").error.kind == cowCodec
    check decodeI32("").error.kind == cowCodec

# --- Unique indexes, sequences and numeric primary keys -----------------------

type
  UAcct = object
    email: string
    aliases: seq[string]
    team: string

  # Mirror of the private catalog object, for tests that edit a stored
  # catalog (the CBOR map uses the field names).
  MirrorCatEntry = object
    name: string
    version: uint32
    gen: uint64
    unique: bool

  MirrorCatalog = object
    formatVer: uint32
    nextGen: uint64
    entries: seq[MirrorCatEntry]

proc uEmail(a: UAcct): seq[string] {.gcsafe, raises: [].} =
  if a.email.len > 0: @[a.email] else: @[]

proc uAliases(a: UAcct): seq[string] {.gcsafe, raises: [].} =
  a.aliases

proc uTeam(a: UAcct): seq[string] {.gcsafe, raises: [].} =
  @[a.team]

proc uIndexes(emailUnique = true): seq[IndexDef[UAcct]] =
  @[
    indexDef[UAcct]("email", uEmail, unique = emailUnique),
    indexDef[UAcct]("alias", uAliases, unique = true),
    indexDef[UAcct]("team", uTeam),
  ]

proc acct(email: string, team = "t", aliases: seq[string] = @[]): UAcct =
  UAcct(email: email, team: team, aliases: aliases)

proc nestedSequenceKind(col: Collection[UAcct], pk: string): CowErrorKind =
  ## The error of `nextSequence` inside the `modifier` of `update`.
  var kind = cowClosed
  discard col.update(pk, proc(v: var UAcct) {.gcsafe, raises: [].} =
    let r = col.nextSequence()
    if r.isErr:
      kind = r.error.kind
  )
  kind

suite "Collection unique indexes, sequences and numeric primary keys":
  test "a unique index refuses a value of another primary key in every write verb and changes nothing":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()
    let col = openCollection[UAcct](vol, "acct", uIndexes()).get()
    col.put("a", acct("a@x", aliases = @["x1", "x2", "x1"])).get()
    col.put("b", acct("b@x")).get()
    let before = vol.stats()
    let vB = col.stat("b").get().version
    check:
      col.put("b", acct("a@x")).error.kind == cowAlreadyExists
      col.put("c", acct("a@x")).error.kind == cowAlreadyExists
      col.put("c", acct("c@x", aliases = @["x2"])).error.kind == cowAlreadyExists
      col.putIfAbsent("c", acct("a@x")).error.kind == cowAlreadyExists
      col.putIfVersion("b", vB, acct("a@x")).error.kind == cowAlreadyExists
      col.putIfVersion("b", vB + 99'u64, acct("a@x")).error.kind == cowVersionMismatch
      col.update("b", proc(v: var UAcct) {.gcsafe, raises: [].} = v.email = "a@x").error.kind == cowAlreadyExists
      col.put(5'u64, acct("b@x")).error.kind == cowAlreadyExists
      vol.stats().pendingOps == before.pendingOps
      vol.stats().liveKeys == before.liveKeys
      col.get("b").get().email == "b@x"
      not col.exists("c").get()
      col.stat("b").get().version == vB
    # Writes that keep the value of the same primary key pass.
    col.put("a", acct("a@x", team = "u", aliases = @["x1", "x2"])).get()
    check:
      not col.putIfAbsent("a", acct("b@x")).get() # the key exists: no write, no error
      col.update("a", proc(v: var UAcct) {.gcsafe, raises: [].} = v.team = "v").get().email == "a@x"
      col.putIfVersion("a", col.stat("a").get().version, acct("a@x", aliases = @["x1"])).isOk
    # A value that a record gave up is free; a non-unique index allows repeats.
    col.put("b", acct("b@x", aliases = @["x2"])).get()
    col.put("c", acct("c@x", team = "v")).get()
    check col.del("a").get()
    col.put("c", acct("a@x", team = "v", aliases = @["x1"])).get()
    # A record without a value (sparse) claims nothing.
    col.put("e1", acct("")).get()
    col.put("e2", acct("")).get()
    check:
      col.queryExact("email", "a@x").get()[0].pk == "c"
      col.countExact("team", "v").get() == 1
      col.verifyCollection().get() == 4

  test "putBatch checks uniqueness on the state after the batch: duplicates fail, swaps and hand-overs pass":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()
    let col = openCollection[UAcct](vol, "acct", uIndexes()).get()
    col.putBatch([("a", acct("e1")), ("b", acct("e2"))]).get()
    col.putBatch([("a", acct("e2")), ("b", acct("e1"))]).get()
    check:
      col.get("a").get().email == "e2"
      col.get("b").get().email == "e1"
    let before = vol.stats().pendingOps
    check:
      col.putBatch([("c", acct("e3")), ("d", acct("e3"))]).error.kind == cowAlreadyExists
      col.putBatch([("c", acct("e1"))]).error.kind == cowAlreadyExists
      col.putBatch([("d", acct("e7")), ("d", acct("e1"))]).error.kind == cowAlreadyExists
      vol.stats().pendingOps == before
      not col.exists("c").get() and not col.exists("d").get()
    # `a` gives `e2` to `c` in the same batch.
    col.putBatch([("a", acct("e5")), ("c", acct("e2"))]).get()
    # Last write wins for a repeated key, so only `e7` is claimed.
    col.putBatch([("d", acct("e1")), ("d", acct("e7"))]).get()
    # A three-way rotation of values.
    col.putBatch([("a", acct("e2")), ("c", acct("e7")), ("d", acct("e5"))]).get()
    check:
      col.get("c").get().email == "e7"
      col.get("d").get().email == "e5"
      col.queryExact("email", "e2").get()[0].pk == "a"
      col.verifyCollection().get() == 4

  test "a unique flag change is a schema change, and rebuilds and autoSyncIndexes check the stored records":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()
    block:
      let col = openCollection[UAcct](vol, "acct", uIndexes(emailUnique = false)).get()
      col.put("a", acct("dup")).get()
      col.put("b", acct("dup")).get()
    check:
      openCollection[UAcct](vol, "acct", uIndexes()).error.kind == cowSchemaMismatch
      openCollection[UAcct](vol, "acct", uIndexes(), autoSyncIndexes = true).error.kind == cowAlreadyExists
    block:
      # The failed migration left the catalog and the old index as they were.
      let col = openCollection[UAcct](vol, "acct", uIndexes(emailUnique = false)).get()
      check:
        col.queryExact("email", "dup").get().len == 2
        col.verifyCollection().get() == 2
      col.put("b", acct("other")).get()
    block:
      let col = openCollection[UAcct](vol, "acct", uIndexes(), autoSyncIndexes = true).get()
      check:
        col.put("b", acct("dup")).error.kind == cowAlreadyExists
        col.rebuildIndex("email").get() == 2
        col.rebuildAllIndexes().isOk
        col.verifyCollection().get() == 2
    block:
      # Back to non-unique: repeats are allowed again.
      let col = openCollection[UAcct](vol, "acct", uIndexes(emailUnique = false), autoSyncIndexes = true).get()
      col.put("b", acct("dup")).get()
      check col.countExact("email", "dup").get() == 2

  test "E05-01: failed rebuild over a corrupt catalog leaves zero orphan shadow index entries":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()
    block:
      let col = openCollection[UAcct](vol, "acct", uIndexes(emailUnique = false)).get()
      col.put("a", acct("dup")).get()
      col.put("b", acct("dup")).get()
    vol.put(encodeString("acct") & encodeString("m"), "bad").get()
    check openCollection[UAcct](vol, "acct", uIndexes()).error.kind == cowCorrupt
    let before = vol.keys()
    check before.len == 7
    for _ in 0 ..< 3:
      check openCollection[UAcct](vol, "acct", uIndexes(), autoSyncIndexes = true).error.kind ==
        cowAlreadyExists
      check vol.keys() == before
    let col = openCollection[UAcct](
      vol, "acct", uIndexes(emailUnique = false), autoSyncIndexes = true
    ).get()
    check col.verifyCollection().get() == 2
    check vol.keys().len == 7

  test "F05-01: stray 0xFF keys after an index generation do not hang cleanupOrphanGenerations or rebuildAllIndexes":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()
    let col = openCollection[UAcct](vol, "acct", uIndexes(emailUnique = false)).get()
    col.put("a", acct("a@x")).get()
    let clean = vol.keys()
    let idxBase = encodeTuple("acct", "i")
    let firstKey = vol.scanPrefix(idxBase).get()[0].key
    var d = newKeyDecoder(firstKey, offset = idxBase.len)
    discard d.readString().get()
    discard d.readU64().get()
    let liveGen = firstKey[0 ..< d.pos]
    for k in [liveGen & "\xFF", encodeTuple("acct", "i", "old", 7'u64) & "\xFFx"]:
      vol.put(k, "").get()
    check col.cleanupOrphanGenerations().get() == 2
    check vol.keys() == clean
    for k in [liveGen & "\xFF", encodeTuple("acct", "i", "old", 7'u64) & "\xFFx"]:
      vol.put(k, "").get()
    check col.rebuildAllIndexes().isOk
    # rebuildAllIndexes already cleans orphan/stray keys without hanging.
    check col.cleanupOrphanGenerations().get() == 0
    check col.verifyCollection().get() == 1

  test "verifyCollection reports a stored duplicate in a unique index, and rebuildIndex refuses it":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()
    block:
      let col = openCollection[UAcct](vol, "acct", uIndexes(emailUnique = false)).get()
      col.put("a", acct("dup")).get()
      col.put("b", acct("dup")).get()
    # Mark the stored index unique without a rebuild, as an external edit would.
    let catKey = encodeString("acct") & encodeString("m")
    var cat = cowDecode[MirrorCatalog](vol.readBytes(catKey).get()).get()
    for e in cat.entries.mitems:
      if e.name == "email":
        e.unique = true
    vol.put(catKey, cowEncode(cat)).get()
    let col = openCollection[UAcct](vol, "acct", uIndexes()).get()
    check:
      col.verifyCollection().error.kind == cowCorrupt
      col.rebuildIndex("email").error.kind == cowAlreadyExists

  test "nextSequence is a durable 1-based counter that survives clear and reopen and restarts after dropCollection":
    let dir = getTempDir() / ("nim_cow_seq_" & $getCurrentProcessId())
    wipeVolumeDir(dir).get()
    defer: removeDir(dir) # the wipe keeps the directory and its `.lock`
    let seqKey = encodeString("acct") & encodeString("q")
    block:
      let vol = openVolume(dir).get()
      let col = openCollection[UAcct](vol, "acct", uIndexes()).get()
      check:
        col.nextSequence().get() == 1'u64
        col.nextSequence().get() == 2'u64
      col.put("a", acct("a@x")).get()
      check:
        col.keys().get() == @["a"]
        col.count().get() == 1
        vol.readBytes(seqKey).get() == @[byte 2, 0, 0, 0, 0, 0, 0, 0]
        col.clear().get() == 1
        col.nextSequence().get() == 3'u64
        col.update("zz", proc(v: var UAcct) {.gcsafe, raises: [].} = discard).error.kind == cowNotFound
      col.put("n", acct("n@x")).get()
      check nestedSequenceKind(col, "n") == cowInvalidArg
      discard vol.crash().get() # durSync: the counter is durable
      check col.nextSequence().get() == 4'u64
      vol.close()
    block:
      let vol = openVolume(dir).get()
      let col = openCollection[UAcct](vol, "acct", uIndexes()).get()
      check col.nextSequence().get() == 5'u64
      let ro = openCollection[UAcct](vol, "acct", uIndexes(), readOnly = true).get()
      check ro.nextSequence().error.kind == cowReadOnly
      col.dropCollection().get()
      check:
        col.nextSequence().error.kind == cowSchemaMismatch
        not vol.exists(seqKey).get()
      let again = openCollection[UAcct](vol, "acct", uIndexes()).get()
      check again.nextSequence().get() == 1'u64
      vol.put(seqKey, "bad").get()
      check again.nextSequence().error.kind == cowCorrupt
      vol.close()

  test "numeric primary keys are cowKey strings: every point verb, numeric order, and query round trips":
    let vol = openMemoryVolume().get()
    defer: vol.close()
    let ic = openCollection[UAcct](vol, "signed", uIndexes()).get()
    let ids = [10'i64, -1'i64, low(int64), 0'i64, high(int64), -10'i64, 1'i64]
    for i, x in ids:
      ic.put(cowKey(x), acct("s" & $i & "@x", team = "s")).get()
    var order: seq[int64]
    for k in ic.keys().get():
      order.add(cowKeyToI64(k).get())
    check order == @[low(int64), -10'i64, -1'i64, 0'i64, 1'i64, 10'i64, high(int64)]
    let uc = openCollection[UAcct](vol, "unsigned", uIndexes()).get()
    for x in [256'u64, 0'u64, high(uint64), 1'u64, 255'u64]:
      uc.put(x, acct($x & "@u")).get()
    var uorder: seq[uint64]
    for k in uc.keys().get():
      uorder.add(cowKeyToU64(k).get())
    check uorder == @[0'u64, 1'u64, 255'u64, 256'u64, high(uint64)]

    let snap = vol.snapshot().get()
    let v10 = ic.stat(cowKey(-10'i64)).get().version
    let v1 = uc.stat(1'u64).get().version
    check:
      ic.get(cowKey(-10'i64)).get().email == "s5@x"
      ic.exists(cowKey(-10'i64)).get()
      not ic.exists(cowKey(-11'i64)).get()
      v10 > 0'u64
      ic.update(cowKey(-10'i64), proc(v: var UAcct) {.gcsafe, raises: [].} = v.team = "changed").get().team == "changed"
      ic.getAt(snap, cowKey(-10'i64)).get().team == "s"
      ic.existsAt(snap, cowKey(-10'i64)).get()
      not ic.putIfAbsent(cowKey(-10'i64), acct("other@x")).get()
      ic.putIfAbsent(cowKey(-11'i64), acct("s11@x")).get()
      ic.putIfVersion(cowKey(-11'i64), ic.stat(cowKey(-11'i64)).get().version, acct("s11b@x")).isOk
      ic.del(cowKey(-11'i64)).get()
      not ic.existsAt(snap, cowKey(-11'i64)).get()
      uc.get(255'u64).get().email == "255@u"
      uc.del(255'u64).get()
      not uc.del(255'u64).get()
      uc.getAt(snap, 255'u64).get().email == "255@u"
      uc.putIfVersion(1'u64, v1, acct("one@u")).isOk
      uc.stat(1'u64).get().version > v1
      uc.existsAt(snap, 1'u64).get()
    vol.releaseSnapshot(snap).get()
    # A query gives `cowKey(pk)`, which the string verbs and the decoder accept.
    let hit = ic.queryExact("email", "s5@x").get()
    check:
      hit.len == 1
      hit[0].pk == cowKey(-10'i64)
      cowKeyToI64(hit[0].pk).get() == -10'i64
      ic.get(hit[0].pk).get().team == "changed"
      ic.verifyCollection().get() == ids.len
    # `cow/sugar` operators take string and uint64 keys; signed int/int64 require explicit cowKey().
    uc[7'u64] = acct("seven@u")
    check:
      uc[7'u64].email == "seven@u"
      7'u64 in uc
      uc.getOrDefault(8'u64, acct("none")).email == "none"
    uc.delete(7'u64)
    check 7'u64 notin uc
    ic[cowKey(-7'i64)] = acct("m7@x")
    check:
      ic[cowKey(-7'i64)].email == "m7@x"
      cowKey(-7'i64) in ic
    ic.delete(cowKey(-7'i64))
    check cowKey(-7'i64) notin ic
    var intVar: int = 1
    check:
      not compiles(ic[intVar])
      not compiles(ic[-7'i64])
      not compiles(ic.put(intVar, acct("a@x")))
      not compiles(ic.get(-7'i64))
    # Collection.exists returns cowClosed on a closed underlying volume.
    let cvol = openMemoryVolume().get()
    let ccol = openCollection[UAcct](cvol, "closed_exists", uIndexes()).get()
    ccol.put("k", acct("c@x")).get()
    check ccol.exists("k").get()
    cvol.close()
    check ccol.exists("k").error.kind == cowClosed

  test "Collection.insert allocates sequence atomically, O(1)-RAM verifyCollection catches defects, and scanRangeBytes is snapshot-consistent":
    let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
    defer: vol.close()
    let col = openCollection[UAcct](vol, "ins", uIndexes()).get()
    let id1 = col.insert(acct("a@x", "alpha")).get()
    let id2 = col.insert(acct("b@x", "beta")).get()
    check id1 == 1'u64 and id2 == 2'u64
    check col.get(id1).get().email == "a@x"
    check col.get(id2).get().email == "b@x"
    # Unique constraint failure rolls back sequence allocation atomically.
    let dup = col.insert(acct("a@x", "gamma"))
    check dup.isErr and dup.error.kind == cowAlreadyExists
    let id3 = col.insert(acct("c@x", "gamma")).get()
    check id3 == 3'u64
    check col.verifyCollection().get() == 3

    # Inject an orphan index entry and verify O(1)-RAM Pigeonhole verifyCollection catches it.
    let idxKeys = vol.scanPrefix(encodeTuple("ins", "i")).get()
    check idxKeys.len > 0
    let fakeIdx = idxKeys[0][0] & "x"
    vol.put(fakeIdx, "").get()
    let badOrphan = col.verifyCollection()
    check badOrphan.isErr and badOrphan.error.kind == cowCorrupt
    discard vol.del(fakeIdx).get()
    check col.verifyCollection().get() == 3

    # Remove a live index entry and verify verifyCollection catches the missing entry.
    let savedIdxVal = vol.readBytes(idxKeys[0][0]).get()
    discard vol.del(idxKeys[0][0]).get()
    let badMissing = col.verifyCollection()
    check badMissing.isErr and badMissing.error.kind == cowCorrupt
    vol.put(idxKeys[0][0], savedIdxVal).get()
    check col.verifyCollection().get() == 3

    # Snapshot-consistent scanRangeBytes / scanRangeStrings / scanPrefixStrings.
    vol.put("sr/1", "one").get()
    vol.put("sr/2", "two").get()
    vol.put("sr/3", "three").get()
    let asc = vol.scanPrefixStrings("sr/").get()
    check asc == @[("sr/1", "one"), ("sr/2", "two"), ("sr/3", "three")]
    let rev = vol.scanRangeStrings("sr/1", "sr/3", reverse = true, limit = 1).get()
    check rev == @[("sr/2", "two")]
    let raw = vol.scanPrefixBytes("sr/", limit = 2).get()
    check raw.len == 2 and cowString(raw[0][1]) == "one" and cowString(raw[1][1]) == "two"

  test "Collection.update on ref type, insert skipping occupied ID, and O(1)-RAM dedup eachByIndex (A05-01, A05-04, P03-17)":
    type
      RefRecPayload = object
        name: string
        tags: seq[string]
      RefRec = ref RefRecPayload

    proc encRef(r: RefRec): seq[byte] {.gcsafe, raises: [].} =
      cowEncode(RefRecPayload(name: r.name, tags: r.tags))

    proc decRef(data: openArray[byte]): Result[RefRec, CowError] {.gcsafe, raises: [].} =
      let p = ?cowDecode[RefRecPayload](data)
      ok(RefRec(name: p.name, tags: p.tags))

    let vol = openMemoryVolume().get()
    defer: vol.close()
    let col = openCollection[RefRec](
      vol,
      "refrecs",
      encode = encRef,
      decode = decRef,
      indexes = [
        indexDef[RefRec]("by_tag", func(r: RefRec): seq[string] = r.tags),
      ],
    ).get()

    # A05-04: explicit uint64 key 1 exists; insert() must skip it and assign 2.
    col.put(1'u64, RefRec(name: "explicit-1", tags: @["a", "b"])).get()
    let id2 = col.insert(RefRec(name: "auto-2", tags: @["b", "c"])).get()
    check id2 == 2'u64
    check col.verifyCollection().get() == 2

    # A05-01: update() on ref object must decode oldVal separately from mutated newVal so old index keys get removed!
    discard col.update(1'u64, proc(r: var RefRec) {.gcsafe.} =
      r.tags = @["z"]
    ).get()
    check col.queryExact("by_tag", "a").get().len == 0
    check col.queryExact("by_tag", "z").get().len == 1
    check col.verifyCollection().get() == 2

    # P03-17: O(1)-RAM eachByIndex(dedup = true) over multi-value index forward & reverse.
    col.put(3'u64, RefRec(name: "multi-3", tags: @["m1", "m2", "m3"])).get()
    col.put(4'u64, RefRec(name: "multi-4", tags: @["m2", "m3"])).get()
    var fwdKeys: seq[string]
    let fwdPtr = addr fwdKeys
    check col.eachByIndex(
      "by_tag",
      startVal = "m1",
      stopVal = "m4",
      visitor = proc(pk: string, val: RefRec): bool {.gcsafe, raises: [].} =
        fwdPtr[].add(val.name)
        true,
      dedup = true,
    ).get() == 2
    check fwdKeys == @["multi-3", "multi-4"]

    var revKeys: seq[string]
    let revPtr = addr revKeys
    check col.eachByIndex(
      "by_tag",
      startVal = "m1",
      stopVal = "m4",
      visitor = proc(pk: string, val: RefRec): bool {.gcsafe, raises: [].} =
        revPtr[].add(val.name)
        true,
      reverse = true,
      dedup = true,
    ).get() == 2
    check revKeys == @["multi-4", "multi-3"]

  test "Q03-08 & Q03-12: durManual rebuildIndex bounds pendingBytes and insert skips 2000 occupied IDs across unique failure":
    # Q03-12: cursor-based occupied ID skip + sequence hint across unique constraint failure.
    block:
      type UniqRec = object
        email: string
      let vol = openMemoryVolume().get()
      defer: vol.close()
      let col = openCollection[UniqRec](
        vol, "u_skip",
        indexes = @[
          indexDef[UniqRec]("by_email", proc(r: UniqRec): seq[string] {.gcsafe, raises: [].} = @[r.email], unique = true)
        ],
      ).get()
      for id in 1'u64 .. 2000'u64:
        col.put(id, UniqRec(email: "u" & $id & "@ex.com")).get()
      check col.insert(UniqRec(email: "u50@ex.com")).error.kind == cowAlreadyExists
      let nextId = col.insert(UniqRec(email: "fresh@ex.com")).get()
      check nextId == 2001'u64
      check col.verifyCollection().get() == 2001

    # W01-05: insert starts at 1 after another handle drops and recreates the collection.
    block:
      type UniqRec = object
        email: string
      let vol = openMemoryVolume().get()
      defer: vol.close()
      let defs = @[
        indexDef[UniqRec]("by_email", proc(r: UniqRec): seq[string] {.gcsafe, raises: [].} = @[r.email], unique = true)
      ]
      let a = openCollection[UniqRec](vol, "hint", indexes = defs).get()
      let b = openCollection[UniqRec](vol, "hint", indexes = defs).get()
      for id in 1'u64 .. 3'u64:
        a.put(id, UniqRec(email: "u" & $id & "@x")).get()
      check a.insert(UniqRec(email: "u1@x")).error.kind == cowAlreadyExists
      b.dropCollection().get()
      discard openCollection[UniqRec](vol, "hint", indexes = defs).get()
      check a.insert(UniqRec(email: "new@x")).get() == 1'u64

    # D05-01: insert never overwrites an occupied ID after a longer string key (`cowKey(1) & "/a"`).
    block:
      type UniqRec = object
        email: string
      let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
      defer: vol.close()
      let col = openCollection[UniqRec](
        vol, "mixedkeys",
        indexes = @[
          indexDef[UniqRec]("by_email", proc(r: UniqRec): seq[string] {.gcsafe, raises: [].} = @[r.email], unique = true)
        ],
      ).get()
      col.put(1'u64, UniqRec(email: "old1@x")).get()
      col.put(cowKey(1'u64) & "/a", UniqRec(email: "child-a@x")).get()
      col.put(cowKey(1'u64) & "/b", UniqRec(email: "child-b@x")).get()
      col.put(2'u64, UniqRec(email: "old2@x")).get()
      let id = col.insert(UniqRec(email: "new@x")).get()
      check:
        id == 3'u64
        col.get(1'u64).get().email == "old1@x"
        col.get(2'u64).get().email == "old2@x"
        col.get(id).get().email == "new@x"
        col.insert(UniqRec(email: "next@x")).get() == 4'u64
        col.verifyCollection().get() == 6

    # Q03-08: durManual disk volume rebuildIndex flushes once pendingBytes >= 16 MiB so RAM stays bounded.
    block:
      let dir = getTempDir() / ("nim_cow_q0308_rebuild_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        if dirExists(dir): removeDir(dir)
      type BigIdxRec = object
        tag: string
      var maxPending = 0'i64
      proc trackPending(
          ctx: pointer, v: Volume, ev: VolumeWriteEvent
      ): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
        let p = cast[ptr int64](ctx)
        if ev.pendingBytes > p[]:
          p[] = ev.pendingBytes
        ok()
      let vol = openVolume(
        dir,
        VolumeConfig(
          durability: durManual,
          autoCompactWalBytes: 0,
          hooks: VolumeHooks(ctx: addr maxPending, onWrite: trackPending),
        ),
      ).get()
      defer: vol.close()
      let col = openCollection[BigIdxRec](
        vol, "big_idx",
        indexes = @[
          indexDef[BigIdxRec]("by_tag", proc(r: BigIdxRec): seq[string] {.gcsafe, raises: [].} = @[r.tag])
        ],
      ).get()
      # Insert 100,000 records with 240-byte index keys (~28 MB of index ops), flushed first.
      let pad = repeat('t', 230)
      var chunk: seq[(string, BigIdxRec)]
      for i in 0 ..< 100_000:
        chunk.add(("k" & align($i, 6, '0'), BigIdxRec(tag: pad & align($i, 6, '0'))))
        if chunk.len == 2000:
          col.putBatch(chunk, flushNow = true, sync = false).get()
          chunk.setLen(0)
      discard vol.flush(sync = false).get()
      maxPending = 0'i64
      discard col.rebuildIndex("by_tag", flushNow = false, sync = false).get()
      check maxPending < 24'i64 * 1024 * 1024
      check col.verifyCollection().get() == 100_000

  test "P01-07: Collection mutators reject sync = false on durSync volumes with cowInvalidArg":
    let dir = getTempDir() / ("nim_cow_col_dursync_nosync_" & $getCurrentProcessId())
    if dirExists(dir): removeDir(dir)
    defer:
      if dirExists(dir): removeDir(dir)
    let vol = openVolume(dir, VolumeConfig(durability: durSync)).get()
    defer: vol.close()
    let col = openCollection[UAcct](vol, "strict", uIndexes()).get()
    col.put("a", acct("a@x")).get()
    let vA = col.stat("a").get().version
    check:
      col.put("b", acct("b@x"), sync = false).error.kind == cowInvalidArg
      col.del("a", sync = false).error.kind == cowInvalidArg
      col.putBatch([("b", acct("b@x"))], sync = false).error.kind == cowInvalidArg
      col.delBatch(["a"], sync = false).error.kind == cowInvalidArg
      col.putIfAbsent("b", acct("b@x"), sync = false).error.kind == cowInvalidArg
      col.putIfVersion("a", vA, acct("a2@x"), sync = false).error.kind == cowInvalidArg
      col.update("a", proc(r: var UAcct) {.gcsafe, raises: [].} = r.team = "z", sync = false).error.kind == cowInvalidArg
      col.nextSequence(sync = false).error.kind == cowInvalidArg
      col.insert(acct("ins@x"), sync = false).error.kind == cowInvalidArg
      col.rebuildIndex("email", sync = false).error.kind == cowInvalidArg
      col.dropCollection(sync = false).error.kind == cowInvalidArg
      col.cleanupOrphanGenerations(sync = false).error.kind == cowInvalidArg
      not col.exists("b").get()
      col.get("a").get().email == "a@x"

  test "P01-01: Collection VolumeTx composition (multi-collection outbox, raw key, unique point-key, RYOW, conflict)":
    proc runTxCompTest() =
      let dir = getTempDir() / ("nim_cow_col_tx_comp_" & $getCurrentProcessId())
      if dirExists(dir): removeDir(dir)
      defer:
        if dirExists(dir): removeDir(dir)
      let vol = openVolume(dir, VolumeConfig(durability: durSync)).get()
      defer: vol.close()
      let otherVol = openMemoryVolume().get()
      defer: otherVol.close()

      let orders = openCollection[UAcct](vol, "orders", uIndexes()).get()
      let outbox = openCollection[UAcct](vol, "outbox", uIndexes(emailUnique = false)).get()

      # Cross-volume tx is rejected with cowInvalidArg.
      let foreignTx = otherVol.beginTx().get()
      check orders.put(foreignTx, "x", acct("x@x")).error.kind == cowInvalidArg
      check orders.get(foreignTx, "x").error.kind == cowInvalidArg
      check orders.exists(foreignTx, "x").error.kind == cowInvalidArg
      check orders.del(foreignTx, "x").error.kind == cowInvalidArg
      check orders.nextSequence(foreignTx).error.kind == cowInvalidArg
      foreignTx.abort()

      # Atomic multi-collection + raw Volume key in ONE WAL frame and ONE fsync!
      let framesBefore = vol.stats().writtenFrameSeq
      let syncsBefore = vol.stats().fsyncCount
      var assignedId = 0'u64
      let tr = vol.transact(proc(tx: VolumeTx): Result[void, CowError] {.gcsafe, raises: [].} =
        let id = ?orders.insert(tx, acct("alice@x", team = "core", aliases = @["a1", "a2"]))
        assignedId = id
        doAssert ?orders.exists(tx, id)
        let got = ?orders.get(tx, id)
        doAssert got.email == "alice@x"
        let evId = ?outbox.nextSequence(tx)
        ?outbox.put(tx, evId, acct("ev:" & got.email, team = "pending"))
        tx.put("applied_index", "42")
        ok()
      )
      check tr.isOk
      check assignedId == 1'u64
      check vol.stats().writtenFrameSeq == framesBefore + 1'u64
      check vol.stats().fsyncCount == syncsBefore + 1'u64
      check vol.get("applied_index").get() == "42"
      check orders.get(1'u64).get().email == "alice@x"
      check outbox.get(1'u64).get().email == "ev:alice@x"
      check orders.verifyCollection().get() == 1
      check outbox.verifyCollection().get() == 1

      # Unique index queries: exact, range, prefix, intersect (unique + non-unique & unique + unique), count, cursor.
      orders.put("o2", acct("bob@x", team = "core", aliases = @["b1"])).get()
      check:
        orders.queryExact("email", "alice@x").get().len == 1
        orders.queryExact("email", "alice@x").get()[0].pk == cowKey(1'u64)
        orders.countExact("email", "alice@x").get() == 1
        orders.countExact("email", "nobody@x").get() == 0
        orders.queryRange("email", "a", "c").get().len == 2
        orders.queryPrefix("email", "bo").get().len == 1
        orders.intersect([eqTerm("email", "bob@x"), eqTerm("team", "core")]).get().items.len == 1
        orders.intersect([eqTerm("email", "bob@x"), eqTerm("alias", "b1")]).get().items.len == 1
        orders.intersect([eqTerm("email", "bob@x"), eqTerm("alias", "a1")]).get().items.len == 0
      block:
        let cur = orders.openIndexCursor("email").get()
        defer: cur.close()
        check cur.valid() and cur.indexValue() == "alice@x" and cur.pk() == cowKey(1'u64)
        check cur.next() and cur.indexValue() == "bob@x" and cur.pk() == "o2"
        check not cur.next()
        check cur.seek("bob@x") and cur.pk() == "o2"

      # Unique hand-over inside one tx: del("o2") frees "bob@x", then put("o3", "bob@x") claims it.
      # Also verify a failed unique put leaves the tx clean and aborts nothing committed.
      let txMove = vol.beginTx().get()
      check orders.put(txMove, "bad", acct("alice@x")).error.kind == cowAlreadyExists
      check not orders.exists(txMove, "bad").get()
      check orders.del(txMove, "o2").get()
      check orders.put(txMove, "o3", acct("bob@x", team = "moved")).isOk
      txMove.put("applied_index", "43")
      check txMove.commit().isOk
      check not orders.exists("o2").get()
      check orders.get("o3").get().team == "moved"
      check orders.queryExact("email", "bob@x").get()[0].pk == "o3"
      check vol.get("applied_index").get() == "43"
      check orders.verifyCollection().get() == 2

      # Concurrent unique claim between open VolumeTx and standalone col.put conflicts cleanly.
      let txRace = vol.beginTx().get()
      check orders.put(txRace, "r1", acct("race@x")).isOk
      # Standalone put claims "race@x" first!
      orders.put("r2", acct("race@x")).get()
      check txRace.commit().error.kind == cowVersionMismatch
      check not orders.exists("r1").get()
      check orders.queryExact("email", "race@x").get()[0].pk == "r2"
      check orders.verifyCollection().get() == 3

      # forceDelete removes unique point-key entries too.
      check orders.forceDelete("r2").get()
      check orders.queryExact("email", "race@x").get().len == 0
      check orders.verifyCollection().get() == 2
    runTxCompTest()
