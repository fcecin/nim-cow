## LLVM libFuzzer target for `cow/keyenc` and the CoW `BTree`. Byte 0 mod 3
## selects the mode.
## * `0`: `KeyDecoder` readers on raw bytes keep `pos` on an error. A key that
##   `inspectTuple` accepts encodes again to the same bytes, and
##   `formatTuple` shows it.
## * `1`: differential CoW `BTree` and bidirectional `BTreeCursor` oracle.
## * `2`: two tuples from the input bytes. The byte order of their keys is the
##   order of `cmpTuples` (`tests/tuple_oracle.nim`), and each key decodes to
##   its tuple.

import std/[algorithm, tables]
import cow
import cow/keyenc
import cow/private/btree
import ../../tests/tuple_oracle

proc NimMain() {.importc.}
proc cAbort() {.importc: "abort", header: "<stdlib.h>".}
var inited = false

proc runKeyDecoder(raw: openArray[byte]) =
  var s = newString(raw.len)
  if raw.len > 0:
    copyMem(addr s[0], unsafeAddr raw[0], raw.len)
  # Byte 0 selects the mode, so the key starts at byte 1.
  let key = s[1 .. ^1]
  let atoms = inspectTuple(key)
  if atoms.isOk:
    doAssert encodeAtoms(atoms.value) == key
    doAssert formatTuple(key).isOk
  var d = newKeyDecoder(s, offset = 1)
  var steps = 0
  while not d.atEnd() and steps < 64:
    inc steps
    let prevPos = d.pos
    let choice = int(raw[steps mod raw.len]) mod 20
    var failed = false
    case choice
    of 0: failed = d.readString().isErr
    of 1: failed = d.readBytes().isErr
    of 2: failed = d.readU64().isErr
    of 3: failed = d.readI64().isErr
    of 4: failed = d.readF64().isErr
    of 5: failed = d.readBool().isErr
    of 6: failed = d.readDescU64().isErr
    of 7: failed = d.readDescI64().isErr
    of 8: failed = d.readDescF64().isErr
    of 9: failed = d.readDescString().isErr
    of 10: failed = d.readDescBytes().isErr
    of 11: failed = d.readF32().isErr
    of 12: failed = d.readU8().isErr
    of 13: failed = d.readI16().isErr
    of 14: failed = d.readDescU32().isErr
    of 15: failed = d.readDescI8().isErr
    of 16: failed = d.readNull().isErr
    of 17: failed = d.readDescBool().isErr
    of 18: failed = d.readFixed(int(raw[0] mod 9)).isErr
    else: failed = d.readAtom().isErr
    if failed:
      doAssert d.pos == prevPos
      break

proc runTupleOrder(raw: openArray[byte]) =
  var src = AtomSource(data: @raw, pos: 1)
  let ta = src.genTuple(6)
  var tb = src.genTuple(6)
  # Byte 1 bit 0 puts a copy of the start of `ta` before `tb`, so the two
  # tuples often have the same first elements.
  if raw.len > 1 and (raw[1] and 1'u8) != 0'u8:
    tb = ta[0 ..< min(ta.len, int(raw[1] shr 1) mod (ta.len + 1))] & tb
  let ka = encodeAtoms(ta)
  let kb = encodeAtoms(tb)
  let want = cmpTuples(ta, tb)
  let got = cmp(ka, kb)
  doAssert (got < 0) == (want < 0) and (got > 0) == (want > 0)
  for (key, tup) in [(ka, ta), (kb, tb)]:
    let back = inspectTuple(key)
    doAssert back.isOk
    doAssert cmpTuples(back.value, tup) == 0
    doAssert encodeAtoms(back.value) == key
    doAssert formatTuple(key).isOk

proc runBTreeDiff(raw: openArray[byte]) =
  var t = initBTree[string, int]()
  var oracle = initTable[string, int]()
  var snaps: seq[(BTree[string, int], Table[string, int])]
  var i = 0
  var ops = 0
  while i < raw.len and ops < 256:
    inc ops
    let op = raw[i] mod 6'u8
    inc i
    case op
    of 0'u8:
      if i >= raw.len: break
      let klen = int(raw[i] and 7'u8)
      inc i
      let take = min(klen, raw.len - i)
      var k = newString(take)
      if take > 0:
        copyMem(addr k[0], unsafeAddr raw[i], take)
      i += take
      let val = ops
      discard t.put(k, val)
      oracle[k] = val
    of 1'u8:
      if i >= raw.len: break
      let klen = int(raw[i] and 7'u8)
      inc i
      let take = min(klen, raw.len - i)
      var k = newString(take)
      if take > 0:
        copyMem(addr k[0], unsafeAddr raw[i], take)
      i += take
      let d1 = t.del(k)
      let d2 = k in oracle
      if d2: oracle.del(k)
      doAssert d1 == d2
    of 2'u8:
      if snaps.len < 4:
        var snapTree = t
        snaps.add((snapTree, oracle))
    of 3'u8:
      var got: seq[string]
      var c = t.initCursor()
      if c.seekFirst():
        while c.valid:
          got.add(c.key())
          doAssert oracle.getOrDefault(c.key(), -1) == c.val()
          discard c.next()
      var exp: seq[string]
      for k in oracle.keys: exp.add(k)
      exp.sort()
      doAssert got == exp
      doAssert t.verifySubtreeCounts()
      if exp.len >= 2:
        let lo = exp[exp.len div 4]
        let hi = exp[(exp.len * 3) div 4]
        var wantRange = 0
        for k in exp:
          if k >= lo and k < hi: inc wantRange
        doAssert t.countRange(hasStart = true, startKey = lo, hasStop = true, stopKey = hi) == wantRange
    of 4'u8:
      if i >= raw.len: break
      let klen = int(raw[i] and 7'u8)
      inc i
      let take = min(klen, raw.len - i)
      var k = newString(take)
      if take > 0:
        copyMem(addr k[0], unsafeAddr raw[i], take)
      i += take
      var c = t.initCursor()
      if c.seek(k):
        doAssert c.key() >= k
        doAssert oracle.getOrDefault(c.key(), -1) == c.val()
    else:
      var got: seq[string]
      var c = t.initCursor()
      if c.seekLast():
        while c.valid:
          got.add(c.key())
          discard c.prev()
      var exp: seq[string]
      for k in oracle.keys: exp.add(k)
      exp.sort()
      exp.reverse()
      doAssert got == exp

  for snap in snaps:
    doAssert snap[0].verifySubtreeCounts()
    var got: seq[string]
    var c = snap[0].initCursor()
    if c.seekFirst():
      while c.valid:
        got.add(c.key())
        doAssert snap[1].getOrDefault(c.key(), -1) == c.val()
        discard c.next()
    doAssert got.len == snap[1].len

proc LLVMFuzzerTestOneInput(data: ptr UncheckedArray[byte], size: csize_t): cint {.exportc, cdecl.} =
  if not inited:
    inited = true
    NimMain()
  try:
    if size > 0:
      let s = @(toOpenArray(data, 0, int(size) - 1))
      case s[0] mod 3
      of 0: runKeyDecoder(s)
      of 1: runBTreeDiff(s)
      else: runTupleOrder(s)
  except CatchableError as e:
    stderr.writeLine("UNHANDLED CatchableError: " & e.msg)
    cAbort()
  except Defect as d:
    stderr.writeLine("UNHANDLED Defect: " & d.msg)
    cAbort()
  0
