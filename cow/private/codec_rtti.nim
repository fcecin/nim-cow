# ==============================================================================
# Codec Compile-Time Type Inspection & Case-Object Discriminator Guards
# ==============================================================================
# Included by `cow/codec.nim` (module-private visibility; zero extra exports).
#
# Invariants:
# - Compile-time inspection rejects unsafe/unportable Nim types (pointers, `ref`,
#   `cstring`, `{.union.}`, `{.bitsize.}`, stateful stdlib handles) at compile time.
# ==============================================================================

# --- Compile-time type inspection ------------------------------------------

proc unionOrBitfieldErr(typeName: string): string {.compileTime.} =
  "cow/codec does not support union or bitfield objects (`" & typeName & "`)"

proc statefulTypeErr(typeName: string): string {.compileTime.} =
  "cow/codec does not support stateful container/synchronization type `" &
    typeName & "`; use plain data objects or provide custom encode/decode procs"

proc unsupportedTypeErr(typeName: string): string {.compileTime.} =
  "cow/codec does not support type `" & typeName &
    "` (use share-nothing value types or provide custom encode/decode)"

proc zeroLenArraySeqErr(typeName: string): string {.compileTime.} =
  "cow/codec does not support seq of zero-length arrays (`" & typeName & "`)"

proc dupEnumNameErr(typeName: string): string {.compileTime.} =
  "cow/codec: two members of enum `" & typeName & "` have the same name"

proc codecTypeImpl(T: NimNode): NimNode {.compileTime.} =
  ## Returns the type implementation of the typedesc `T`.
  result = getTypeImpl(T)
  if result.kind == nnkBracketExpr and result.len >= 2:
    result = getTypeImpl(result[1])
  while result.kind in {nnkSym, nnkDistinctTy}:
    result = getTypeImpl(result)

proc codecBaseImpl(n: NimNode): NimNode {.compileTime.} =
  ## Returns the type implementation of the base type of `nnkOfInherit` `n`.
  result = getTypeImpl(n[0])
  while result.kind in {nnkSym, nnkDistinctTy}:
    result = getTypeImpl(result)

proc codecFieldName(n: NimNode): string {.compileTime.} =
  if n.kind == nnkPostfix and n.len >= 2:
    codecFieldName(n[1])
  elif n.kind == nnkPragmaExpr and n.len >= 1:
    codecFieldName(n[0])
  else:
    $n

proc symKey(s: NimNode): string {.compileTime.} =
  ## Unique identity key for cycle detection across AST symbol walks.
  $s & ":" & $s.lineInfoObj().filename & ":" & $s.lineInfoObj().line

proc declPragmas(nameNode: NimNode): NimNode {.compileTime.} =
  ## Extracts the `nnkPragma` node attached to a type declaration name, if any.
  var cur = nameNode
  if cur.kind == nnkPragmaExpr and cur.len >= 2:
    return cur[1]
  if cur.kind == nnkPostfix and cur.len >= 2:
    cur = cur[1]
    if cur.kind == nnkPragmaExpr and cur.len >= 2:
      return cur[1]
  newEmptyNode()

proc hasPragmaIdent(n: NimNode, target: string): bool {.compileTime.} =
  if n.isNil:
    return false
  if n.kind in {nnkIdent, nnkSym} and eqIdent(n, target):
    return true
  if n.kind in {nnkExprColonExpr, nnkCall} and n.len >= 1:
    return hasPragmaIdent(n[0], target)
  for ch in n:
    if hasPragmaIdent(ch, target):
      return true
  false

proc hasForbiddenObjPragma(pragmas: NimNode, checkBitsize = true): bool {.compileTime.} =
  hasPragmaIdent(pragmas, "union") or
    hasPragmaIdent(pragmas, "incompleteStruct") or
    (checkBitsize and hasPragmaIdent(pragmas, "bitsize"))

proc isEmptyArrayIndex(idx: NimNode): bool {.compileTime.} =
  ## True when `idx` represents a zero-length array range (`0 .. -1`).
  if idx.kind == nnkInfix and idx.len == 3 and eqIdent(idx[0], "..") and
      idx[1].kind in nnkIntLit .. nnkUInt64Lit and
      idx[2].kind in nnkIntLit .. nnkUInt64Lit and
      idx[1].intVal > idx[2].intVal:
    return true
  if idx.kind == nnkRange and idx.len == 2 and
      idx[0].kind in nnkIntLit .. nnkUInt64Lit and
      idx[1].kind in nnkIntLit .. nnkUInt64Lit and
      idx[0].intVal > idx[1].intVal:
    return true
  false

proc inspectObjForForbiddenPragmas(
    n: NimNode, typeName: string, seen: var seq[string]
): string {.compileTime.} =
  if n.isNil:
    return ""
  case n.kind
  of nnkPragma:
    if hasForbiddenObjPragma(n):
      return unionOrBitfieldErr(typeName)
  of nnkOfInherit:
    if n.len >= 1:
      var base = n[0]
      var baseSeen: seq[string]
      while true:
        if base.kind == nnkBracketExpr and base.len >= 1:
          base = base[0]
        if base.kind != nnkSym:
          break
        let bKey = symKey(base)
        if bKey in baseSeen:
          break
        baseSeen.add(bKey)
        if bKey in seen:
          break
        seen.add(bKey)
        let bDef = base.getImpl()
        if bDef.kind == nnkTypeDef and bDef.len >= 1:
          if hasForbiddenObjPragma(declPragmas(bDef[0]), checkBitsize = false):
            return unionOrBitfieldErr(typeName)
          let rDef = inspectObjForForbiddenPragmas(bDef, typeName, seen)
          if rDef.len > 0:
            return rDef
          if bDef.len >= 3 and bDef[2].kind in {nnkSym, nnkBracketExpr}:
            base = bDef[2]
            continue
        let r = inspectObjForForbiddenPragmas(getTypeImpl(base), typeName, seen)
        if r.len > 0:
          return r
        break
  else:
    for ch in n:
      let r = inspectObjForForbiddenPragmas(ch, typeName, seen)
      if r.len > 0:
        return r
  ""

proc checkStatefulAndAliasPragmas(
    baseSym: NimNode, typeName: string
): string {.compileTime.} =
  proc dirName(p: string): string =
    let s = p.replace('\\', '/')
    let idx = s.rfind('/')
    if idx >= 0: s[0 .. idx] else: ""

  proc baseName(p: string): string =
    let s = p.replace('\\', '/')
    let idx = s.rfind('/')
    if idx >= 0: s[idx + 1 .. ^1] else: s

  const
    StatefulTypes = [
      "CountTable", "Deque", "HeapQueue", "Atomic", "AtomicFlag",
      "Lock", "RLock", "Cond", "SysLock", "SysLockObj", "SysCond", "SysCondObj",
      "Channel", "Thread", "File",
    ]
    StatefulFiles = [
      "tables.nim", "deques.nim", "heapqueue.nim", "atomics.nim",
      "locks.nim", "rlocks.nim", "channels.nim", "channels_builtin.nim",
      "typedthreads.nim", "threads.nim", "syncio.nim", "system.nim", "syslocks.nim",
    ]

  let sysLibDir = dirName(bindSym("RootObj").lineInfoObj().filename)
  var curSym = baseSym
  var aliasSeen: seq[string]
  while true:
    if curSym.kind == nnkBracketExpr and curSym.len >= 1:
      curSym = curSym[0]
    if curSym.kind != nnkSym:
      break
    let aKey = symKey(curSym)
    if aKey in aliasSeen:
      break
    aliasSeen.add(aKey)
    let def = curSym.getImpl()
    let defNorm = def.lineInfoObj().filename.replace('\\', '/')
    let inStdlib = sysLibDir.len > 0 and defNorm.startsWith(sysLibDir)
    if inStdlib and $curSym in StatefulTypes and baseName(defNorm) in StatefulFiles:
      return statefulTypeErr(typeName)
    if def.kind == nnkTypeDef and def.len >= 1:
      if hasForbiddenObjPragma(declPragmas(def[0]), checkBitsize = false):
        return unionOrBitfieldErr(typeName)
      var seenDef: seq[string]
      let rDef = inspectObjForForbiddenPragmas(def, typeName, seenDef)
      if rDef.len > 0:
        return rDef
      if def.len >= 3:
        if def[2].kind in {nnkSym, nnkBracketExpr}:
          curSym = def[2]
          continue
        elif def[2].kind == nnkDistinctTy and def[2].len >= 1:
          curSym = def[2][0]
          continue
    break
  ""

template isUnsupportedStatefulType(T: typedesc): bool =
  ## Compile-time guard mirroring `StatefulTypes` above for direct type checks.
  T is CountTable or T is Deque or T is HeapQueue or
    T is Atomic or T is AtomicFlag or
    T is Lock or T is Cond or T is RLock or T is system.File or
    (when compileOption("threads"):
      T is Thread or (when declared(system.Channel): T is system.Channel else: false)
    else:
      false)

proc checkShadowedFields(
    n: NimNode, names: var seq[string], typeName: string
): string {.compileTime.} =
  ## Rejects inherited fields shadowed from another module, which would emit
  ## duplicate keys in a CBOR map.
  if n.isNil:
    return ""
  case n.kind
  of nnkIdentDefs:
    if n.len >= 2:
      for i in 0 ..< n.len - 2:
        let fn = nimIdentNormalize(codecFieldName(n[i]))
        if fn in names:
          return "cow/codec does not support shadowed inherited field name `" &
            fn & "` in `" & typeName & "`"
        names.add(fn)
  of nnkOfInherit:
    if n.len >= 1:
      let r = checkShadowedFields(codecBaseImpl(n), names, typeName)
      if r.len > 0:
        return r
  else:
    for ch in n:
      let r = checkShadowedFields(ch, names, typeName)
      if r.len > 0:
        return r
  ""

macro codecObjectError(T: typedesc): untyped =
  ## Returns `""` for a supported value object, or a compile-time error message
  ## for `{.union.}` / bitfield objects, stateful stdlib containers, or shadowed
  ## inherited field names.
  var tSym = getTypeImpl(T)
  if tSym.kind == nnkBracketExpr and tSym.len >= 2:
    tSym = tSym[1]
  while tSym.kind == nnkDistinctTy:
    tSym = getTypeImpl(tSym)
  let typeName = repr(T)

  let aliasErr = checkStatefulAndAliasPragmas(tSym, typeName)
  if aliasErr.len > 0:
    return newLit(aliasErr)

  let impl = codecTypeImpl(T)
  var seen: seq[string]
  let pragmaErr = inspectObjForForbiddenPragmas(impl, typeName, seen)
  if pragmaErr.len > 0:
    return newLit(pragmaErr)

  if impl.kind == nnkObjectTy:
    var fNames: seq[string]
    let dupErr = checkShadowedFields(impl, fNames, typeName)
    if dupErr.len > 0:
      return newLit(dupErr)

  newLit("")

proc codecCollectNames(n: NimNode, names: var seq[string], discOnly: bool) {.compileTime.} =
  ## Collects the field names of object implementation `n` (all branches and
  ## inherited fields). With `discOnly`, it collects only the discriminators.
  if n.isNil:
    return
  case n.kind
  of nnkIdentDefs:
    if not discOnly and n.len >= 2:
      for i in 0 ..< n.len - 2:
        names.add(codecFieldName(n[i]))
  of nnkRecCase:
    if n.len >= 1 and n[0].kind == nnkIdentDefs:
      for i in 0 ..< n[0].len - 2:
        names.add(codecFieldName(n[0][i]))
    for i in 1 ..< n.len:
      codecCollectNames(n[i], names, discOnly)
  of nnkOfBranch, nnkElse:
    # Only the last child holds fields. The other children are branch values.
    if n.len >= 1:
      codecCollectNames(n[^1], names, discOnly)
  of nnkOfInherit:
    if n.len >= 1:
      codecCollectNames(codecBaseImpl(n), names, discOnly)
  else:
    for ch in n:
      codecCollectNames(ch, names, discOnly)

proc codecNodeHasCase(n: NimNode): bool {.compileTime.} =
  ## Returns true when object implementation `n` (or an inherited base type)
  ## contains a `case` section.
  if n.isNil:
    return false
  case n.kind
  of nnkIdentDefs:
    return false
  of nnkRecCase:
    return true
  of nnkOfBranch, nnkElse:
    if n.len >= 1:
      return codecNodeHasCase(n[^1])
  of nnkOfInherit:
    if n.len >= 1:
      return codecNodeHasCase(codecBaseImpl(n))
  else:
    for ch in n:
      if codecNodeHasCase(ch):
        return true
  false

macro codecHasCase(T: typedesc): bool =
  ## Returns true when object `T` (or one of its base types) has a `case`
  ## section.
  let impl = codecTypeImpl(T)
  newLit(impl.kind == nnkObjectTy and codecNodeHasCase(impl))

macro isCodecDiscName(T: typedesc, name: static string): bool =
  ## Returns true when `name` is a discriminator of object `T`.
  let impl = codecTypeImpl(T)
  var names: seq[string]
  if impl.kind == nnkObjectTy:
    codecCollectNames(impl, names, discOnly = true)
  newLit(name in names)

macro codecAllFieldNames(T: typedesc): untyped =
  ## Returns an array of all field names of object `T`, also the fields of
  ## each `case` branch.
  let impl = codecTypeImpl(T)
  var names: seq[string]
  codecCollectNames(impl, names, discOnly = false)
  result = newNimNode(nnkBracket)
  for nm in names:
    result.add(newLit(nm))

macro countObjectFields(T: typedesc): int =
  ## Counts all declared and inherited fields of object `T`.
  let impl = codecTypeImpl(T)
  var names: seq[string]
  codecCollectNames(impl, names, discOnly = false)
  newLit(names.len)

macro codecEnumMembers(T: typedesc): untyped =
  ## Returns the array `[($member, member), ...]` of the declared members of
  ## enum `T`, in ascending order of the ordinal values.
  let impl = codecTypeImpl(T)
  result = newNimNode(nnkBracket)
  if impl.kind == nnkEnumTy:
    for i in 1 ..< impl.len:
      let ch = impl[i]
      let sym = if ch.kind == nnkEnumFieldDef: ch[0] else: ch
      result.add(nnkTupleConstr.newTree(prefix(sym, "$"), sym))

proc codecEnumNamesUnique[E](members: openArray[(string, E)]): bool {.compileTime.} =
  for i in 0 ..< members.len:
    for j in i + 1 ..< members.len:
      if members[i][0] == members[j][0]:
        return false
  true

proc sanitizeCodecTypeNode(n: NimNode): NimNode {.compileTime.} =
  ## Rewrites the `array[0 .. -1, E]` AST of `getTypeImpl` back to a valid
  ## `array[0, E]`, so a spliced type expression compiles on Nim 2.2.x and
  ## 2.4.x.
  if n.isNil:
    return n
  if n.kind == nnkBracketExpr and n.len == 3 and
      n[0].kind in {nnkSym, nnkIdent} and eqIdent(n[0], "array") and
      isEmptyArrayIndex(n[1]):
    return nnkBracketExpr.newTree(n[0], newLit(0), sanitizeCodecTypeNode(n[2]))
  if n.len == 0:
    return n
  result = copyNimNode(n)
  for ch in n:
    result.add(sanitizeCodecTypeNode(ch))

macro codecDistinctBaseType(T: typedesc): typedesc =
  ## Returns the exact nominal base type of `distinct` type `T`. It keeps
  ## generic instances (for example `distinct Table[K, V]`, `distinct
  ## Option[T]`, `distinct Opt[T]` or `distinct Deque[T]`) on Nim 2.2.x and
  ## 2.4.x.
  var impl = getTypeImpl(T)
  if impl.kind == nnkBracketExpr and impl.len >= 2 and eqIdent(impl[0], "typeDesc"):
    impl = impl[1]
  var cur = impl
  var seen: seq[string]
  while cur.kind == nnkSym:
    let key = symKey(cur)
    if key in seen:
      break
    seen.add(key)
    let def = cur.getImpl()
    if def.kind == nnkTypeDef and def.len >= 3:
      if def[2].kind == nnkDistinctTy and def[2].len >= 1:
        return sanitizeCodecTypeNode(def[2][0])
      elif def[2].kind in {nnkSym, nnkBracketExpr}:
        cur = def[2]
        continue
    break
  let ti = getTypeImpl(cur)
  if ti.kind == nnkDistinctTy and ti.len >= 1:
    return sanitizeCodecTypeNode(ti[0])
  error("cow/codec: not a distinct type: " & repr(T))

proc initCodecVal[T](): T {.inline, gcsafe.}

macro initObjOrTupleExpr(T: typedesc): untyped =
  let impl = codecTypeImpl(T)
  if impl.kind == nnkTupleTy:
    result = newNimNode(nnkTupleConstr)
    for ch in impl:
      if ch.kind == nnkIdentDefs and ch.len >= 2:
        let fType = sanitizeCodecTypeNode(ch[^2])
        for i in 0 ..< ch.len - 2:
          result.add(nnkExprColonExpr.newTree(
            ident($ch[i]),
            newCall(nnkBracketExpr.newTree(bindSym"initCodecVal", fType)),
          ))
    return
  if impl.kind == nnkTupleConstr:
    result = newNimNode(nnkTupleConstr)
    for ch in impl:
      result.add(newCall(nnkBracketExpr.newTree(bindSym"initCodecVal", sanitizeCodecTypeNode(ch))))
    return
  proc collectFields(n: NimNode, outF: var seq[(string, NimNode)]) =
    if n.isNil: return
    case n.kind
    of nnkIdentDefs:
      if n.len >= 2:
        let fType = sanitizeCodecTypeNode(n[^2])
        for i in 0 ..< n.len - 2:
          outF.add((codecFieldName(n[i]), fType))
    of nnkOfInherit:
      if n.len >= 1:
        collectFields(codecBaseImpl(n), outF)
    else:
      for ch in n:
        collectFields(ch, outF)
  var flds: seq[(string, NimNode)]
  collectFields(impl, flds)
  result = newNimNode(nnkObjConstr)
  result.add(T)
  for (fn, ft) in flds:
    result.add(nnkExprColonExpr.newTree(
      ident(fn),
      newCall(nnkBracketExpr.newTree(bindSym"initCodecVal", ft)),
    ))

proc optNoneOf[A](_: typedesc[Opt[A]]): Opt[A] {.inline, gcsafe, raises: [].} =
  ## A zero `Opt[A]` (`Result[A, void]`) has `oResultPrivate == false`, avoiding
  ## Nim's `requiresInit` check on the inactive payload when `A` combines `Opt`
  ## with non-zero `range` fields.
  discard

proc optionNoneOf[A](_: typedesc[Option[A]]): Option[A] {.inline, gcsafe, raises: [].} =
  ## A zero `Option[A]` has `has == false` (`none(A)`), avoiding `requiresInit`
  ## checks when `A` combines `Opt` with non-zero `range` fields.
  discard

proc initCodecArray[I, E](_: typedesc[array[I, E]]): array[I, E] {.inline, gcsafe.} =
  when len(array[I, E]) > 0:
    for i in low(I) .. high(I):
      result[i] = initCodecVal[E]()

proc codecTypeInfoV2[T](x: T): pointer {.magic: "GetTypeInfoV2", noSideEffect.}

proc codecOffsetOf(x: typed): int {.magic: "OffsetOf", noSideEffect, compileTime.}
  ## Byte offset of field access `x` within its enclosing object.

macro hasObjectMType(T: typedesc): bool =
  ## True iff object type `T` carries a runtime `m_type` (`PNimTypeV2`) header
  ## at offset 0 (its root ancestor is marked `{.inheritable.}` without `{.pure.}`).
  ## Callers short-circuit `T is RootObj` first.
  let ti = T.getTypeImpl()
  let innerImpl = if ti.kind == nnkBracketExpr and ti.len >= 2: ti[1].getTypeImpl() else: ti
  if innerImpl.kind != nnkObjectTy:
    return newLit(false)
  let inh = innerImpl[1]
  if inh.kind == nnkOfInherit and inh.len > 0:
    return newCall(bindSym"hasObjectMType", newCall(bindSym"typeof", sanitizeCodecTypeNode(inh[0])))
  let gt = T.getType()
  var rootSym = if gt.kind == nnkBracketExpr and gt.len >= 2: gt[1] else: gt
  var seen: seq[string]
  while true:
    if rootSym.kind == nnkBracketExpr and rootSym.len > 0:
      rootSym = rootSym[0]
    if rootSym.kind != nnkSym:
      return newLit(false)
    let k = symKey(rootSym)
    if k in seen:
      return newLit(false)
    seen.add(k)
    let def = rootSym.getImpl()
    if def.kind != nnkTypeDef or def.len < 3:
      return newLit(false)
    if def[2].kind in {nnkSym, nnkBracketExpr}:
      rootSym = def[2]
      continue
    let pragmas = declPragmas(def[0])
    let rhs = def[2]
    let objPragmas = if rhs.kind == nnkObjectTy and rhs.len > 0: rhs[0] else: newEmptyNode()
    if hasPragmaIdent(pragmas, "pure") or hasPragmaIdent(objPragmas, "pure"):
      return newLit(false)
    return newLit(hasPragmaIdent(pragmas, "inheritable") or hasPragmaIdent(objPragmas, "inheritable"))

proc zeroCodecObj[T](): T {.inline, gcsafe.} =
  ## Returns a `T` with all bytes zero. A `T` that carries runtime type info
  ## (`RootObj` or `{.inheritable.}` without `{.pure.}`) also gets its type
  ## header (`m_type`) with no heap allocation. Each `string`, `seq` and
  ## table field is empty, and each `case` section selects the branch of the
  ## zero discriminator.
  var slot {.align: alignof(T).}: array[sizeof(T), byte]
  var res = move(cast[ptr T](addr slot[0])[])
  when T is RootObj or hasObjectMType(T):
    # Write the exact `PNimTypeV2` with no `[UnsafeDefault]` and no
    # `[ProveInit]` warnings for private objects of other modules.
    cast[ptr pointer](addr res)[] = codecTypeInfoV2(res)
  res

template codecSetDiscriminator(obj, field, value: typed) =
  ## Writes the discriminator `field` of the zero object `obj` directly.
  ##
  ## Nim refuses a checked assignment that changes the branch, and its
  ## `uncheckedAssign` does not compile for a `range` discriminator. The
  ## memory of each branch is still zero at this point, so a direct write
  ## selects the new branch safely.
  const discOffset = codecOffsetOf(field)
  static:
    doAssert discOffset >= 0 and
      discOffset + sizeof(typeof(value)) <= sizeof(typeof(obj))
  var discVal = value
  copyMem(cast[pointer](cast[uint](addr obj) + uint(discOffset)), addr discVal, sizeof(discVal))
  doAssert field == value, "cow/codec: discriminator layout mismatch"

proc hasValidZeroDefault[T](): bool {.compileTime.}

proc initCodecVal[T](): T {.inline, gcsafe.} =
  ## Returns the value that a missing field of type `T` gets. It is the zero
  ## value of `T`, or `low(T)` for a range that does not hold zero.
  when T is range:
    when hasValidZeroDefault[T]():
      when T is enum:
        T(0)
      else:
        T(default(rangeBase(T)))
    else:
      low(T)
  elif T is Opt:
    optNoneOf(T)
  elif T is Option:
    optionNoneOf(T)
  elif T is distinct:
    T(initCodecVal[codecDistinctBaseType(T)]())
  elif T is array:
    initCodecArray(T)
  elif T is object or T is tuple:
    when T is object and codecHasCase(T):
      # The discriminators stay zero. Nim requires `low == 0` for a
      # discriminator, so zero is always a valid discriminator value.
      var res = zeroCodecObj[T]()
      for fname, f in fieldPairs(res):
        when not isCodecDiscName(T, fname):
          f = initCodecVal[typeof(f)]()
      res
    elif compiles(initObjOrTupleExpr(T)):
      initObjOrTupleExpr(T)
    elif sizeof(T) == 0:
      default(T)
    else:
      var res = zeroCodecObj[T]()
      for f in fields(res):
        f = initCodecVal[typeof(f)]()
      res
  else:
    default(T)

macro isZeroLenArray(T: typedesc): bool =
  ## Detects `array[0, E]`, `distinct array[0, E]` and nested zero-length
  ## arrays (`array[N, array[0, E]]`) on Nim 2.2.x and 2.4.x.
  proc checkArr(n: NimNode, seen: var seq[string]): bool =
    if n.isNil:
      return false
    var cur = n
    if cur.kind == nnkBracketExpr and cur.len >= 2 and eqIdent(cur[0], "typeDesc"):
      cur = cur[1]
    while cur.kind == nnkSym:
      let k = symKey(cur)
      if k in seen:
        return false
      seen.add(k)
      let def = cur.getImpl()
      if def.kind == nnkTypeDef and def.len >= 3:
        if def[2].kind == nnkDistinctTy and def[2].len >= 1:
          cur = def[2][0]
          continue
        elif def[2].kind in {nnkSym, nnkBracketExpr}:
          cur = def[2]
          continue
      cur = getTypeImpl(cur)
      break
    if cur.kind == nnkDistinctTy and cur.len >= 1:
      return checkArr(cur[0], seen)
    if cur.kind == nnkBracketExpr and cur.len == 3 and
        cur[0].kind in {nnkSym, nnkIdent} and eqIdent(cur[0], "array"):
      let idx = cur[1]
      if isEmptyArrayIndex(idx) or (idx.kind in nnkIntLit .. nnkUInt64Lit and idx.intVal == 0):
        return true
      return checkArr(cur[2], seen)
    false
  var seen: seq[string]
  newLit(checkArr(getTypeImpl(T), seen))

proc minWireBytes[T](): int {.compileTime.}

proc arrayMinWire[I, E](_: typedesc[array[I, E]]): int {.compileTime.} =
  when E is byte and E isnot range:
    1 + len(array[I, E])
  else:
    1 + len(array[I, E]) * minWireBytes[E]()

macro sumTupleMinWire(T: typedesc): int =
  ## Sums `minWireBytes[FieldType]()` across all fields of tuple `T`.
  let impl = codecTypeImpl(T)
  var fTypes: seq[NimNode]
  for ch in impl:
    if ch.kind == nnkIdentDefs and ch.len >= 2:
      for i in 0 ..< ch.len - 2:
        fTypes.add(sanitizeCodecTypeNode(ch[^2]))
    elif impl.kind == nnkTupleConstr:
      fTypes.add(sanitizeCodecTypeNode(ch))
  result = newLit(0)
  for ft in fTypes:
    result = infix(result, "+", newCall(nnkBracketExpr.newTree(bindSym"minWireBytes", ft)))

proc minWireBytes[T](): int {.compileTime.} =
  ## Returns a lower bound of the CBOR size of any valid value of type `T`.
  ## Each CBOR item has at least 1 byte. A float has at least 3 bytes,
  ## because the decoder accepts a half float. The recursion stops at each
  ## variable-length container, so a recursive `object -> seq[object]` type
  ## terminates.
  when T is distinct:
    minWireBytes[codecDistinctBaseType(T)]()
  elif T is float32 or T is float64:
    3
  elif T is Time or T is Duration:
    6 # A 3-byte tag head, a 1-byte array head and two 1-byte integers.
  elif T is array:
    arrayMinWire(T)
  elif T is tuple:
    1 + sumTupleMinWire(T)
  else:
    1

proc codecBranchHasZero(v: NimNode): NimNode {.compileTime.} =
  ## Returns an expression that is true when the `of` value `v` (a literal or
  ## a range) holds the ordinal value 0.
  proc ordOf(x: NimNode): NimNode =
    newCall(bindSym"int64", newCall(bindSym"ord", x))
  if v.kind == nnkRange and v.len == 2:
    infix(infix(ordOf(v[0]), "<=", newLit(0'i64)), "and", infix(ordOf(v[1]), ">=", newLit(0'i64)))
  elif v.kind == nnkInfix and v.len == 3 and eqIdent(v[0], ".."):
    infix(infix(ordOf(v[1]), "<=", newLit(0'i64)), "and", infix(ordOf(v[2]), ">=", newLit(0'i64)))
  elif v.kind == nnkCurly:
    var r = newLit(false)
    for ch in v:
      r = infix(r, "or", codecBranchHasZero(ch))
    r
  else:
    infix(ordOf(v), "==", newLit(0'i64))

proc codecZeroValidExpr(n: NimNode): NimNode {.compileTime.} =
  ## Returns an expression that is true when the zero value of each field in
  ## object implementation `n` is valid. For a `case` section, only the
  ## fields of the branch of the zero discriminator count.
  if n.isNil:
    return newLit(true)
  case n.kind
  of nnkIdentDefs:
    result = newLit(true)
    if n.len >= 2:
      let fType = sanitizeCodecTypeNode(n[^2])
      for i in 0 ..< n.len - 2:
        result = infix(result, "and", newCall(nnkBracketExpr.newTree(bindSym"hasValidZeroDefault", fType)))
  of nnkRecCase:
    result = codecZeroValidExpr(n[0])
    var anyOfHasZero = newLit(false)
    for i in 1 ..< n.len:
      let br = n[i]
      if br.kind == nnkOfBranch:
        var hasZero = newLit(false)
        for j in 0 ..< br.len - 1:
          hasZero = infix(hasZero, "or", codecBranchHasZero(br[j]))
        anyOfHasZero = infix(anyOfHasZero, "or", hasZero)
        result = infix(result, "and", infix(prefix(hasZero, "not"), "or", codecZeroValidExpr(br[^1])))
      elif br.kind == nnkElse:
        result = infix(result, "and", infix(anyOfHasZero, "or", codecZeroValidExpr(br[^1])))
  of nnkOfInherit:
    result = if n.len >= 1: codecZeroValidExpr(codecBaseImpl(n)) else: newLit(true)
  else:
    result = newLit(true)
    for ch in n:
      result = infix(result, "and", codecZeroValidExpr(ch))

macro allObjectFieldsHaveZeroDefault(T: typedesc): bool =
  let impl = codecTypeImpl(T)
  if impl.kind == nnkTupleConstr:
    result = newLit(true)
    for ch in impl:
      result = infix(result, "and",
        newCall(nnkBracketExpr.newTree(bindSym"hasValidZeroDefault", sanitizeCodecTypeNode(ch))))
  else:
    result = codecZeroValidExpr(impl)

macro enumHasZeroOrd(T: typedesc): bool =
  ## Returns true when enum `T` (regular or holey, also with negative values,
  ## tuples, consts or expressions) has a member with ordinal 0.
  let impl = codecTypeImpl(T)
  result = newLit(false)
  if impl.kind == nnkEnumTy:
    for i in 1 ..< impl.len:
      let ch = impl[i]
      let sym = if ch.kind == nnkEnumFieldDef: ch[0] else: ch
      let cmp = infix(
        newCall(bindSym"int64", newCall(bindSym"ord", sym)),
        "==",
        newLit(0'i64),
      )
      result = infix(result, "or", cmp)

proc arrayHasValidZeroDefault[I, E](_: typedesc[array[I, E]]): bool {.compileTime.} =
  when len(array[I, E]) == 0:
    true
  else:
    hasValidZeroDefault[E]()

proc hasValidZeroDefault[T](): bool {.compileTime.} =
  ## Returns true when the zero value of `T` is a valid value of `T`. Thus a
  ## new field that older payloads do not have can get its zero value with no
  ## break of a subrange or holey enum rule.
  when T is bool:
    false >= bool(low(T)) and false <= bool(high(T))
  elif T is char:
    '\0' >= low(T) and '\0' <= high(T)
  elif T is SomeSignedInt:
    0'i64 >= int64(low(T)) and 0'i64 <= int64(high(T))
  elif T is SomeUnsignedInt:
    0'u64 >= uint64(low(T)) and 0'u64 <= uint64(high(T))
  elif T is float32:
    when T is range:
      0.0'f32 >= float32(low(T)) and 0.0'f32 <= float32(high(T))
    else:
      true
  elif T is float64:
    when T is range:
      0.0'f64 >= float64(low(T)) and 0.0'f64 <= float64(high(T))
    else:
      true
  elif T is enum:
    when T is range:
      int64(ord(low(T))) <= 0'i64 and int64(ord(high(T))) >= 0'i64
    else:
      enumHasZeroOrd(T)
  elif T is string or T is seq or T is set or T is Option or T is Opt or
      T is Table or T is OrderedTable or T is HashSet or T is OrderedSet:
    true
  elif T is array:
    arrayHasValidZeroDefault(T)
  elif T is distinct:
    hasValidZeroDefault[codecDistinctBaseType(T)]()
  elif T is object or T is tuple:
    allObjectFieldsHaveZeroDefault(T)
  else:
    false

proc codecNullable[T](): bool {.compileTime.} =
  ## Returns true when `null` is a valid encoding of `T`, so `some(x)` of `T`
  ## needs tag `cborTagSome`.
  when T is Option or T is Opt:
    true
  elif T is distinct:
    codecNullable[codecDistinctBaseType(T)]()
  else:
    false

proc containsNan[T](val: T): bool {.gcsafe, raises: [].} =
  ## Returns true when `val` holds an IEEE-754 `NaN` at any depth. It also
  ## finds a `NaN` in a `seq[float]`, where `seq.==` can stop early on the
  ## same pointer. It is the constant `false` for each non-float scalar type.
  when T is float32 or T is float64:
    not (val == val)
  elif T is bool or T is char or T is SomeInteger or T is enum or T is string or T is set:
    false
  elif T is seq or T is array:
    for item in val:
      if containsNan(item):
        return true
    false
  elif T is Option or T is Opt:
    if val.isSome:
      containsNan(val.get())
    else:
      false
  elif T is Table or T is OrderedTable:
    for k, v in val.pairs:
      if containsNan(k) or containsNan(v):
        return true
    false
  elif T is HashSet or T is OrderedSet:
    for item in val.items:
      if containsNan(item):
        return true
    false
  elif T is distinct:
    containsNan(codecDistinctBaseType(T)(val))
  elif T is object or T is tuple:
    for f in fields(val):
      if containsNan(f):
        return true
    false
  else:
    false

proc codecTimeParts[T: Time | Duration](v: T): (int64, int64) {.inline.} =
  ## Returns the `(seconds, nanosecond)` fields of `v`. The nanosecond part
  ## is always in `0 ..< 1_000_000_000`.
  for name, f in fieldPairs(v):
    when name == "seconds":
      result[0] = int64(f)
    elif name == "nanosecond":
      result[1] = int64(f)
    else:
      {.error: "cow/codec: unexpected field `" & name & "` in a std/times type".}
