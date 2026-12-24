## Ergonomic sugar layer for `nim-cow` (scoped RAII blocks, map operators, and
## MVCC iterators).
##
## `import cow/sugar` re-exports `cow`, serving as the single import for
## scripts and applications. Every operation in `cow/sugar` wraps the
## non-raising `Result[T, CowError]` core in a typed `CowException`
## (`err*: CowError`), keeping the core 100% deterministic and `{.raises: [].}`
## while giving application code an idiomatic Nim surface:
##
## .. code-block:: nim
##   import cow/sugar
##
##   withVolume(vol, "barn"):
##     vol["eggs"] = "6"
##
##   withVolume(vol, "barn"):
##     echo vol["eggs"]
##
## The core verbs that return a `Result` keep their names (`del`, `sync`,
## `compact`). Call `unwrapOrRaise` on their result to raise `CowException`
## (`vol.sync().unwrapOrRaise()`). `cow/sugar` adds a name only where it
## changes the error contract: `vol.delete(k)` and `col.delete(pk)` raise
## `CowException`.

import std/macros
import results
import ../cow

export cow

type
  CowException* = object of CatchableError
    ## Exception raised by `cow/sugar` helpers when an underlying `Result` fails.
    ## Inspect `err.kind` (`CowErrorKind`) to handle specific error classes.
    err*: CowError

proc newCowException*(e: CowError): ref CowException {.noinline, gcsafe, raises: [].} =
  ## Constructs a `CowException` carrying `e`.
  result = newException(CowException, $e)
  result.err = e

proc raiseCow*(e: CowError) {.noinline, gcsafe, raises: [CowException].} =
  ## Raises `CowException` carrying `e`.
  raise newCowException(e)

proc unwrapOrRaise*[T](r: Result[T, CowError]): T {.inline, gcsafe, raises: [CowException].} =
  ## Unwraps `r` or raises `CowException`.
  if r.isErr:
    raiseCow(r.error)
  r.value

proc unwrapOrRaise*(r: Result[void, CowError]) {.inline, gcsafe, raises: [CowException].} =
  ## Checks `r` or raises `CowException`.
  if r.isErr:
    raiseCow(r.error)

# --- Scoped RAII macros (work at top level and inside procs) -----------------
# Note: these macros wrap generated code in `if true:` instead of `block:` so
# macro-local bindings stay lexically scoped without introducing an anonymous
# `block:` break target that would swallow a caller's unlabeled `break`.

proc trackHandlers(
    n, flagSym: NimNode, handled: var seq[NimNode], inHandler = false
): NimNode {.compileTime.} =
  ## Rewrites `n` (without descending into nested routine bodies) so
  ## `buildScopedStore` distinguishes a raise from an early `return`/`break`
  ## inside both outer and body-local `except` handlers without widening `{.raises.}`.
  if n.kind in {
      nnkProcDef, nnkFuncDef, nnkMethodDef, nnkIteratorDef, nnkConverterDef,
      nnkLambda, nnkDo, nnkTemplateDef, nnkMacroDef
  }:
    return n
  if n.kind == nnkRaiseStmt and (inHandler or n.len == 0 or n[0].kind == nnkEmpty):
    return newStmtList(newAssignment(flagSym, newLit(true)), n)
  let isHandler = n.kind == nnkExceptBranch
  result = copyNimNode(n)
  for child in n:
    result.add(trackHandlers(child, flagSym, handled, inHandler or isHandler))
  if isHandler:
    let excVar = genSym(nskVar, "cowHandledExc")
    handled.add(excVar)
    result[^1] = newStmtList(
      newAssignment(excVar, newCall(bindSym("getCurrentException"))),
      newAssignment(flagSym, newLit(false)),
      result[^1],
    )

proc forgetHandledBeforeRaise(
    n, flagSym, prevExcSym: NimNode, handled: openArray[NimNode]
): NimNode {.compileTime.} =
  ## Rewrites every `raise x` outside every `except` branch so re-raising an
  ## old exception object is not mistaken for an early `return`:
  ## * Clears remembered body-local `handled` exception variables.
  ## * Sets `flagSym` if `x` is the exact exception object active on entry
  ##   (`prevExcSym`), so `raise e` of an outer handler discards writes like a
  ##   bare `raise`.
  if n.kind in {
      nnkProcDef, nnkFuncDef, nnkMethodDef, nnkIteratorDef, nnkConverterDef,
      nnkLambda, nnkDo, nnkTemplateDef, nnkMacroDef, nnkExceptBranch
  }:
    return n
  if n.kind == nnkRaiseStmt:
    if n.len == 0 or n[0].kind == nnkEmpty:
      return n
    result = newStmtList()
    for h in handled:
      # Use `reset(h)` instead of `h = nil`: Nim 2.2 `--mm:arc` can elide
      # `=sink` on a direct nil assignment after a loop `try`/`except`, leaking
      # the saved `ref Exception`.
      result.add(newCall(bindSym("reset"), h))
    let raisedSym = genSym(nskLet, "cowRaised")
    let ptrType = bindSym("pointer")
    result.add(newLetStmt(raisedSym, n[0]))
    result.add(newIfStmt((
      infix(
        newTree(nnkCast, ptrType, raisedSym),
        "==",
        newTree(nnkCast, ptrType, prevExcSym),
      ),
      newStmtList(newAssignment(flagSym, newLit(true))),
    )))
    result.add(newTree(nnkRaiseStmt, raisedSym))
    return
  result = copyNimNode(n)
  for child in n:
    result.add(forgetHandledBeforeRaise(child, flagSym, prevExcSym, handled))

proc buildScopedStore(
    storeIdent: NimNode,
    openSym: NimNode,
    closeSym: NimNode,
    closeCheckedSym: NimNode,
    unwrapSym: NimNode,
    args: NimNode,
): NimNode =
  if args.len < 1:
    error("expected a body block", storeIdent)
  let bareRaisedSym = genSym(nskVar, "cowBareRaised")
  let prevExcSym = genSym(nskLet, "cowPrevExc")
  var handled: seq[NimNode]
  let tracked = trackHandlers(args[^1], bareRaisedSym, handled)
  let body = forgetHandledBeforeRaise(tracked, bareRaisedSym, prevExcSym, handled)
  var openCall = newCall(openSym)
  for i in 0 ..< args.len - 1:
    openCall.add(args[i])
  let curExcSym = bindSym("getCurrentException")
  let normalExitSym = genSym(nskVar, "cowNormalExit")
  var handledDecls = newStmtList()
  var noNewExc = infix(newCall(curExcSym), "==", prevExcSym)
  for h in handled:
    handledDecls.add(
      newTree(nnkVarSection, newIdentDefs(h, newTree(nnkRefTy, bindSym("Exception"))))
    )
    noNewExc = infix(noNewExc, "or", infix(newCall(curExcSym), "==", h))
  quote do:
    if true:
      let `storeIdent` = `unwrapSym`(`openCall`)
      let `prevExcSym` = `curExcSym`()
      var `normalExitSym` = false
      var `bareRaisedSym` = false
      `handledDecls`
      try:
        if true:
          `body`
        `normalExitSym` = true
      finally:
        if `normalExitSym` or (not `bareRaisedSym` and `noNewExc`):
          `unwrapSym`(`closeCheckedSym`(`storeIdent`))
        else:
          `closeSym`(`storeIdent`)

macro withVolume*(vol: untyped, args: varargs[untyped]): untyped =
  ## Opens the disk `Volume` in a directory, binds it to `vol`, and runs the
  ## trailing block. Arguments before the block are forwarded to `openVolume`
  ## (directory path, plus an optional `VolumeConfig`).
  ##
  ## On a normal exit (including an early `return` or `break`), closes with
  ## `closeChecked(vol)` to flush and sync buffered writes, raising
  ## `CowException` on failure. If the block raises, closes with
  ## `closeDiscard(vol)` so buffered `durManual` writes are dropped and the
  ## original exception propagates.
  ##
  ## .. code-block:: nim
  ##   withVolume(vol, "barn"):
  ##     vol["eggs"] = "6"
  ##
  ##   withVolume(vol, "barn", VolumeConfig(durability: durManual)):
  ##     vol["eggs"] = "6"
  buildScopedStore(
    vol,
    bindSym("openVolume"),
    bindSym("closeDiscard"),
    bindSym("closeChecked"),
    bindSym("unwrapOrRaise"),
    args,
  )

macro withMemoryVolume*(vol: untyped, args: varargs[untyped]): untyped =
  ## Opens a RAM `Volume` with `openMemoryVolume`, binds it to `vol`, runs
  ## the trailing block, and frees its C memory on every exit path. An
  ## optional `VolumeConfig` before the block goes to `openMemoryVolume`. The
  ## default `durMemory` keeps no WAL, for off-GC Copy-on-Write shared memory
  ## across OS threads.
  ##
  ## .. code-block:: nim
  ##   withMemoryVolume(vol):
  ##     vol["tick"] = "1"
  buildScopedStore(
    vol,
    bindSym("openMemoryVolume"),
    bindSym("closeDiscard"),
    bindSym("closeChecked"),
    bindSym("unwrapOrRaise"),
    args,
  )

macro withSegmentStore*(segs: untyped, args: varargs[untyped]): untyped =
  ## Opens the `SegmentStore` in a directory, binds it to `segs`, runs the
  ## trailing block, and guarantees cleanup on every exit path
  ## (`closeChecked()` on normal exit, `close()` on exception without masking
  ## the body's error). The arguments before the block go to
  ## `openSegmentStore` (the directory, then an optional
  ## `SegmentStoreConfig`).
  buildScopedStore(
    segs,
    bindSym("openSegmentStore"),
    bindSym("close"),
    bindSym("closeChecked"),
    bindSym("unwrapOrRaise"),
    args,
  )

macro withMemorySegmentStore*(segs: untyped, args: varargs[untyped]): untyped =
  ## Opens a RAM `SegmentStore` with `openMemorySegmentStore`, binds it to
  ## `segs`, runs the trailing block, and frees its C memory on every exit
  ## path, like `withSegmentStore`. An optional `SegmentStoreConfig` before
  ## the block goes to `openMemorySegmentStore`.
  buildScopedStore(
    segs,
    bindSym("openMemorySegmentStore"),
    bindSym("close"),
    bindSym("closeChecked"),
    bindSym("unwrapOrRaise"),
    args,
  )

macro withSnapshot*(vol: typed, snap: untyped, body: untyped): untyped =
  ## Takes an O(1) Copy-on-Write snapshot bound to `snap`, runs `body`, and
  ## guarantees `releaseSnapshot(snap)` in `finally`.
  let vRef = genSym(nskLet, "vRef")
  let snapSym = bindSym("snapshot")
  let relSym = bindSym("releaseSnapshot")
  let unwrapSym = bindSym("unwrapOrRaise")
  quote do:
    if true:
      let `vRef` = `vol`
      let `snap` = `unwrapSym`(`snapSym`(`vRef`))
      try:
        `body`
      finally:
        discard `relSym`(`vRef`, `snap`)

proc buildScopedCursor(
    openSym: NimNode, vol: NimNode, cur: NimNode, fixedArgs: openArray[NimNode], args: NimNode
): NimNode {.compileTime.} =
  if args.len < 1:
    error("expected a body block", cur)
  let body = args[^1]
  let vRef = genSym(nskLet, "vRef")
  let closeSym = bindSym("close")
  let unwrapSym = bindSym("unwrapOrRaise")
  var callNode = newCall(openSym, vRef)
  for a in fixedArgs:
    callNode.add(a)
  for i in 0 ..< args.len - 1:
    callNode.add(args[i])
  quote do:
    if true:
      let `vRef` = `vol`
      let `cur` = `unwrapSym`(`callNode`)
      try:
        `body`
      finally:
        `closeSym`(`cur`)

macro withCursor*(vol: typed, cur: untyped, args: varargs[untyped]): untyped =
  ## Opens an MVCC `VolumeCursor` bound to `cur`, runs the trailing block, and
  ## guarantees `cur.close()` in `finally`. Optional arguments before the block
  ## (e.g., `reverse = true`) are forwarded to `openCursor`.
  buildScopedCursor(bindSym("openCursor"), vol, cur, [], args)

macro withPrefixCursor*(
    vol: typed, prefix: string, cur: untyped, args: varargs[untyped]
): untyped =
  ## Opens a prefix-bounded MVCC `VolumeCursor` bound to `cur` and guarantees
  ## `cur.close()` in `finally`. Optional arguments before the block (e.g.,
  ## `reverse = true`) are forwarded to `openPrefixCursor`.
  buildScopedCursor(bindSym("openPrefixCursor"), vol, cur, [prefix], args)

macro withCursorAt*(
    vol: typed, snap: typed, cur: untyped, args: varargs[untyped]
): untyped =
  ## Opens an MVCC `VolumeCursor` over existing snapshot `snap` bound to `cur`,
  ## runs the trailing block, and guarantees `cur.close()` in `finally`.
  ## Optional arguments before the block (e.g., `reverse = true`) are
  ## forwarded to `openCursorAt`.
  buildScopedCursor(bindSym("openCursorAt"), vol, cur, [snap], args)

macro withPrefixCursorAt*(
    vol: typed, snap: typed, prefix: string, cur: untyped, args: varargs[untyped]
): untyped =
  ## Opens a prefix-bounded MVCC `VolumeCursor` over existing snapshot `snap`
  ## bound to `cur`, and guarantees `cur.close()` in `finally`. Optional
  ## arguments before the block are forwarded to `openPrefixCursorAt`.
  buildScopedCursor(bindSym("openPrefixCursorAt"), vol, cur, [snap, prefix], args)

macro withBatch*(vol: typed, batch: untyped, args: varargs[untyped]): untyped =
  ## Creates a `WriteBatch` bound to `batch`, runs the trailing block, and
  ## commits the batch atomically when the block finishes normally. If the block
  ## raises or exits early (`return`/`break`), the batch is discarded untouched.
  ## Optional arguments before the block (e.g., `flushNow = true`, `sync = false`)
  ## are forwarded to `commit`.
  if args.len < 1:
    error("expected a body block", batch)
  let body = args[^1]
  let vRef = genSym(nskLet, "vRef")
  let wbSym = bindSym("WriteBatch")
  let commitSym = bindSym("commit")
  let unwrapSym = bindSym("unwrapOrRaise")
  var callNode = newCall(commitSym, vRef, batch)
  for i in 0 ..< args.len - 1:
    callNode.add(args[i])
  quote do:
    if true:
      let `vRef` = `vol`
      var `batch`: `wbSym`
      if true:
        `body`
      `unwrapSym`(`callNode`)

macro withTx*(vol: typed, tx: untyped, args: varargs[untyped]): untyped =
  ## Runs the trailing block inside an optimistic serializable MVCC `VolumeTx`
  ## bound to `tx`, automatically retrying up to `maxRetries` times (default 16)
  ## on `cowVersionMismatch` conflicts.
  ##
  ## Optional keyword arguments before the body block:
  ## * `maxRetries = 16`
  ## * `flushNow = false`
  ## * `sync = true`
  ##
  ## A post-commit hook error (for example `cowVersionMismatch` from `onWrite`)
  ## never runs the body again, because the writes are already applied.
  ##
  ## Exits cleanly without committing if the body raises an exception or exits
  ## early (`return` / `break` / `continue`). Because `withTx` expands to a
  ## retry loop, a bare `break` or `continue` aborts the transaction once; use
  ## a labeled `break outer` to break an enclosing loop.
  if args.len < 1:
    error("expected a body block", tx)
  let body = args[^1]
  let vRef = genSym(nskLet, "vRef")
  let maxRetSym = genSym(nskLet, "maxRet")
  let attemptSym = genSym(nskVar, "txAttempt")
  let keepGoingSym = genSym(nskVar, "txKeepGoing")
  let committedSym = genSym(nskVar, "txCommitted")
  let errVarSym = genSym(nskLet, "txErr")
  let excSym = genSym(nskLet, "txExc")
  let beginTxSym = bindSym("beginTx")
  let commitSym = bindSym("commit")
  let abortSym = bindSym("abort")
  let txCommittedSym = bindSym("committed")
  let unwrapSym = bindSym("unwrapOrRaise")
  let raiseCowSym = bindSym("raiseCow")
  let cowExcSym = bindSym("CowException")
  let verMisSym = bindSym("cowVersionMismatch")
  let invArgSym = bindSym("cowInvalidArg")
  let cowErrSym = bindSym("cowErr")

  var maxRetriesExpr = newLit(16)
  var commitCall = newCall(commitSym, tx)
  for i in 0 ..< args.len - 1:
    let a = args[i]
    if a.kind == nnkExprEqExpr and a[0].kind in {nnkIdent, nnkSym} and eqIdent(a[0], "maxRetries"):
      maxRetriesExpr = a[1]
    else:
      commitCall.add(a)

  quote do:
    if true:
      let `vRef` = `vol`
      let `maxRetSym` = `maxRetriesExpr`
      if `maxRetSym` < 0:
        `raiseCowSym`(`cowErrSym`(`invArgSym`, "negative maxRetries"))
      var `attemptSym` = 0
      var `keepGoingSym` = true
      while `keepGoingSym` and `attemptSym` <= `maxRetSym`:
        `keepGoingSym` = false
        let `tx` = `unwrapSym`(`beginTxSym`(`vRef`))
        var `committedSym` = false
        try:
          if true:
            `body`
          let `errVarSym` = `commitCall`
          if `errVarSym`.isOk:
            `committedSym` = true
          elif `errVarSym`.error.kind == `verMisSym` and not `txCommittedSym`(`tx`) and
              `attemptSym` < `maxRetSym`:
            `keepGoingSym` = true
            inc `attemptSym`
          else:
            `raiseCowSym`(`errVarSym`.error)
        except `cowExcSym` as `excSym`:
          # Retry only a conflict found before the commit applied the writes.
          if `excSym`.err.kind == `verMisSym` and not `txCommittedSym`(`tx`) and
              `attemptSym` < `maxRetSym`:
            `keepGoingSym` = true
            inc `attemptSym`
          else:
            raise
        finally:
          if not `committedSym`:
            `abortSym`(`tx`)

# --- Volume map-like operators ------------------------------------------------

proc `[]=`*(v: Volume, key: CowKey, val: string) {.gcsafe, raises: [CowException].} =
  ## Stores string `val` under `key`, raising `CowException` on error.
  unwrapOrRaise(v.put(key, val))

proc `[]=`*(
    v: Volume, key: CowKey, val: openArray[byte]
) {.gcsafe, raises: [CowException].} =
  ## Stores raw byte slice `val` under `key`, raising `CowException` on error.
  unwrapOrRaise(v.put(key, val))

proc `[]`*(v: Volume, key: CowKey): string {.gcsafe, raises: [CowException].} =
  ## Atomically reads `key` as a string (verifying CRC32C), raising `CowException`
  ## if missing or corrupted.
  unwrapOrRaise(v.readString(key))

proc `[]`*(
    v: Volume, snap: SnapId, key: CowKey
): string {.gcsafe, raises: [CowException].} =
  ## Reads `key` as a string from frozen MVCC snapshot `snap`.
  unwrapOrRaise(v.readStringAt(snap, key))

proc getOrDefault*(
    v: Volume, key: CowKey, default = ""
): string {.gcsafe, raises: [CowException].} =
  ## Reads `key` as a string, returning `default` if `key` is absent (`cowNotFound`).
  ## Real errors (`cowBitRot`, `cowClosed`, etc.) still raise `CowException`.
  let r = v.readString(key)
  if r.isErr:
    if r.error.kind == cowNotFound:
      return default
    raiseCow(r.error)
  r.value

proc contains*(v: Volume, key: CowKey): bool {.inline, gcsafe, raises: [CowException].} =
  ## Returns `true` if `key` currently exists in `v` (`key in v`), raising
  ## `CowException` if `v` is nil or closed.
  unwrapOrRaise(v.exists(key))

proc len*(v: Volume): int {.inline, gcsafe, raises: [].} =
  ## Returns the number of live keys in `v`.
  int(v.stats().liveKeys)

proc delete*(v: Volume, key: CowKey) {.gcsafe, raises: [CowException].} =
  ## Deletes `key` from `v` (no-op if absent), raising `CowException` on store error.
  discard unwrapOrRaise(v.del(key))

# --- MVCC snapshot iterators (lock-free cursor traversal; pins values briefly) ---

iterator pairs*(v: Volume, reverse = false): tuple[key, val: string] {.raises: [CowException].} =
  ## Iterates over all `(key, value)` string pairs in sorted byte order
  ## (descending with `reverse = true`) over a pinned MVCC snapshot.
  ## Automatically closes the cursor even on `break`.
  let cur = unwrapOrRaise(v.openCursor(reverse = reverse))
  try:
    while cur.valid():
      yield (cur.key(), unwrapOrRaise(v.readString(cur.handle())))
      discard cur.next()
  finally:
    cur.close()

iterator prefix*(
    v: Volume, pfx: string, reverse = false
): tuple[key, val: string] {.raises: [CowException].} =
  ## Iterates over all `(key, value)` string pairs starting with `pfx` in sorted
  ## byte order (descending with `reverse = true`) over a pinned MVCC
  ## snapshot. Automatically closes the cursor even on `break`.
  let cur = unwrapOrRaise(v.openPrefixCursor(pfx, reverse = reverse))
  try:
    while cur.valid():
      yield (cur.key(), unwrapOrRaise(v.readString(cur.handle())))
      discard cur.next()
  finally:
    cur.close()

# --- WriteBatch map-like operators -------------------------------------------

proc `[]=`*(b: var WriteBatch, key: CowKey, val: string) {.inline, gcsafe, raises: [].} =
  ## Stages a `Put` of string `val` under `key` in `b`.
  b.put(key, val)

proc `[]=`*(b: var WriteBatch, key: CowKey, val: openArray[byte]) {.inline, gcsafe, raises: [].} =
  ## Stages a `Put` of raw bytes `val` under `key` in `b`.
  b.put(key, val)

# --- VolumeTx map-like operators ---------------------------------------------

proc `[]=`*(tx: VolumeTx, key: CowKey, val: string) {.inline, gcsafe, raises: [].} =
  ## Stages string `val` under `key` inside `tx`.
  tx.put(key, val)

proc `[]=`*(tx: VolumeTx, key: CowKey, val: openArray[byte]) {.inline, gcsafe, raises: [].} =
  ## Stages raw bytes `val` under `key` inside `tx`.
  tx.put(key, val)

proc `[]`*(tx: VolumeTx, key: CowKey): string {.gcsafe, raises: [CowException].} =
  ## Reads `key` as a string inside `tx` (recording `key` in `tx`'s read-set).
  unwrapOrRaise(tx.readString(key))

proc getOrDefault*(
    tx: VolumeTx, key: CowKey, default = ""
): string {.gcsafe, raises: [CowException].} =
  ## Reads `key` inside `tx`, returning `default` if absent (`cowNotFound`).
  let r = tx.readString(key)
  if r.isErr:
    if r.error.kind == cowNotFound:
      return default
    raiseCow(r.error)
  r.value

proc contains*(tx: VolumeTx, key: CowKey): bool {.gcsafe, raises: [CowException].} =
  ## Returns `true` if `key` exists inside `tx` (recording `key` in read-set).
  unwrapOrRaise(tx.exists(key))

# --- Collection[T] map-like operators & iterators ----------------------------

proc `[]=`*[T](
    col: Collection[T], pk: CowKey, val: T
) {.gcsafe, raises: [CowException].} =
  ## Stores typed record `val` under primary key `pk`, updating all secondary
  ## indexes atomically and raising `CowException` on error.
  unwrapOrRaise(col.put(pk, val))

proc `[]`*[T](col: Collection[T], pk: CowKey): T {.gcsafe, raises: [CowException].} =
  ## Atomically reads and decodes typed record `pk`, raising `CowException` if
  ## absent or corrupted.
  unwrapOrRaise(col.get(pk))

proc `[]`*[T](col: Collection[T], snap: SnapId, pk: CowKey): T {.gcsafe, raises: [CowException].} =
  ## Reads and decodes typed record `pk` as it was inside frozen MVCC snapshot
  ## `snap`, raising `CowException` if absent or corrupted.
  unwrapOrRaise(col.getAt(snap, pk))

proc getOrDefault*[T](
    col: Collection[T], pk: CowKey, default: T
): T {.gcsafe, raises: [CowException].} =
  ## Reads typed record `pk`, returning `default` if absent (`cowNotFound`).
  ## Real errors (`cowBitRot`, `cowCodec`, `cowClosed`) still raise `CowException`.
  let r = col.get(pk)
  if r.isErr:
    if r.error.kind == cowNotFound:
      return default
    raiseCow(r.error)
  r.value

proc contains*[T](col: Collection[T], pk: CowKey): bool {.inline, gcsafe, raises: [CowException].} =
  ## Returns `true` if primary key `pk` exists in `col` (`pk in col`), raising
  ## `CowException` if `col` is nil or its volume is closed.
  unwrapOrRaise(col.exists(pk))

proc delete*[T](col: Collection[T], pk: CowKey) {.gcsafe, raises: [CowException].} =
  ## Deletes primary key `pk` and its secondary index entries (no-op if absent).
  discard unwrapOrRaise(col.del(pk))

iterator pairs*[T](col: Collection[T]): tuple[key: string, val: T] {.raises: [CowException].} =
  ## Streams `(pk, record)` pairs in `col` lazily in sorted primary-key order
  ## over an O(1) MVCC snapshot cursor (releases cursor cleanly on `break`).
  ## Raises `CowException` if the cursor stops on a corrupt record key.
  let cur = unwrapOrRaise(col.openPrimaryCursor())
  defer:
    cur.close()
  while cur.valid():
    let val = unwrapOrRaise(cur.read())
    yield (cur.key(), val)
    discard cur.next()
  unwrapOrRaise(cur.status())

iterator prefix*[T](
    col: Collection[T], pfx: string, reverse = false
): tuple[key: string, val: T] {.raises: [CowException].} =
  ## Streams the `(pk, record)` pairs of `col` whose primary key starts with
  ## `pfx`, in primary-key order (descending with `reverse = true`), over an
  ## O(1) MVCC snapshot cursor (releases the cursor cleanly on `break`).
  ## Raises `CowException` if the cursor stops on a corrupt record key.
  let cur = unwrapOrRaise(col.openPrimaryPrefixCursor(pfx, reverse = reverse))
  defer:
    cur.close()
  while cur.valid():
    let val = unwrapOrRaise(cur.read())
    yield (cur.key(), val)
    discard cur.next()
  unwrapOrRaise(cur.status())

# --- SegmentStore convenience operators --------------------------------------

proc `[]`*(
    s: SegmentStore, loc: SegmentLoc
): string {.gcsafe, raises: [CowException].} =
  ## Reads the CRC32C-verified record at `loc` as a string, raising `CowException`
  ## on missing segment, bad bounds, or bit-rot.
  unwrapOrRaise(s.readString(loc))

iterator records*(
    s: SegmentStore, segId: uint64, startOffset = 0'u32
): tuple[loc: SegmentLoc, data: seq[byte]] {.raises: [CowException].} =
  ## Streams the CRC32C-verified records of segment `segId` through a
  ## `SegmentCursor` (no store lock is held while the loop body runs), and
  ## raises `CowException` if the cursor stops on an error. A torn tail of an
  ## unsealed segment ends the loop without an error.
  let cur = unwrapOrRaise(s.openSegmentCursor(segId, startOffset))
  defer:
    cur.close()
  while cur.valid():
    yield (cur.loc(), cur.data())
    discard cur.next()
  unwrapOrRaise(cur.status())
