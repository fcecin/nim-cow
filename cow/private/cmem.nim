## Shared off-GC memory primitives and internal store utilities (`cow/private/cmem.nim`).
##
## Under Nim's default ARC/ORC thread-local allocator (without `-d:useMalloc`),
## `allocShared` / `createShared` / `seq` / `string` are bound to the creating
## thread's TLS `MemRegion`; freeing them from another thread after the creator
## exits crashes or leaks. All cross-thread shared structures inside `nim-cow`
## (`BlockArena`, persistent CoW `BTree` nodes/keys, `VolumeState` and
## `SegmentStoreState` buffers and locks) allocate directly through libc
## `malloc`/`calloc`/`realloc`/`free`, guaranteeing zero thread-local GC heap
## ownership regardless of compiler allocator flags.
##
## Also hosts private cross-engine utilities shared by `btree`, `hooks`,
## `volume`, `segments`, `index`, `wal`, `arena`, and `fsops` without widening public exports:
## off-GC `CError`, streaming/scan constants, `TailScan`/`CloseState`,
## `HandleRegistry[State]`, TLS re-entrancy stacks, handle/hook lifecycle
## templates, and `decodeFromView`.

{.push raises: [].}

import std/[atomics, locks]
import ../types

proc cMallocRaw(size: csize_t): pointer {.importc: "malloc", header: "<stdlib.h>".}
proc cCallocRaw(nmemb, size: csize_t): pointer {.importc: "calloc", header: "<stdlib.h>".}
proc cReallocRaw(p: pointer, size: csize_t): pointer {.importc: "realloc", header: "<stdlib.h>".}
proc cFreeRaw(p: pointer) {.importc: "free", header: "<stdlib.h>".}
proc cMemcmp(a, b: pointer, n: csize_t): cint {.importc: "memcmp", header: "<string.h>".}

proc cTryMalloc*(size: int): pointer {.inline, gcsafe.} =
  if size <= 0:
    return nil
  cMallocRaw(csize_t(size))

proc cTryCalloc*(nmemb, size: int): pointer {.inline, gcsafe.} =
  if nmemb <= 0 or size <= 0:
    return nil
  cCallocRaw(csize_t(nmemb), csize_t(size))

proc cMalloc*(size: int): pointer {.inline, gcsafe.} =
  if size <= 0:
    return nil
  result = cMallocRaw(csize_t(size))
  if result.isNil:
    raise newException(OutOfMemDefect, "nim-cow: libc malloc failed")

proc cCalloc*(nmemb, size: int): pointer {.inline, gcsafe.} =
  if nmemb <= 0 or size <= 0:
    return nil
  result = cCallocRaw(csize_t(nmemb), csize_t(size))
  if result.isNil:
    raise newException(OutOfMemDefect, "nim-cow: libc calloc failed")

proc cRealloc*(p: pointer, size: int): pointer {.inline, gcsafe.} =
  if size <= 0:
    if not p.isNil:
      cFreeRaw(p)
    return nil
  result = cReallocRaw(p, csize_t(size))
  if result.isNil:
    raise newException(OutOfMemDefect, "nim-cow: libc realloc failed")

proc cFree*(p: pointer) {.inline, gcsafe.} =
  if not p.isNil:
    cFreeRaw(p)

# --- Raw libc-owned byte slice with 15-byte inline SSO (explicit lifetime) ---

const
  CBytesInlineCap* = 15
    ## Maximum byte length stored inline inside `CBytes` (zero libc allocation).
  CBytesHeapTag = 0xFF'u8

type
  CBytesHeap = object
    data: ptr UncheckedArray[byte]
    len: uint32
    when sizeof(pointer) == 8:
      pad: array[3, byte]
    else:
      pad: array[7, byte]
    tag: byte

  CBytes* {.union.} = object
    ## 16-byte off-GC byte slice: stores up to 15 bytes inline with zero heap
    ## allocation (`inline[15] <= 15`) and falls back to libc `malloc` for
    ## longer slices (`heap.tag == 0xFF`). Zero-initialized value is empty.
    inline: array[16, byte]
    heap: CBytesHeap

static:
  doAssert sizeof(CBytes) == 16
  doAssert offsetOf(CBytesHeap, tag) == 15

func isInline*(cb: CBytes): bool {.inline, gcsafe.} =
  cb.inline[15] != CBytesHeapTag

func len*(cb: CBytes): int {.inline, gcsafe.} =
  if cb.inline[15] != CBytesHeapTag:
    int(cb.inline[15])
  else:
    int(cb.heap.len)

proc initCBytes*(s: string): CBytes {.inline, gcsafe.} =
  if s.len <= CBytesInlineCap:
    if s.len > 0:
      copyMem(addr result.inline[0], unsafeAddr s[0], s.len)
    result.inline[15] = byte(s.len)
  else:
    if uint64(s.len) > uint64(high(uint32)):
      raise newException(OutOfMemDefect, "nim-cow: CBytes length exceeds uint32")
    let p = cast[ptr UncheckedArray[byte]](cMalloc(s.len))
    copyMem(p, unsafeAddr s[0], s.len)
    result.heap.data = p
    result.heap.len = uint32(s.len)
    result.heap.tag = CBytesHeapTag

proc cloneCBytes*(cb: CBytes): CBytes {.inline, gcsafe.} =
  if cb.inline[15] != CBytesHeapTag:
    return cb
  let n = int(cb.heap.len)
  if n > 0 and not cb.heap.data.isNil:
    let p = cast[ptr UncheckedArray[byte]](cMalloc(n))
    copyMem(p, cb.heap.data, n)
    result.heap.data = p
    result.heap.len = cb.heap.len
    result.heap.tag = CBytesHeapTag

proc freeCBytes*(cb: var CBytes) {.inline, gcsafe.} =
  if cb.inline[15] == CBytesHeapTag and not cb.heap.data.isNil:
    cFree(cb.heap.data)
  zeroMem(addr cb, sizeof(CBytes))

proc toString*(cb: CBytes): string {.inline, gcsafe.} =
  let n = cb.len
  result = newString(n)
  if n > 0:
    if cb.inline[15] != CBytesHeapTag:
      copyMem(addr result[0], unsafeAddr cb.inline[0], n)
    elif not cb.heap.data.isNil:
      copyMem(addr result[0], cb.heap.data, n)

proc cmpCBytesStr*(a: CBytes, b: string): int {.inline, gcsafe.} =
  let aLen = a.len
  let minLen = min(aLen, b.len)
  if minLen > 0:
    let aPtr =
      if a.inline[15] != CBytesHeapTag:
        cast[pointer](unsafeAddr a.inline[0])
      else:
        cast[pointer](a.heap.data)
    let c = cMemcmp(aPtr, unsafeAddr b[0], csize_t(minLen))
    if c != 0:
      return int(c)
  cmp(aLen, b.len)

proc eqCBytesStr*(a: CBytes, b: string): bool {.inline, gcsafe.} =
  let aLen = a.len
  if aLen != b.len:
    return false
  if aLen == 0:
    return true
  let aPtr =
    if a.inline[15] != CBytesHeapTag:
      cast[pointer](unsafeAddr a.inline[0])
    else:
      cast[pointer](a.heap.data)
  cMemcmp(aPtr, unsafeAddr b[0], csize_t(aLen)) == 0

# --- Growable libc-owned byte buffer (explicit lifetime) ---------------------

type
  CBuf* = object
    data*: ptr UncheckedArray[byte]
    len*: int
    cap*: int

proc reserve*(b: var CBuf, needed: int) {.gcsafe.} =
  if needed <= b.cap:
    return
  var newCap = if b.cap == 0: 64 else: b.cap
  while newCap < needed:
    if newCap > high(int) div 2:
      newCap = needed
      break
    newCap = newCap * 2
  b.data = cast[ptr UncheckedArray[byte]](cRealloc(b.data, newCap))
  b.cap = newCap

proc reserveExact*(b: var CBuf, needed: int) {.gcsafe.} =
  ## Ensures `b.cap >= needed` allocating the exact byte count instead of
  ## power-of-two doubling (avoids 2x memory overshoot on known-size images).
  if needed <= b.cap:
    return
  b.data = cast[ptr UncheckedArray[byte]](cRealloc(b.data, needed))
  b.cap = needed

proc addByte*(b: var CBuf, v: byte) {.inline, gcsafe.} =
  if b.len + 1 > b.cap:
    b.reserve(b.len + 1)
  b.data[b.len] = v
  inc b.len

proc addRaw*(b: var CBuf, src: pointer, n: int) {.inline, gcsafe.} =
  if n <= 0:
    return
  if b.len + n > b.cap:
    b.reserve(b.len + n)
  copyMem(addr b.data[b.len], src, n)
  b.len += n

proc addBytes*(b: var CBuf, src: openArray[byte]) {.inline, gcsafe.} =
  if src.len > 0:
    b.addRaw(unsafeAddr src[0], src.len)

proc addStr*(b: var CBuf, s: string) {.inline, gcsafe.} =
  if s.len > 0:
    b.addRaw(unsafeAddr s[0], s.len)

proc setLen*(b: var CBuf, n: int) {.inline, gcsafe.} =
  if n > b.cap:
    b.reserve(n)
  b.len = max(0, n)

proc clear*(b: var CBuf) {.inline, gcsafe.} =
  b.len = 0

proc freeBuf*(b: var CBuf) {.inline, gcsafe.} =
  if not b.data.isNil:
    cFree(b.data)
    b.data = nil
  b.len = 0
  b.cap = 0

proc shrinkAfterFlush*(b: var CBuf, flushedBytes: int, minCap = 1024 * 1024) {.gcsafe.} =
  ## Releases excess capacity after a flush/clear when a large spike grew
  ## `b.cap` past `minCap` (1 MiB), keeping steady-state <= 1 MiB buffers warm.
  discard flushedBytes
  if b.cap > minCap:
    b.freeBuf()

proc toSeq*(b: CBuf): seq[byte] {.inline, gcsafe.} =
  result = newSeq[byte](b.len)
  if b.len > 0 and not b.data.isNil:
    copyMem(addr result[0], b.data, b.len)

template asOpenArray*(b: CBuf): openArray[byte] =
  if b.len > 0:
    b.data.toOpenArray(0, b.len - 1)
  else:
    default(array[0, byte]).toOpenArray(0, -1)

# --- Growable libc-owned vector for POD / C-owned structs --------------------

type
  CVec*[T] = object
    data*: ptr UncheckedArray[T]
    len*: int
    cap*: int

proc reserveUnzeroed*[T](v: var CVec[T], needed: int) {.gcsafe.} =
  ## Like `reserve`, but does not eagerly zero the unused tail above `v.len`.
  ## Avoids O(N) page-fault stalls when the caller initializes every pushed item.
  if needed <= v.cap:
    return
  var newCap = if v.cap == 0: 16 else: v.cap
  while newCap < needed:
    if newCap > high(int) div 2:
      newCap = needed
      break
    newCap = newCap * 2
  if newCap > high(int) div sizeof(T):
    raise newException(OutOfMemDefect, "nim-cow: CVec overflow")
  let byteCap = newCap * sizeof(T)
  v.data = cast[ptr UncheckedArray[T]](cRealloc(v.data, byteCap))
  v.cap = newCap

proc reserve*[T](v: var CVec[T], needed: int) {.gcsafe.} =
  if needed <= v.cap:
    return
  let oldCap = v.cap
  v.reserveUnzeroed(needed)
  if v.cap > oldCap:
    zeroMem(addr v.data[oldCap], (v.cap - oldCap) * sizeof(T))

proc add*[T](v: var CVec[T], item: T) {.inline, gcsafe.} =
  let val = item
  if v.len + 1 > v.cap:
    v.reserve(v.len + 1)
  v.data[v.len] = val
  inc v.len

proc addUnzeroed*[T](v: var CVec[T], item: T) {.inline, gcsafe.} =
  let val = item
  if v.len + 1 > v.cap:
    v.reserveUnzeroed(v.len + 1)
  v.data[v.len] = val
  inc v.len

proc pop*[T](v: var CVec[T]): T {.inline, gcsafe.} =
  dec v.len
  result = v.data[v.len]

proc clear*[T](v: var CVec[T]) {.inline, gcsafe.} =
  v.len = 0

proc freeVec*[T](v: var CVec[T]) {.inline, gcsafe.} =
  if not v.data.isNil:
    cFree(v.data)
    v.data = nil
  v.len = 0
  v.cap = 0

proc shrinkToFit*[T](v: var CVec[T], minCap = 256) {.gcsafe.} =
  ## Releases excess capacity when `v` has shrunk far below its high-water mark.
  if v.len <= 0:
    if v.cap > 0:
      v.freeVec()
    return
  let floorCap = max(16, minCap)
  if v.cap <= floorCap or v.cap < v.len * 2:
    return
  var newCap = floorCap
  while newCap < v.len and newCap <= high(int) div 2:
    newCap = newCap * 2
  if newCap < v.len:
    newCap = v.len
  if newCap < v.cap:
    v.data = cast[ptr UncheckedArray[T]](cRealloc(v.data, newCap * sizeof(T)))
    v.cap = newCap

template `[]`*[T](v: CVec[T], idx: int): var T =
  v.data[idx]

template `[]=`*[T](v: var CVec[T], idx: int, val: T) =
  v.data[idx] = val

proc findIdx*[T](v: CVec[T], item: T): int {.inline, gcsafe.} =
  for i in 0 ..< v.len:
    if v.data[i] == item:
      return i
  -1

proc contains*[T](v: CVec[T], item: T): bool {.inline, gcsafe.} =
  v.findIdx(item) >= 0

proc inclUniq*[T](v: var CVec[T], item: T) {.inline, gcsafe.} =
  if not v.contains(item):
    v.add(item)

proc delSwapAt*[T](v: var CVec[T], idx: int) {.inline, gcsafe.} =
  ## O(1) unordered delete at `idx` by swapping the tail element into place.
  v.data[idx] = v.data[v.len - 1]
  dec v.len

proc delAt*[T](v: var CVec[T], idx: int) {.inline, gcsafe.} =
  ## Order-preserving delete at `idx`.
  if idx + 1 < v.len:
    moveMem(addr v.data[idx], addr v.data[idx + 1], (v.len - idx - 1) * sizeof(T))
  dec v.len

proc insertAt*[T](v: var CVec[T], idx: int, val: T) {.inline, gcsafe.} =
  ## Order-preserving insert of `val` at `idx`.
  v.reserve(v.len + 1)
  if idx < v.len:
    moveMem(addr v.data[idx + 1], addr v.data[idx], (v.len - idx) * sizeof(T))
  v.data[idx] = val
  inc v.len

proc exclSwap*[T](v: var CVec[T], item: T): bool {.inline, gcsafe.} =
  let idx = v.findIdx(item)
  if idx < 0:
    return false
  v.delSwapAt(idx)
  true

# --- Off-GC error carrier (libc-backed message bytes) ------------------------

type CError* = object
  ## Libc-backed off-GC error carrier for cross-thread shared structs
  ## (`GroupCommitReq`, `VolumeState`, `SegmentStoreState`).
  active*: bool
  kind*: CowErrorKind
  msg*: CBytes
  osCode*: int32

proc setError*(dst: var CError, e: CowError) {.inline, gcsafe.} =
  dst.active = true
  dst.kind = e.kind
  dst.osCode = e.osCode
  freeCBytes(dst.msg)
  dst.msg = initCBytes(e.msg)

proc toCowError*(src: CError): CowError {.inline, gcsafe.} =
  cowErr(src.kind, src.msg.toString(), src.osCode)

proc takeCowError*(src: var CError): CowError {.inline, gcsafe.} =
  ## Converts `src` to a GC `CowError` and frees its libc message bytes while
  ## keeping `src.active` set so callers can still observe that an error occurred.
  result = src.toCowError()
  freeCBytes(src.msg)

proc freeError*(dst: var CError) {.inline, gcsafe.} =
  freeCBytes(dst.msg)
  dst.active = false

const
  StreamBufCap* = 65536
    ## Shared 64 KiB streaming I/O buffer size used by volume and segment walkers.
  CorruptScanChunkBytes* = 1024 * 1024
    ## Shared 1 MiB streaming chunk size for forward corrupt-middle magic scans.
  ScanBudgetMinBytes* = 65536'i64
    ## Minimum CRC scan work budget before conservatively refusing tail truncation.

# --- Shared tail-scan & store-lifecycle enums --------------------------------

type
  TailScan* = enum
    ## Result of scanning ahead on disk to classify torn tails vs. corrupt middle.
    tsClean      ## Reached EOF with no later intact frame/record.
    tsFoundValid ## Found a later intact frame/record (proves mid-file corruption).
    tsIoErr      ## OS I/O error aborted the scan (do not classify as torn tail).

  CloseState* = enum
    ## Shared store lifecycle phase (`VolumeState` and `SegmentStoreState`).
    csOpen
    csClosing
    csClosed

# --- Process-global off-GC handle registry (libc memory, CAS resurrection guard) ---

type
  HandleRegSlot*[State] = object
    id*: uint32
    raw*: ptr State
    refs*: ptr Atomic[int]

  RegistryLookupStatus* = enum
    rlsOk
    rlsClosing
    rlsNotFound

  HandleRegistry*[State] = object
    lock: Lock
    nextId: uint32
    slots: CVec[HandleRegSlot[State]]

proc initRegistry*[State](reg: var HandleRegistry[State]) {.gcsafe.} =
  initLock(reg.lock)

proc idInUseLocked[State](reg: var HandleRegistry[State], id: uint32): bool {.gcsafe.} =
  for i in 0 ..< reg.slots.len:
    if reg.slots[i].id == id:
      return true
  false

proc register*[State](
    reg: var HandleRegistry[State], st: ptr State, refs: ptr Atomic[int]
): uint32 {.gcsafe.} =
  ## Atomically allocates a non-zero, non-colliding `uint32` ID and registers `st`.
  withLock reg.lock:
    var candidate = reg.nextId + 1'u32
    if candidate == 0'u32:
      candidate = 1'u32
    while reg.idInUseLocked(candidate):
      inc candidate
      if candidate == 0'u32:
        candidate = 1'u32
    reg.nextId = candidate
    reg.slots.add(HandleRegSlot[State](id: candidate, raw: st, refs: refs))
    return candidate

proc unregister*[State](reg: var HandleRegistry[State], id: uint32) {.gcsafe.} =
  if id == 0'u32:
    return
  withLock reg.lock:
    for i in 0 ..< reg.slots.len:
      if reg.slots[i].id == id:
        reg.slots.delSwapAt(i)
        return

proc retainById*[State](
    reg: var HandleRegistry[State], id: uint32, outState: var ptr State
): RegistryLookupStatus {.gcsafe.} =
  ## Looks up `id` under `reg.lock` and atomically retains a handle reference
  ## only while `refs > 0` (preventing use-after-free resurrection during close).
  outState = nil
  withLock reg.lock:
    for i in 0 ..< reg.slots.len:
      if reg.slots[i].id == id:
        let refs = reg.slots[i].refs
        var cur = refs[].load(moAcquire)
        while cur > 0:
          if refs[].compareExchange(cur, cur + 1, moAcquireRelease, moAcquire):
            outState = reg.slots[i].raw
            return rlsOk
        return rlsClosing
  rlsNotFound

# --- Thread-local active hook/mux re-entrancy stack (zero GC heap) -----------

const MaxTlsHookStack* = 64

type
  TlsHookEntry = object
    raw: pointer
    counted: bool

var
  gTlsHookEntries {.threadvar.}: array[MaxTlsHookStack, TlsHookEntry]
  gTlsHookLen {.threadvar.}: int

proc tlsPushHookRaw*(p: pointer, counted = true) {.inline, gcsafe.} =
  if gTlsHookLen < MaxTlsHookStack:
    gTlsHookEntries[gTlsHookLen] = TlsHookEntry(raw: p, counted: counted)
  inc gTlsHookLen

proc tlsPopHookRaw*() {.inline, gcsafe.} =
  if gTlsHookLen > 0:
    dec gTlsHookLen

proc tlsCountHookRaw*(p: pointer): int {.inline, gcsafe.} =
  ## Counts only entries that hold an active hook/op reservation for `p`.
  let n = min(gTlsHookLen, MaxTlsHookStack)
  for i in 0 ..< n:
    if gTlsHookEntries[i].raw == p and gTlsHookEntries[i].counted:
      inc result

proc tlsInHookRaw*(p: pointer): bool {.inline, gcsafe.} =
  ## Returns true if the current thread is inside ANY hook or external mux scope
  ## for `p` (whether or not it holds an `activeHookCalls` reservation).
  let n = min(gTlsHookLen, MaxTlsHookStack)
  for i in 0 ..< n:
    if gTlsHookEntries[i].raw == p:
      return true
  false

var
  gTlsIterEntries {.threadvar.}: array[MaxTlsHookStack, pointer]
  gTlsIterLen {.threadvar.}: int

proc tlsPushIterRaw*(p: pointer) {.inline, gcsafe.} =
  if gTlsIterLen < MaxTlsHookStack:
    gTlsIterEntries[gTlsIterLen] = p
  inc gTlsIterLen

proc tlsPopIterRaw*() {.inline, gcsafe.} =
  if gTlsIterLen > 0:
    dec gTlsIterLen

proc tlsCountIterRaw*(p: pointer): int {.inline, gcsafe.} =
  let n = min(gTlsIterLen, MaxTlsHookStack)
  for i in 0 ..< n:
    if gTlsIterEntries[i] == p:
      inc result

# --- Shared off-GC handle refcounting & hook reservation lifecycle -----------

template retainHandleRef*(stExpr: typed) =
  let stRef = stExpr
  if not stRef.isNil:
    discard stRef.handleRefs.fetchAdd(1, moRelaxed)

template dropHandleRef*(
    stExpr: typed, unregisterFn, closeFromDestroyFn, destroyStateFn: untyped
) =
  block:
    let stDrop = stExpr
    if not stDrop.isNil:
      if stDrop.handleRefs.fetchSub(1, moAcquireRelease) == 1:
        var needClose = false
        withLock stDrop.lock:
          needClose = stDrop.closeState == csOpen and not stDrop.hooks.onClose.isNil
        if needClose:
          unregisterFn(stDrop.id)
          stDrop.handleRefs.store(1, moRelease)
          closeFromDestroyFn(stDrop)
        else:
          destroyStateFn(stDrop)

template tryEnterHookLocked*(stExpr: typed, allowDuringClosing: bool): bool =
  ## Caller holds `st.lock`. Increments `activeHookCalls` if hooks may still run.
  block:
    let stHook = stExpr
    let allowClosing = allowDuringClosing
    if stHook.closeState == csClosed or stHook.hooksClosingDone:
      false
    elif stHook.closeState == csClosing and not allowClosing:
      false
    else:
      inc stHook.activeHookCalls
      true

template reserveHookLocked*(stExpr: typed, allowDuringClosing: bool): bool =
  ## Atomically reserves an in-flight hook slot + handle reference while
  ## `st.lock` is held, eliminating any TOCTOU window with a racing `close()`.
  block:
    let stHook = stExpr
    if tryEnterHookLocked(stHook, allowDuringClosing):
      retainHandleRef(stHook)
      true
    else:
      false

template isClosedForCallerLocked*(stExpr: typed): bool =
  ## Caller holds `st.lock`. Returns `true` if closed, or if closing on another
  ## thread outside an active hook scope.
  block:
    let stChk = stExpr
    if stChk.closed:
      true
    else:
      when compileOption("threads"):
        stChk.closeState == csClosing and
          getThreadId() != stChk.closingTid and not tlsInHookRaw(stChk)
      else:
        false

template drainOtherHooksLocked*(stExpr: typed) =
  ## Caller holds `st.lock`. Waits until all hook calls outside the current
  ## thread's re-entrant hook stack have exited.
  block:
    let stDrain = stExpr
    let myDepth = tlsCountHookRaw(stDrain)
    while stDrain.activeHookCalls > myDepth:
      wait(stDrain.closeCond, stDrain.lock)

template releaseHookSlot*(stExpr: typed) =
  let stDone = stExpr
  tlsPopHookRaw()
  withLock stDone.lock:
    dec stDone.activeHookCalls
    if stDone.closeState != csOpen:
      broadcast(stDone.closeCond)

template withReservedHook*(stExpr: typed, dropRefFn, body: untyped): untyped =
  ## Runs `body` inside a previously reserved hook scope (from `reserveHookLocked`),
  ## guaranteeing TLS pop, `activeHookCalls` decrement + wake, and handle ref drop.
  block:
    let stHook = stExpr
    tlsPushHookRaw(stHook)
    try:
      body
    finally:
      releaseHookSlot(stHook)
      dropRefFn(stHook)

# --- Zero-copy view-closure decode helper ------------------------------------

template decodeFromView*(
    T: typedesc,
    notDecodedMsg: static[string],
    cbSym, viewCallExpr, bytesSym, decodeExpr: untyped,
): untyped =
  ## Runs a zero-copy `read*View*` call that invokes `cbSym` on the pinned
  ## block bytes, decoding directly into `Result[T, CowError]` without an
  ## intermediate `seq[byte]` copy. `cbSym` expands inline as a template rvalue
  ## (never a `let` local) so Nim ORC never copies the closure environment or
  ## allocates cycle-collector roots on ephemeral worker threads.
  block:
    var decodedRes = cowErrResult[T](cowErr(cowCodec, notDecodedMsg))
    template cbSym(): auto =
      proc(bytesSym: openArray[byte]) {.gcsafe, raises: [].} =
        decodedRes = decodeExpr
    let viewRes = viewCallExpr
    if viewRes.isErr:
      cowErrResult[T](viewRes.error)
    else:
      decodedRes
