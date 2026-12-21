## Standard Layer 1 Hook Multiplexers (`VolumeMux` & `SegmentMux`, `cow/hooks.nim`).
##
## `Volume` and `SegmentStore` expose a bare-metal, zero-overhead Layer 0 POD
## callback bus (`VolumeHooks` / `SegmentHooks`). `cow/hooks.nim` provides the
## standard Layer 1 multiplexer so independent durability, compaction, WAL
## replication, retention, and observability policies compose cleanly on one
## store without clobbering each other or adding policy knobs to the core:
##
## * **Priority-ordered dispatch & LIFO teardown:** lower `priority` runs first
##   on `onAttach` and all event callbacks (ties preserve insertion order), and
##   in strict reverse order on `onClose` / `onDestroy`. During `onClose`, each
##   slot is popped and closed one at a time so lower-priority downstream hooks
##   (e.g. a WAL shipper at `priority = -10`) stay active to receive frames
##   flushed by higher-priority upstream hooks (e.g. an auto-flusher at `0`).
## * **Fault isolation:** `critical = true` hooks propagate `onWrite`/`onAppend`
##   and `onClose` errors back to callers; `critical = false` observers route
##   errors to the mux's central `onError` handler without disrupting callers or
##   sibling hooks.
## * **Live hot-plug / detach & pause / resume:** `VolumeMux` and `SegmentMux`
##   are thread-safe off-GC libc handles (zero Nim GC heap ownership, zero
##   refcount cycles with `Volume`/`SegmentStore`). Slots can be added,
##   detached, or paused/resumed before open OR live at runtime. Each mounted
##   slot's `onClose` waits for concurrent callbacks on that slot to drain, and
##   its `onDestroy` runs as soon as the slot is detached or closed and all
##   in-flight callbacks on that slot complete.
## * **Infinite nesting:** `mux.toHooks()` returns a plain `VolumeHooks` /
##   `SegmentHooks`, so sub-multiplexers nest arbitrarily inside outer ones
##   (direct self-nesting is rejected with `cowInvalidArg`).
## * **Lock discipline:** `MuxState.lock` is a leaf lock never nested with store
##   locks. Built-in `syncOnRotate` holds `SyncOnRotateCtx.lock` while querying
##   `SegmentStore.segmentNeedsSync()` (`SyncOnRotateCtx.lock -> SegmentStore.lock`),
##   which is deadlock-free because `SegmentStore` never holds `st.lock` when
##   dispatching hooks.

{.push raises: [].}

import std/[atomics, locks]
import results
import ./[types, volume, segments]
import ./private/cmem

export results

type
  CowHookPhase* {.pure.} = enum
    ## Fallible lifecycle or event phase reported to a mux `onError` handler.
    Attach
    Write
    BeforeAppend
    Append
    Close

  HookId* = uint64
    ## Monotonic identifier of a hook slot mounted in a `VolumeMux` or
    ## `SegmentMux` (`0` is never assigned to a valid slot).

  HookSlotInfo* = object
    ## Point-in-time introspection snapshot of a mounted hook slot.
    id*: HookId
    name*: string
    priority*: int
    enabled*: bool
    critical*: bool
    calls*: uint64
    errors*: uint64
    hasError*: bool
    lastErrorKind*: CowErrorKind

  VolumeMuxErrorProc* = proc(
    ctx: pointer,
    v: Volume,
    slotId: HookId,
    slotName: string,
    phase: CowHookPhase,
    err: CowError,
  ) {.nimcall, gcsafe, raises: [].}

  SegmentMuxErrorProc* = proc(
    ctx: pointer,
    s: SegmentStore,
    slotId: HookId,
    slotName: string,
    phase: CowHookPhase,
    err: CowError,
  ) {.nimcall, gcsafe, raises: [].}

  MuxErrorDestroyProc* = proc(ctx: pointer) {.nimcall, gcsafe, raises: [].}

# =============================================================================
# Shared Layer 1 Multiplexer Core (VolumeMux & SegmentMux)
# =============================================================================

const MuxSnapInlineCap = 8

type
  MuxSlotObj[H] = object
    id: HookId
    order: uint64
    priority: int
    name: CBytes
    critical: bool
    enabled: bool
    hooks: H
    refs: Atomic[int]
    attached: Atomic[bool]
    detached: Atomic[bool]
    detaching: bool ## One `detach` call owns the removal. Guarded by the mux lock.
    closeOnce: Atomic[bool]
    activeCalls: int
    calls: Atomic[uint64]
    errors: Atomic[uint64]
    hasError: Atomic[bool]
    lastErrorKind: Atomic[int32]

  MuxSlot[H] = ptr MuxSlotObj[H]

  MuxSnap[H] = object
    inlineBuf: array[MuxSnapInlineCap, MuxSlot[H]]
    inlineLen: int
    overflow: CVec[MuxSlot[H]]

  MuxState[H, ErrProc] = object
    lock: Lock
    cond: Cond
    handleRefs: Atomic[int]
    attached: bool
    closing: bool
    closed: bool
    inFlightOps: int
    storeId: uint32
    nextId: uint64
    nextOrder: uint64
    slots: CVec[MuxSlot[H]]
    onError: ErrProc
    errorCtx: pointer
    onErrorDestroy: MuxErrorDestroyProc

  VolumeMuxState = MuxState[VolumeHooks, VolumeMuxErrorProc]
  SegmentMuxState = MuxState[SegmentHooks, SegmentMuxErrorProc]

  VolumeMux* = object
    ## Copyable, thread-safe Layer 1 hook multiplexer for a `Volume`.
    ## Pass `mux.toHooks()` in `VolumeConfig.hooks` to `openVolume`. Keeping the
    ## `VolumeMux` handle allows runtime `add`, `detach`, `setEnabled`, and
    ## `list`; dropping it right after `openVolume` is equally safe (`toHooks`
    ## keeps the multiplexer alive for the lifetime of the `Volume`).
    raw: ptr VolumeMuxState

  SegmentMux* = object
    ## Copyable, thread-safe Layer 1 hook multiplexer for a `SegmentStore`.
    ## Pass `mux.toHooks()` in `SegmentStoreConfig.hooks` to `openSegmentStore`.
    raw: ptr SegmentMuxState

proc lookupMuxStore(
    _: typedesc[Volume], id: uint32
): Result[Volume, CowError] {.inline, gcsafe.} =
  volumeById(id)

proc lookupMuxStore(
    _: typedesc[SegmentStore], id: uint32
): Result[SegmentStore, CowError] {.inline, gcsafe.} =
  segmentStoreById(id)

proc add[H](sn: var MuxSnap[H], slot: MuxSlot[H]) {.inline, gcsafe.} =
  if sn.inlineLen < MuxSnapInlineCap:
    sn.inlineBuf[sn.inlineLen] = slot
    inc sn.inlineLen
  else:
    sn.overflow.add(slot)

func len[H](sn: MuxSnap[H]): int {.inline.} =
  sn.inlineLen + sn.overflow.len

func `[]`[H](sn: MuxSnap[H], idx: int): MuxSlot[H] {.inline.} =
  if idx < MuxSnapInlineCap:
    sn.inlineBuf[idx]
  else:
    sn.overflow[idx - MuxSnapInlineCap]

proc retainSlot[H](slot: MuxSlot[H]) {.inline, gcsafe.} =
  if not slot.isNil:
    discard slot.refs.fetchAdd(1, moRelaxed)

proc releaseSlot[H](slot: MuxSlot[H]) {.gcsafe.} =
  if not slot.isNil:
    if slot.refs.fetchSub(1, moAcquireRelease) == 1:
      var h = slot.hooks
      slot.hooks = default(H)
      freeCBytes(slot.name)
      cFree(slot)
      destroy(h)

proc releaseSlotSnap[H](sn: var MuxSnap[H]) {.gcsafe.} =
  for i in countdown(sn.overflow.len - 1, 0):
    releaseSlot(sn.overflow[i])
  sn.overflow.freeVec()
  for i in countdown(sn.inlineLen - 1, 0):
    releaseSlot(sn.inlineBuf[i])
  sn.inlineLen = 0

proc reportSlotError[Store, H, E](
    st: ptr MuxState[H, E],
    store: Store,
    slot: MuxSlot[H],
    phase: CowHookPhase,
    e: CowError,
    record = true,
) {.gcsafe.} =
  if record:
    discard slot.errors.fetchAdd(1'u64, moRelaxed)
    slot.lastErrorKind.store(int32(e.kind), moRelaxed)
    slot.hasError.store(true, moRelease)
  if not st.onError.isNil:
    st.onError(st.errorCtx, store, slot.id, slot.name.toString(), phase, e)

proc insertSlotSortedLocked[H, E](st: ptr MuxState[H, E], slot: MuxSlot[H]) {.gcsafe.} =
  ## Inserts `slot` in ascending `(priority, order)` order.
  var pos = st.slots.len
  while pos > 0:
    let prev = st.slots[pos - 1]
    if prev.priority < slot.priority or
        (prev.priority == slot.priority and prev.order <= slot.order):
      break
    dec pos
  st.slots.insertAt(pos, slot)

proc destroyMuxState[H, E](st: ptr MuxState[H, E]) {.gcsafe.} =
  if st.isNil:
    return
  var toRelease: CVec[MuxSlot[H]]
  withLock st.lock:
    st.closed = true
    st.attached = false
    st.storeId = 0'u32
    # Release slots in LIFO order (reverse of priority/insertion order).
    for i in countdown(st.slots.len - 1, 0):
      toRelease.add(st.slots[i])
    st.slots.freeVec()
  let errDestroy = st.onErrorDestroy
  let errCtx = st.errorCtx
  deinitCond(st.cond)
  deinitLock(st.lock)
  cFree(st)
  for i in 0 ..< toRelease.len:
    releaseSlot(toRelease[i])
  toRelease.freeVec()
  if not errDestroy.isNil:
    errDestroy(errCtx)

proc retainMuxState[H, E](st: ptr MuxState[H, E]) {.inline, gcsafe.} =
  if not st.isNil:
    discard st.handleRefs.fetchAdd(1, moRelaxed)

proc releaseMuxState[H, E](st: ptr MuxState[H, E]) {.inline, gcsafe.} =
  if not st.isNil:
    if st.handleRefs.fetchSub(1, moAcquireRelease) == 1:
      destroyMuxState(st)

proc newMuxState[H, E](
    onError: E, errorCtx: pointer, onErrorDestroy: MuxErrorDestroyProc
): ptr MuxState[H, E] {.gcsafe.} =
  let st = cast[ptr MuxState[H, E]](cCalloc(1, sizeof(MuxState[H, E])))
  initLock(st.lock)
  initCond(st.cond)
  st.handleRefs.store(1, moRelease)
  st.onError = onError
  st.errorCtx = errorCtx
  st.onErrorDestroy = onErrorDestroy
  st

proc snapshotActiveSlots[H, E](
    st: ptr MuxState[H, E], outSlots: var MuxSnap[H]
) {.gcsafe.} =
  withLock st.lock:
    for i in 0 ..< st.slots.len:
      let s = st.slots[i]
      if s.enabled and s.attached.load(moAcquire) and not s.detached.load(moAcquire):
        retainSlot(s)
        outSlots.add(s)

proc enterSlotCall[H, E](st: ptr MuxState[H, E], slot: MuxSlot[H]): bool {.inline, gcsafe.} =
  withLock st.lock:
    if not slot.enabled or slot.detached.load(moAcquire) or not slot.attached.load(moAcquire):
      return false
    inc slot.activeCalls
  tlsPushHookRaw(slot)
  true

proc leaveSlotCall[H, E](st: ptr MuxState[H, E], slot: MuxSlot[H]) {.inline, gcsafe.} =
  tlsPopHookRaw()
  withLock st.lock:
    dec slot.activeCalls
    if slot.detached.load(moAcquire) or st.closing:
      broadcast(st.cond)

proc waitSlotDrainLocked[H, E](st: ptr MuxState[H, E], slot: MuxSlot[H]) {.inline, gcsafe.} =
  let myDepth = tlsCountHookRaw(slot)
  while slot.activeCalls > myDepth:
    wait(st.cond, st.lock)

proc removeSlotFromListLocked[H, E](st: ptr MuxState[H, E], target: MuxSlot[H]): bool {.gcsafe.} =
  for k in 0 ..< st.slots.len:
    if st.slots[k] == target:
      st.slots.delAt(k)
      return true
  false

proc closeSlotOnce[Store, H, E](
    st: ptr MuxState[H, E], store: Store, slot: MuxSlot[H],
    firstErr: ptr Opt[CowError] = nil,
) {.gcsafe.} =
  if slot.closeOnce.exchange(true, moAcquireRelease) or slot.hooks.onClose.isNil:
    return
  discard slot.calls.fetchAdd(1'u64, moRelaxed)
  let cr = slot.hooks.onClose(slot.hooks.ctx, store)
  if cr.isErr:
    reportSlotError(st, store, slot, CowHookPhase.Close, cr.error)
    if not firstErr.isNil and slot.critical and firstErr[].isNone:
      firstErr[] = Opt.some(cr.error)

proc drainAndCloseAllSlots[Store, H, E](
    st: ptr MuxState[H, E], store: Store,
    firstErr: ptr Opt[CowError] = nil,
    skipIfClosing = false,
) {.gcsafe.} =
  # Step-by-step LIFO teardown: popping one slot at a time keeps lower-priority
  # slots active in `st.slots` while higher-priority slots drain (e.g. a flusher
  # at priority 0 flushing to a shipper at priority -10).
  withLock st.lock:
    if skipIfClosing and (st.closing or st.closed):
      return
    st.closing = true
    let myOps = tlsCountHookRaw(st)
    while st.inFlightOps > myOps:
      wait(st.cond, st.lock)
  while true:
    var slot: MuxSlot[H] = nil
    withLock st.lock:
      if st.slots.len == 0:
        st.closed = true
        st.attached = false
        st.storeId = 0'u32
        broadcast(st.cond)
        break
      slot = st.slots[st.slots.len - 1]
      dec st.slots.len
      slot.detached.store(true, moRelease)
      waitSlotDrainLocked(st, slot)
    if slot.attached.load(moAcquire):
      closeSlotOnce(st, store, slot, firstErr)
    releaseSlot(slot)

proc muxOnAttachImpl[Store, H, E](
    st: ptr MuxState[H, E], store: Store, muxName: static[string]
): Result[void, CowError] {.gcsafe.} =
  retainMuxState(st)
  defer:
    releaseMuxState(st)

  var initial: MuxSnap[H]
  withLock st.lock:
    if st.attached or st.closing or st.closed:
      return err(cowErr(cowInvalidArg, muxName & " is already attached or closed"))
    st.attached = true
    st.storeId = store.id()
    for i in 0 ..< st.slots.len:
      retainSlot(st.slots[i])
      initial.add(st.slots[i])
  defer:
    releaseSlotSnap(initial)

  for i in 0 ..< initial.len:
    let slot = initial[i]
    var skip = false
    var muxClosedNow = false
    withLock st.lock:
      if st.closing or st.closed:
        muxClosedNow = true
      elif slot.detached.load(moAcquire):
        skip = true
    if muxClosedNow:
      return err(cowErr(cowClosed, muxName & " closed during attach"))
    if skip:
      continue

    if not slot.hooks.onAttach.isNil:
      discard slot.calls.fetchAdd(1'u64, moRelaxed)
      let ar = slot.hooks.onAttach(slot.hooks.ctx, store)
      if ar.isErr:
        reportSlotError(st, store, slot, CowHookPhase.Attach, ar.error)
        if not slot.critical:
          # Non-critical slot failed attach: detach & remove it without aborting open.
          var removedFromList = false
          withLock st.lock:
            slot.detached.store(true, moRelease)
            removedFromList = removeSlotFromListLocked(st, slot)
          if removedFromList:
            releaseSlot(slot)
          continue
        # Critical slot failed attach: roll back every already-attached slot
        # (including any dynamically added during an earlier slot's `onAttach`)
        # in strict LIFO order.
        drainAndCloseAllSlots(st, store)
        return err(ar.error)

    var abortedMidAttach = false
    var muxClosingAfter = false
    withLock st.lock:
      if st.closing or st.closed:
        muxClosingAfter = true
        abortedMidAttach = true
      elif slot.detached.load(moAcquire):
        abortedMidAttach = true
      else:
        slot.attached.store(true, moRelease)

    if abortedMidAttach:
      closeSlotOnce(st, store, slot)
      if muxClosingAfter:
        return err(cowErr(cowClosed, muxName & " closed during attach"))
  ok()

proc muxOnCloseImpl[Store, H, E](
    st: ptr MuxState[H, E], store: Store
): Result[void, CowError] {.gcsafe.} =
  retainMuxState(st)
  defer:
    releaseMuxState(st)
  var firstErr = Opt.none(CowError)
  drainAndCloseAllSlots(st, store, addr firstErr, skipIfClosing = true)
  if firstErr.isSome:
    return err(firstErr.get())
  ok()

type
  MuxSlotOpts = object
    name: string
    priority: int
    critical: bool
    enabled: bool

proc runSlotCloseExternal[Store, H, E](
    st: ptr MuxState[H, E],
    slot: MuxSlot[H],
    store: Store,
    recordErr: bool,
): Result[void, CowError] {.gcsafe.} =
  ## Runs `slot.hooks.onClose` inside an external hook scope on `store`,
  ## reporting errors to `st.onError` (and optionally recording on `slot`).
  ## Callers must guard once-only execution via `slot.closeOnce.exchange(true, ...)`.
  discard slot.calls.fetchAdd(1'u64, moRelaxed)
  enterExternalHookScope(store)
  let cr =
    try:
      slot.hooks.onClose(slot.hooks.ctx, store)
    finally:
      leaveExternalHookScope(store)
  if cr.isErr:
    reportSlotError(st, store, slot, CowHookPhase.Close, cr.error, record = recordErr)
  cr

proc leaveInFlightOp[H, E](st: ptr MuxState[H, E]) {.inline, gcsafe.} =
  tlsPopHookRaw()
  withLock st.lock:
    dec st.inFlightOps
    if st.closing:
      broadcast(st.cond)

proc liveAttachMuxSlot[Store, H, E](
    st: ptr MuxState[H, E],
    slot: MuxSlot[H],
    storeId: uint32,
    muxName: static[string],
    storeLabel: static[string],
): Result[HookId, CowError] {.gcsafe.} =
  ## Attaches `slot` to an already-attached multiplexer, invoking its `onAttach`
  ## outside `st.lock` and rolling back cleanly if `st` closes concurrently.
  tlsPushHookRaw(st)
  defer:
    leaveInFlightOp(st)
  let sRes = lookupMuxStore(Store, storeId)
  if sRes.isErr:
    releaseSlot(slot)
    return err(cowErr(cowClosed, "attached " & storeLabel & " is closed or unavailable"))
  let store = sRes.value
  let hadAttachFn = not slot.hooks.onAttach.isNil
  if hadAttachFn:
    discard slot.calls.fetchAdd(1'u64, moRelaxed)
    enterExternalHookScope(store)
    let ar =
      try:
        slot.hooks.onAttach(slot.hooks.ctx, store)
      finally:
        leaveExternalHookScope(store)
    if ar.isErr:
      reportSlotError(st, store, slot, CowHookPhase.Attach, ar.error)
      releaseSlot(slot)
      return err(ar.error)
  var closedDuringAttach = false
  withLock st.lock:
    if st.closing or st.closed:
      closedDuringAttach = true
    else:
      slot.attached.store(true, moRelease)
      insertSlotSortedLocked(st, slot)
  if closedDuringAttach:
    if hadAttachFn and not slot.closeOnce.exchange(true, moAcquireRelease) and
        not slot.hooks.onClose.isNil:
      discard runSlotCloseExternal(st, slot, store, recordErr = false)
    releaseSlot(slot)
    return err(cowErr(cowClosed, muxName & " closed during live hook attach"))
  ok(slot.id)

proc muxAddImpl[Store, H, E](
    st: ptr MuxState[H, E],
    hooks: H,
    selfAttach: proc(ctx: pointer, s: Store): Result[void, CowError] {.nimcall, gcsafe, raises: [].},
    muxName: static[string],
    storeLabel: static[string],
    opts: MuxSlotOpts,
): Result[HookId, CowError] {.gcsafe.} =
  var owned = hooks
  if st.isNil:
    destroy(owned)
    return err(cowErr(cowInvalidArg, muxName & " is nil"))
  retainMuxState(st)
  defer:
    releaseMuxState(st)
  if owned.onAttach == selfAttach and owned.ctx == st:
    destroy(owned)
    return err(cowErr(cowInvalidArg, "cannot nest a " & muxName & " inside itself"))

  let slot = cast[MuxSlot[H]](cCalloc(1, sizeof(MuxSlotObj[H])))
  slot.priority = opts.priority
  slot.name = initCBytes(opts.name)
  slot.critical = opts.critical
  slot.enabled = opts.enabled
  slot.hooks = owned
  owned = default(H)
  slot.refs.store(1, moRelaxed)

  var rejectedClosed = false
  var needLiveAttach = false
  var storeId = 0'u32
  withLock st.lock:
    if st.closing or st.closed:
      rejectedClosed = true
    else:
      inc st.nextId
      inc st.nextOrder
      slot.id = st.nextId
      slot.order = st.nextOrder
      if not st.attached:
        insertSlotSortedLocked(st, slot)
      else:
        needLiveAttach = true
        storeId = st.storeId
        inc st.inFlightOps
  if rejectedClosed:
    releaseSlot(slot)
    return err(cowErr(cowClosed, muxName & " is closed"))

  if needLiveAttach:
    return liveAttachMuxSlot[Store, H, E](st, slot, storeId, muxName, storeLabel)
  ok(slot.id)

proc muxDetachImpl[Store, H, E](
    st: ptr MuxState[H, E], id: HookId, muxName: static[string]
): Result[bool, CowError] {.gcsafe.} =
  if st.isNil:
    return err(cowErr(cowInvalidArg, muxName & " is nil"))
  retainMuxState(st)
  defer:
    releaseMuxState(st)
  var tempSlot: MuxSlot[H] = nil
  var slot: MuxSlot[H] = nil
  var storeId = 0'u32
  var trackOp = false
  withLock st.lock:
    if st.closing or st.closed:
      return ok(false)
    for i in 0 ..< st.slots.len:
      if st.slots[i].id == id:
        tempSlot = st.slots[i]
        break
    if tempSlot.isNil:
      return ok(false)
    if tempSlot.detaching:
      # Another `detach` call owns this slot and waits for its callbacks. If
      # this caller is one of those callbacks, a wait here never ends.
      return ok(false)
    tempSlot.detaching = true
    # Mark detached and drain active callbacks before removing from st.slots or
    # incrementing inFlightOps, preventing AB-BA deadlock if a callback calls close().
    tempSlot.detached.store(true, moRelease)
    retainSlot(tempSlot)
    waitSlotDrainLocked(st, tempSlot)
    if not (st.closing or st.closed) and removeSlotFromListLocked(st, tempSlot):
      slot = tempSlot
      storeId = st.storeId
      if st.attached:
        inc st.inFlightOps
        trackOp = true
  defer:
    if not tempSlot.isNil:
      releaseSlot(tempSlot)
  if slot.isNil:
    return ok(false)

  if trackOp:
    tlsPushHookRaw(st)
  defer:
    if trackOp:
      leaveInFlightOp(st)

  var closeErr = Opt.none(CowError)
  if trackOp and slot.attached.load(moAcquire) and
      not slot.closeOnce.exchange(true, moAcquireRelease):
    if not slot.hooks.onClose.isNil:
      let sRes = lookupMuxStore(Store, storeId)
      if sRes.isOk:
        let cr = runSlotCloseExternal(st, slot, sRes.value, recordErr = true)
        if cr.isErr:
          closeErr = Opt.some(cr.error)
  releaseSlot(slot)
  if closeErr.isSome:
    return err(closeErr.get())
  ok(true)

proc muxSetEnabled[H, E](st: ptr MuxState[H, E], id: HookId, enabled: bool): bool {.gcsafe.} =
  if st.isNil:
    return false
  withLock st.lock:
    for i in 0 ..< st.slots.len:
      if st.slots[i].id == id:
        st.slots[i].enabled = enabled
        return true
  false

proc muxIsEnabled[H, E](st: ptr MuxState[H, E], id: HookId): bool {.gcsafe.} =
  if st.isNil:
    return false
  withLock st.lock:
    for i in 0 ..< st.slots.len:
      if st.slots[i].id == id:
        return st.slots[i].enabled
  false

proc muxList[H, E](st: ptr MuxState[H, E]): seq[HookSlotInfo] {.gcsafe.} =
  if st.isNil:
    return
  withLock st.lock:
    result = newSeqOfCap[HookSlotInfo](st.slots.len)
    for i in 0 ..< st.slots.len:
      let s = st.slots[i]
      let hasErr = s.hasError.load(moAcquire)
      let errKind =
        if hasErr: CowErrorKind(s.lastErrorKind.load(moRelaxed))
        else: cowInvalidArg
      result.add(
        HookSlotInfo(
          id: s.id,
          name: s.name.toString(),
          priority: s.priority,
          enabled: s.enabled,
          critical: s.critical,
          calls: s.calls.load(moRelaxed),
          errors: s.errors.load(moRelaxed),
          hasError: hasErr,
          lastErrorKind: errKind,
        )
      )

template dispatchMuxVoid(stExpr, HookType, hookField, callBody: untyped) =
  let st = stExpr
  retainMuxState(st)
  defer:
    releaseMuxState(st)
  var snap: MuxSnap[HookType]
  snapshotActiveSlots(st, snap)
  defer:
    releaseSlotSnap(snap)
  for i in 0 ..< snap.len:
    let slot {.inject.} = snap[i]
    if slot.hooks.hookField.isNil:
      continue
    if not enterSlotCall(st, slot):
      continue
    discard slot.calls.fetchAdd(1'u64, moRelaxed)
    callBody
    leaveSlotCall(st, slot)

template dispatchMuxFallible(stExpr, HookType, storeExpr, phaseExpr, hookField, callExpr: untyped) =
  let st = stExpr
  retainMuxState(st)
  defer:
    releaseMuxState(st)
  var snap: MuxSnap[HookType]
  snapshotActiveSlots(st, snap)
  defer:
    releaseSlotSnap(snap)
  for i in 0 ..< snap.len:
    let slot {.inject.} = snap[i]
    if slot.hooks.hookField.isNil:
      continue
    if not enterSlotCall(st, slot):
      continue
    discard slot.calls.fetchAdd(1'u64, moRelaxed)
    let res = callExpr
    leaveSlotCall(st, slot)
    if res.isErr:
      reportSlotError(st, storeExpr, slot, phaseExpr, res.error)
      if slot.critical:
        return err(res.error)
  return ok()

# =============================================================================
# VolumeMux
# =============================================================================

proc `=destroy`*(m: VolumeMux) =
  releaseMuxState(m.raw)

proc `=copy`*(dest: var VolumeMux, src: VolumeMux) =
  if dest.raw == src.raw:
    return
  retainMuxState(src.raw)
  releaseMuxState(dest.raw)
  dest.raw = src.raw

proc `=dup`*(src: VolumeMux): VolumeMux =
  retainMuxState(src.raw)
  result.raw = src.raw

func isNil*(m: VolumeMux): bool {.inline.} =
  ## Returns `true` if `m` is an uninitialized `VolumeMux` handle.
  m.raw.isNil

proc newVolumeMux*(
    onError: VolumeMuxErrorProc = nil,
    errorCtx: pointer = nil,
    onErrorDestroy: MuxErrorDestroyProc = nil,
): VolumeMux =
  ## Creates a new off-GC, thread-safe `VolumeMux`.
  VolumeMux(raw: newMuxState[VolumeHooks, VolumeMuxErrorProc](onError, errorCtx, onErrorDestroy))

proc len*(m: VolumeMux): int =
  ## Returns the number of currently mounted hook slots.
  if m.raw.isNil:
    return 0
  withLock m.raw.lock:
    result = m.raw.slots.len

proc isAttached*(m: VolumeMux): bool =
  ## Returns `true` if `m` is currently attached to an open `Volume`.
  if m.raw.isNil:
    return false
  withLock m.raw.lock:
    result = m.raw.attached

proc isClosed*(m: VolumeMux): bool =
  ## Returns `true` if `m` has closed (or been rolled back after an attach failure).
  if m.raw.isNil:
    return true
  withLock m.raw.lock:
    result = m.raw.closed

proc volMuxOnAttach(ctx: pointer, v: Volume): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  muxOnAttachImpl[Volume, VolumeHooks, VolumeMuxErrorProc](
    cast[ptr VolumeMuxState](ctx), v, "VolumeMux"
  )

proc volMuxOnWrite(
    ctx: pointer, v: Volume, ev: VolumeWriteEvent
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  dispatchMuxFallible(
    cast[ptr VolumeMuxState](ctx),
    VolumeHooks,
    v,
    CowHookPhase.Write,
    onWrite,
    slot.hooks.onWrite(slot.hooks.ctx, v, ev),
  )

proc volMuxOnFlush(
    ctx: pointer, v: Volume, ev: VolumeFlushEvent
) {.nimcall, gcsafe, raises: [].} =
  dispatchMuxVoid(
    cast[ptr VolumeMuxState](ctx),
    VolumeHooks,
    onFlush,
    slot.hooks.onFlush(slot.hooks.ctx, v, ev),
  )

proc volMuxOnCompact(
    ctx: pointer, v: Volume, ev: VolumeCompactEvent
) {.nimcall, gcsafe, raises: [].} =
  dispatchMuxVoid(
    cast[ptr VolumeMuxState](ctx),
    VolumeHooks,
    onCompact,
    slot.hooks.onCompact(slot.hooks.ctx, v, ev),
  )

proc volMuxOnCrash(
    ctx: pointer, v: Volume, recoveredSeq: uint64
) {.nimcall, gcsafe, raises: [].} =
  dispatchMuxVoid(
    cast[ptr VolumeMuxState](ctx),
    VolumeHooks,
    onCrash,
    slot.hooks.onCrash(slot.hooks.ctx, v, recoveredSeq),
  )

proc volMuxOnClose(ctx: pointer, v: Volume): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  muxOnCloseImpl[Volume, VolumeHooks, VolumeMuxErrorProc](cast[ptr VolumeMuxState](ctx), v)

proc volMuxOnDestroy(ctx: pointer) {.nimcall, gcsafe, raises: [].} =
  releaseMuxState(cast[ptr VolumeMuxState](ctx))

proc add*(
    m: VolumeMux,
    hooks: VolumeHooks,
    name = "",
    priority = 0,
    critical = true,
    enabled = true,
): Result[HookId, CowError] =
  ## Mounts `hooks` into `m` with optional `name`, `priority` (lower runs first,
  ## ties preserve insertion order; `onClose`/`onDestroy` run in reverse),
  ## `critical` fault-isolation flag, and initial `enabled` state.
  ##
  ## Ownership of `hooks` transfers immediately: if `m` is nil/closed, self-nested,
  ## or live `onAttach` fails, `hooks.onDestroy(hooks.ctx)` is guaranteed to run
  ## outside `m`'s internal lock. Safe before `openVolume` OR live while open.
  muxAddImpl[Volume, VolumeHooks, VolumeMuxErrorProc](
    m.raw, hooks, volMuxOnAttach, "VolumeMux", "volume",
    MuxSlotOpts(name: name, priority: priority, critical: critical, enabled: enabled),
  )

proc detach*(m: VolumeMux, id: HookId): Result[bool, CowError] =
  ## Unplugs slot `id` from `m`. Idempotent: returns `ok(false)` if `id` is
  ## not present, if another `detach` call already removes it, or if `m` is
  ## already closing/closed. If `m` is attached to a live volume, drains
  ## concurrent callbacks on `id`, invokes `slot.onClose(v)` outside the mux
  ## lock while keeping `close()` synchronized, and runs `slot.onDestroy` once
  ## all in-flight callbacks finish. Safe on self-detach, also when two
  ## callbacks of the same slot detach it at the same time.
  muxDetachImpl[Volume, VolumeHooks, VolumeMuxErrorProc](m.raw, id, "VolumeMux")

proc setEnabled*(m: VolumeMux, id: HookId, enabled: bool): bool =
  ## Pauses (`enabled = false`) or resumes (`enabled = true`) slot `id` live.
  ## Returns `true` if `id` was found.
  muxSetEnabled(m.raw, id, enabled)

proc isEnabled*(m: VolumeMux, id: HookId): bool =
  ## Returns `true` if slot `id` exists in `m` and is currently enabled.
  muxIsEnabled(m.raw, id)

proc list*(m: VolumeMux): seq[HookSlotInfo] =
  ## Returns a point-in-time introspection snapshot of every mounted slot in
  ## execution priority order.
  muxList(m.raw)

proc toHooks*(m: VolumeMux): VolumeHooks =
  ## Converts `m` into a Layer 0 `VolumeHooks` ready to pass to
  ## `openVolume(dir, VolumeConfig(hooks: m.toHooks()))` (or nested into another `VolumeMux`).
  ## Retains a reference to `m` released automatically by `onDestroy`. If you
  ## abort before passing the result to `openVolume` or `add`, call `destroy(h)`.
  if m.raw.isNil:
    return default(VolumeHooks)
  retainMuxState(m.raw)
  VolumeHooks(
    ctx: m.raw,
    onAttach: volMuxOnAttach,
    onWrite: volMuxOnWrite,
    onFlush: volMuxOnFlush,
    onCompact: volMuxOnCompact,
    onCrash: volMuxOnCrash,
    onClose: volMuxOnClose,
    onDestroy: volMuxOnDestroy,
  )

proc chainVolumeHooks*(hooks: varargs[VolumeHooks]): VolumeHooks =
  ## Shorthand combinator for composing multiple `VolumeHooks` (or nested
  ## `VolumeMux.toHooks()`) in order with LIFO teardown.
  ## * 0 non-empty hooks -> returns empty `VolumeHooks` (0 allocations).
  ## * 1 non-empty hook  -> returns it directly unwrapped (0 allocations).
  ## * 2+ hooks          -> wraps them in a `VolumeMux` and returns `toHooks()`.
  var nonEmpty: seq[VolumeHooks]
  for h in hooks:
    if not h.isEmpty:
      nonEmpty.add(h)
  if nonEmpty.len == 0:
    return default(VolumeHooks)
  if nonEmpty.len == 1:
    return nonEmpty[0]
  let mux = newVolumeMux()
  for h in nonEmpty:
    discard mux.add(h)
  mux.toHooks()

# =============================================================================
# SegmentMux
# =============================================================================

proc `=destroy`*(m: SegmentMux) =
  releaseMuxState(m.raw)

proc `=copy`*(dest: var SegmentMux, src: SegmentMux) =
  if dest.raw == src.raw:
    return
  retainMuxState(src.raw)
  releaseMuxState(dest.raw)
  dest.raw = src.raw

proc `=dup`*(src: SegmentMux): SegmentMux =
  retainMuxState(src.raw)
  result.raw = src.raw

func isNil*(m: SegmentMux): bool {.inline.} =
  ## Returns `true` if `m` is an uninitialized `SegmentMux` handle.
  m.raw.isNil

proc newSegmentMux*(
    onError: SegmentMuxErrorProc = nil,
    errorCtx: pointer = nil,
    onErrorDestroy: MuxErrorDestroyProc = nil,
): SegmentMux =
  ## Creates a new off-GC, thread-safe `SegmentMux`.
  SegmentMux(raw: newMuxState[SegmentHooks, SegmentMuxErrorProc](onError, errorCtx, onErrorDestroy))

proc len*(m: SegmentMux): int =
  ## Returns the number of currently mounted hook slots.
  if m.raw.isNil:
    return 0
  withLock m.raw.lock:
    result = m.raw.slots.len

proc isAttached*(m: SegmentMux): bool =
  ## Returns `true` if `m` is currently attached to an open `SegmentStore`.
  if m.raw.isNil:
    return false
  withLock m.raw.lock:
    result = m.raw.attached

proc isClosed*(m: SegmentMux): bool =
  ## Returns `true` if `m` has closed (or been rolled back after an attach failure).
  if m.raw.isNil:
    return true
  withLock m.raw.lock:
    result = m.raw.closed

proc segMuxOnAttach(
    ctx: pointer, s: SegmentStore
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  muxOnAttachImpl[SegmentStore, SegmentHooks, SegmentMuxErrorProc](
    cast[ptr SegmentMuxState](ctx), s, "SegmentMux"
  )

proc segMuxOnBeforeAppend(
    ctx: pointer, s: SegmentStore, segId: uint64
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  dispatchMuxFallible(
    cast[ptr SegmentMuxState](ctx),
    SegmentHooks,
    s,
    CowHookPhase.BeforeAppend,
    onBeforeAppend,
    slot.hooks.onBeforeAppend(slot.hooks.ctx, s, segId),
  )

proc segMuxOnAppend(
    ctx: pointer, s: SegmentStore, ev: SegmentAppendEvent
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  dispatchMuxFallible(
    cast[ptr SegmentMuxState](ctx),
    SegmentHooks,
    s,
    CowHookPhase.Append,
    onAppend,
    slot.hooks.onAppend(slot.hooks.ctx, s, ev),
  )

proc segMuxOnSync(ctx: pointer, s: SegmentStore, segId: uint64) {.nimcall, gcsafe, raises: [].} =
  dispatchMuxVoid(
    cast[ptr SegmentMuxState](ctx),
    SegmentHooks,
    onSync,
    slot.hooks.onSync(slot.hooks.ctx, s, segId),
  )

proc segMuxOnSealIndex(
    ctx: pointer, s: SegmentStore, segId: uint64, indexBytes: uint64
) {.nimcall, gcsafe, raises: [].} =
  dispatchMuxVoid(
    cast[ptr SegmentMuxState](ctx),
    SegmentHooks,
    onSealIndex,
    slot.hooks.onSealIndex(slot.hooks.ctx, s, segId, indexBytes),
  )

proc segMuxOnDrop(
    ctx: pointer, s: SegmentStore, segId: uint64, totalBytes: uint64
) {.nimcall, gcsafe, raises: [].} =
  dispatchMuxVoid(
    cast[ptr SegmentMuxState](ctx),
    SegmentHooks,
    onDrop,
    slot.hooks.onDrop(slot.hooks.ctx, s, segId, totalBytes),
  )

proc segMuxOnCrash(ctx: pointer, s: SegmentStore) {.nimcall, gcsafe, raises: [].} =
  dispatchMuxVoid(
    cast[ptr SegmentMuxState](ctx),
    SegmentHooks,
    onCrash,
    slot.hooks.onCrash(slot.hooks.ctx, s),
  )

proc segMuxOnClose(
    ctx: pointer, s: SegmentStore
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  muxOnCloseImpl[SegmentStore, SegmentHooks, SegmentMuxErrorProc](cast[ptr SegmentMuxState](ctx), s)

proc segMuxOnDestroy(ctx: pointer) {.nimcall, gcsafe, raises: [].} =
  releaseMuxState(cast[ptr SegmentMuxState](ctx))

proc add*(
    m: SegmentMux,
    hooks: SegmentHooks,
    name = "",
    priority = 0,
    critical = true,
    enabled = true,
): Result[HookId, CowError] =
  ## Mounts `hooks` into `m` with optional `name`, `priority`, `critical`, and
  ## `enabled` settings. Takes ownership immediately; safe before open or live.
  muxAddImpl[SegmentStore, SegmentHooks, SegmentMuxErrorProc](
    m.raw, hooks, segMuxOnAttach, "SegmentMux", "segment store",
    MuxSlotOpts(name: name, priority: priority, critical: critical, enabled: enabled),
  )

proc detach*(m: SegmentMux, id: HookId): Result[bool, CowError] =
  ## Unplugs slot `id` from `m`. Idempotent: returns `ok(false)` if `id` is
  ## not present, if another `detach` call already removes it, or if `m` is
  ## already closing/closed. Drains concurrent callbacks on `id`, invokes
  ## `slot.onClose(s)` outside the mux lock while keeping `close()`
  ## synchronized, and defers `slot.onDestroy` until all in-flight callbacks
  ## finish. Safe when two callbacks of the same slot detach it at the same
  ## time.
  muxDetachImpl[SegmentStore, SegmentHooks, SegmentMuxErrorProc](m.raw, id, "SegmentMux")

proc setEnabled*(m: SegmentMux, id: HookId, enabled: bool): bool =
  ## Pauses or resumes slot `id` live. Returns `true` if `id` was found.
  muxSetEnabled(m.raw, id, enabled)

proc isEnabled*(m: SegmentMux, id: HookId): bool =
  ## Returns `true` if slot `id` exists in `m` and is currently enabled.
  muxIsEnabled(m.raw, id)

proc list*(m: SegmentMux): seq[HookSlotInfo] =
  ## Returns a point-in-time introspection snapshot of every mounted slot in
  ## execution priority order.
  muxList(m.raw)

proc toHooks*(m: SegmentMux): SegmentHooks =
  ## Converts `m` into a Layer 0 `SegmentHooks` ready to pass to
  ## `openSegmentStore(dir, SegmentStoreConfig(hooks: m.toHooks()))` (or nested into another `SegmentMux`).
  ## Retains a reference to `m` released automatically by `onDestroy`. If you
  ## abort before passing the result to `openSegmentStore` or `add`, call `destroy(h)`.
  if m.raw.isNil:
    return default(SegmentHooks)
  retainMuxState(m.raw)
  SegmentHooks(
    ctx: m.raw,
    onAttach: segMuxOnAttach,
    onBeforeAppend: segMuxOnBeforeAppend,
    onAppend: segMuxOnAppend,
    onSync: segMuxOnSync,
    onSealIndex: segMuxOnSealIndex,
    onDrop: segMuxOnDrop,
    onCrash: segMuxOnCrash,
    onClose: segMuxOnClose,
    onDestroy: segMuxOnDestroy,
  )

proc chainSegmentHooks*(hooks: varargs[SegmentHooks]): SegmentHooks =
  ## Shorthand combinator for composing multiple `SegmentHooks` (or nested
  ## `SegmentMux.toHooks()`) in order with LIFO teardown.
  var nonEmpty: seq[SegmentHooks]
  for h in hooks:
    if not h.isEmpty:
      nonEmpty.add(h)
  if nonEmpty.len == 0:
    return default(SegmentHooks)
  if nonEmpty.len == 1:
    return nonEmpty[0]
  let mux = newSegmentMux()
  for h in nonEmpty:
    discard mux.add(h)
  mux.toHooks()

# =============================================================================
# Built-in Synchronous Policy Profiles (Zero Threads, Zero Extra Dependencies)
# =============================================================================

func manualFlush*(): VolumeHooks {.inline.} =
  ## The empty hook table (the default of `VolumeConfig.hooks`). With
  ## `durability = durManual`, the application controls the exact `flush()` /
  ## `sync()` / `compact()` / `commit(flushNow = true)` boundaries and can run
  ## bit-exact deterministic simulation (`cow/testing.crash`).
  default(VolumeHooks)

type
  CoalescedFlushCtx = object
    maxOps: int
    maxBytes: int64
    sync: bool
    flushOnClose: bool

proc coalescedOnWrite(
    ctx: pointer, v: Volume, ev: VolumeWriteEvent
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr CoalescedFlushCtx](ctx)
  if ev.pendingOps <= 0:
    return ok()
  let hitOps = c.maxOps > 0 and ev.pendingOps >= c.maxOps
  let hitBytes = c.maxBytes > 0'i64 and ev.pendingBytes >= c.maxBytes
  if hitOps or hitBytes:
    discard ?v.flush(sync = c.sync)
  ok()

proc coalescedOnClose(
    ctx: pointer, v: Volume
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr CoalescedFlushCtx](ctx)
  # A read-only volume has no writes to flush, and its `flush` returns
  # `cowReadOnly`.
  if c.flushOnClose and v.tracksWal() and not v.isReadOnly():
    discard ?v.flush(sync = c.sync)
  ok()

proc freeSimpleCtx(ctx: pointer) {.nimcall, gcsafe, raises: [].} =
  cFree(ctx)

proc coalescedFlush*(
    maxOps = 64,
    maxBytes: int64 = 64 * 1024,
    sync = true,
    flushOnClose = true,
): VolumeHooks =
  ## Count- and byte-bounded coalesced durability profile for a `durManual`
  ## volume (zero threads, **no wall-clock timer**). Under `durSync` and
  ## `durBuffered`, writes never stay buffered, so `onWrite` never flushes (on
  ## close, `onClose` still runs `flush(sync = sync)` when `flushOnClose = true`
  ## to sync any unsynced `durBuffered` frames).
  ##
  ## Buffers writes in RAM at memory speed, automatically sealing a CRC32C WAL
  ## frame whenever `pendingOps >= maxOps` (if `maxOps > 0`) OR
  ## `pendingBytes >= maxBytes` (if `maxBytes > 0`), and draining any trailing
  ## ops cleanly on `closeChecked()` / `close()` when `flushOnClose = true`.
  ##
  ## Important: because this policy spawns zero background threads, it has **no
  ## wall-clock time bound** — writes below the threshold remain in RAM until
  ## another write trips the threshold, `v.flush()` is called explicitly, or
  ## `closeChecked()` drains them. `VolumeConfig.autoCompactWalBytes` bounds
  ## WAL disk growth. Call `closeChecked()` on graceful shutdown so drain
  ## errors are never silently discarded.
  let c = cast[ptr CoalescedFlushCtx](cCalloc(1, sizeof(CoalescedFlushCtx)))
  c.maxOps = max(0, maxOps)
  c.maxBytes = max(0'i64, maxBytes)
  c.sync = sync
  c.flushOnClose = flushOnClose
  VolumeHooks(
    ctx: c,
    onWrite: coalescedOnWrite,
    onClose: coalescedOnClose,
    onDestroy: freeSimpleCtx,
  )

type
  RetentionBudgetCtx = object
    maxBytes: uint64
    syncDir: bool
    reaping: Atomic[bool]

proc retentionOnAppend(
    ctx: pointer, s: SegmentStore, ev: SegmentAppendEvent
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr RetentionBudgetCtx](ctx)
  if c.maxBytes == 0'u64 or ev.totalBytes <= c.maxBytes:
    return ok()
  # Serialize concurrent reapers so parallel appenders don't redundantly walk
  # the directory and race on dropping the same oldest segment.
  if c.reaping.exchange(true, moAcquireRelease):
    return ok()
  defer:
    c.reaping.store(false, moRelease)
  let segs = s.listSegments()
  for id in segs:
    if id >= ev.segId:
      break
    if s.totalBytes() <= c.maxBytes:
      break
    ?s.dropSegment(id, syncDir = c.syncDir)
  ok()

proc retentionBudget*(maxBytes: uint64, syncDir = false): SegmentHooks =
  ## Soft post-append disk-budget retention policy for `SegmentStore` (zero threads).
  ## Whenever `totalBytes() > maxBytes` after an append (where `totalBytes()`
  ## tracks `.dat` + `.idx` files, excluding `.meta` and `.lock`), drops the oldest
  ## non-active segments in ascending `segId` order (`O(1)` file unlink).
  ##
  ## Operational notes:
  ## * **Soft budget:** runs *after* append and never drops `ev.segId` (the active
  ##   segment currently being appended to), so transient disk usage can reach up
  ##   to `maxBytes + activeSegmentSize`. Rotate to new ascending `segId`s
  ##   periodically (e.g. every 32 MiB) and avoid concurrent appends to multiple
  ##   active `segId`s under `retentionBudget`.
  ## * Store-aware `pruneSegments(store, maps, q)` automatically skips dropped
  ##   segments; prune and re-save persisted `SegmentZoneMap`s periodically on `onDrop`
  ##   so metadata does not accumulate dead segment entries.
  let c = cast[ptr RetentionBudgetCtx](cCalloc(1, sizeof(RetentionBudgetCtx)))
  c.maxBytes = maxBytes
  c.syncDir = syncDir
  SegmentHooks(
    ctx: c,
    onAppend: retentionOnAppend,
    onDestroy: freeSimpleCtx,
  )

type
  SyncOnRotateCtx = object
    lock: Lock ## Lock order: `SyncOnRotateCtx.lock -> SegmentStore.lock` (hooks run with `st.lock` unlocked).
    dirtySegs: CVec[uint64]
    seenDirtyEpoch: uint64 ## Dirty epoch of the store up to which `dirtySegs` is complete.
    syncOnClose: bool

proc refreshDirtySegLocked(c: ptr SyncOnRotateCtx, s: SegmentStore, segId: uint64) =
  # Callbacks run after the store lock is released. A newer write may already
  # have landed, even from an earlier hook in this same dispatch.
  if s.segmentNeedsSync(segId):
    c.dirtySegs.inclUniq(segId)
  else:
    discard c.dirtySegs.exclSwap(segId)

proc syncDirtySegments(
    c: ptr SyncOnRotateCtx, s: SegmentStore, toSync: CVec[uint64]
): Result[void, CowError] {.gcsafe.} =
  # Sync outside lock; only remove from `dirtySegs` after `syncSegment` succeeds
  # (so a transient `EIO` is never forgotten and will be retried on future rotations/close).
  var firstErr = Opt.none(CowError)
  for i in 0 ..< toSync.len:
    let sr = s.syncSegment(toSync[i])
    if sr.isOk:
      withLock c.lock:
        refreshDirtySegLocked(c, s, toSync[i])
    elif firstErr.isNone:
      firstErr = Opt.some(sr.error)
  if firstErr.isSome:
    return err(firstErr.get())
  ok()

proc syncOnRotateOnBeforeAppend(
    ctx: pointer, s: SegmentStore, segId: uint64
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  # Runs before the record is written. If a sync of a previous segment fails,
  # `append` returns the error without writing, so a retry is duplicate-free.
  let c = cast[ptr SyncOnRotateCtx](ctx)
  var toSync: CVec[uint64]
  defer:
    toSync.freeVec()
  var since = 0'u64
  withLock c.lock:
    since = c.seenDirtyEpoch
  # `onAppend` of a concurrent writer can still be on its way, so ask the
  # store for the segments of every dirty append after `since`.
  let recent = s.segmentDirtySince(since)
  withLock c.lock:
    for id in recent.segs:
      c.dirtySegs.inclUniq(id)
    if recent.epoch > c.seenDirtyEpoch:
      c.seenDirtyEpoch = recent.epoch
    for i in 0 ..< c.dirtySegs.len:
      if c.dirtySegs[i] != segId:
        toSync.add(c.dirtySegs[i])
  syncDirtySegments(c, s, toSync)

proc syncOnRotateOnAppend(
    ctx: pointer, s: SegmentStore, ev: SegmentAppendEvent
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  # Track the segment that this record made dirty.
  let c = cast[ptr SyncOnRotateCtx](ctx)
  withLock c.lock:
    refreshDirtySegLocked(c, s, ev.segId)
  ok()

proc syncOnRotateOnSync(
    ctx: pointer, s: SegmentStore, segId: uint64
) {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SyncOnRotateCtx](ctx)
  withLock c.lock:
    refreshDirtySegLocked(c, s, segId)

proc syncOnRotateOnSealIndex(
    ctx: pointer, s: SegmentStore, segId: uint64, indexBytes: uint64
) {.nimcall, gcsafe, raises: [].} =
  # sealIndex(sync = false) still needs a later sync on rotation or close.
  syncOnRotateOnSync(ctx, s, segId)

proc syncOnRotateOnDrop(
    ctx: pointer, s: SegmentStore, segId: uint64, totalBytes: uint64
) {.nimcall, gcsafe, raises: [].} =
  syncOnRotateOnSync(ctx, s, segId)

proc syncOnRotateOnCrash(
    ctx: pointer, s: SegmentStore
) {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SyncOnRotateCtx](ctx)
  let segs = s.listSegments()
  withLock c.lock:
    var i = c.dirtySegs.len - 1
    while i >= 0:
      if not s.segmentNeedsSync(c.dirtySegs[i]):
        c.dirtySegs.delSwapAt(i)
      dec i
    for id in segs:
      if s.segmentNeedsSync(id):
        c.dirtySegs.inclUniq(id)

proc syncOnRotateOnClose(
    ctx: pointer, s: SegmentStore
): Result[void, CowError] {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SyncOnRotateCtx](ctx)
  if not c.syncOnClose:
    return ok()
  var toSync: CVec[uint64]
  defer:
    toSync.freeVec()
  withLock c.lock:
    for i in 0 ..< c.dirtySegs.len:
      toSync.add(c.dirtySegs[i])
  syncDirtySegments(c, s, toSync)

proc syncOnRotateDestroy(ctx: pointer) {.nimcall, gcsafe, raises: [].} =
  let c = cast[ptr SyncOnRotateCtx](ctx)
  withLock c.lock:
    c.dirtySegs.freeVec()
  deinitLock(c.lock)
  cFree(c)

proc syncOnRotate*(syncOnClose = true): SegmentHooks =
  ## Buffered cold-archive durability policy for `SegmentStore` (zero threads).
  ## Lets `append(..., sync = false)` run at OS page-cache speed, automatically
  ## calling `syncSegment(prevSegId)` whenever ingestion rotates to a new
  ## segment ID (including `segId == 0`, preserving failed segments for retry
  ## on `EIO`) and syncing remaining dirty segments on `closeChecked()` / `close()`
  ## when `syncOnClose = true`.
  ##
  ## The sync of the previous segments runs in `onBeforeAppend`, before the
  ## first record of the new segment is written. If that sync fails, `append`
  ## returns the error and writes nothing, so the caller can retry the same
  ## record without a duplicate.
  ##
  ## Crash loss window: because this policy has no wall-clock timer, an abrupt
  ## power cut or `SIGKILL` before rotation or `closeChecked()` can lose up to
  ## the current unsynced active segment (all previously rotated segments are
  ## already `fsync`ed). Call `s.syncSegment(activeSegId)` periodically if you
  ## need a bounded wall-clock crash window on the active segment.
  let c = cast[ptr SyncOnRotateCtx](cCalloc(1, sizeof(SyncOnRotateCtx)))
  initLock(c.lock)
  c.syncOnClose = syncOnClose
  SegmentHooks(
    ctx: c,
    onBeforeAppend: syncOnRotateOnBeforeAppend,
    onAppend: syncOnRotateOnAppend,
    onSync: syncOnRotateOnSync,
    onSealIndex: syncOnRotateOnSealIndex,
    onDrop: syncOnRotateOnDrop,
    onCrash: syncOnRotateOnCrash,
    onClose: syncOnRotateOnClose,
    onDestroy: syncOnRotateDestroy,
  )
