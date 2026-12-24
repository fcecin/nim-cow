## Libc-backed Copy-on-Write block arena (`cow/private/arena.nim`).
##
## Physical block bytes and slot tables live directly in libc `calloc`/`realloc`/
## `free` memory — never on a thread-local Nim GC heap — so a 24-byte `BlockRef`
## can be allocated, mutated, read zero-copy, and reclaimed across arbitrary
## ephemeral OS threads even without `-d:useMalloc`. Callers serialize all
## `BlockArena` mutations under `VolumeState.lock`; concurrent readers pin
## `readerRefs` under `VolumeState.lock` before releasing it.
##
## Each slot carries a monotonic 64-bit generation counter (`gen`) and separates
## logical owners (`logicalRefs`: keys, snapshots, scratch pins) from in-flight
## zero-copy readers (`readerRefs`):
## * As soon as `logicalRefs == 0`, the slot is immediately retired (new reads
##   fail with `cowStaleHandle`).
## * Physical memory is freed only when both `logicalRefs == 0` AND
##   `readerRefs == 0`, so concurrent unlocked readers never see UAF.
## * `patchBlock` mutates in place when `logicalRefs == 1`, `readerRefs == 0`,
##   and `newLen == oldLen` (unchanged length), advancing `gen` so older
##   `BlockRef`s remain strictly immutable (older handles fail cleanly with
##   `cowStaleHandle`).

{.push raises: [].}

import std/importutils
import ../[crc32, types]
import ./[cmem, errors]

privateAccess(BlockRef)

type
  BlockHeader* = object
    cap*: uint32
    len*: uint32
    crc*: uint32
    logicalRefs*: int32
    readerRefs*: int32
    pad: uint32 # Keep header 24 bytes (8-byte aligned payload).

  BlockSlot* = object
    gen*: uint64
    hdr*: ptr BlockHeader
    retired*: bool
    countedRetired*: bool

  BlockArena* = object
    volId*: uint32
    slots*: CVec[BlockSlot]
    freeSlots*: CVec[uint32]
    emptySlot*: int32 ## Shared slot for 0-byte immutable values (`-1` when absent).
    activeReaderPins*: int ## Count of live reader pins pointing into this arena.
    maxBytes*: uint64
    genBase*: uint64
    maxGen*: uint64
    liveBlocks*: int
    liveBytes*: uint64
    retiredBytes*: uint64
    cowCopies*: uint64
    inPlacePatches*: uint64
    reclaimedBlocks*: uint64
    deadSink*: ptr CVec[ptr BlockHeader]
      ## Set only inside one `st.lock` hold. Large dead blocks (`>= DeferFreeBytes`)
      ## are appended here so the caller runs `freeHeader` outside `st.lock`.

const
  DeferFreeBytes* = 64'u32 * 1024'u32
  AllocOverheadBytes* = 16'u64
    ## Estimated per-allocation libc header overhead on 64-bit platforms.
  BlockMetaRamBytes* = uint64(sizeof(BlockHeader)) + AllocOverheadBytes
    ## Per-block header + libc allocator overhead (40 B on 64-bit).

static:
  doAssert sizeof(BlockSlot) == 24

func nextSlotCapGrowth*(arena: BlockArena): uint64 {.inline.} =
  ## Extra RAM bytes `arena.slots` will allocate if a new slot is assigned
  ## right now (`0` when `freeSlots` is non-empty or `slots.len < slots.cap`).
  if arena.freeSlots.len > 0 or arena.slots.len < arena.slots.cap:
    return 0'u64
  let addSlots = if arena.slots.cap == 0: 16 else: arena.slots.cap
  uint64(addSlots) * uint64(sizeof(BlockSlot))

const DetachedRefs* = low(int32)
  ## `logicalRefs` sentinel set when a block is detached from its old slot table
  ## during arena swap/teardown. Only when `hdr.logicalRefs == DetachedRefs` may
  ## `unpinReader` free a block outside the current arena (prevents double-free
  ## while `reclaimDetachedSwapUnlocked` still walks the swapped-out slot table).

const PreFilledRefs = -1'i32
  ## `logicalRefs` sentinel on an uninstalled `ReservedBlock` whose payload bytes
  ## and CRC32C were already populated outside `st.lock`.

func satSub(a, b: uint64): uint64 {.inline.} =
  if a >= b: a - b else: 0'u64

func activeBytes*(arena: BlockArena): uint64 {.inline.} =
  ## Logical quota bytes currently occupied by non-retired live blocks.
  satSub(arena.liveBytes, arena.retiredBytes)

func blockSizeFits*(size: uint64): bool {.inline.} =
  ## Returns true when a payload of `size` bytes fits in a 32-bit block length
  ## and a host-`int` allocation together with its `BlockHeader`.
  size <= uint64(high(uint32)) and size + uint64(sizeof(BlockHeader)) <= uint64(high(int))

template dataPtr*(hdr: ptr BlockHeader): ptr UncheckedArray[byte] =
  cast[ptr UncheckedArray[byte]](cast[uint](hdr) + uint(sizeof(BlockHeader)))

func nextGen(g: uint64): uint64 {.inline.} =
  if g == high(uint64) or g == 0'u64:
    1'u64
  else:
    g + 1'u64

proc advanceGen(arena: var BlockArena, idx: int) {.inline, gcsafe.} =
  arena.slots[idx].gen = nextGen(arena.slots[idx].gen)
  if arena.slots[idx].gen > arena.maxGen:
    arena.maxGen = arena.slots[idx].gen

proc retireSlot(arena: var BlockArena, idx: int, hdr: ptr BlockHeader) {.inline, gcsafe.} =
  arena.slots[idx].retired = true
  if hdr.readerRefs > 0 and not arena.slots[idx].countedRetired:
    arena.slots[idx].countedRetired = true
    arena.retiredBytes += uint64(hdr.len)

func checkPatchOffset(offset: int64): Result[void, CowError] {.inline.} =
  if offset < 0'i64:
    return err(negativePatchOffsetErr())
  if offset > int64(high(uint32)):
    return err(patchBlockTooLargeErr())
  ok()

func slotRef(arena: BlockArena, slotIdx, hdrLen: uint32): BlockRef {.inline.} =
  BlockRef(
    fVolId: arena.volId,
    fSlot: slotIdx,
    fGen: arena.slots[int(slotIdx)].gen,
    fOffset: 0'u32,
    fLen: hdrLen,
  )

proc freeHeader*(hdr: ptr BlockHeader) {.inline, gcsafe.} =
  if not hdr.isNil:
    cFree(hdr)

proc detachIfDead(arena: var BlockArena, slotIdx: uint32): ptr BlockHeader {.gcsafe.} =
  let idx = int(slotIdx)
  if idx < 0 or idx >= arena.slots.len:
    return nil
  let hdr = arena.slots[idx].hdr
  if hdr.isNil:
    return nil
  if hdr.logicalRefs <= 0 and hdr.readerRefs <= 0:
    let sz = uint64(hdr.len)
    if arena.slots[idx].countedRetired:
      arena.slots[idx].countedRetired = false
      arena.retiredBytes = satSub(arena.retiredBytes, sz)
    if int32(slotIdx) == arena.emptySlot:
      arena.emptySlot = -1'i32
    arena.slots[idx].hdr = nil
    arena.slots[idx].retired = false
    arena.advanceGen(idx)
    arena.freeSlots.add(slotIdx)
    dec arena.liveBlocks
    arena.liveBytes = satSub(arena.liveBytes, sz)
    inc arena.reclaimedBlocks
    return hdr
  nil

proc reclaimIfDead(arena: var BlockArena, slotIdx: uint32) {.inline, gcsafe.} =
  freeHeader(arena.detachIfDead(slotIdx))

proc shrinkTrailingFreeSlots*(arena: var BlockArena) {.gcsafe.} =
  ## Reclaims trailing unused slots from `arena.slots` and `arena.freeSlots`
  ## after bulk deletes/compaction. Advances `arena.genBase` past `arena.maxGen`
  ## before shrinking so any slot later re-grown at a previous index starts at a
  ## strictly higher generation (ABA-free).
  var newLen = arena.slots.len
  while newLen > 0 and arena.slots[newLen - 1].hdr.isNil:
    dec newLen
  if newLen == arena.slots.len:
    return
  let nextBase = nextGen(arena.maxGen)
  if nextBase > arena.genBase:
    arena.genBase = nextBase
  if arena.genBase > arena.maxGen:
    arena.maxGen = arena.genBase
  var dst = 0
  for i in 0 ..< arena.freeSlots.len:
    let s = arena.freeSlots[i]
    if int(s) < newLen:
      arena.freeSlots[dst] = s
      inc dst
  arena.freeSlots.len = dst
  arena.slots.len = newLen
  arena.slots.shrinkToFit(minCap = 256)
  arena.freeSlots.shrinkToFit(minCap = 256)

proc resetAll*(arena: var BlockArena) {.gcsafe.} =
  ## Releases every logical owner in `arena` (used on `crash()` and `close()`),
  ## reclaiming immediately any block with no in-flight readers and advancing
  ## generations so all pre-reset `BlockRef` handles become stale.
  arena.emptySlot = -1'i32
  for i in 0 ..< arena.slots.len:
    let hdr = arena.slots[i].hdr
    if not hdr.isNil:
      hdr.logicalRefs = 0
      arena.retireSlot(i, hdr)
      arena.reclaimIfDead(uint32(i))
  arena.shrinkTrailingFreeSlots()

proc retireAndDetach*(arena: var BlockArena) {.gcsafe.} =
  ## Retires every block in `arena` and frees the slot tables while leaving any
  ## in-flight pinned reader `BlockHeader`s alive so `unpinReader` frees them
  ## cleanly after a full arena swap (`recoverFromBuffersLocked`).
  arena.emptySlot = -1'i32
  arena.activeReaderPins = 0
  for i in 0 ..< arena.slots.len:
    let hdr = arena.slots[i].hdr
    if not hdr.isNil:
      hdr.logicalRefs = DetachedRefs
      arena.slots[i].retired = true
      arena.slots[i].countedRetired = false
      if hdr.readerRefs <= 0:
        freeHeader(hdr)
      arena.slots[i].hdr = nil
  arena.slots.freeVec()
  arena.freeSlots.freeVec()
  arena.liveBlocks = 0
  arena.liveBytes = 0'u64
  arena.retiredBytes = 0'u64

proc destroyArena*(arena: var BlockArena) {.gcsafe.} =
  ## Releases all blocks and frees the libc-allocated slot tables.
  arena.retireAndDetach()

proc `=destroy`*(arena: BlockArena) =
  cast[ptr BlockArena](unsafeAddr arena)[].destroyArena()

proc `=copy`*(dest: var BlockArena, src: BlockArena) {.error.}

proc initArena*(volId: uint32, maxBytes: uint64 = 0'u64, genBase: uint64 = 1'u64): BlockArena =
  let base = if genBase == 0'u64: 1'u64 else: genBase
  BlockArena(volId: volId, emptySlot: -1'i32, maxBytes: maxBytes, genBase: base, maxGen: base)

when defined(cowFaultHooks):
  type ArenaAllocFaultHook* = proc(cap: uint64): bool {.gcsafe, raises: [].}
    ## Test hook. Return `true` to make the block allocation of `cap` bytes
    ## fail as if libc `malloc` returned `nil`.

  var gArenaAllocFaultHook: ArenaAllocFaultHook

  proc setArenaAllocFaultHook*(h: ArenaAllocFaultHook) {.gcsafe.} =
    {.cast(gcsafe).}:
      gArenaAllocFaultHook = h

proc tryAllocHeader(cap: uint32, zeroPayload = false): ptr BlockHeader {.gcsafe.} =
  when defined(cowFaultHooks):
    {.cast(gcsafe).}:
      if not gArenaAllocFaultHook.isNil and gArenaAllocFaultHook(uint64(cap)):
        return nil
  let total64 = uint64(sizeof(BlockHeader)) + uint64(cap)
  if total64 > uint64(high(int)):
    return nil
  let p =
    if zeroPayload:
      cTryCalloc(1, int(total64))
    else:
      cTryMalloc(int(total64))
  if p.isNil:
    return nil
  if not zeroPayload:
    zeroMem(p, sizeof(BlockHeader))
  result = cast[ptr BlockHeader](p)
  result.cap = cap

proc assignSlot(arena: var BlockArena, hdr: ptr BlockHeader): uint32 {.inline, gcsafe.} =
  if arena.freeSlots.len > 0:
    result = arena.freeSlots.pop()
    arena.slots[int(result)].hdr = hdr
    arena.slots[int(result)].retired = false
    arena.slots[int(result)].countedRetired = false
  else:
    result = uint32(arena.slots.len)
    let initG = if arena.genBase == 0'u64: 1'u64 else: arena.genBase
    if initG > arena.maxGen:
      arena.maxGen = initG
    arena.slots.addUnzeroed(
      BlockSlot(gen: initG, hdr: hdr, retired: false, countedRetired: false)
    )

type ReservedBlock* = ptr BlockHeader
  ## Block memory that a caller allocates before a commit. It is not in any
  ## arena yet. A later `allocBlock`, `allocZeroPaddedBlock` or `patchBlock`
  ## call can use it, and then that call cannot fail because `malloc` fails.

proc reserveBlock*(cap: uint64): Result[ReservedBlock, CowError] {.gcsafe.} =
  ## Allocates block memory with capacity `cap`. Returns `cowFull` if the
  ## size is too large or if the memory is not available.
  if not blockSizeFits(cap):
    return err(volBlockTooLargeErr())
  let hdr = tryAllocHeader(uint32(cap))
  if hdr.isNil:
    return err(cowErr(cowFull, "cannot allocate block (" & $cap & " bytes)"))
  ok(ReservedBlock(hdr))

proc reserveBlockFilled*(data: openArray[byte]): Result[ReservedBlock, CowError] {.gcsafe.} =
  ## Allocates a `ReservedBlock` and populates its payload bytes and CRC32C
  ## strictly outside `st.lock`, so `allocBlock` installs it in O(1).
  let r = ?reserveBlock(uint64(data.len))
  if data.len > 0:
    copyMem(dataPtr(r), unsafeAddr data[0], data.len)
  r.len = uint32(data.len)
  r.crc = crc32c(data)
  r.logicalRefs = PreFilledRefs
  ok(r)

proc freeReserved*(r: var ReservedBlock) {.inline, gcsafe.} =
  ## Frees reserved block memory that no operation used.
  if not r.isNil:
    cFree(r)
    r = nil

proc takeReserved(reserved: ptr ReservedBlock, need: uint64): ptr BlockHeader {.inline.} =
  if reserved.isNil or reserved[].isNil or uint64(reserved[].cap) < need:
    return nil
  result = reserved[]
  reserved[] = nil

proc installBlock(
    arena: var BlockArena, hdr: ptr BlockHeader, need: uint64
): BlockRef {.inline, gcsafe.} =
  let slotIdx = arena.assignSlot(hdr)
  inc arena.liveBlocks
  arena.liveBytes += need
  arena.slotRef(slotIdx, hdr.len)

proc acquireBlockHeader(
    arena: BlockArena,
    need: uint64,
    reserved: ptr ReservedBlock,
    zeroPayload: bool,
    allocLabel: static[string],
    outFromReserved: ptr bool = nil,
    outPreFilled: ptr bool = nil,
): Result[ptr BlockHeader, CowError] {.gcsafe.} =
  ## Takes a pre-reserved block when available, otherwise checks the arena's
  ## byte quota and allocates a fresh header of capacity `need`.
  var hdr = takeReserved(reserved, need)
  let fromReserved = not hdr.isNil
  if not outFromReserved.isNil:
    outFromReserved[] = fromReserved
  if not outPreFilled.isNil:
    outPreFilled[] = fromReserved and hdr.logicalRefs == PreFilledRefs and uint64(hdr.len) == need
  if not fromReserved:
    hdr = tryAllocHeader(uint32(need), zeroPayload = zeroPayload)
    if hdr.isNil:
      return err(cowErr(cowFull, allocLabel & " (" & $need & " bytes)"))
  hdr.len = uint32(need)
  hdr.logicalRefs = 1
  hdr.readerRefs = 0
  ok(hdr)

func hasReusableEmptySlot*(arena: BlockArena): bool {.inline.} =
  let idx = int(arena.emptySlot)
  idx >= 0 and idx < arena.slots.len and
    not arena.slots[idx].hdr.isNil and
    not arena.slots[idx].retired and
    arena.slots[idx].hdr.len == 0'u32 and
    arena.slots[idx].hdr.crc == 0'u32 and
    arena.slots[idx].hdr.logicalRefs < high(int32)

when defined(cowFaultHooks):
  import std/atomics
  var gAllocUnfilledBytes: Atomic[uint64]

  proc resetAllocUnfilledBytes*() {.gcsafe.} =
    gAllocUnfilledBytes.store(0'u64, moRelease)

  proc lastAllocUnfilledBytes*(): uint64 {.gcsafe.} =
    gAllocUnfilledBytes.load(moAcquire)

proc allocBlock*(
    arena: var BlockArena,
    data: openArray[byte],
    reserved: ptr ReservedBlock = nil,
): Result[BlockRef, CowError] {.gcsafe.} =
  ## Allocates a new immutable libc-backed block with `logicalRefs = 1`.
  ## Deduplicates 0-byte values (such as secondary index entries) onto one
  ## refcounted empty slot so millions of index keys add zero extra blocks.
  ## If `reserved` holds enough memory, the block uses it and skips the quota
  ## check. The batch validation already counted this block.
  let need = uint64(data.len)
  if need == 0'u64 and arena.hasReusableEmptySlot():
    let slotIdx = uint32(arena.emptySlot)
    inc arena.slots[int(slotIdx)].hdr.logicalRefs
    return ok(arena.slotRef(slotIdx, 0'u32))
  if not blockSizeFits(need):
    return err(volBlockTooLargeErr())
  var preFilled = false
  let hdr = ?arena.acquireBlockHeader(
    need, reserved, zeroPayload = false, allocLabel = "cannot allocate block",
    outPreFilled = addr preFilled,
  )
  if not preFilled:
    when defined(cowFaultHooks):
      if data.len > 0:
        discard gAllocUnfilledBytes.fetchAdd(uint64(data.len), moRelaxed)
    if data.len > 0:
      copyMem(dataPtr(hdr), unsafeAddr data[0], data.len)
    hdr.crc = crc32c(data)
  let h = arena.installBlock(hdr, need)
  if need == 0'u64 and arena.emptySlot < 0'i32:
    arena.emptySlot = int32(h.slot)
  ok(h)

proc allocZeroPaddedBlock*(
    arena: var BlockArena, offset: int64, delta: openArray[byte],
    reserved: ptr ReservedBlock = nil,
): Result[BlockRef, CowError] {.gcsafe.} =
  ## Allocates a zero-padded block of size `offset + delta.len` with `delta`
  ## copied at `offset`, validating bounds and `maxBytes` before allocating.
  ?checkPatchOffset(offset)
  let endPos64 = uint64(offset) + uint64(delta.len)
  if not blockSizeFits(endPos64):
    return err(patchBlockTooLargeErr())
  let totalLen = uint32(endPos64)
  let hdr = ?arena.acquireBlockHeader(
    endPos64, reserved, zeroPayload = false, allocLabel = "cannot allocate patched block"
  )
  let dp = dataPtr(hdr)
  if offset > 0'i64:
    zeroMem(dp, int(offset))
  if delta.len > 0:
    copyMem(addr dp[int(offset)], unsafeAddr delta[0], delta.len)
  hdr.crc = crc32c(dp, int(totalLen))
  ok(arena.installBlock(hdr, endPos64))

proc retainSlot*(arena: var BlockArena, slotIdx: uint32) {.inline, gcsafe.} =
  let idx = int(slotIdx)
  if idx >= 0 and idx < arena.slots.len:
    let hdr = arena.slots[idx].hdr
    if not hdr.isNil:
      inc hdr.logicalRefs

proc releaseSlotDeferred*(arena: var BlockArena, slotIdx: uint32): ptr BlockHeader {.inline, gcsafe.} =
  ## Decrements `logicalRefs` and detaches any dead `BlockHeader` so the caller
  ## can run `freeHeader` outside `st.lock`.
  let idx = int(slotIdx)
  if idx < 0 or idx >= arena.slots.len:
    return nil
  let hdr = arena.slots[idx].hdr
  if hdr.isNil:
    return nil
  dec hdr.logicalRefs
  if hdr.logicalRefs <= 0:
    arena.retireSlot(idx, hdr)
    return arena.detachIfDead(slotIdx)
  nil

when defined(cowFaultHooks):
  var gLockedLargeFreeBytes: Atomic[uint64]

  proc resetLockedLargeFreeBytes*() {.gcsafe.} =
    gLockedLargeFreeBytes.store(0'u64, moRelease)

  proc lastLockedLargeFreeBytes*(): uint64 {.gcsafe.} =
    gLockedLargeFreeBytes.load(moAcquire)

proc releaseSlot*(arena: var BlockArena, slotIdx: uint32) {.inline, gcsafe.} =
  let dead = arena.releaseSlotDeferred(slotIdx)
  if not dead.isNil:
    if not arena.deadSink.isNil and dead.cap >= DeferFreeBytes:
      arena.deadSink[].add(dead)
    else:
      when defined(cowFaultHooks):
        if dead.cap >= DeferFreeBytes:
          discard gLockedLargeFreeBytes.fetchAdd(uint64(dead.cap), moRelaxed)
      freeHeader(dead)

proc resolveSlot*(arena: BlockArena, h: BlockRef): Result[ptr BlockHeader, CowError] {.gcsafe.} =
  ## Validates `h` (volume ID, slot bounds, generation, non-retired, slice bounds).
  if h.isNil:
    return err(cowErr(cowInvalidArg, "nil block handle"))
  if h.volId != arena.volId:
    return err(cowErr(cowInvalidArg, "block handle belongs to a different volume"))
  let idx = int(h.slot)
  if idx < 0 or idx >= arena.slots.len:
    return err(cowErr(cowStaleHandle, "stale block handle"))
  let sl = arena.slots[idx]
  if sl.hdr.isNil or sl.retired or sl.gen != h.gen:
    return err(cowErr(cowStaleHandle, "stale block handle"))
  if uint64(h.offset) + uint64(h.len) > uint64(sl.hdr.len):
    return err(cowErr(cowInvalidArg, "block handle slice out of bounds"))
  ok(sl.hdr)

proc pinReader*(
    arena: var BlockArena, h: BlockRef
): Result[tuple[hdr: ptr BlockHeader, slot: uint32, expectedCrc: uint32], CowError] {.gcsafe.} =
  ## Validates `h` and pins `hdr.readerRefs` so the caller can read payload
  ## bytes zero-copy OUTSIDE the volume lock.
  let hdr = ?arena.resolveSlot(h)
  inc hdr.readerRefs
  inc arena.activeReaderPins
  ok((hdr, h.slot, hdr.crc))

proc unpinReaderDeferred*(
    arena: var BlockArena, slotIdx: uint32, hdr: ptr BlockHeader
): ptr BlockHeader {.gcsafe.} =
  ## Releases a reader pin acquired by `pinReader` and returns any dead
  ## `BlockHeader` (including blocks detached from a previous arena swapped out
  ## on recovery) so the caller can call `freeHeader` outside `st.lock`.
  if not hdr.isNil:
    let idx = int(slotIdx)
    let inCurrentArena = idx >= 0 and idx < arena.slots.len and arena.slots[idx].hdr == hdr
    if inCurrentArena and arena.activeReaderPins > 0:
      dec arena.activeReaderPins
    dec hdr.readerRefs
    if hdr.logicalRefs <= 0 and hdr.readerRefs <= 0:
      if inCurrentArena:
        return arena.detachIfDead(slotIdx)
      elif hdr.logicalRefs == DetachedRefs:
        return hdr
  nil

proc unpinReader*(arena: var BlockArena, slotIdx: uint32, hdr: ptr BlockHeader) {.gcsafe.} =
  ## Releases a reader pin acquired by `pinReader` and reclaims if retired
  ## (including blocks detached from a previous arena swapped out on recovery).
  let dead = arena.unpinReaderDeferred(slotIdx, hdr)
  if not dead.isNil:
    if not arena.deadSink.isNil and dead.cap >= DeferFreeBytes:
      arena.deadSink[].add(dead)
    else:
      when defined(cowFaultHooks):
        if dead.cap >= DeferFreeBytes:
          discard gLockedLargeFreeBytes.fetchAdd(uint64(dead.cap), moRelaxed)
      freeHeader(dead)

proc patchBlock*(
    arena: var BlockArena,
    oldSlot: uint32,
    offset: int64,
    delta: openArray[byte],
    reserved: ptr ReservedBlock = nil,
): Result[tuple[handle: BlockRef, mutatedInPlace: bool], CowError] {.gcsafe.} =
  ## Copy-on-Write patch of `oldSlot` at `offset` with `delta` (caller holds
  ## `VolumeState.lock`):
  ## * If `logicalRefs == 1`, `readerRefs == 0`, and `newLen == oldLen`
  ##   (unchanged length): mutates in place with zero allocation and advances
  ##   `gen` so older `BlockRef`s stay strictly immutable (`cowStaleHandle`).
  ## * Otherwise: allocates a fresh CoW block, copies unchanged bytes + `delta`,
  ##   releases 1 logical ref on `oldSlot`, and leaves snapshots/readers intact.
  ?checkPatchOffset(offset)
  let idx = int(oldSlot)
  if idx < 0 or idx >= arena.slots.len or arena.slots[idx].hdr.isNil:
    return err(cowErr(cowNotFound, "cannot patch missing block"))
  let oldHdr = arena.slots[idx].hdr
  let oldLen64 = uint64(oldHdr.len)
  let endPos64 = uint64(offset) + uint64(delta.len)
  let newLen64 = max(oldLen64, endPos64)
  if not blockSizeFits(newLen64):
    return err(patchBlockTooLargeErr())

  let oldLen = int(oldLen64)
  let newLen = int(newLen64)

  # Fast path: sole unshared owner with unchanged length -> mutate in place.
  if oldHdr.logicalRefs == 1 and oldHdr.readerRefs == 0 and newLen64 == oldLen64:
    let dp = dataPtr(oldHdr)
    let offInt = int(offset)
    if delta.len > 0:
      copyMem(addr dp[offInt], unsafeAddr delta[0], delta.len)
    oldHdr.crc = crc32c(dp, newLen)
    # Advance generation so pre-patch BlockRefs fail cleanly with cowStaleHandle.
    arena.advanceGen(idx)
    inc arena.inPlacePatches
    return ok((arena.slotRef(oldSlot, oldHdr.len), true))

  # Copy-on-Write path: allocate fresh block without touching `oldHdr`.
  var fromReserved = false
  let newHdr = ?arena.acquireBlockHeader(
    newLen64, reserved, zeroPayload = (newLen64 > oldLen64),
    allocLabel = "cannot allocate CoW patched block",
    outFromReserved = addr fromReserved,
  )
  if fromReserved and newLen64 > oldLen64:
    # Reserved memory is not zeroed. Clear the bytes after the old value.
    zeroMem(addr dataPtr(newHdr)[oldLen], newLen - oldLen)
  let dst = dataPtr(newHdr)
  let src = dataPtr(oldHdr)
  if oldLen > 0:
    copyMem(dst, src, oldLen)
  if delta.len > 0:
    copyMem(addr dst[int(offset)], unsafeAddr delta[0], delta.len)
  newHdr.crc = crc32c(dst, newLen)

  inc arena.cowCopies
  let newRef = arena.installBlock(newHdr, newLen64)
  # Drop the writer's logical ref on `oldSlot` (snapshots/clones keep it alive).
  arena.releaseSlot(oldSlot)
  ok((newRef, false))

proc injectBitRot*(arena: var BlockArena, h: BlockRef): Result[void, CowError] {.gcsafe.} =
  ## Test hook: flips 1 bit in the stored block's payload without updating its
  ## CRC32C. Must not be called concurrently with active unlocked readers.
  let hdr = ?arena.resolveSlot(h)
  if int32(h.slot) == arena.emptySlot:
    arena.emptySlot = -1'i32
  if hdr.len == 0'u32 or h.len == 0'u32:
    hdr.crc = hdr.crc xor 1'u32
  else:
    let dp = dataPtr(hdr)
    let pos = int(h.offset)
    dp[pos] = dp[pos] xor 0x01'u8
  ok()
