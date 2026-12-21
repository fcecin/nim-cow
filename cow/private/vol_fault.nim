# ==============================================================================
# Volume Deterministic Fault Injection (`cow/testing`: crash & bit-rot hooks)
# ==============================================================================
# Included by `cow/volume.nim` (module-private visibility; accessed via
# `import ./volume {.all.}` from `cow/testing.nim`).
#
# Invariants:
# - `crashImpl` acquires `writeLock -> st.lock`, waits for unlocked disk scrubs
#   via `beginDiskReplaceLocked`, rebuilds replacement state offline, and fires
#   `onCrash` outside locks.
# - `injectBitRotImpl` mutates one payload bit under `writeLock -> st.lock`
#   without updating the block CRC32C.
# ==============================================================================

# --- Deterministic Fault Injection (Simulation / Chaos) ----------------------

# Called via `import ./volume {.all.}` from `cow/testing.nim`.
proc injectBitRotImpl(v: Volume, h: BlockRef): Result[void, CowError] =
  ## Fault injection for `cow/testing.injectBitRot`. Flips 1 bit in `h`'s
  ## stored block without updating its CRC32C so the next read detects
  ## bit-rot cleanly (`cowBitRot`). Must not be called concurrently with
  ## active unlocked readers on the same block.
  if v.raw.isNil:
    return err(volNilErr())
  if v.raw.readOnly:
    return err(volReadOnlyErr())
  withLock v.raw.writeLock:
    withLock v.raw.lock:
      if v.raw.closed:
        return err(volClosedErr())
      return v.raw.arena.injectBitRot(h)

when defined(cowFaultHooks):
  proc diskScrubMustStop*(v: Volume): bool {.gcsafe.} =
    ## Test-only (`-d:cowFaultHooks`). Returns `true` if an unlocked `verify`
    ## disk scrub of `v` stops at its next step, because a `writeLock` holder
    ## waits to replace a file or `close()` closed the volume.
    if v.raw.isNil:
      return false
    withLock v.raw.lock:
      result = v.raw.diskReplacers > 0 or v.raw.closed

# Called via `import ./volume {.all.}` from `cow/testing.nim`.
proc crashesSimulatedImpl(v: Volume): uint64 =
  ## The count of `cow/testing.crashesSimulated`.
  if v.raw.isNil:
    return 0'u64
  withLock v.raw.lock:
    result = v.raw.crashesSimulated

proc buildTornWalTailLocked(st: ptr VolumeState): Result[seq[byte], CowError] {.gcsafe.} =
  ## Builds a truncated half-frame from pending ops (or a synthetic op) for crash simulation.
  var torn =
    if st.pendingOps.count > 0:
      ?buildWalFrameFromRawOps(
        st.writtenFrameSeq + 1'u64,
        st.lineageId,
        st.pendingOps.count,
        st.pendingOps.buf.data,
        st.pendingOps.buf.len,
        timestampNs = liveFrameTimestampNs(),
      )
    else:
      ?encodeWalFrame(
        st.writtenFrameSeq + 1'u64,
        [WalOp(kind: CowOpKind.Put, key: "torn", data: cowBytes("partial-write"))],
        lineageId = st.lineageId,
        timestampNs = liveFrameTimestampNs(),
      )
  torn.setLen(max(5, torn.len div 2))
  ok(move torn)

proc appendCrashTailDisk(
    path: string, tornBytes, extraGarbage: openArray[byte]
) {.gcsafe.} =
  if tornBytes.len == 0 and extraGarbage.len == 0:
    return
  let fRes = openOsFile(path, omAppendCreate)
  if fRes.isErr:
    return
  var f = fRes.value
  if tornBytes.len > 0:
    discard osWriteAll(f, tornBytes)
  if extraGarbage.len > 0:
    discard osWriteAll(f, extraGarbage)
  closeOsFile(f)

# Called via `import ./volume {.all.}` from `cow/testing.nim`.
proc crashImpl(
    v: Volume,
    corruptTail = false,
    extraGarbage: openArray[byte] = [],
): Result[tuple[recoveredSeq: uint64, truncatedTail: bool], CowError] =
  ## Fault injection for `cow/testing.crash`. Simulates an abrupt power loss
  ## & reboot:
  ## 1. Drops all unflushed buffered writes (`pendingOps`), volatile `alloc()`
  ##    scratch blocks, and in-memory `SnapId`s.
  ## 2. Optionally injects a torn partial frame (`corruptTail = true`) or custom
  ##    garbage tail bytes into the WAL.
  ## 3. Advances all slot generations (invalidating pre-crash `BlockRef`s) and
  ##    recovers cleanly from the durable snapshot + surviving CRC32C WAL frames.
  if v.raw.isNil:
    return err(volNilErr())
  if v.raw.readOnly:
    return err(volReadOnlyErr())
  var res: Result[tuple[recoveredSeq: uint64, truncatedTail: bool], CowError]
  var reservedCrashHook = false
  block crashBlock:
    acquireWriteLockWaitCompact(v.raw)
    defer:
      release(v.raw.writeLock)
    withLock v.raw.lock:
      if v.raw.closeState != csOpen:
        return err(volClosedErr())
      inc v.raw.crashesSimulated
      var tornBytes: seq[byte]
      if corruptTail:
        tornBytes = ?buildTornWalTailLocked(v.raw)
      if v.raw.dir.len > 0:
        let dir = v.raw.dir.toString()
        beginDiskReplaceLocked(v.raw)
        defer:
          endDiskReplaceLocked(v.raw)
        closeOsFile(v.raw.walFile)
        appendCrashTailDisk(walPath(dir), tornBytes, extraGarbage)
        res = recoverFromDiskLocked(v.raw, dir)
      else:
        let origWalLen = v.raw.ramWal.len
        if tornBytes.len > 0:
          v.raw.ramWal.addBytes(tornBytes)
        if extraGarbage.len > 0:
          v.raw.ramWal.addBytes(extraGarbage)
        var validWalLen = v.raw.ramWal.len
        res = recoverFromBuffersLocked(
          v.raw,
          v.raw.ramSnap.len > 0,
          v.raw.ramSnap.asOpenArray(),
          v.raw.ramWal.asOpenArray(),
          validWalLen,
        )
        if res.isErr:
          # Keep ramWal rolled back to pre-garbage length if validation rejected it.
          v.raw.ramWal.setLen(origWalLen)
          return res
        v.raw.ramWal.setLen(validWalLen)
      if res.isOk and not v.raw.hooks.onCrash.isNil:
        reservedCrashHook = reserveHookLocked(v.raw, allowDuringClosing = false)
  if reservedCrashHook:
    withReservedVolHook(v.raw):
      v.raw.hooks.onCrash(v.raw.hooks.ctx, v, res.value.recoveredSeq)
  res
