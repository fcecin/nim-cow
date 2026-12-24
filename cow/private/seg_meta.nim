# ==============================================================================
# SegmentStore Sidecar `.idx` & Atomic `.meta` Framing, Read/Write & Listing
# ==============================================================================
# Included by `cow/segments.nim` (module-private visibility; zero extra exports).
#
# Invariants:
# - `.idx` and `.meta` blobs are CRC32C-framed and persisted atomically via
#   temp-write + fsync + rename + directory fsync.
# - Disk reads (`readIndex*`, `preadIndexBody`, `readMeta*`, `hasMeta`) pin
#   `activeReads` under `st.lock` and execute disk I/O + CRC32C unlocked.
# - `listMeta` snapshots `metaSizes`/`ramMeta` under `st.lock` with zero syscalls.
# ==============================================================================

# --- Framed sidecar index (`.idx`) & metadata (`.meta`) codecs ---------------

proc encodeTaggedFrame(magic: array[4, byte], body: openArray[byte]): seq[byte] =
  result = newSeq[byte](SegTaggedHeaderSize + body.len + 4)
  storeMagic(result, 0, magic)
  storeU32LE(result, TaggedVersionPos, SegFormatVersion)
  storeU32LE(result, TaggedFlagsPos, 0'u32)
  if body.len > 0:
    copyMem(addr result[SegTaggedHeaderSize], unsafeAddr body[0], body.len)
  let crc = crc32c(result.toOpenArray(0, SegTaggedHeaderSize + body.len - 1))
  storeU32LE(result, SegTaggedHeaderSize + body.len, crc)

proc checkTaggedVersion(label: string, hdrBytes: openArray[byte]): Result[void, CowError] =
  ## Checks the version and the flags of a `CIDX` or `CMET` header whose
  ## magic and CRC are correct.
  let ver = loadU32LE(hdrBytes, TaggedVersionPos)
  let flags = loadU32LE(hdrBytes, TaggedFlagsPos)
  if ver != SegFormatVersion or flags != 0'u32:
    return err(
      cowErr(
        cowUnsupportedFormat,
        "unsupported format of " & label & " (version " & $ver & ", flags " & $flags & ")",
      )
    )
  ok()

proc checkTaggedFrame(
    magic: array[4, byte], label: string, raw: openArray[byte], headerSize: int
): Result[void, CowError] =
  ## Checks the magic, then the whole-frame CRC, then the version and the
  ## flags. A correct CRC with an unknown version or non-zero flags gives
  ## `cowUnsupportedFormat`.
  if raw.len < headerSize + 4:
    return err(cowErr(cowCorrupt, label & " truncated"))
  if not hasMagicAt(raw, 0, magic):
    return err(cowErr(cowCorrupt, "bad " & label & " magic"))
  let bodyEnd = raw.len - 4
  if crc32c(raw.toOpenArray(0, bodyEnd - 1)) != loadU32LE(raw, bodyEnd):
    return err(cowErr(cowBitRot, label & " checksum mismatch"))
  checkTaggedVersion(label, raw)

proc streamCheckTaggedFrameDisk(
    path: string,
    magic: array[4, byte],
    headerSize: int,
    label: string,
    outExists: var bool,
    outBytes: var uint64,
): Result[void, CowError] {.gcsafe.} =
  ## Streams a tagged `.meta` or `.idx` file on disk through a 64 KiB buffer
  ## checking magic, whole-file CRC32C (`cowBitRot`), and format version without
  ## loading the file body into RAM.
  outExists = false
  outBytes = 0'u64
  let fOpt = ?openOsFileIfExists(path, omRead)
  if fOpt.isNone:
    return ok()
  outExists = true
  var f = fOpt.get()
  defer: closeOsFile(f)
  let size = ?osFileSize(f)
  outBytes = uint64(max(0'i64, size))
  if size < int64(headerSize + 4):
    return err(cowErr(cowCorrupt, label & " truncated"))
  var hdrBytes: array[SegIdxHeaderSize, byte]
  ?osPreadExact(f, addr hdrBytes[0], headerSize, 0'i64)
  if not hasMagicAt(hdrBytes.toOpenArray(0, headerSize - 1), 0, magic):
    return err(cowErr(cowCorrupt, "bad " & label & " magic"))
  let bodyEnd = size - 4'i64
  let bodyLen = bodyEnd - int64(headerSize)
  var crc = crc32cUpdate(Crc32Init, hdrBytes.toOpenArray(0, headerSize - 1))
  if bodyLen > 0'i64:
    var buf = newSeq[byte](int(min(bodyLen, int64(StreamBufCap))))
    var pos = int64(headerSize)
    while pos < bodyEnd:
      let n = int(min(bodyEnd - pos, int64(buf.len)))
      ?osPreadExact(f, addr buf[0], n, pos)
      crc = crc32cUpdate(crc, buf.toOpenArray(0, n - 1))
      pos += int64(n)
  var footer: array[4, byte]
  ?osPreadExact(f, addr footer[0], 4, bodyEnd)
  if (not crc) != loadU32LE(footer, 0):
    return err(cowErr(cowBitRot, label & " checksum mismatch"))
  checkTaggedVersion(label, hdrBytes.toOpenArray(0, headerSize - 1))

proc readTaggedFrameSingleCopyDisk(
    path: string,
    magic: array[4, byte],
    headerSize: int,
    label: string,
    outExists: var bool,
): Result[seq[byte], CowError] {.gcsafe.} =
  ## Reads a tagged `.idx` or `.meta` file directly into one body buffer while
  ## verifying magic, whole-file CRC32C (`cowBitRot`), and version — avoiding
  ## holding two full copies of the body in RAM.
  outExists = false
  let fOpt = ?openOsFileIfExists(path, omRead)
  if fOpt.isNone:
    return ok(newSeq[byte](0))
  outExists = true
  var f = fOpt.get()
  defer: closeOsFile(f)
  let size = ?osFileSize(f)
  if size < int64(headerSize + 4):
    return err(cowErr(cowCorrupt, label & " truncated"))
  var hdrBytes: array[SegIdxHeaderSize, byte]
  ?osPreadExact(f, addr hdrBytes[0], headerSize, 0'i64)
  if not hasMagicAt(hdrBytes.toOpenArray(0, headerSize - 1), 0, magic):
    return err(cowErr(cowCorrupt, "bad " & label & " magic"))
  let bodyLen64 = size - int64(headerSize + 4)
  if uint64(bodyLen64) > uint64(high(int)):
    return err(cowErr(cowUnsupportedFormat, label & " exceeds platform size limit"))
  let bodyLen = int(bodyLen64)
  var body = newSeq[byte](bodyLen)
  if bodyLen > 0:
    ?osPreadExact(f, addr body[0], bodyLen, int64(headerSize))
  var footer: array[4, byte]
  ?osPreadExact(f, addr footer[0], 4, size - 4'i64)
  var crc = crc32cUpdate(Crc32Init, hdrBytes.toOpenArray(0, headerSize - 1))
  if bodyLen > 0:
    crc = crc32cUpdate(crc, body)
  if (not crc) != loadU32LE(footer, 0):
    return err(cowErr(cowBitRot, label & " checksum mismatch"))
  ?checkTaggedVersion(label, hdrBytes.toOpenArray(0, headerSize - 1))
  ok(move(body))

proc decodeTaggedFrame(
    magic: array[4, byte], label: string, raw: openArray[byte], headerSize = SegTaggedHeaderSize
): Result[seq[byte], CowError] =
  ?checkTaggedFrame(magic, label, raw, headerSize)
  let bodyLen = raw.len - headerSize - 4
  var body = newSeq[byte](bodyLen)
  if bodyLen > 0:
    copyMem(addr body[0], unsafeAddr raw[headerSize], bodyLen)
  ok(body)

proc encodeIdxFrame(
    datIncarnation, datSize: uint64, datTailTruncCount: uint32, body: openArray[byte]
): seq[byte] =
  result = newSeq[byte](SegIdxHeaderSize + body.len + 4)
  storeMagic(result, 0, SegIdxMagic)
  storeU32LE(result, TaggedVersionPos, SegFormatVersion)
  storeU32LE(result, TaggedFlagsPos, 0'u32)
  storeU64LE(result, IdxIncarnationPos, datIncarnation)
  storeU64LE(result, IdxDatSizePos, datSize)
  storeU32LE(result, IdxTruncCountPos, datTailTruncCount)
  if body.len > 0:
    copyMem(addr result[SegIdxHeaderSize], unsafeAddr body[0], body.len)
  let crc = crc32c(result.toOpenArray(0, SegIdxHeaderSize + body.len - 1))
  storeU32LE(result, SegIdxHeaderSize + body.len, crc)

func segCorruptIdxErr(segId: uint64, detail: string): CowError {.inline.} =
  cowErr(cowCorrupt, "corrupted `.idx` for segment " & $segId & ": " & detail)

func segPreadIdxOobErr(): CowError {.inline.} =
  cowErr(cowInvalidArg, "preadIndexBody out of bounds")

proc verifyIdxDiskBinding(
    path: string, segId: uint64, entry: SegSizeEntry,
    outBytes: ptr uint64 = nil, verifyBodyCrc = true,
): Result[void, CowError] {.gcsafe.} =
  ## Validates a sealed `.idx` file without loading its body into RAM: magic,
  ## header version/flags, `.dat` incarnation/size/`tailTruncCount` binding,
  ## and (when `verifyBodyCrc = true`) streaming whole-file CRC32C. When
  ## `outBytes` is non-nil, stores the file's byte length once sized.
  var f = ?openOsFile(path, omRead)
  defer: closeOsFile(f)
  let size = ?osFileSize(f)
  if not outBytes.isNil:
    outBytes[] = uint64(max(0'i64, size))
  if size < int64(SegIdxHeaderSize + 4):
    return err(segCorruptIdxErr(segId, "segment index truncated"))
  var hdrBytes: array[SegIdxHeaderSize, byte]
  ?osPreadExact(f, addr hdrBytes[0], SegIdxHeaderSize, 0'i64)
  if not hasMagicAt(hdrBytes, 0, SegIdxMagic):
    return err(segCorruptIdxErr(segId, "bad segment index magic"))
  if verifyBodyCrc:
    let bodyEnd = size - 4'i64
    let bodyLen = bodyEnd - int64(SegIdxHeaderSize)
    var buf = newSeq[byte](int(min(bodyLen, int64(StreamBufCap))))
    var crc = crc32cUpdate(Crc32Init, hdrBytes)
    var pos = int64(SegIdxHeaderSize)
    while pos < bodyEnd:
      let n = int(min(bodyEnd - pos, int64(buf.len)))
      ?osPreadExact(f, addr buf[0], n, pos)
      crc = crc32cUpdate(crc, buf.toOpenArray(0, n - 1))
      pos += int64(n)
    var footer: array[4, byte]
    ?osPreadExact(f, addr footer[0], 4, bodyEnd)
    if (not crc) != loadU32LE(footer, 0):
      return err(segCorruptIdxErr(segId, "segment index checksum mismatch"))
  ?checkTaggedVersion("segment index of segment " & $segId, hdrBytes)
  let boundInc = loadU64LE(hdrBytes, IdxIncarnationPos)
  let boundSize = loadU64LE(hdrBytes, IdxDatSizePos)
  let boundTailTruncCount = loadU32LE(hdrBytes, IdxTruncCountPos)
  if boundInc != entry.incarnation or boundSize != entry.size or boundTailTruncCount != entry.tailTruncCount:
    return err(
      cowErr(
        cowCorrupt,
        "sealed segment " & $segId & " data does not match its `.idx` (incarnation " &
        $entry.incarnation & "/" & $boundInc & ", size " & $entry.size & "/" & $boundSize &
        ", tailTruncCount " & $entry.tailTruncCount & "/" & $boundTailTruncCount & ")",
      )
    )
  ok()

proc verifyIdxBufBinding(raw: openArray[byte], entry: SegSizeEntry): Result[void, CowError] =
  ## Checks the CRC, the version and the `.dat` binding of an in-memory `.idx` image.
  ?checkTaggedFrame(SegIdxMagic, "segment index of segment " & $entry.segId, raw, SegIdxHeaderSize)
  if loadU64LE(raw, IdxIncarnationPos) != entry.incarnation or
      loadU64LE(raw, IdxDatSizePos) != entry.size or
      loadU32LE(raw, IdxTruncCountPos) != entry.tailTruncCount:
    return err(cowErr(cowCorrupt, "sealed segment " & $entry.segId & " data does not match its `.idx`"))
  ok()

proc hasIndex*(s: SegmentStore, segId: uint64): bool =
  ## Returns `true` if segment `segId` has been sealed with an `.idx` sidecar.
  if s.raw.isNil:
    return false
  withLock s.raw.lock:
    if s.raw.closed:
      return false
    return findBySegId(s.raw.idxSizes, segId) >= 0

proc readIndex*(s: SegmentStore, segId: uint64): Result[seq[byte], CowError] =
  ## Reads and CRC32C-verifies the entire `.idx` sidecar for `segId` (disk I/O
  ## and CRC32C run unlocked via `activeReads` pinning).
  if s.raw.isNil:
    return err(segNilErr())
  let st = s.raw
  retainSegRef(st)
  defer:
    dropSegRef(st)
  var rawBytes: seq[byte]
  var dir = ""
  var isDisk = false
  withLock st.lock:
    when defined(windows):
      waitWinReadDrainLocked(st)
    if st.closed:
      return err(segClosedErr())
    dir = st.dir.toString()
    if dir.len == 0:
      let idx = findBySegId(st.ramIdx, segId)
      if idx < 0:
        return err(segIdxNotFoundErr(segId))
      rawBytes = st.ramIdx[idx].buf.toSeq()
    else:
      # A `.drop` marker means that the segment is dropped (a read-only store
      # cannot finish the drop), so its `.idx` must not be read.
      if isSegPendingDropLocked(st, segId):
        return err(segIdxNotFoundErr(segId, dropped = true))
      inc st.activeReads
      isDisk = true
  if isDisk:
    defer:
      releaseActiveRead(st)
    var exists = false
    let body = ?readTaggedFrameSingleCopyDisk(
      idxPath(dir, segId), SegIdxMagic, SegIdxHeaderSize, "segment index", exists
    )
    if not exists:
      return err(segIdxNotFoundErr(segId))
    return ok(body)
  decodeTaggedFrame(SegIdxMagic, "segment index", rawBytes, SegIdxHeaderSize)

proc preadIndexBody*(
    s: SegmentStore, segId: uint64, bodyOffset: int64, length: int
): Result[seq[byte], CowError] =
  ## Targeted range read inside the body of `seg_<id>.idx` (offsets are
  ## relative to the start of the decoded `.idx` body, excluding the
  ## `SegIdxHeaderSize`-byte frame header and 4-byte trailing CRC). Does not verify the whole-file CRC
  ## (call `readIndex` for full checksum verification). Disk I/O runs unlocked.
  if s.raw.isNil:
    return err(segNilErr())
  if bodyOffset < 0'i64 or length < 0 or bodyOffset > high(int64) - int64(SegIdxHeaderSize):
    return err(cowErr(cowInvalidArg, "invalid preadIndexBody range"))

  let st = s.raw
  retainSegRef(st)
  defer:
    dropSegRef(st)
  let fileOff = int64(SegIdxHeaderSize) + bodyOffset
  var dir = ""
  var idxBox: ptr ReadFdBox = nil
  var cachedLen = 0'i64
  var isMiss = false
  var missEpoch = 0'u64
  withLock st.lock:
    when defined(windows):
      waitWinReadDrainLocked(st)
    if st.closed:
      return err(segClosedErr())
    dir = st.dir.toString()
    if dir.len == 0:
      let idx = findBySegId(st.ramIdx, segId)
      if idx < 0:
        return err(segIdxNotFoundErr(segId))
      let bodyEnd = int64(st.ramIdx[idx].buf.len) - 4'i64
      if fileOff > bodyEnd:
        return err(segPreadIdxOobErr())
      let avail = int(min(int64(length), bodyEnd - fileOff))
      var sliceBuf = newSeq[byte](avail)
      if avail > 0:
        copyMem(addr sliceBuf[0], addr st.ramIdx[idx].buf.data[int(fileOff)], avail)
      return ok(sliceBuf)
    if isSegPendingDropLocked(st, segId):
      return err(segIdxNotFoundErr(segId, dropped = true))
    # Fast hit in the read-FD LRU (1 brief lock, 1 unlocked pread syscall).
    for i in countdown(st.readFds.len - 1, 0):
      if st.readFds[i].segId == segId and st.readFds[i].isIdx:
        let box = st.readFds[i]
        if i != st.readFds.len - 1:
          st.readFds.delAt(i)
          st.readFds.add(box)
        inc box.refs
        idxBox = box
        cachedLen = box.cachedSize
        inc st.activeReads
        break
    if idxBox.isNil:
      isMiss = true
      missEpoch = st.readFdEpoch
      # Pin `activeReads` before opening `.idx` outside `st.lock` so a Windows
      # `sealIndex` reader drain waits until this open/close finishes.
      inc st.activeReads

  if isMiss:
    # Open and size `.idx` completely outside `st.lock`.
    var pinned = true
    defer:
      if pinned:
        releaseActiveRead(st)
    let path = idxPath(dir, segId)
    let fOpt = ?openOsFileIfExists(path, omRead)
    if fOpt.isNone:
      return err(segIdxNotFoundErr(segId))
    var f = fOpt.get()
    let szRes = osFileSize(f)
    if szRes.isErr:
      closeOsFile(f)
      return err(szRes.error)
    let fSize = szRes.value
    var toCloseEvicted: ptr ReadFdBox = nil
    var closeFresh = false
    var errOut = Opt.none(CowError)
    withLock st.lock:
      # Never wait on `winReadDrainLocked` here: the drain waits on our pin.
      if st.closed:
        closeFresh = true
        errOut = Opt.some(segClosedErr())
      elif isSegPendingDropLocked(st, segId):
        closeFresh = true
        errOut = Opt.some(segIdxNotFoundErr(segId, dropped = true))
      else:
        for i in countdown(st.readFds.len - 1, 0):
          if st.readFds[i].segId == segId and st.readFds[i].isIdx:
            let box = st.readFds[i]
            if i != st.readFds.len - 1:
              st.readFds.delAt(i)
              st.readFds.add(box)
            inc box.refs
            idxBox = box
            cachedLen = box.cachedSize
            closeFresh = true
            break
        if idxBox.isNil:
          # A drop or re-seal between the two locks may have replaced the file
          # on disk; read once from `f` without caching it in `readFds`.
          let cacheable = st.readFdEpoch == missEpoch
          if cacheable and st.readFds.len >= st.maxOpenReadFds:
            let victim = st.readFds[0]
            st.readFds.delAt(0)
            victim.detached = true
            toCloseEvicted = detachReadFdBoxRefLocked(victim)
          let box = cast[ptr ReadFdBox](cCalloc(1, sizeof(ReadFdBox)))
          box.segId = segId
          box.isIdx = true
          box.cachedSize = fSize
          box.file = f
          box.refs = if cacheable: 2 else: 1
          box.detached = not cacheable
          if cacheable:
            st.readFds.add(box)
          idxBox = box
          cachedLen = fSize
    if closeFresh:
      closeOsFile(f)
    if not toCloseEvicted.isNil:
      destroyReadFdBoxUnlocked(toCloseEvicted)
    if errOut.isSome:
      return err(errOut.get())
    pinned = false # Ownership of `activeReads` pin transfers to the read cleanup below.

  var readErr = Opt.none(CowError)
  var outBuf: seq[byte]
  let bodyEnd = cachedLen - 4'i64
  if fileOff > bodyEnd:
    readErr = Opt.some(segPreadIdxOobErr())
  else:
    let want = int(min(int64(length), bodyEnd - fileOff))
    outBuf = newSeq[byte](want)
    if want > 0:
      let pr = osPreadExact(idxBox.file, addr outBuf[0], want, fileOff)
      if pr.isErr:
        readErr = Opt.some(pr.error)

  var toCloseRelease: ptr ReadFdBox = nil
  var toCloseEvict: ptr ReadFdBox = nil
  var needLateUnpin = false
  withLock st.lock:
    if readErr.isSome and readErr.get().kind == cowIo and not idxBox.detached:
      for i in 0 ..< st.readFds.len:
        if st.readFds[i] == idxBox:
          st.readFds.delAt(i)
          idxBox.detached = true
          toCloseEvict = detachReadFdBoxRefLocked(idxBox)
          break
    toCloseRelease = detachReadFdBoxRefLocked(idxBox)
    if toCloseEvict.isNil and toCloseRelease.isNil:
      dec st.activeReads
      if st.activeReads == 0:
        broadcast(st.closeCond)
    else:
      needLateUnpin = true
  if not toCloseEvict.isNil:
    destroyReadFdBoxUnlocked(toCloseEvict)
  if not toCloseRelease.isNil:
    destroyReadFdBoxUnlocked(toCloseRelease)
  if needLateUnpin:
    releaseActiveRead(st)
  if readErr.isSome:
    return err(readErr.get())
  ok(outBuf)

proc writeMeta*(
    s: SegmentStore, name: string, data: openArray[byte], sync = true
): Result[void, CowError] =
  ## Atomically persists a named CRC32C-framed metadata/manifest blob
  ## (`meta_<name>.meta`) via `meta_<name>.meta.tmp -> fsync -> rename -> fsyncDir`.
  ## Disk I/O runs under `writeLock` with the inner state lock unlocked so
  ## concurrent `read()` calls never stall on metadata `fsync()`.
  if s.raw.isNil:
    return err(segNilErr())
  if s.raw.readOnly:
    return err(segReadOnlyErr())
  let norm = ?validateAndNormMetaName(name)
  let framed = encodeTaggedFrame(SegMetaMagic, data)
  withLock s.raw.writeLock:
    var dir = ""
    withLock s.raw.lock:
      if isClosedForCallerLocked(s.raw):
        return err(segClosedErr())
      dir = s.raw.dir.toString()
      if dir.len == 0:
        let idx = findRamMetaIdx(s.raw.ramMeta, norm)
        if idx >= 0:
          s.raw.ramMeta[idx].buf.clear()
          s.raw.ramMeta[idx].buf.addBytes(framed)
        else:
          var entry = RamMetaEntry(name: initCBytes(norm))
          entry.buf.addBytes(framed)
          s.raw.ramMeta.add(entry)
        return ok()
    when defined(windows):
      # Keep slow temp write+fsync unlocked on `s.raw.lock`, then drain pure
      # readers under `writeLock` via `winReadDrainWaiters` for only the fast
      # MoveFileExW rename (zero NTFS ERROR_ACCESS_DENIED, zero livelock).
      let tmpMeta = metaTmpPath(dir, norm)
      let dstMeta = metaPath(dir, norm)
      let wr = writeAllBytes(tmpMeta, framed, sync = true)
      if wr.isErr:
        discard unlinkFileSafe(tmpMeta)
        return wr
      block winRenameMeta:
        beginWinReadDrainUnderWriteLock(s.raw)
        defer:
          endWinReadDrainLocked(s.raw)
        if s.raw.closed:
          discard unlinkFileSafe(tmpMeta)
          return err(segClosedErr())
        ?renameFileAtomic(tmpMeta, dstMeta)
        setMetaSizeLocked(s.raw, norm, uint64(framed.len))
        s.raw.metaDirSynced = false
      if sync:
        ?fsyncDir(dir)
        withLock s.raw.lock:
          s.raw.metaDirSynced = true
      return ok()
    else:
      let wr = atomicWriteFile(
        metaTmpPath(dir, norm), metaPath(dir, norm), framed, sync = sync
      )
      # `atomicWriteFile` can fail at its final `fsyncDir` after the rename.
      # Then track the size of the file that is now in place (disk I/O stays
      # outside `s.raw.lock`).
      if wr.isOk:
        withLock s.raw.lock:
          setMetaSizeLocked(s.raw, norm, uint64(framed.len))
          # With `sync = true`, the directory sync also covers earlier unlinks.
          s.raw.metaDirSynced = sync
      else:
        let szOpt = statDiskFileSizeOpt(metaPath(dir, norm))
        withLock s.raw.lock:
          if szOpt.isOk and szOpt.value.isSome:
            setMetaSizeLocked(s.raw, norm, szOpt.value.get())
          # The rename may be in place without a completed directory sync.
          s.raw.metaDirSynced = false
      return wr

proc hasMeta*(s: SegmentStore, name: string): bool =
  ## Returns `true` if metadata blob `meta_<name>.meta` exists.
  if s.raw.isNil:
    return false
  let normRes = validateAndNormMetaName(name)
  if normRes.isErr:
    return false
  let norm = normRes.value
  let st = s.raw
  retainSegRef(st)
  defer:
    dropSegRef(st)
  var dir = ""
  withLock st.lock:
    when defined(windows):
      waitWinReadDrainLocked(st)
    if st.closed:
      return false
    dir = st.dir.toString()
    if dir.len == 0:
      return findRamMetaIdx(st.ramMeta, norm) >= 0
    inc st.activeReads
  defer:
    releaseActiveRead(st)
  fileExists(metaPath(dir, norm))

proc readMeta*(s: SegmentStore, name: string): Result[seq[byte], CowError] =
  ## Reads and CRC32C-verifies a named metadata/manifest blob (`meta_<name>.meta`)
  ## with disk I/O and CRC32C executed unlocked via `activeReads` pinning.
  if s.raw.isNil:
    return err(segNilErr())
  let norm = ?validateAndNormMetaName(name)
  let st = s.raw
  retainSegRef(st)
  defer:
    dropSegRef(st)
  var rawBytes: seq[byte]
  var dir = ""
  var isDisk = false
  withLock st.lock:
    when defined(windows):
      waitWinReadDrainLocked(st)
    if st.closed:
      return err(segClosedErr())
    dir = st.dir.toString()
    if dir.len == 0:
      let idx = findRamMetaIdx(st.ramMeta, norm)
      if idx < 0:
        return err(segMetaNotFoundErr(name))
      rawBytes = st.ramMeta[idx].buf.toSeq()
    else:
      inc st.activeReads
      isDisk = true
  if isDisk:
    defer:
      releaseActiveRead(st)
    var exists = false
    let body = ?readTaggedFrameSingleCopyDisk(
      metaPath(dir, norm), SegMetaMagic, SegTaggedHeaderSize, "segment metadata", exists
    )
    if not exists:
      return err(segMetaNotFoundErr(name))
    return ok(body)
  decodeTaggedFrame(SegMetaMagic, "segment metadata", rawBytes)

# --- Metadata listing, deletion, and string convenience overloads ------------

proc listMeta*(s: SegmentStore): Result[seq[string], CowError] =
  ## Lists the normalized (lowercase) names of all metadata blobs, sorted.
  ## Reads in-memory state only (zero syscalls).
  if s.raw.isNil:
    return err(segNilErr())
  var names: seq[string]
  withLock s.raw.lock:
    if s.raw.closed:
      return err(segClosedErr())
    names = snapshotMetaNamesLocked(s.raw)
  names.sort()
  ok(names)

proc deleteMeta*(s: SegmentStore, name: string, sync = true): Result[bool, CowError] =
  ## Removes metadata blob `meta_<name>.meta` under `writeLock`. Returns
  ## `ok(true)` if it existed and `ok(false)` if it was absent. With
  ## `sync = true` the directory is synced after the unlink. If an earlier
  ## directory sync after an unlink failed, a call with `sync = true` syncs
  ## the directory again, also when the file is already absent (`syncAll`
  ## does it too). On Windows, `fsyncDir` does nothing, and NTFS makes the
  ## `DeleteFileW` durable later through its own journal (see
  ## `docs/POLICIES.md`).
  if s.raw.isNil:
    return err(segNilErr())
  if s.raw.readOnly:
    return err(segReadOnlyErr())
  let norm = ?validateAndNormMetaName(name)
  withLock s.raw.writeLock:
    var dir = ""
    withLock s.raw.lock:
      if isClosedForCallerLocked(s.raw):
        return err(segClosedErr())
      dir = s.raw.dir.toString()
      if dir.len == 0:
        let idx = findRamMetaIdx(s.raw.ramMeta, norm)
        if idx < 0:
          return ok(false)
        freeCBytes(s.raw.ramMeta[idx].name)
        s.raw.ramMeta[idx].buf.freeBuf()
        s.raw.ramMeta.delSwapAt(idx)
        return ok(true)
    let metaFilePath = metaPath(dir, norm)
    if not ?fileExistsStrict(metaFilePath):
      var retrySync = false
      withLock s.raw.lock:
        deleteMetaSizeLocked(s.raw, norm)
        retrySync = sync and not s.raw.metaDirSynced
      if retrySync:
        # An earlier unlink is possibly not durable yet.
        ?fsyncDir(dir)
        withLock s.raw.lock:
          s.raw.metaDirSynced = true
      return ok(false)
    when defined(windows):
      block winUnlinkMeta:
        beginWinReadDrainUnderWriteLock(s.raw)
        defer:
          endWinReadDrainLocked(s.raw)
        if isClosedForCallerLocked(s.raw):
          return err(segClosedErr())
        ?unlinkFileSafe(metaFilePath, syncDir = false)
        deleteMetaSizeLocked(s.raw, norm)
        s.raw.metaDirSynced = false
    else:
      # Stop the tracking before the unlink, as `dropSegment` does. Else a
      # concurrent `verify` can find the file absent while the store still
      # tracks it, and report a missing metadata file.
      var savedSize = Opt.none(uint64)
      withLock s.raw.lock:
        let i = findMetaSizeLocked(s.raw, norm)
        if i >= 0:
          savedSize = Opt.some(s.raw.metaSizes[i].size)
          deleteMetaSizeLocked(s.raw, norm)
      let ur = unlinkFileSafe(metaFilePath, syncDir = false)
      if ur.isErr:
        if savedSize.isSome:
          withLock s.raw.lock:
            setMetaSizeLocked(s.raw, norm, savedSize.get())
        return err(ur.error)
      withLock s.raw.lock:
        s.raw.metaDirSynced = false
    if sync:
      ?fsyncDir(dir)
      withLock s.raw.lock:
        s.raw.metaDirSynced = true
    return ok(true)

proc writeMeta*(
    s: SegmentStore, name: string, data: string, sync = true
): Result[void, CowError] =
  ## String convenience overload for `writeMeta`.
  s.writeMeta(name, data.toOpenArrayByte(0, data.len - 1), sync = sync)

proc readMetaString*(s: SegmentStore, name: string): Result[string, CowError] =
  ## Reads and CRC32C-verifies metadata blob `name` as a Nim `string`.
  ok(cowString(?s.readMeta(name)))

proc readIndexString*(s: SegmentStore, segId: uint64): Result[string, CowError] =
  ## Reads and CRC32C-verifies the `.idx` body of `segId` as a Nim `string`.
  ok(cowString(?s.readIndex(segId)))
