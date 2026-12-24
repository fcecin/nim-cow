## Low-level OS durability & locking primitives shared by `cow/volume` and
## `cow/segments` (`cow/private/fsops.nim`).
##
## Uses direct checked OS file descriptors (`open`/`write`/`pread`/`fsync`/
## `ftruncate`/`flock` on POSIX with `O_CLOEXEC` and `EINTR` retry loops;
## `CreateFileW`/`WriteFile`/`ReadFile`/`FlushFileBuffers`/`SetEndOfFile`/
## `MoveFileExW` on Windows) — never Nim's stdio `flushFile` (which discards
## `fflush` errors on `ENOSPC`).
##
## Invariants:
##
## - `OsFile` is strict POD (`supportsCopyMem`, zero GC references); callers
##   own its OS descriptor/handle and must release it via `closeOsFile`.
## - POSIX file creation always passes `DbFileMode = 0o600` (existing file modes
##   are never widened); every OS failure preserves the raw `errno` or Win32
##   `GetLastError` code in `CowError.osCode`.
## - Win32 transient `ERROR_SHARING_VIOLATION`/`ERROR_ACCESS_DENIED` interference
##   is retried via `retryWinTransient`, and live-reader deletion paths rename
##   to `.tomb.*` via `winRenameToTombstone` before unlinking.
## - Under `-d:cowFaultHooks`, global `gFs*Hook` callbacks are non-atomic test
##   hooks whose exact syscall invocation order is asserted by the crash-model
##   test suite.

{.push raises: [].}

import std/[os, typetraits]
import results
import ../types
import ./[cmem, endian, errors, layout]

export results

when defined(linux) and sizeof(int) == 4:
  {.passC: "-D_FILE_OFFSET_BITS=64".}

func closedHandleErr(): CowError {.inline.} =
  cowErr(cowClosed, "file handle is closed")

func unsupportedPlatformErr(): CowError {.inline, used.} =
  cowErr(cowIo, "unsupported platform")

func osExcErr*(what: string, e: ref CatchableError): CowError {.inline.} =
  ## Maps a Nim `OSError` or `CatchableError` to `cowIo`, preserving `errorCode` when present.
  let code = if e of OSError: (ref OSError)(e).errorCode else: 0'i32
  cowErr(cowIo, what & ": " & e.msg, code)

const IoMaxChunkBytes = 0x4000_0000
  ## Maximum byte count of one OS read or write call (1 GiB). Win32 takes a
  ## `uint32` count, and macOS refuses transfers > `INT_MAX` with `EINVAL`.

# --- POSIX / Win32 FFI & OS error mapping -----------------------------------

when defined(posix):
  import std/posix
elif defined(windows):
  import std/widestrs
  from std/winlean import BY_HANDLE_FILE_INFORMATION, getFileInformationByHandle

when defined(posix):
  var
    cLockEx {.importc: "LOCK_EX", header: "<sys/file.h>".}: cint
    cLockSh {.importc: "LOCK_SH", header: "<sys/file.h>".}: cint
    cLockNb {.importc: "LOCK_NB", header: "<sys/file.h>".}: cint
    cLockUn {.importc: "LOCK_UN", header: "<sys/file.h>".}: cint

  var cOCloexec {.importc: "O_CLOEXEC", header: "<fcntl.h>".}: cint

  const DbFileMode = Mode(0o600)
    ## Mode of each file that a store makes (data files, temporary files,
    ## backups and `.lock`). Only the owner can read or write them. The
    ## process umask can only remove more bits.
  when defined(macosx):
    var cFFullFsync {.importc: "F_FULLFSYNC", header: "<fcntl.h>".}: cint
    proc cFcntl(fd: cint, cmd: cint): cint {.importc: "fcntl", header: "<fcntl.h>", varargs.}
  proc cFlock(fd: cint, operation: cint): cint {.importc: "flock", header: "<sys/file.h>".}
  proc cRename(oldname, newname: cstring): cint {.importc: "rename", header: "<stdio.h>".}
  proc cFtruncate(fd: cint, length: Off): cint {.importc: "ftruncate", header: "<unistd.h>".}

  type CStatvfs {.importc: "struct statvfs", header: "<sys/statvfs.h>", final, pure.} = object
    f_bsize: culong
    f_frsize: culong
    f_blocks: uint64
    f_bavail: uint64

  proc cStatvfs(path: cstring, buf: ptr CStatvfs): cint {.importc: "statvfs", header: "<sys/statvfs.h>".}

  when defined(linux) or defined(freebsd) or defined(openbsd) or defined(netbsd) or defined(dragonfly):
    type CIovec {.importc: "struct iovec", header: "<sys/uio.h>", final, pure.} = object
      iov_base: pointer
      iov_len: csize_t

    proc cPreadv(fd: cint, iov: ptr CIovec, iovcnt: cint, offset: Off): int
      {.importc: "preadv", header: "<sys/uio.h>".}

  proc errnoToKind(e: cint): CowErrorKind {.inline.} =
    if e == ENOSPC or e == EDQUOT:
      cowFull
    elif e == ENOENT:
      cowNotFound
    elif e == EROFS:
      cowReadOnly
    else:
      cowIo

  proc posixErr(what: string, e: cint): CowError {.inline.} =
    cowErr(errnoToKind(e), what & " (errno=" & $e & ")", int32(e))
elif defined(windows):
  type
    WinHandle = pointer
    WinOverlapped = object
      internal: uint
      internalHigh: uint
      offsetLow: uint32
      offsetHigh: uint32
      hEvent: WinHandle

  const
    InvalidHandleValue = cast[WinHandle](-1)
    GenericRead = 0x80000000'u32
    GenericWrite = 0x40000000'u32
    FileShareRead = 0x1'u32
    FileShareWrite = 0x2'u32
    FileShareDelete = 0x4'u32
    CreateNew = 1'u32
    CreateAlways = 2'u32
    OpenExisting = 3'u32
    OpenAlways = 4'u32
    FileAttributeNormal = 0x80'u32
    FileFlagBackupSemantics = 0x02000000'u32
    FileAttributeDirectory = 0x10'u32
    InvalidFileAttributes = 0xFFFFFFFF'u32
    MoveFileReplaceExisting = 0x1'u32
    MoveFileWriteThrough = 0x8'u32
    FileBegin = 0'u32
    FileEnd = 2'u32
    ErrFileNotFound = 2'u32
    ErrPathNotFound = 3'u32
    ErrAccessDenied = 5'u32
    ErrWriteProtect = 19'u32
    ErrSharingViolation = 32'u32
    ErrLockViolation = 33'u32
    ErrHandleEof = 38'u32
    ErrHandleDiskFull = 39'u32
    ErrDiskFull = 112'u32
    ErrDirNotEmpty = 145'u32
    ErrAlreadyExists = 183'u32

  proc winGetLastError(): uint32 {.importc: "GetLastError", stdcall, dynlib: "kernel32".}
  proc winCreateFileW(
      lpFileName: WideCString,
      dwDesiredAccess: uint32,
      dwShareMode: uint32,
      lpSecurityAttributes: pointer,
      dwCreationDisposition: uint32,
      dwFlagsAndAttributes: uint32,
      hTemplateFile: WinHandle,
  ): WinHandle {.importc: "CreateFileW", stdcall, dynlib: "kernel32".}
  proc winCloseHandle(h: WinHandle): int32 {.importc: "CloseHandle", stdcall, dynlib: "kernel32".}
  proc winReadFile(
      hFile: WinHandle,
      lpBuffer: pointer,
      nNumberOfBytesToRead: uint32,
      lpNumberOfBytesRead: ptr uint32,
      lpOverlapped: ptr WinOverlapped,
  ): int32 {.importc: "ReadFile", stdcall, dynlib: "kernel32".}
  proc winWriteFile(
      hFile: WinHandle,
      lpBuffer: pointer,
      nNumberOfBytesToWrite: uint32,
      lpNumberOfBytesWritten: ptr uint32,
      lpOverlapped: ptr WinOverlapped,
  ): int32 {.importc: "WriteFile", stdcall, dynlib: "kernel32".}
  proc winFlushFileBuffers(hFile: WinHandle): int32 {.importc: "FlushFileBuffers", stdcall, dynlib: "kernel32".}
  proc winSetFilePointerEx(
      hFile: WinHandle,
      liDistanceToMove: int64,
      lpNewFilePointer: ptr int64,
      dwMoveMethod: uint32,
  ): int32 {.importc: "SetFilePointerEx", stdcall, dynlib: "kernel32".}
  proc winSetEndOfFile(hFile: WinHandle): int32 {.importc: "SetEndOfFile", stdcall, dynlib: "kernel32".}
  proc winGetFileSizeEx(hFile: WinHandle, lpFileSize: ptr int64): int32 {.importc: "GetFileSizeEx", stdcall, dynlib: "kernel32".}
  proc winMoveFileExW(
      lpExistingFileName, lpNewFileName: WideCString, dwFlags: uint32
  ): int32 {.importc: "MoveFileExW", stdcall, dynlib: "kernel32".}
  proc winDeleteFileW(
      lpFileName: WideCString
  ): int32 {.importc: "DeleteFileW", stdcall, dynlib: "kernel32".}
  proc winGetFileAttributesW(
      lpFileName: WideCString
  ): uint32 {.importc: "GetFileAttributesW", stdcall, dynlib: "kernel32".}
  proc winGetFullPathNameW(
      lpFileName: WideCString, nBufferLength: uint32, lpBuffer: WideCString, lpFilePart: pointer
  ): uint32 {.importc: "GetFullPathNameW", stdcall, dynlib: "kernel32".}
  proc winRemoveDirectoryW(
      lpPathName: WideCString
  ): int32 {.importc: "RemoveDirectoryW", stdcall, dynlib: "kernel32".}
  proc winCreateDirectoryW(
      lpPathName: WideCString, lpSecurityAttributes: pointer
  ): int32 {.importc: "CreateDirectoryW", stdcall, dynlib: "kernel32".}
  proc winSleep(dwMilliseconds: uint32) {.importc: "Sleep", stdcall, dynlib: "kernel32".}
  proc winSwitchToThread(): int32 {.importc: "SwitchToThread", stdcall, dynlib: "kernel32".}
  proc winQueryPerformanceCounter(lpPerformanceCount: ptr int64): int32 {.
    importc: "QueryPerformanceCounter", stdcall, dynlib: "kernel32"
  .}
  proc winQueryPerformanceFrequency(lpFrequency: ptr int64): int32 {.
    importc: "QueryPerformanceFrequency", stdcall, dynlib: "kernel32"
  .}

  func winErrToKind(e: uint32, isLockOp = false): CowErrorKind {.inline.} =
    if e == ErrDiskFull or e == ErrHandleDiskFull:
      cowFull
    elif e == ErrFileNotFound or e == ErrPathNotFound:
      cowNotFound
    elif isLockOp and (e == ErrSharingViolation or e == ErrLockViolation):
      cowAlreadyLocked
    elif e == ErrWriteProtect:
      cowReadOnly
    else:
      cowIo

  func winErr(what: string, e: uint32, isLockOp = false): CowError {.inline.} =
    cowErr(winErrToKind(e, isLockOp = isLockOp), what & " (winerr=" & $e & ")", cast[int32](e))

  template retryWinTransient(lastErr: var uint32, body: untyped) =
    ## Retries a Win32 file operation up to 5 times with linear backoff when it
    ## hits transient sharing/access-denied interference (e.g. antivirus/indexer).
    for attempt in 0 ..< 5:
      body
      if lastErr != ErrSharingViolation and lastErr != ErrAccessDenied:
        break
      winSleep(uint32(5 * (attempt + 1)))

# --- OsFile POD & -d:cowFaultHooks instrumentation --------------------------

type
  DirLock* = object
    active*: bool
    when defined(posix):
      fd: cint
    elif defined(windows):
      handle: WinHandle
    prevCleanValid*: bool
    prevCleanWalSize*: int64
    prevCleanLastSeq*: uint64

  OsOpenMode* = enum
    omRead             ## Existing file, read-only.
    omReadWrite        ## Existing file, read+write.
    omReadWriteCreate  ## Create if missing, read+write (do not truncate).
    omAppendExisting   ## Append to an existing file, fail if missing.
    omAppendCreate     ## Create if missing, write/append (seek to end).
    omWriteTruncCreate ## Create or truncate to 0, write-only.
    omCreateExclusive  ## Create a new file, write-only. Fail if the name exists, also as a symbolic link.

  OsFile* = object
    open*: bool
    when defined(posix):
      fd*: cint
    elif defined(windows):
      handle*: WinHandle
    when defined(cowFaultHooks):
      pathLen: uint16
      pathBuf: array[512, char]

static:
  doAssert supportsCopyMem(OsFile)

when defined(cowFaultHooks):
  proc setOsFilePath(f: var OsFile, path: string) {.inline.} =
    let n = min(path.len, f.pathBuf.len)
    f.pathLen = uint16(n)
    if n > 0:
      # Preserve the trailing suffix if a path exceeds the inline buffer so
      # filename/suffix fault matchers remain exact.
      let start = path.len - n
      copyMem(addr f.pathBuf[0], unsafeAddr path[start], n)

  proc osFilePath(f: OsFile): string {.inline.} =
    let n = int(f.pathLen)
    if n == 0:
      return ""
    result = newString(n)
    copyMem(addr result[0], unsafeAddr f.pathBuf[0], n)

when defined(cowFaultHooks):
  type
    FsFaultOp* = enum
      ffCreate
      ffWrite
      ffSync
      ffFsyncDir
      ffTruncate
      ffRename
      ffUnlink

    FsFaultHook* = proc(
      op: FsFaultOp, path: string, extra: string, arg: int64
    ): Result[void, CowError] {.gcsafe, raises: [].}

    FsTraceHook* = proc(
      op: FsFaultOp, path: string, data: openArray[byte], extra: string, arg: int64
    ) {.gcsafe, raises: [].}

    FsPartialWriteHook* = proc(
      path: string, totalLen: int
    ): int {.gcsafe, raises: [].}

    FsReadHook* = proc(
      path: string, offset: int64, length: int
    ) {.gcsafe, raises: [].}
      ## Runs just before each positional read. A test can change the file or
      ## the store there, to put an event between the steps of a reader.

  var
    gFsFaultHook: FsFaultHook
    gFsTraceHook: FsTraceHook
    gFsPartialWriteHook: FsPartialWriteHook
    gFsReadHook: FsReadHook

  proc setFsFaultHook*(h: FsFaultHook) {.gcsafe.} =
    {.cast(gcsafe).}:
      gFsFaultHook = h

  proc setFsTraceHook*(h: FsTraceHook) {.gcsafe.} =
    {.cast(gcsafe).}:
      gFsTraceHook = h

  proc setFsPartialWriteHook*(h: FsPartialWriteHook) {.gcsafe.} =
    {.cast(gcsafe).}:
      gFsPartialWriteHook = h

  proc setFsReadHook*(h: FsReadHook) {.gcsafe.} =
    {.cast(gcsafe).}:
      gFsReadHook = h

  proc checkFsPartialWrite(path: string, totalLen: int): int {.inline, gcsafe.} =
    {.cast(gcsafe).}:
      if not gFsPartialWriteHook.isNil:
        return gFsPartialWriteHook(path, totalLen)
    0

  proc checkFsFault(op: FsFaultOp, path: string, extra = "", arg = 0'i64): Result[void, CowError] {.inline, gcsafe.} =
    {.cast(gcsafe).}:
      if not gFsFaultHook.isNil:
        return gFsFaultHook(op, path, extra, arg)
    ok()

  proc emitFsTrace(op: FsFaultOp, path: string, data: openArray[byte], extra = "", arg = 0'i64) {.inline, gcsafe.} =
    {.cast(gcsafe).}:
      if not gFsTraceHook.isNil:
        gFsTraceHook(op, path, data, extra, arg)

  proc emitFsTraceEmpty(op: FsFaultOp, path: string, extra = "", arg = 0'i64) {.inline, gcsafe.} =
    var empty: array[0, byte]
    emitFsTrace(op, path, empty, extra, arg)

# --- Checked raw descriptor I/O ---------------------------------------------

proc fsyncFd*(fd: cint): Result[void, CowError] =
  when defined(posix):
    when defined(macosx):
      while true:
        let rc = cFcntl(fd, cFFullFsync)
        if rc == 0:
          return ok()
        let e = errno
        if e == EINTR:
          continue
        if e == ENOTSUP or e == EINVAL:
          break
        return err(posixErr("fcntl(F_FULLFSYNC) failed", e))
    while true:
      let rc = posix.fsync(fd)
      if rc == 0:
        return ok()
      let e = errno
      if e == EINTR:
        continue
      return err(posixErr("fsync failed", e))
  else:
    ok()

when defined(windows):
  proc seekAppendEnd*(f: OsFile): Result[void, CowError] =
    var newPos = 0'i64
    if winSetFilePointerEx(f.handle, 0'i64, addr newPos, FileEnd) == 0:
      let e = winGetLastError()
      return err(winErr("cannot seek to end of file", e))
    ok()

when defined(cowFaultHooks):
  const CreatingModes = {
    omReadWriteCreate, omAppendCreate, omWriteTruncCreate, omCreateExclusive
  }

proc openOsFile*(path: string, mode: OsOpenMode): Result[OsFile, CowError] =
  ## Opens a raw OS file descriptor (`O_CLOEXEC` on POSIX, shared read/write on Windows).
  ## On POSIX, a new file gets mode `0o600` (owner read and write only). The
  ## mode of an existing file does not change.
  when defined(cowFaultHooks):
    if mode in CreatingModes:
      ?checkFsFault(ffCreate, path, arg = ord(mode).int64)
  when defined(posix):
    let flags =
      case mode
      of omRead: O_RDONLY or cOCloexec
      of omReadWrite: O_RDWR or cOCloexec
      of omReadWriteCreate: O_RDWR or O_CREAT or cOCloexec
      of omAppendExisting: O_RDWR or O_APPEND or cOCloexec
      of omAppendCreate: O_RDWR or O_CREAT or O_APPEND or cOCloexec
      of omWriteTruncCreate: O_WRONLY or O_CREAT or O_TRUNC or cOCloexec
      of omCreateExclusive: O_WRONLY or O_CREAT or O_EXCL or cOCloexec
    while true:
      let fd = posix.open(path.cstring, flags, DbFileMode)
      if fd >= 0:
        when defined(cowFaultHooks):
          if mode in CreatingModes:
            emitFsTraceEmpty(ffCreate, path, arg = ord(mode).int64)
          var outFile = OsFile(open: true, fd: fd)
          outFile.setOsFilePath(path)
          return ok(outFile)
        else:
          return ok(OsFile(open: true, fd: fd))
      let e = errno
      if e == EINTR:
        continue
      return err(posixErr("cannot open `" & path & "`", e))
  elif defined(windows):
    let wPath = newWideCString(path)
    let access =
      case mode
      of omRead: GenericRead
      of omWriteTruncCreate, omCreateExclusive: GenericWrite
      of omReadWrite, omReadWriteCreate, omAppendExisting, omAppendCreate: GenericRead or GenericWrite
    let disp =
      case mode
      of omRead, omReadWrite, omAppendExisting: OpenExisting
      of omReadWriteCreate, omAppendCreate: OpenAlways
      of omWriteTruncCreate: CreateAlways
      of omCreateExclusive: CreateNew
    let share = FileShareRead or FileShareWrite or FileShareDelete
    var h = InvalidHandleValue
    var lastErr = 0'u32
    retryWinTransient(lastErr):
      h = winCreateFileW(wPath, access, share, nil, disp, FileAttributeNormal, nil)
      if h != InvalidHandleValue:
        break
      lastErr = winGetLastError()
    if h == InvalidHandleValue:
      return err(winErr("cannot open `" & path & "`", lastErr))
    var file = OsFile(open: true, handle: h)
    when defined(cowFaultHooks):
      file.setOsFilePath(path)
    if mode in {omAppendExisting, omAppendCreate}:
      let seek = file.seekAppendEnd()
      if seek.isErr:
        discard winCloseHandle(h)
        return err(seek.error)
    when defined(cowFaultHooks):
      if mode in CreatingModes:
        emitFsTraceEmpty(ffCreate, path, arg = ord(mode).int64)
    ok(file)
  else:
    err(unsupportedPlatformErr())

proc closeOsFile*(f: var OsFile) =
  if not f.open:
    return
  f.open = false
  when defined(posix):
    if f.fd >= 0:
      discard posix.close(f.fd)
      f.fd = -1
  elif defined(windows):
    if f.handle != nil and f.handle != InvalidHandleValue:
      discard winCloseHandle(f.handle)
      f.handle = nil

proc osFileSize*(f: OsFile, expectedPath = ""): Result[int64, CowError] =
  ## For cached descriptors also check that the directory entry still names
  ## this file. A removed or replaced file can still accept writes and fsync.
  if not f.open:
    return err(closedHandleErr())
  when defined(posix):
    var st: Stat
    if fstat(f.fd, st) != 0:
      let e = errno
      return err(posixErr("fstat failed", e))
    if expectedPath.len > 0:
      var named: Stat
      if posix.stat(expectedPath.cstring, named) != 0:
        let e = errno
        return err(posixErr("cannot stat `" & expectedPath & "`", e))
      if st.st_dev != named.st_dev or st.st_ino != named.st_ino:
        return err(cowErr(cowCorrupt, "file replaced at `" & expectedPath & "`"))
    ok(int64(st.st_size))
  elif defined(windows):
    if expectedPath.len > 0:
      var named = ?openOsFile(expectedPath, omRead)
      defer: closeOsFile(named)
      var a, b: BY_HANDLE_FILE_INFORMATION
      if getFileInformationByHandle(cast[int](f.handle), addr a) == 0 or
          getFileInformationByHandle(cast[int](named.handle), addr b) == 0:
        let e = winGetLastError()
        return err(winErr("cannot check file identity", e))
      if a.dwVolumeSerialNumber != b.dwVolumeSerialNumber or
          a.nFileIndexHigh != b.nFileIndexHigh or a.nFileIndexLow != b.nFileIndexLow:
        return err(cowErr(cowCorrupt, "file replaced at `" & expectedPath & "`"))
    var sz = 0'i64
    if winGetFileSizeEx(f.handle, addr sz) == 0:
      let e = winGetLastError()
      return err(winErr("GetFileSizeEx failed", e))
    ok(sz)
  else:
    err(unsupportedPlatformErr())

proc osWriteAll*(f: OsFile, data: openArray[byte]): Result[void, CowError] =
  ## Writes every byte in `data` to `f` via checked OS write loops (retrying
  ## `EINTR` and short writes; returns `cowFull` on `ENOSPC`/`EDQUOT`).
  if not f.open:
    return err(closedHandleErr())
  if data.len == 0:
    return ok()
  when defined(cowFaultHooks):
    ?checkFsFault(ffWrite, f.osFilePath(), arg = int64(data.len))
    var partialLimit = data.len
    var hasPartialErr = false
    var partialErrKind = cowFull
    if data.len > 1:
      let pReq = checkFsPartialWrite(f.osFilePath(), data.len)
      if pReq > 0 and pReq < data.len:
        partialLimit = pReq
        hasPartialErr = true
        partialErrKind = cowFull
      elif pReq < 0 and (-pReq) < data.len:
        partialLimit = -pReq
        hasPartialErr = true
        partialErrKind = cowIo
  else:
    let partialLimit = data.len
  when defined(posix):
    var written = 0
    while written < partialLimit:
      let chunk = min(partialLimit - written, IoMaxChunkBytes)
      let n = posix.write(f.fd, unsafeAddr data[written], chunk)
      if n > 0:
        written += int(n)
      elif n < 0:
        let e = errno
        if e == EINTR:
          continue
        return err(posixErr("write failed", e))
      else:
        return err(cowErr(cowIo, "short write returned 0 bytes"))
    when defined(cowFaultHooks):
      emitFsTrace(ffWrite, f.osFilePath(), data.toOpenArray(0, partialLimit - 1), arg = int64(partialLimit))
      if hasPartialErr:
        return err(cowErr(partialErrKind, "injected partial write failure after " & $partialLimit & "/" & $data.len & " bytes"))
    ok()
  elif defined(windows):
    var written = 0
    while written < partialLimit:
      let chunk = uint32(min(partialLimit - written, IoMaxChunkBytes))
      var didWrite = 0'u32
      if winWriteFile(f.handle, unsafeAddr data[written], chunk, addr didWrite, nil) == 0:
        let e = winGetLastError()
        return err(winErr("WriteFile failed", e))
      if didWrite == 0'u32:
        return err(cowErr(cowIo, "WriteFile wrote 0 bytes"))
      written += int(didWrite)
    when defined(cowFaultHooks):
      emitFsTrace(ffWrite, f.osFilePath(), data.toOpenArray(0, partialLimit - 1), arg = int64(partialLimit))
      if hasPartialErr:
        return err(cowErr(partialErrKind, "injected partial write failure after " & $partialLimit & "/" & $data.len & " bytes"))
    ok()
  else:
    err(unsupportedPlatformErr())

proc osPwriteAll*(
    f: OsFile, data: openArray[byte], offset: int64
): Result[void, CowError] =
  ## Positional checked write of every byte in `data` starting at `offset`
  ## (used to re-dirty unconfirmed segment ranges in place before `osSync` after
  ## a failed `fsync` so Linux clean-page amnesia can never re-certify lost data).
  if not f.open:
    return err(closedHandleErr())
  if offset < 0:
    return err(cowErr(cowInvalidArg, "invalid pwrite offset"))
  if data.len == 0:
    return ok()
  when defined(cowFaultHooks):
    ?checkFsFault(ffWrite, f.osFilePath(), arg = int64(data.len))
  when defined(posix):
    var written = 0
    while written < data.len:
      let chunk = min(data.len - written, IoMaxChunkBytes)
      let n = posix.pwrite(
        f.fd, unsafeAddr data[written], chunk, Off(offset + int64(written))
      )
      if n > 0:
        written += int(n)
      elif n < 0:
        let e = errno
        if e == EINTR:
          continue
        return err(posixErr("pwrite failed", e))
      else:
        return err(cowErr(cowIo, "short pwrite returned 0 bytes"))
    when defined(cowFaultHooks):
      emitFsTrace(ffWrite, f.osFilePath(), data, extra = "pwrite", arg = offset)
    ok()
  elif defined(windows):
    var written = 0
    while written < data.len:
      let chunk = uint32(min(data.len - written, IoMaxChunkBytes))
      let curOff = uint64(offset + int64(written))
      var ov = WinOverlapped(
        offsetLow: uint32(curOff and 0xFFFF_FFFF'u64),
        offsetHigh: uint32(curOff shr 32),
      )
      var didWrite = 0'u32
      if winWriteFile(f.handle, unsafeAddr data[written], chunk, addr didWrite, addr ov) == 0:
        let e = winGetLastError()
        return err(winErr("WriteFile(pwrite) failed", e))
      if didWrite == 0'u32:
        return err(cowErr(cowIo, "WriteFile(pwrite) wrote 0 bytes"))
      written += int(didWrite)
    when defined(cowFaultHooks):
      emitFsTrace(ffWrite, f.osFilePath(), data, extra = "pwrite", arg = offset)
    ok()
  else:
    err(unsupportedPlatformErr())

proc osPreadUpTo*(
    f: OsFile, dst: ptr byte, length: int, offset: int64
): Result[int, CowError] =
  ## Reads up to `length` bytes starting at `offset` (retrying `EINTR` and short
  ## reads until either `length` bytes are read or EOF is reached). Returns
  ## `ok(bytesRead)` where `bytesRead < length` strictly indicates EOF (never an
  ## OS I/O error), and returns `err(CowError)` strictly on OS read errors.
  if not f.open:
    return err(closedHandleErr())
  if length < 0 or offset < 0:
    return err(cowErr(cowInvalidArg, "invalid pread range"))
  if length == 0:
    return ok(0)
  when defined(cowFaultHooks):
    {.cast(gcsafe).}:
      if not gFsReadHook.isNil:
        gFsReadHook(f.osFilePath(), offset, length)
  when defined(posix):
    let dstArr = cast[ptr UncheckedArray[byte]](dst)
    var got = 0
    while got < length:
      let chunk = min(length - got, IoMaxChunkBytes)
      let n = posix.pread(f.fd, addr dstArr[got], chunk, Off(offset + int64(got)))
      if n > 0:
        got += int(n)
      elif n == 0:
        break
      else:
        let e = errno
        if e == EINTR:
          continue
        return err(posixErr("pread failed", e))
    ok(got)
  elif defined(windows):
    let dstArr = cast[ptr UncheckedArray[byte]](dst)
    var got = 0
    while got < length:
      let chunk = uint32(min(length - got, IoMaxChunkBytes))
      let curOff = uint64(offset + int64(got))
      var ov = WinOverlapped(
        offsetLow: uint32(curOff and 0xFFFF_FFFF'u64),
        offsetHigh: uint32(curOff shr 32),
      )
      var didRead = 0'u32
      if winReadFile(f.handle, addr dstArr[got], chunk, addr didRead, addr ov) == 0:
        let e = winGetLastError()
        if e == ErrHandleEof:
          break
        return err(winErr("ReadFile failed", e))
      if didRead == 0'u32:
        break
      got += int(didRead)
    ok(got)
  else:
    err(unsupportedPlatformErr())

proc osPreadExact*(
    f: OsFile, dst: ptr byte, length: int, offset: int64
): Result[void, CowError] =
  ## Reads exactly `length` bytes starting at `offset` (retrying `EINTR` and
  ## short reads; returns `cowIo` on unexpected EOF or error).
  if ?osPreadUpTo(f, dst, length, offset) < length:
    return err(cowErr(cowIo, "unexpected EOF during pread"))
  ok()

proc osPreadRawExact(
    f: OsFile, dst: ptr byte, length: int, offset: int64
): Result[void, CowError] {.gcsafe.} =
  ## Internal helper like `osPreadExact` that does NOT fire `gFsReadHook`
  ## (used to finish short vectored `preadv` remainders without double-counting).
  if length <= 0:
    return ok()
  when defined(posix):
    let dstArr = cast[ptr UncheckedArray[byte]](dst)
    var got = 0
    while got < length:
      let chunk = min(length - got, IoMaxChunkBytes)
      let n = posix.pread(f.fd, addr dstArr[got], chunk, Off(offset + int64(got)))
      if n > 0:
        got += int(n)
      elif n == 0:
        return err(cowErr(cowIo, "unexpected EOF during pread"))
      else:
        let e = errno
        if e == EINTR:
          continue
        return err(posixErr("pread failed", e))
    ok()
  else:
    osPreadExact(f, dst, length, offset)

proc osPreadExact2*(
    f: OsFile,
    dst1: ptr byte,
    len1: int,
    dst2: ptr byte,
    len2: int,
    offset: int64,
): Result[void, CowError] =
  ## Reads `len1` bytes into `dst1` followed immediately by `len2` bytes into
  ## `dst2` starting at `offset`. On Linux and BSDs uses a single vectored
  ## `preadv(2)` call so cold disk reads wait for one device round-trip instead
  ## of two dependent reads; falls back to two `osPreadExact` calls elsewhere.
  if not f.open:
    return err(closedHandleErr())
  if len1 < 0 or len2 < 0 or offset < 0:
    return err(cowErr(cowInvalidArg, "invalid preadv range"))
  if len1 == 0:
    return osPreadExact(f, dst2, len2, offset)
  if len2 == 0:
    return osPreadExact(f, dst1, len1, offset)
  when defined(linux) or defined(freebsd) or defined(openbsd) or defined(netbsd) or defined(dragonfly):
    when defined(cowFaultHooks):
      {.cast(gcsafe).}:
        if not gFsReadHook.isNil:
          gFsReadHook(f.osFilePath(), offset, len1 + len2)
    let firstLen2 = min(len2, max(0, IoMaxChunkBytes - len1))
    var iov: array[2, CIovec]
    iov[0] = CIovec(iov_base: dst1, iov_len: csize_t(len1))
    iov[1] = CIovec(iov_base: dst2, iov_len: csize_t(firstLen2))
    var got = 0
    while true:
      let n = cPreadv(f.fd, addr iov[0], 2.cint, Off(offset))
      if n > 0:
        got = n
        break
      elif n == 0:
        return err(cowErr(cowIo, "unexpected EOF during preadv"))
      else:
        let e = errno
        if e == EINTR:
          continue
        return err(posixErr("preadv failed", e))
    if got < len1:
      let d1 = cast[ptr UncheckedArray[byte]](dst1)
      ?osPreadRawExact(f, addr d1[got], len1 - got, offset + int64(got))
      return osPreadRawExact(f, dst2, len2, offset + int64(len1))
    let got2 = got - len1
    if got2 < len2:
      let d2 = cast[ptr UncheckedArray[byte]](dst2)
      ?osPreadRawExact(f, addr d2[got2], len2 - got2, offset + int64(len1 + got2))
    ok()
  else:
    ?osPreadExact(f, dst1, len1, offset)
    osPreadExact(f, dst2, len2, offset + int64(len1))

func availableBytesFromStatvfs*(
    unit, totalBlocks, availBlocks: uint64
): Opt[uint64] {.inline, gcsafe.} =
  ## Converts filesystem block metrics to available bytes. Returns `none` when
  ## `unit == 0` or `totalBlocks == 0` (e.g. unlimited `tmpfs -o size=0`,
  ## `ramfs`, or FUSE mounts without a `statfs` handler).
  if unit == 0'u64 or totalBlocks == 0'u64:
    return Opt.none(uint64)
  if availBlocks > high(uint64) div unit:
    return Opt.some(high(uint64))
  Opt.some(availBlocks * unit)

proc osDirAvailableBytes*(dir: string): Opt[uint64] {.gcsafe.} =
  ## Best-effort query of unprivileged free bytes available on the filesystem
  ## containing `dir`. Returns `none` if unsupported or if the OS query fails.
  if dir.len == 0:
    return Opt.none(uint64)
  when defined(posix):
    var sv: CStatvfs
    if cStatvfs(dir.cstring, addr sv) != 0:
      return Opt.none(uint64)
    let unit = if sv.f_frsize > 0'u: uint64(sv.f_frsize) else: uint64(sv.f_bsize)
    availableBytesFromStatvfs(unit, uint64(sv.f_blocks), uint64(sv.f_bavail))
  elif defined(windows):
    proc winGetDiskFreeSpaceExW(
      lpDirectoryName: WideCString,
      lpFreeBytesAvailableToCaller: ptr uint64,
      lpTotalNumberOfBytes: ptr uint64,
      lpTotalNumberOfFreeBytes: ptr uint64,
    ): int32 {.stdcall, dynlib: "kernel32", importc: "GetDiskFreeSpaceExW".}
    var avail, total, totalFree: uint64
    let wDir = newWideCString(dir)
    if winGetDiskFreeSpaceExW(wDir, addr avail, addr total, addr totalFree) == 0:
      return Opt.none(uint64)
    if total == 0'u64:
      return Opt.none(uint64)
    Opt.some(avail)
  else:
    Opt.none(uint64)

# --- Streaming disk magic scanner -------------------------------------------

template walkDiskMagicChunks*(
    f: OsFile,
    fileLen, startPos: int64,
    headerSize: int,
    magic: array[4, byte],
    chunkSym, idxSym, candOffSym, effLenSym, body: untyped,
) =
  ## Streams `[startPos, fileLen)` in bounded overlapping `CorruptScanChunkBytes`
  ## chunks, yielding every `magic` match at `(chunkSym, idxSym, candOffSym, effLenSym)`.
  ## Returns `tsIoErr` from the enclosing `TailScan` proc on OS read failure.
  if startPos >= 0'i64 and startPos <= fileLen - int64(headerSize):
    let bufCap = int(min(fileLen - startPos, int64(CorruptScanChunkBytes)))
    var chunkSym = newSeq[byte](bufCap)
    var effLenSym = fileLen
    var fileOff = startPos
    while fileOff <= effLenSym - int64(headerSize):
      let readLen = int(min(effLenSym - fileOff, int64(bufCap)))
      let pr = osPreadUpTo(f, addr chunkSym[0], readLen, fileOff)
      if pr.isErr:
        return tsIoErr
      let got = pr.value
      let hitEof = got < readLen
      if hitEof:
        effLenSym = fileOff + int64(got)
      if got < headerSize:
        break
      let limit = got - headerSize
      for idxSym in 0 .. limit:
        if not hasMagicAt(chunkSym, idxSym, magic):
          continue
        let candOffSym = fileOff + int64(idxSym)
        body
      if hitEof or readLen < bufCap:
        break
      # Overlap by headerSize - 1 so headers straddling chunks are never missed.
      fileOff += int64(bufCap - (headerSize - 1))

# --- Sequential reads, sizing & fsyncDir ------------------------------------

proc osReadExact*(f: OsFile, dst: ptr byte, length: int): Result[void, CowError] =
  ## Sequentially reads exactly `length` bytes from `f`'s current offset.
  if not f.open:
    return err(closedHandleErr())
  if length < 0:
    return err(cowErr(cowInvalidArg, "invalid read length"))
  if length == 0:
    return ok()
  when defined(posix):
    let dstArr = cast[ptr UncheckedArray[byte]](dst)
    var got = 0
    while got < length:
      let chunk = min(length - got, IoMaxChunkBytes)
      let n = posix.read(f.fd, addr dstArr[got], chunk)
      if n > 0:
        got += int(n)
      elif n == 0:
        return err(cowErr(cowIo, "unexpected EOF during read"))
      else:
        let e = errno
        if e == EINTR:
          continue
        return err(posixErr("read failed", e))
    ok()
  elif defined(windows):
    let dstArr = cast[ptr UncheckedArray[byte]](dst)
    var got = 0
    while got < length:
      let chunk = uint32(min(length - got, IoMaxChunkBytes))
      var didRead = 0'u32
      if winReadFile(f.handle, addr dstArr[got], chunk, addr didRead, nil) == 0:
        let e = winGetLastError()
        return err(winErr("ReadFile failed", e))
      if didRead == 0'u32:
        return err(cowErr(cowIo, "unexpected EOF during ReadFile"))
      got += int(didRead)
    ok()
  else:
    err(unsupportedPlatformErr())

proc osSync*(f: OsFile): Result[void, CowError] =
  if not f.open:
    return err(closedHandleErr())
  when defined(cowFaultHooks):
    ?checkFsFault(ffSync, f.osFilePath())
  when defined(posix):
    ?fsyncFd(f.fd)
    when defined(cowFaultHooks):
      emitFsTraceEmpty(ffSync, f.osFilePath())
    ok()
  elif defined(windows):
    if winFlushFileBuffers(f.handle) == 0:
      let e = winGetLastError()
      return err(winErr("FlushFileBuffers failed", e))
    when defined(cowFaultHooks):
      emitFsTraceEmpty(ffSync, f.osFilePath())
    ok()
  else:
    ok()

proc osTruncate*(f: OsFile, validBytes: int64): Result[void, CowError] =
  ## Truncates `f` in place to `validBytes` and seeks to end.
  if not f.open:
    return err(closedHandleErr())
  if validBytes < 0:
    return err(cowErr(cowInvalidArg, "negative truncate length"))
  when defined(cowFaultHooks):
    ?checkFsFault(ffTruncate, f.osFilePath(), arg = validBytes)
  when defined(posix):
    while true:
      let rc = cFtruncate(f.fd, Off(validBytes))
      if rc == 0:
        break
      let e = errno
      if e == EINTR:
        continue
      return err(posixErr("ftruncate failed", e))
    discard posix.lseek(f.fd, Off(validBytes), SEEK_SET)
    when defined(cowFaultHooks):
      emitFsTraceEmpty(ffTruncate, f.osFilePath(), arg = validBytes)
    ok()
  elif defined(windows):
    var newPos = 0'i64
    if winSetFilePointerEx(f.handle, validBytes, addr newPos, FileBegin) == 0:
      let e = winGetLastError()
      return err(winErr("SetFilePointerEx failed", e))
    if winSetEndOfFile(f.handle) == 0:
      let e = winGetLastError()
      return err(winErr("SetEndOfFile failed", e))
    when defined(cowFaultHooks):
      emitFsTraceEmpty(ffTruncate, f.osFilePath(), arg = validBytes)
    ok()
  else:
    err(unsupportedPlatformErr())

proc fsyncDir*(dir: string): Result[void, CowError] =
  ## Persists directory entry mutations (`rename`, `unlink`, new files) on POSIX.
  if dir.len == 0:
    return ok()
  when defined(cowFaultHooks):
    ?checkFsFault(ffFsyncDir, dir)
  when defined(posix):
    var fd: cint = -1
    while true:
      fd = posix.open(dir.cstring, O_RDONLY or cOCloexec)
      if fd >= 0:
        break
      let e = errno
      if e == EINTR:
        continue
      return err(
        posixErr("cannot open directory `" & dir & "` for fsync", e)
      )
    defer:
      discard posix.close(fd)
    when defined(macosx):
      while true:
        let rc = cFcntl(fd, cFFullFsync)
        if rc == 0:
          when defined(cowFaultHooks):
            emitFsTraceEmpty(ffFsyncDir, dir)
          return ok()
        let e = errno
        if e == EINTR:
          continue
        if e == ENOTSUP or e == EINVAL:
          break
        return err(
          posixErr("fcntl(F_FULLFSYNC) on directory `" & dir & "` failed", e)
        )
    while true:
      let rc = posix.fsync(fd)
      if rc == 0:
        when defined(cowFaultHooks):
          emitFsTraceEmpty(ffFsyncDir, dir)
        return ok()
      let e = errno
      if e == EINTR:
        continue
      # Some virtual filesystems (e.g. tmpfs/FUSE) return EINVAL/ENOTSUP for dir
      # fsync. Never swallow EROFS (ext4 errors=remount-ro) or EBADF.
      if e == EINVAL or e == ENOTSUP:
        when defined(cowFaultHooks):
          emitFsTraceEmpty(ffFsyncDir, dir)
        return ok()
      return err(
        posixErr("fsync on directory `" & dir & "` failed", e)
      )
  else:
    when defined(cowFaultHooks):
      emitFsTraceEmpty(ffFsyncDir, dir)
    ok()

# --- Path resolution & durable directory creation ---------------------------

when defined(windows):
  proc winFullPath(path: string): Result[string, CowError] =
    ## Resolves `path` with `GetFullPathNameW`. This also resolves a path
    ## relative to the root of the current drive (`\db`) and a path relative
    ## to the current directory of a drive (`D:db`), which `absolutePath`
    ## keeps as they are.
    let wPath = newWideCString(path)
    var cap = 512'u32
    for attempt in 0 ..< 4:
      var buf = newWideCString(int(cap))
      let n = winGetFullPathNameW(wPath, cap + 1'u32, buf, nil)
      if n == 0'u32:
        let e = winGetLastError()
        return err(winErr("cannot resolve `" & path & "`", e))
      if n <= cap:
        return ok($buf)
      cap = n
    err(cowErr(cowIo, "cannot resolve `" & path & "`: the path keeps growing"))

proc resolveAbsPath*(path: string): Result[string, CowError] =
  ## Returns the absolute, normalized form of `path` (`""` stays `""`). Stores
  ## use it before they create, lock, delete or remember a directory or file,
  ## so a later change of the current directory (or, on Windows, of the current
  ## drive) cannot move it.
  if path.len == 0:
    return ok("")
  when defined(windows):
    let full = ?winFullPath(path)
    try:
      ok(normalizedPath(full))
    except CatchableError as e:
      err(osExcErr("cannot resolve directory `" & path & "`", e))
  else:
    try:
      ok(normalizedPath(absolutePath(path)))
    except CatchableError as e:
      err(osExcErr("cannot resolve directory `" & path & "`", e))

proc removeEmptyDir*(dir: string): bool =
  ## Removes `dir` only if it is empty. Never removes its contents.
  when defined(posix):
    posix.rmdir(dir.cstring) == 0
  elif defined(windows):
    winRemoveDirectoryW(newWideCString(dir)) != 0
  else:
    false

proc parentDirOrDot*(path: string): string {.inline.} =
  let p = parentDir(path)
  if p.len > 0: p else: "."

proc fsyncParentDir*(path: string): Result[void, CowError] {.inline, gcsafe.} =
  fsyncDir(parentDirOrDot(path))

proc createDirDurable*(dir: string): Result[void, CowError] =
  ## Creates `dir` and each missing ancestor. Then it syncs the parent of each
  ## new directory, so that the new entries survive a power loss. Returns the
  ## first `fsyncDir` error. `dir` must be absolute.
  ##
  ## If a sync fails, it tries to remove the empty directories that it made.
  ## Then a retry makes them again and syncs their parents again. Callers also
  ## sync the parent of a store directory that has no data yet (see
  ## `openVolume` and `openSegmentStore`), because the removal can fail.
  var missing: seq[string]
  var cur = dir
  try:
    while cur.len > 0 and not dirExists(cur):
      missing.add(cur)
      let parent = parentDir(cur)
      if parent == cur or parent.len == 0:
        break
      cur = parent
    if missing.len == 0:
      return ok()
    os.createDir(dir)
  except CatchableError as e:
    return err(osExcErr("cannot create directory `" & dir & "`", e))
  # Sync from the top new directory down to `dir`.
  for i in countdown(missing.len - 1, 0):
    let dr = fsyncParentDir(missing[i])
    if dr.isErr:
      # `missing` starts with the deepest directory.
      for j in 0 ..< missing.len:
        if not removeEmptyDir(missing[j]):
          break
      return err(wrapErr(dr.error, "cannot sync new directory `" & missing[i] & "`"))
  ok()

# --- File identity ----------------------------------------------------------

type FileIdentity* = object
  ## The identity of a file or a directory, independent of its path.
  dev*: uint64 ## Device (POSIX `st_dev`) or volume serial number (Windows).
  ino*: uint64 ## Inode (POSIX `st_ino`) or file index (Windows).

func zeroExtendU64*[T: SomeInteger](x: T): uint64 {.inline.} =
  ## Returns the bits of `x` as a `uint64`, with zero extension. Some
  ## platforms declare a file identity field as a signed type. A plain
  ## `uint64(x)` of a narrow negative value extends the sign, so the result
  ## is not the unsigned value that the OS gives. This function first casts
  ## `x` to the unsigned type of the same width, so that each bit stays.
  when sizeof(T) == 8:
    cast[uint64](x)
  elif sizeof(T) == 4:
    uint64(cast[uint32](x))
  elif sizeof(T) == 2:
    uint64(cast[uint16](x))
  else:
    uint64(cast[uint8](x))

proc pathIdentity*(path: string): Result[Opt[FileIdentity], CowError] =
  ## Returns the identity of the file or directory at `path`, after symbolic
  ## links. Returns `Opt.none` if nothing exists at `path`. Two paths with the
  ## same identity name the same object, for example through a symbolic link,
  ## a hard link or a different letter case.
  when defined(posix):
    var st: Stat
    if posix.stat(path.cstring, st) != 0:
      let e = errno
      if e == ENOENT or e == ENOTDIR:
        return ok(Opt.none(FileIdentity))
      return err(posixErr("cannot stat `" & path & "`", e))
    # macOS and OpenBSD declare `st_dev` as `int32` and `st_ino` as `int`.
    ok(Opt.some(FileIdentity(dev: zeroExtendU64(st.st_dev), ino: zeroExtendU64(st.st_ino))))
  elif defined(windows):
    let share = FileShareRead or FileShareWrite or FileShareDelete
    let h = winCreateFileW(
      newWideCString(path), 0'u32, share, nil, OpenExisting, FileFlagBackupSemantics, nil
    )
    if h == InvalidHandleValue:
      let e = winGetLastError()
      if e == ErrFileNotFound or e == ErrPathNotFound:
        return ok(Opt.none(FileIdentity))
      return err(winErr("cannot open `" & path & "`", e))
    defer: discard winCloseHandle(h)
    var info: BY_HANDLE_FILE_INFORMATION
    if getFileInformationByHandle(cast[int](h), addr info) == 0:
      let e = winGetLastError()
      return err(winErr("cannot check file identity", e))
    # `winlean.DWORD` is `int32`.
    ok(Opt.some(FileIdentity(
      dev: zeroExtendU64(info.dwVolumeSerialNumber),
      ino: (zeroExtendU64(info.nFileIndexHigh) shl 32) or zeroExtendU64(info.nFileIndexLow),
    )))
  else:
    err(unsupportedPlatformErr())

# --- Directory locks (acquireDirLock* / releaseDirLock) ---------------------

proc lockOwnerText(): string =
  ## The text that a holder of the exclusive lock writes into `.lock`.
  "pid=" & $getCurrentProcessId() & "\n"

proc parseCleanCloseMarker*(
    text: openArray[char], outWalSize: var int64, outLastSeq: var uint64
): bool =
  ## Parses an optional second line `clean=<walSize>,<lastFrameSeq>` from
  ## `<dir>/.lock`. Returns `false` on any missing or malformed line.
  outWalSize = -1'i64
  outLastSeq = 0'u64
  var nl = -1
  for i in 0 ..< text.len:
    if text[i] == '\n':
      nl = i
      break
  if nl < 0 or nl + 1 >= text.len:
    return false
  var start = nl + 1
  var stop = text.len
  for i in start ..< text.len:
    if text[i] == '\n' or text[i] == '\r':
      stop = i
      break
  const Prefix = "clean="
  if stop - start <= Prefix.len:
    return false
  for i in 0 ..< Prefix.len:
    if text[start + i] != Prefix[i]:
      return false
  var pos = start + Prefix.len
  var comma = -1
  for i in pos ..< stop:
    if text[i] == ',':
      comma = i
      break
  if comma <= pos or comma + 1 >= stop:
    return false
  var sz = 0'i64
  for i in pos ..< comma:
    let ch = text[i]
    if ch < '0' or ch > '9':
      return false
    let d = int64(ord(ch) - ord('0'))
    if sz > (high(int64) - d) div 10'i64:
      return false
    sz = sz * 10'i64 + d
  var seqNo = 0'u64
  for i in (comma + 1) ..< stop:
    let ch = text[i]
    if ch < '0' or ch > '9':
      return false
    let d = uint64(ord(ch) - ord('0'))
    if seqNo > (high(uint64) - d) div 10'u64:
      return false
    seqNo = seqNo * 10'u64 + d
  outWalSize = sz
  outLastSeq = seqNo
  true

when defined(posix):
  proc readLockTextFd(fd: cint, buf: var array[128, char]): int =
    while true:
      let n = posix.pread(fd, addr buf[0], buf.len, Off(0))
      if n >= 0:
        return int(n)
      if errno != EINTR:
        return 0

  proc writeLockTextFd(fd: cint, text: string) =
    ## Best effort. The caller holds the exclusive `flock` on `fd`, so no
    ## other process writes the file at the same time.
    while cFtruncate(fd, Off(0)) != 0:
      if errno != EINTR:
        return
    while posix.pwrite(fd, unsafeAddr text[0], text.len, Off(0)) < 0:
      if errno != EINTR:
        return

  proc writeLockOwnerFd(fd: cint) =
    writeLockTextFd(fd, lockOwnerText())
elif defined(windows):
  proc readLockTextHandle(h: WinHandle, buf: var array[128, char]): int =
    var pos = 0'i64
    if winSetFilePointerEx(h, 0'i64, addr pos, FileBegin) == 0:
      return 0
    var got = 0'u32
    if winReadFile(h, addr buf[0], uint32(buf.len), addr got, nil) == 0:
      return 0
    int(got)

  proc writeLockTextHandle(h: WinHandle, text: string) =
    ## Best effort. The caller opened `h` with share mode `0`, so no other
    ## handle can read or write the file now.
    var pos = 0'i64
    if winSetFilePointerEx(h, 0'i64, addr pos, FileBegin) == 0 or winSetEndOfFile(h) == 0:
      return
    var written = 0'u32
    discard winWriteFile(h, unsafeAddr text[0], uint32(text.len), addr written, nil)

  proc writeLockOwnerHandle(h: WinHandle) =
    writeLockTextHandle(h, lockOwnerText())

proc writeDirLockCleanMarker*(dl: var DirLock, walSize: int64, lastFrameSeq: uint64) =
  ## Best-effort write of `clean=<walSize>,<lastFrameSeq>` as line 2 of `.lock`
  ## before releasing an exclusive lock after a proven clean, synced close.
  if not dl.active or walSize < 0'i64:
    return
  let text = lockOwnerText() & "clean=" & $walSize & "," & $lastFrameSeq & "\n"
  when defined(posix):
    if dl.fd >= 0:
      writeLockTextFd(dl.fd, text)
  elif defined(windows):
    if dl.handle != nil and dl.handle != InvalidHandleValue:
      writeLockTextHandle(dl.handle, text)

proc acquireDirLock*(dir: string): Result[DirLock, CowError] =
  ## Acquires an exclusive non-blocking OS lock on `<dir>/.lock` (`O_CLOEXEC`
  ## on POSIX so child processes never inherit the lock).
  ##
  ## Reads any prior `clean=<walSize>,<lastFrameSeq>` marker into `DirLock`,
  ## then overwrites `.lock` with `pid=<process ID>\n` on a best-effort basis
  ## for operator diagnostics (`cat <dir>/.lock`). Locking relies solely on the
  ## OS lock, never on this text; the file persists after exit and may name a
  ## process that is no longer running.
  if dir.len == 0:
    return ok(DirLock(active: false))
  let lockPath = dir / LockFileName
  when defined(posix):
    var fd: cint = -1
    while true:
      fd = posix.open(lockPath.cstring, O_CREAT or O_RDWR or cOCloexec, DbFileMode)
      if fd >= 0:
        break
      let e = errno
      if e == EINTR:
        continue
      return err(
        posixErr("cannot open lock file `" & lockPath & "`", e)
      )
    while true:
      let rc = cFlock(fd, cLockEx or cLockNb)
      if rc == 0:
        var prevBuf: array[128, char]
        let prevLen = readLockTextFd(fd, prevBuf)
        var prevSize = -1'i64
        var prevSeq = 0'u64
        let prevOk =
          prevLen > 0 and parseCleanCloseMarker(prevBuf.toOpenArray(0, prevLen - 1), prevSize, prevSeq)
        writeLockOwnerFd(fd)
        return ok(
          DirLock(
            active: true,
            fd: fd,
            prevCleanValid: prevOk,
            prevCleanWalSize: prevSize,
            prevCleanLastSeq: prevSeq,
          )
        )
      let e = errno
      if e == EINTR:
        continue
      discard posix.close(fd)
      if e == EWOULDBLOCK or e == EAGAIN:
        return err(
          cowErr(cowAlreadyLocked, "directory is already locked by another handle/process: `" & dir & "`", int32(e))
        )
      return err(posixErr("flock failed on `" & lockPath & "`", e))
  elif defined(windows):
    let wPath = newWideCString(lockPath)
    let h = winCreateFileW(
      wPath,
      GenericRead or GenericWrite,
      0'u32, # Exclusive: no sharing!
      nil,
      OpenAlways,
      FileAttributeNormal,
      nil,
    )
    if h == InvalidHandleValue:
      let e = winGetLastError()
      if e == ErrSharingViolation or e == ErrLockViolation:
        return err(
          cowErr(cowAlreadyLocked, "directory is already locked by another handle/process: `" & dir & "`", cast[int32](e))
        )
      return err(
        winErr("cannot acquire lock on `" & lockPath & "`", e, isLockOp = true)
      )
    var prevBuf: array[128, char]
    let prevLen = readLockTextHandle(h, prevBuf)
    var prevSize = -1'i64
    var prevSeq = 0'u64
    let prevOk =
      prevLen > 0 and parseCleanCloseMarker(prevBuf.toOpenArray(0, prevLen - 1), prevSize, prevSeq)
    writeLockOwnerHandle(h)
    ok(
      DirLock(
        active: true,
        handle: h,
        prevCleanValid: prevOk,
        prevCleanWalSize: prevSize,
        prevCleanLastSeq: prevSeq,
      )
    )
  else:
    ok(DirLock(active: false))

proc acquireDirLockShared*(dir: string): Result[DirLock, CowError] =
  ## Acquires a shared non-blocking OS lock on an existing `<dir>/.lock` for a
  ## read-only store. Never creates `.lock` and opens it read-only, so it works
  ## on read-only mounts. Returns an inactive lock if `.lock` is absent, returns
  ## `cowAlreadyLocked` if a writer holds the exclusive lock, and allows
  ## concurrent readers to share the lock.
  if dir.len == 0:
    return ok(DirLock(active: false))
  let lockPath = dir / LockFileName
  when defined(posix):
    var fd: cint = -1
    while true:
      fd = posix.open(lockPath.cstring, O_RDONLY or cOCloexec)
      if fd >= 0:
        break
      let e = errno
      if e == EINTR:
        continue
      if e == ENOENT:
        return ok(DirLock(active: false))
      return err(
        posixErr("cannot open lock file `" & lockPath & "`", e)
      )
    while true:
      let rc = cFlock(fd, cLockSh or cLockNb)
      if rc == 0:
        return ok(DirLock(active: true, fd: fd))
      let e = errno
      if e == EINTR:
        continue
      discard posix.close(fd)
      if e == EWOULDBLOCK or e == EAGAIN:
        return err(
          cowErr(cowAlreadyLocked, "directory is locked by a writer: `" & dir & "`", int32(e))
        )
      return err(posixErr("flock failed on `" & lockPath & "`", e))
  elif defined(windows):
    let wPath = newWideCString(lockPath)
    let h = winCreateFileW(
      wPath,
      GenericRead,
      FileShareRead, # Other readers can share; a writer (share mode 0) cannot.
      nil,
      OpenExisting,
      FileAttributeNormal,
      nil,
    )
    if h == InvalidHandleValue:
      let e = winGetLastError()
      if e == ErrFileNotFound or e == ErrPathNotFound:
        return ok(DirLock(active: false))
      if e == ErrSharingViolation or e == ErrLockViolation:
        return err(
          cowErr(cowAlreadyLocked, "directory is locked by a writer: `" & dir & "`", cast[int32](e))
        )
      return err(
        winErr("cannot open lock file `" & lockPath & "`", e, isLockOp = true)
      )
    ok(DirLock(active: true, handle: h))
  else:
    ok(DirLock(active: false))

proc releaseDirLock*(dl: var DirLock) =
  if not dl.active:
    return
  dl.active = false
  when defined(posix):
    if dl.fd >= 0:
      discard cFlock(dl.fd, cLockUn)
      discard posix.close(dl.fd)
      dl.fd = -1
  elif defined(windows):
    if dl.handle != nil and dl.handle != InvalidHandleValue:
      discard winCloseHandle(dl.handle)
      dl.handle = nil

proc dirExistsStrict*(path: string): Result[bool, CowError] {.gcsafe.} =
  ## Checks whether a directory exists at `path`, returning `ok(false)` only
  ## for genuine not-found errors (`ENOENT`/`ENOTDIR` on POSIX;
  ## `ERROR_FILE_NOT_FOUND`/`ERROR_PATH_NOT_FOUND` on Windows) or for a
  ## non-directory file, and propagating all other OS errors (`EACCES`, `EIO`,
  ## etc.) as `err`.
  when defined(posix):
    var st: Stat
    if posix.stat(path.cstring, st) == 0:
      return ok(S_ISDIR(st.st_mode))
    let e = errno
    if e == ENOENT or e == ENOTDIR:
      return ok(false)
    return err(posixErr("stat on `" & path & "` failed", e))
  elif defined(windows):
    let wPath = newWideCString(path)
    let attrs = winGetFileAttributesW(wPath)
    if attrs == InvalidFileAttributes:
      let e = winGetLastError()
      if e == ErrFileNotFound or e == ErrPathNotFound:
        return ok(false)
      return err(winErr("GetFileAttributesW on `" & path & "` failed", e))
    return ok((attrs and FileAttributeDirectory) != 0'u32)
  else:
    ok(dirExists(path))

proc acquireStoreDir*(
    absDir: string, readOnly, createDir: bool, label: static[string]
): Result[DirLock, CowError] {.gcsafe.} =
  ## Shared open-time directory preparation and `.lock` acquisition for
  ## `Volume` and `SegmentStore`. Returns an empty `DirLock` for RAM stores.
  if absDir.len == 0:
    return ok(DirLock())
  let exists = ?dirExistsStrict(absDir)
  if readOnly:
    if not exists:
      return err(dirNotFoundErr(label, absDir))
    return acquireDirLockShared(absDir)
  if not exists:
    if not createDir:
      return err(dirNotFoundErr(label, absDir))
    let cr = createDirDurable(absDir)
    if cr.isErr:
      return err(wrapErr(cr.error, "cannot prepare " & label & " directory"))
  acquireDirLock(absDir)

proc syncEmptyStoreParentDir*(absDir: string, label: static[string]): Result[void, CowError] {.gcsafe.} =
  ## Re-syncs the parent of a freshly opened empty store directory so its
  ## directory entry is durable even if an earlier open failed mid-create.
  let dr = fsyncParentDir(absDir)
  if dr.isErr:
    return err(wrapErr(dr.error, "cannot sync the parent of the " & label & " directory"))
  ok()

# --- Atomic file/dir ops, NTFS tombstones & osSleepUs -----------------------

proc fileExistsStrict*(path: string): Result[bool, CowError] =
  ## Checks whether a regular (non-directory) file exists at `path`, returning
  ## `ok(false)` only for genuine not-found errors (`ENOENT`/`ENOTDIR` on POSIX;
  ## `ERROR_FILE_NOT_FOUND`/`ERROR_PATH_NOT_FOUND` on Windows) and propagating
  ## all other OS errors (`EIO`, `EACCES`, `ENOMEM`, `ESTALE`, etc.) as `err`.
  when defined(posix):
    var st: Stat
    if posix.stat(path.cstring, st) == 0:
      return ok(not S_ISDIR(st.st_mode))
    let e = errno
    if e == ENOENT or e == ENOTDIR:
      return ok(false)
    return err(posixErr("stat on `" & path & "` failed", e))
  elif defined(windows):
    let wPath = newWideCString(path)
    let attrs = winGetFileAttributesW(wPath)
    if attrs == InvalidFileAttributes:
      let e = winGetLastError()
      if e == ErrFileNotFound or e == ErrPathNotFound:
        return ok(false)
      return err(winErr("GetFileAttributesW on `" & path & "` failed", e))
    return ok((attrs and FileAttributeDirectory) == 0'u32)
  else:
    ok(fileExists(path))

proc openOsFileIfExists*(path: string, mode = omRead): Result[Opt[OsFile], CowError] =
  ## Opens `path` with `mode`, returning `ok(Opt.none(OsFile))` when the file
  ## does not exist (`cowNotFound`) and propagating all other errors.
  let opened = openOsFile(path, mode)
  if opened.isErr:
    if opened.error.kind == cowNotFound:
      return ok(Opt.none(OsFile))
    return err(opened.error)
  ok(Opt.some(opened.value))

proc readFileIfExists*(
    path: string, expectedSize = -1'i64
): Result[tuple[exists: bool, data: seq[byte]], CowError] =
  ## Reads all bytes from `path` via checked raw OS I/O, distinguishing a
  ## missing file (`exists = false`) from a present 0-byte file (`exists = true`),
  ## and propagating OS errors (`EIO`, `EACCES`, etc.) rather than masking them.
  let fOpt = ?openOsFileIfExists(path, omRead)
  if fOpt.isNone:
    return ok((false, newSeq[byte]()))
  var f = fOpt.get()
  defer: closeOsFile(f)
  let sz64 = ?osFileSize(f)
  if expectedSize >= 0 and sz64 != expectedSize:
    return err(cowErr(cowCorrupt, "file size changed in `" & path & "`"))
  if sz64 < 0'i64 or sz64 > int64(high(int)):
    return err(cowErr(cowFull, "file `" & path & "` exceeds addressable memory"))
  let sz = int(sz64)
  var buf = newSeq[byte](sz)
  if sz > 0:
    ?osReadExact(f, addr buf[0], sz)
  ok((true, buf))

proc readAllBytes*(path: string): Result[seq[byte], CowError] =
  ok((?readFileIfExists(path)).data)

proc writeAllBytes*(
    path: string, data: openArray[byte], sync: bool
): Result[void, CowError] =
  var f = ?openOsFile(path, omWriteTruncCreate)
  defer: closeOsFile(f)
  ?osWriteAll(f, data)
  if sync:
    ?osSync(f)
  ok()

proc unlinkFileSafe*(path: string, syncDir = false): Result[void, CowError] =
  ## Unlinks `path` directly without a racy/lossy pre-`stat`, ignoring only
  ## not-found errors (`ENOENT`) and propagating real I/O or permission errors.
  when defined(cowFaultHooks):
    ?checkFsFault(ffUnlink, path)
  when defined(posix):
    if posix.unlink(path.cstring) == 0:
      when defined(cowFaultHooks):
        emitFsTraceEmpty(ffUnlink, path)
      if syncDir:
        return fsyncDir(parentDir(path))
      return ok()
    let e = errno
    if e == ENOENT:
      return ok()
    return err(posixErr("cannot remove `" & path & "`", e))
  elif defined(windows):
    let wPath = newWideCString(path)
    var lastErr = 0'u32
    retryWinTransient(lastErr):
      if winDeleteFileW(wPath) != 0:
        when defined(cowFaultHooks):
          emitFsTraceEmpty(ffUnlink, path)
        if syncDir:
          return fsyncDir(parentDir(path))
        return ok()
      lastErr = winGetLastError()
      if lastErr == ErrFileNotFound or lastErr == ErrPathNotFound:
        return ok()
    return err(winErr("cannot remove `" & path & "`", lastErr))
  else:
    try:
      if fileExists(path):
        removeFile(path)
        when defined(cowFaultHooks):
          emitFsTraceEmpty(ffUnlink, path)
        if syncDir:
          return fsyncDir(parentDir(path))
      ok()
    except CatchableError as e:
      err(osExcErr("cannot remove `" & path & "`", e))

proc renameFileAtomic*(
    tmpPath, finalPath: string, unlinkSrcOnErr = true
): Result[void, CowError] =
  ## Atomically replaces `finalPath` with `tmpPath` without syncing the parent
  ## directory yet (callers may advance durable RAM metadata on success before
  ## invoking `fsyncDir`). On failure, it unlinks `tmpPath` only if
  ## `unlinkSrcOnErr` is `true`. Use `unlinkSrcOnErr = false` when `tmpPath`
  ## holds committed data that recovery still needs.
  when defined(cowFaultHooks):
    let fault = checkFsFault(ffRename, tmpPath, extra = finalPath)
    if fault.isErr:
      if unlinkSrcOnErr:
        discard unlinkFileSafe(tmpPath, syncDir = false)
      return fault
  when defined(windows):
    let wTmp = newWideCString(tmpPath)
    let wDst = newWideCString(finalPath)
    var okMove = false
    var lastErr = 0'u32
    retryWinTransient(lastErr):
      if winMoveFileExW(wTmp, wDst, MoveFileReplaceExisting or MoveFileWriteThrough) != 0:
        okMove = true
        break
      lastErr = winGetLastError()
    if not okMove:
      if unlinkSrcOnErr:
        discard unlinkFileSafe(tmpPath, syncDir = false)
      return err(
        winErr("cannot atomically replace `" & finalPath & "` from `" & tmpPath & "`", lastErr)
      )
    when defined(cowFaultHooks):
      emitFsTraceEmpty(ffRename, tmpPath, extra = finalPath)
    ok()
  else:
    if cRename(tmpPath.cstring, finalPath.cstring) != 0:
      let e = errno
      if unlinkSrcOnErr:
        discard unlinkFileSafe(tmpPath, syncDir = false)
      return err(
        posixErr("cannot atomically rename `" & tmpPath & "` to `" & finalPath & "`", e)
      )
    when defined(cowFaultHooks):
      emitFsTraceEmpty(ffRename, tmpPath, extra = finalPath)
    ok()

proc createDirExclusive*(dir: string): Result[bool, CowError] =
  ## Atomically creates `dir` (its parent must already exist). Returns
  ## `ok(false)` without modifying anything if a file or directory named `dir`
  ## already exists, ensuring two concurrent callers never both receive
  ## `ok(true)` for the same path.
  when defined(posix):
    if posix.mkdir(dir.cstring, Mode(0o777)) == 0:
      return ok(true)
    let e = errno
    if e == EEXIST:
      return ok(false)
    err(posixErr("cannot create directory `" & dir & "`", e))
  elif defined(windows):
    if winCreateDirectoryW(newWideCString(dir), nil) != 0:
      return ok(true)
    let e = winGetLastError()
    if e == ErrAlreadyExists:
      return ok(false)
    err(winErr("cannot create directory `" & dir & "`", e))
  else:
    try:
      ok(not existsOrCreateDir(dir))
    except CatchableError as e:
      err(osExcErr("cannot create directory `" & dir & "`", e))

proc renameDirAtomic*(src, dst: string): Result[void, CowError] =
  ## Renames directory `src` to `dst` without syncing the parent directory.
  ## `dst` must not exist or must be an empty directory, which is replaced (on
  ## Windows, where `MoveFileExW` cannot overwrite a directory, the empty `dst`
  ## is removed first). Returns `cowInvalidArg` if `dst` is non-empty, leaving
  ## `src` intact on any error.
  when defined(cowFaultHooks):
    ?checkFsFault(ffRename, src, extra = dst)
  when defined(windows):
    if dirExists(dst) and winRemoveDirectoryW(newWideCString(dst)) == 0:
      let e = winGetLastError()
      if e == ErrDirNotEmpty:
        return err(
          cowErr(cowInvalidArg, "cannot replace directory `" & dst & "`: it is not empty", cast[int32](e))
        )
      if e != ErrFileNotFound and e != ErrPathNotFound:
        return err(
          winErr("cannot remove empty directory `" & dst & "`", e)
        )
    if winMoveFileExW(newWideCString(src), newWideCString(dst), MoveFileWriteThrough) == 0:
      let e = winGetLastError()
      return err(
        winErr("cannot rename directory `" & src & "` to `" & dst & "`", e)
      )
  else:
    if cRename(src.cstring, dst.cstring) != 0:
      let e = errno
      if e == ENOTEMPTY or e == EEXIST:
        return err(
          cowErr(cowInvalidArg, "cannot replace directory `" & dst & "`: it is not empty", int32(e))
        )
      return err(
        posixErr("cannot rename directory `" & src & "` to `" & dst & "`", e)
      )
  when defined(cowFaultHooks):
    emitFsTraceEmpty(ffRename, src, extra = dst)
  ok()

proc atomicWriteFile*(
    tmpPath, finalPath: string, data: openArray[byte], sync: bool
): Result[void, CowError] =
  ## Always fsyncs `tmpPath` before renaming over `finalPath` so a power loss
  ## after rename can never expose a 0-byte target file; when `sync = true`,
  ## also fsyncs the parent directory.
  let w = writeAllBytes(tmpPath, data, sync = true)
  if w.isErr:
    discard unlinkFileSafe(tmpPath, syncDir = false)
    return w
  ?renameFileAtomic(tmpPath, finalPath)
  if sync:
    return fsyncDir(parentDir(finalPath))
  ok()

proc truncateFileInPlace*(
    path: string, validBytes: int64, sync = true
): Result[void, CowError] =
  ## Shrinks `path` to `validBytes` in place (never zeroes the intact prefix and
  ## never creates temp files on Windows).
  var f = ?openOsFile(path, omReadWrite)
  defer: closeOsFile(f)
  ?osTruncate(f, validBytes)
  if sync:
    ?osSync(f)
  ok()

when defined(windows):
  proc winRenameToTombstone*(srcPath, tombPath: string): Result[bool, CowError] =
    ## Renames live `srcPath` to a unique `tombPath` on Windows NTFS without
    ## deleting `srcPath` on failure. Returns `ok(false)` if `srcPath` does not
    ## exist, `ok(true)` once moved (immediately freeing `srcPath` even when
    ## another handle opened with `FILE_SHARE_DELETE` still reads the file).
    ## Retries transient `ErrSharingViolation`/`ErrAccessDenied` (e.g. antivirus).
    when defined(cowFaultHooks):
      ?checkFsFault(ffRename, srcPath, extra = tombPath)
    let wSrc = newWideCString(srcPath)
    let wDst = newWideCString(tombPath)
    var lastErr = 0'u32
    retryWinTransient(lastErr):
      if winMoveFileExW(wSrc, wDst, MoveFileReplaceExisting) != 0:
        when defined(cowFaultHooks):
          emitFsTraceEmpty(ffRename, srcPath, extra = tombPath)
        return ok(true)
      lastErr = winGetLastError()
      if lastErr == ErrFileNotFound or lastErr == ErrPathNotFound:
        return ok(false)
    err(
      winErr("cannot tombstone-rename `" & srcPath & "` to `" & tombPath & "`", lastErr)
    )

const
  ReadAheadBufCap* = 64 * 1024
  ReadAheadBypassThreshold = 32 * 1024

type
  ReadAheadReader* = object
    ## 64 KiB read-ahead buffer over an immutable/sequential `OsFile` scan.
    ## Eliminates 2x-per-record `pread` syscall overhead during WAL recovery,
    ## segment open/verify, and offline scrubs; reads larger than 32 KiB bypass
    ## directly into the caller's destination buffer.
    file*: OsFile
    fileLen*: int64
    buf*: seq[byte]
    bufStart*: int64
    bufLen*: int
    refills*: uint64

proc initReadAheadReader*(f: OsFile, fileLen: int64): ReadAheadReader {.inline, gcsafe.} =
  ReadAheadReader(file: f, fileLen: fileLen, bufStart: 0'i64, bufLen: 0, refills: 0'u64)

proc reset*(ra: var ReadAheadReader) {.inline, gcsafe.} =
  ra.bufStart = 0'i64
  ra.bufLen = 0

proc readExactAt*(
    ra: var ReadAheadReader, dst: ptr byte, n: int, pos: int64
): Result[void, CowError] {.gcsafe.} =
  if n <= 0:
    return ok()
  if n > ReadAheadBypassThreshold:
    return osPreadExact(ra.file, dst, n, pos)
  if pos < ra.bufStart or pos + int64(n) > ra.bufStart + int64(ra.bufLen):
    if ra.buf.len < ReadAheadBufCap:
      ra.buf.setLen(ReadAheadBufCap)
    let want = int(min(int64(ReadAheadBufCap), max(0'i64, ra.fileLen - pos)))
    if want < n:
      return osPreadExact(ra.file, dst, n, pos)
    ?osPreadExact(ra.file, addr ra.buf[0], want, pos)
    ra.bufStart = pos
    ra.bufLen = want
    inc ra.refills
  copyMem(dst, addr ra.buf[int(pos - ra.bufStart)], n)
  ok()

proc readUpToAt*(
    ra: var ReadAheadReader, dst: ptr byte, n: int, pos: int64
): Result[int, CowError] {.gcsafe.} =
  if n <= 0:
    return ok(0)
  if n > ReadAheadBypassThreshold:
    return osPreadUpTo(ra.file, dst, n, pos)
  if pos < ra.bufStart or pos + int64(n) > ra.bufStart + int64(ra.bufLen):
    if ra.buf.len < ReadAheadBufCap:
      ra.buf.setLen(ReadAheadBufCap)
    let want = int(min(int64(ReadAheadBufCap), max(0'i64, ra.fileLen - pos)))
    if want <= 0:
      return ok(0)
    let got = ?osPreadUpTo(ra.file, addr ra.buf[0], want, pos)
    ra.bufStart = pos
    ra.bufLen = got
    inc ra.refills
    if got == 0:
      return ok(0)
  let off = int(pos - ra.bufStart)
  let take = min(n, ra.bufLen - off)
  if take > 0:
    copyMem(dst, addr ra.buf[off], take)
  ok(take)

proc osSleepUs*(us: int) {.inline, gcsafe.} =
  ## Microsecond-resolution sleep used for the group-commit leader wait
  ## (`VolumeConfig.coalesceYieldUs`) and fault-injection timing jitter. On Windows, avoids `Sleep(1)`'s 15.625 ms
  ## system timer tick for short waits via a `QueryPerformanceCounter` +
  ## `SwitchToThread` yield loop.
  if us <= 0:
    return
  when defined(posix):
    var req = Timespec(
      tv_sec: posix.Time(us div 1_000_000),
      tv_nsec: (us mod 1_000_000) * 1_000,
    )
    var rem: Timespec
    discard posix.nanosleep(req, rem)
  elif defined(windows):
    if us >= 16_000:
      winSleep(uint32(us div 1000))
    else:
      var freq = 0'i64
      var start = 0'i64
      if winQueryPerformanceFrequency(addr freq) != 0 and freq > 0 and
          winQueryPerformanceCounter(addr start) != 0:
        let ticks = max(1'i64, (freq * int64(us)) div 1_000_000'i64)
        var now = start
        while now - start < ticks:
          discard winSwitchToThread()
          if winQueryPerformanceCounter(addr now) == 0:
            break
      else:
        discard winSwitchToThread()
  else:
    sleep(max(1, us div 1000))
