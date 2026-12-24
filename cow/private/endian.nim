## Little-endian wire-integer and framing primitives (`cow/private/endian.nim`).
##
## Shared byte-order and checksum-framing primitives used by `types`, `crc32`,
## `wal`, `segments`, `zonemap`, and `index`. Callers validate buffer bounds before indexing.

{.push raises: [].}

const
  Crc32Init* = 0xFFFFFFFF'u32
    ## Initial inverted Castagnoli CRC32C accumulator for `cow/crc32.crc32cUpdate`.

func loadU32LEBytewise(src: openArray[byte], pos: int): uint32 {.inline.} =
  uint32(src[pos]) or
    (uint32(src[pos + 1]) shl 8) or
    (uint32(src[pos + 2]) shl 16) or
    (uint32(src[pos + 3]) shl 24)

func loadU64LEBytewise(src: openArray[byte], pos: int): uint64 {.inline.} =
  for i in countdown(7, 0):
    result = (result shl 8) or uint64(src[pos + i])

func storeU32LEBytewise(dst: var openArray[byte], pos: int, v: uint32) {.inline.} =
  for i in 0 ..< 4:
    dst[pos + i] = byte((v shr (i * 8)) and 0xFF'u32)

func storeU64LEBytewise(dst: var openArray[byte], pos: int, v: uint64) {.inline.} =
  for i in 0 ..< 8:
    dst[pos + i] = byte((v shr (i * 8)) and 0xFF'u64)

func loadU32LE*(src: openArray[byte], pos: int): uint32 {.inline.} =
  ## Reads a little-endian `uint32` at `src[pos ..< pos + 4]`.
  when nimvm:
    result = loadU32LEBytewise(src, pos)
  else:
    when cpuEndian == littleEndian:
      copyMem(addr result, unsafeAddr src[pos], sizeof(result))
    else:
      result = loadU32LEBytewise(src, pos)

func loadU64LE*(src: openArray[byte], pos: int): uint64 {.inline.} =
  ## Reads a little-endian `uint64` at `src[pos ..< pos + 8]`.
  when nimvm:
    result = loadU64LEBytewise(src, pos)
  else:
    when cpuEndian == littleEndian:
      copyMem(addr result, unsafeAddr src[pos], sizeof(result))
    else:
      result = loadU64LEBytewise(src, pos)

func storeU32LE*(dst: var openArray[byte], pos: int, v: uint32) {.inline.} =
  ## Writes `v` in little-endian order at `dst[pos ..< pos + 4]`.
  when nimvm:
    storeU32LEBytewise(dst, pos, v)
  else:
    when cpuEndian == littleEndian:
      var tmp = v
      copyMem(addr dst[pos], addr tmp, sizeof(tmp))
    else:
      storeU32LEBytewise(dst, pos, v)

func storeU64LE*(dst: var openArray[byte], pos: int, v: uint64) {.inline.} =
  ## Writes `v` in little-endian order at `dst[pos ..< pos + 8]`.
  when nimvm:
    storeU64LEBytewise(dst, pos, v)
  else:
    when cpuEndian == littleEndian:
      var tmp = v
      copyMem(addr dst[pos], addr tmp, sizeof(tmp))
    else:
      storeU64LEBytewise(dst, pos, v)

func hasMagicAt*(src: openArray[byte], pos: int, magic: array[4, byte]): bool {.inline.} =
  ## Returns `true` if `src[pos ..< pos + 4]` equals `magic`.
  pos >= 0 and pos + 4 <= src.len and
    src[pos] == magic[0] and src[pos + 1] == magic[1] and
    src[pos + 2] == magic[2] and src[pos + 3] == magic[3]

func storeMagic*(dst: var openArray[byte], pos: int, magic: array[4, byte]) {.inline.} =
  ## Writes 4-byte `magic` at `dst[pos ..< pos + 4]`.
  for i in 0 ..< 4:
    dst[pos + i] = magic[i]

template withPodBytes*[T](val: T, bytesSym, body: untyped): untyped =
  ## Stages POD value `val` into a stack byte array `bytesSym` and evaluates
  ## `body`. Callers must validate `requirePodType(T)` directly in their own
  ## generic scope so the guard binds early rather than in downstream callers.
  when sizeof(T) == 0:
    var bytesSym: array[0, byte]
    body
  else:
    var bytesSym: array[sizeof(T), byte]
    copyMem(addr bytesSym[0], unsafeAddr val, sizeof(T))
    body
