## Hardware-accelerated Castagnoli CRC32C (RFC 3720, reflected polynomial `0x82F63B78`)
## with a pure-Nim slicing-by-8 software fallback (`{.raises: [].}`, zero external deps).
##
## Runtime CPU feature detection dispatches to x86_64 SSE4.2 (`crc32q`/`crc32b`)
## or ARMv8 CRC32 (`__crc32cd`/`__crc32cb`) when available, and falls back
## transparently to pure-Nim slicing-by-8 Castagnoli on other targets and at
## compile time (`nimvm`).

{.push raises: [].}

from ./private/endian import Crc32Init

const Crc32cPoly = 0x82F63B78'u32

func makeCrc32cTables(): array[8, array[256, uint32]] =
  for i in 0'u32 ..< 256'u32:
    var c = i
    for _ in 0 ..< 8:
      if (c and 1'u32) != 0'u32:
        c = Crc32cPoly xor (c shr 1)
      else:
        c = c shr 1
    result[0][i] = c
  for t in 1 ..< 8:
    for i in 0 ..< 256:
      let prev = result[t - 1][i]
      result[t][i] = (prev shr 8) xor result[0][prev and 0xFF'u32]

const CrcTables = makeCrc32cTables()

{.emit: """
#include <stddef.h>
#include <string.h>

#if (defined(__x86_64__) || defined(_M_X64)) && (defined(__GNUC__) || defined(__clang__))
  #include <cpuid.h>
  static int cow_crc32c_sse42_state = 0; /* 0=unchecked, 1=unavailable, 2=available */

  static int cow_crc32c_has_hw(void) {
    int s = __atomic_load_n(&cow_crc32c_sse42_state, __ATOMIC_RELAXED);
    if (s == 0) {
      unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
      int avail = 0;
      if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        avail = (ecx & (1u << 20)) != 0;
      }
      s = avail ? 2 : 1;
      __atomic_store_n(&cow_crc32c_sse42_state, s, __ATOMIC_RELAXED);
    }
    return s == 2;
  }

  __attribute__((target("sse4.2")))
  static unsigned int cow_crc32c_sse42_run(unsigned int crc, const unsigned char* p, size_t len) {
    unsigned long long c64 = (unsigned long long)crc;
    while (len >= 8) {
      unsigned long long v;
      memcpy(&v, p, 8);
      c64 = __builtin_ia32_crc32di(c64, v);
      p += 8;
      len -= 8;
    }
    unsigned int c32 = (unsigned int)c64;
    while (len > 0) {
      c32 = __builtin_ia32_crc32qi(c32, *p);
      p++;
      len--;
    }
    return c32;
  }

  static int cow_crc32c_try_hw(unsigned int* crc, const void* p_void, size_t len) {
    if (!cow_crc32c_has_hw()) return 0;
    *crc = cow_crc32c_sse42_run(*crc, (const unsigned char*)p_void, len);
    return 1;
  }
#elif defined(_MSC_VER) && defined(_M_X64)
  #include <intrin.h>
  #include <nmmintrin.h>
  static volatile long cow_crc32c_sse42_state = 0;

  static int cow_crc32c_has_hw(void) {
    long s = cow_crc32c_sse42_state;
    if (s == 0) {
      int info[4] = {0, 0, 0, 0};
      __cpuid(info, 1);
      s = (info[2] & (1 << 20)) ? 2 : 1;
      _InterlockedExchange(&cow_crc32c_sse42_state, s);
    }
    return s == 2;
  }

  static int cow_crc32c_try_hw(unsigned int* crc, const void* p_void, size_t len) {
    if (!cow_crc32c_has_hw()) return 0;
    const unsigned char* p = (const unsigned char*)p_void;
    unsigned __int64 c64 = (unsigned __int64)(*crc);
    while (len >= 8) {
      unsigned __int64 v;
      memcpy(&v, p, 8);
      c64 = _mm_crc32_u64(c64, v);
      p += 8;
      len -= 8;
    }
    unsigned int c32 = (unsigned int)c64;
    while (len > 0) {
      c32 = _mm_crc32_u8(c32, *p);
      p++;
      len--;
    }
    *crc = c32;
    return 1;
  }
#elif defined(__aarch64__) && defined(__ARM_FEATURE_CRC32) && !defined(__AARCH64EB__)
  #include <arm_acle.h>
  static int cow_crc32c_has_hw(void) { return 1; }

  static int cow_crc32c_try_hw(unsigned int* crc, const void* p_void, size_t len) {
    const unsigned char* p = (const unsigned char*)p_void;
    unsigned int c = *crc;
    while (len >= 8) {
      unsigned long long v;
      memcpy(&v, p, 8);
      c = __crc32cd(c, v);
      p += 8;
      len -= 8;
    }
    while (len > 0) {
      c = __crc32cb(c, *p);
      p++;
      len--;
    }
    *crc = c;
    return 1;
  }
#else
  static int cow_crc32c_has_hw(void) { return 0; }

  static int cow_crc32c_try_hw(unsigned int* crc, const void* p_void, size_t len) {
    (void)crc; (void)p_void; (void)len;
    return 0;
  }
#endif
""".}

func cTryHwCrc32c(crc: ptr uint32, data: pointer, len: csize_t): cint {.
    importc: "cow_crc32c_try_hw", nodecl.}
func cHasHwCrc32c(): cint {.importc: "cow_crc32c_has_hw", nodecl.}

func crc32cHasHardware*(): bool =
  ## Returns `true` when hardware CRC32C instructions (x86_64 SSE4.2 or ARMv8
  ## CRC32) are active on this CPU.
  when nimvm:
    false
  else:
    cHasHwCrc32c() != 0

func crc32SoftwareUpdate*(crc: uint32, data: ptr UncheckedArray[byte], len: int): uint32 =
  ## Pure-Nim slicing-by-8 Castagnoli CRC32C accumulator update over `len` bytes.
  if len <= 0:
    return crc
  var c = crc
  var i = 0
  let limit = len - 8
  while i <= limit:
    let b0 = uint32(data[i])
    let b1 = uint32(data[i + 1])
    let b2 = uint32(data[i + 2])
    let b3 = uint32(data[i + 3])
    let lo = c xor (b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24))
    let b4 = uint32(data[i + 4])
    let b5 = uint32(data[i + 5])
    let b6 = uint32(data[i + 6])
    let b7 = uint32(data[i + 7])
    c =
      CrcTables[7][lo and 0xFF'u32] xor
      CrcTables[6][(lo shr 8) and 0xFF'u32] xor
      CrcTables[5][(lo shr 16) and 0xFF'u32] xor
      CrcTables[4][lo shr 24] xor
      CrcTables[3][b4] xor
      CrcTables[2][b5] xor
      CrcTables[1][b6] xor
      CrcTables[0][b7]
    i += 8
  while i < len:
    c = CrcTables[0][(c xor uint32(data[i])) and 0xFF'u32] xor (c shr 8)
    inc i
  c

func crc32SoftwareUpdate*(crc: uint32, data: openArray[byte]): uint32 {.inline.} =
  ## Pure-Nim slicing-by-8 Castagnoli CRC32C accumulator update over `data`.
  if data.len == 0:
    return crc
  crc32SoftwareUpdate(crc, cast[ptr UncheckedArray[byte]](unsafeAddr data[0]), data.len)

func crc32Update*(crc: uint32, data: ptr UncheckedArray[byte], len: int): uint32 =
  ## Updates a running inverted Castagnoli CRC32C accumulator over `len` raw bytes.
  if len <= 0:
    return crc
  when nimvm:
    return crc32SoftwareUpdate(crc, data, len)
  else:
    var c = crc
    if cTryHwCrc32c(addr c, data, csize_t(len)) != 0:
      return c
    crc32SoftwareUpdate(crc, data, len)

func crc32Update*(crc: uint32, data: openArray[byte]): uint32 {.inline.} =
  ## Updates a running inverted Castagnoli CRC32C accumulator (start from
  ## `0xFFFFFFFF'u32`, finalize with `not crc`) over `data`.
  if data.len == 0:
    return crc
  crc32Update(crc, cast[ptr UncheckedArray[byte]](unsafeAddr data[0]), data.len)

func crc32*(data: openArray[byte]): uint32 {.inline.} =
  ## Computes the Castagnoli CRC32C (RFC 3720) checksum of `data`.
  not crc32Update(Crc32Init, data)

func crc32*(data: ptr UncheckedArray[byte], len: int): uint32 {.inline.} =
  ## Computes the Castagnoli CRC32C (RFC 3720) checksum of `len` raw bytes at `data`.
  not crc32Update(Crc32Init, data, len)

func crc32*(s: string): uint32 {.inline.} =
  ## Computes the Castagnoli CRC32C (RFC 3720) checksum of raw string bytes `s`.
  if s.len == 0:
    return 0'u32
  not crc32Update(Crc32Init, cast[ptr UncheckedArray[byte]](unsafeAddr s[0]), s.len)

func crc32cUpdate*(crc: uint32, data: ptr UncheckedArray[byte], len: int): uint32 {.inline.} =
  ## Alias for `crc32Update` (Castagnoli CRC32C).
  crc32Update(crc, data, len)

func crc32cUpdate*(crc: uint32, data: openArray[byte]): uint32 {.inline.} =
  ## Alias for `crc32Update` (Castagnoli CRC32C).
  crc32Update(crc, data)

func crc32c*(data: openArray[byte]): uint32 {.inline.} =
  ## Alias for `crc32` (Castagnoli CRC32C).
  crc32(data)

func crc32c*(data: ptr UncheckedArray[byte], len: int): uint32 {.inline.} =
  ## Alias for `crc32` (Castagnoli CRC32C).
  crc32(data, len)

func crc32c*(s: string): uint32 {.inline.} =
  ## Alias for `crc32` (Castagnoli CRC32C).
  crc32(s)
