## Strict UTF-8 check (`cow/private/utf8.nim`).
##
## `cow/codec` uses it to select a CBOR text string or a byte string.
## `cow/keyenc` uses it to show a tuple text string as text or as escaped bytes.

{.push raises: [].}

func validUtf8*(s: openArray[byte], start, len: int): bool =
  ## Strict UTF-8 check (RFC 3629) of `s[start ..< start + len]`. It refuses
  ## overlong forms, surrogates, and code points above `U+10FFFF`.
  var i = start
  let e = start + len
  while i < e:
    let b = s[i]
    if b < 0x80'u8:
      inc i
      continue
    var need: int
    var cp: uint32
    var minCp: uint32
    if (b and 0xE0'u8) == 0xC0'u8:
      need = 1
      cp = uint32(b and 0x1F'u8)
      minCp = 0x80'u32
    elif (b and 0xF0'u8) == 0xE0'u8:
      need = 2
      cp = uint32(b and 0x0F'u8)
      minCp = 0x800'u32
    elif (b and 0xF8'u8) == 0xF0'u8:
      need = 3
      cp = uint32(b and 0x07'u8)
      minCp = 0x10000'u32
    else:
      return false
    if need > e - i - 1:
      return false
    for k in 1 .. need:
      let c = s[i + k]
      if (c and 0xC0'u8) != 0x80'u8:
        return false
      cp = (cp shl 6) or uint32(c and 0x3F'u8)
    if cp < minCp or cp > 0x10FFFF'u32 or (cp >= 0xD800'u32 and cp <= 0xDFFF'u32):
      return false
    i += need + 1
  true
