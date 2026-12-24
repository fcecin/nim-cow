# `nim-cow` On-Disk and Wire Format

This document specifies every byte that `nim-cow` `0.2.0` writes to disk or sends to a replication follower, in sufficient detail for an implementation in another language to read, verify, or write these files.

Per-artifact format versions in `0.2.0`: `CWAL` v1, `CSNP` v2, `CSEG`/`CREC`/`CIDX`/`CMET` v1, `Collection` index catalog `formatVer = 2`, and zone map manifest `version = 1`.

## 1. Conventions

- All integers in headers and records are little-endian; integers in keys (Section 11) are big-endian.
- Offsets are byte positions relative to the start of the enclosing header or record.
- Ranges `a..b` are inclusive at both ends.
- `u32` and `u64` are 4-byte and 8-byte unsigned integers; `i64` is an 8-byte two's-complement signed integer.
- Magic fields are 4 ASCII bytes (for example, `"CWAL"` is `43 57 41 4C`).
- Every `flags` field is `0`; writers never set any other value.

### 1.1 Checksums

Every checksum is CRC32C (Castagnoli, RFC 3720):

| Parameter | Value |
| --- | --- |
| Polynomial (reflected) | `0x82F63B78` |
| Initial value | `0xFFFFFFFF` |
| Input and output reflection | yes |
| Final XOR | `0xFFFFFFFF` |
| Check value for ASCII `123456789` | `0xE3069283` |

Checksums are stored as little-endian `u32`.

Some checksums cover two non-adjacent spans (for example, header fields followed by body bytes). For these, the CRC32C state continues directly from the end of the first span into the second, intentionally skipping the header CRC: because the CRC32C of any block followed by its own CRC32C reduces to a fixed residue, an outer CRC covering the header CRC would fail to detect swapping one valid header for another.

### 1.2 Reader validation rules

Readers validate every header in strict order:

1. Magic bytes.
2. Header checksum (or whole-frame checksum for `CIDX` and `CMET`).
3. `version` and `flags`.

A valid magic and checksum paired with an unsupported `version` or `flags != 0` identifies a frame written by an incompatible format version. Readers return `cowUnsupportedFormat` without modifying, truncating, or repairing the file. A bad magic or bad checksum indicates corruption or a torn write (Sections 3.4 and 7.3).

All format versions preserve the offsets of `magic`, `version` (where present), `flags`, and the header checksum — and keep `CIDX`/`CMET` checksums in the final 4 bytes — so readers can recognize incompatible format headers safely. (`0.2.0` readers also recognize `0.1.0`'s 32-byte `CSNP` v1 header checksum at bytes `28..31` and return `cowUnsupportedFormat` cleanly.)

### 1.3 File permissions

On POSIX systems, `nim-cow` creates every new file (data files, temp files, backups, `.drop` markers, and `.lock`) with mode `0o600` (owner read/write only), further masked by the process umask. Existing file modes are left unchanged. New directories use the system default mode minus umask.

## 2. Volume directory

A disk `Volume` occupies a single directory:

| File | Contents |
| --- | --- |
| `wal.cow` | Concatenated `CWAL` frames (Section 3). |
| `snapshot.cow` | Single `CSNP` snapshot image (Section 4). |
| `rollback.cow` | Committed `CSNP` image pending cross-lineage or rollback install (`applySnapshot(allowRollback = true)`); finalized on next open. |
| `snapshot.cow.tmp`, `wal.cow.tmp`, `rollback.cow.tmp` | Atomic-write staging files; cleaned up on writable open. |
| `.lock` | Exclusive `flock` (POSIX) or exclusive open (Windows). Writers record `pid=<decimal PID>\n` on line 1 for operator diagnostics; a clean writable `Volume` close appends `clean=<walSize>,<lastFrameSeq>\n` on line 2 so the next exclusive `openVolume` can skip rewriting `wal.cow` when `(validWalLen, lastFrameSeq)` matches (locking still relies solely on the OS lock). |

`Volume.backupTo(path)` writes a standalone `CSNP` image to `path`.

The volume's logical state is the snapshot followed by every WAL frame whose `frameSeq` exceeds the snapshot's `lastFrameSeq`.

## 3. `CWAL` frame

Each WAL frame encodes one atomic batch of operations. `wal.cow` stores frames back-to-back with no padding; replication streams (`exportFrames`, `applyFrames`) use the exact same wire bytes.

### 3.1 Frame header (48 bytes)

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0..3 | 4 | `magic` | `"CWAL"` |
| 4..7 | 4 | `version` | `u32`, `1` |
| 8..11 | 4 | `flags` | `u32`, `0` |
| 12..19 | 8 | `lineageId` | `u64`: random non-zero database history ID (`0` = unknown). |
| 20..27 | 8 | `frameSeq` | `u64`, in `1 .. 2^64 - 2`. |
| 28..35 | 8 | `timestampNs` | `i64`: UTC wall-clock nanoseconds since Unix epoch when built (`0` = unknown). |
| 36..39 | 4 | `payloadLen` | `u32`: payload byte length following the header. |
| 40..43 | 4 | `headerCrc32c` | CRC32C of bytes `0..39`. |
| 44..47 | 4 | `frameCrc32c` | CRC32C of bytes `0..39` continued through `payloadLen` payload bytes. |

A live `Volume` stamps the current UTC wall-clock time into `timestampNs`; deterministic tools or simulations may write `0`. Readers ignore `timestampNs` for ordering and validity — `frameSeq` defines total order.

### 3.2 Frame payload

Starts at offset 48:

| Size | Field |
| --- | --- |
| 4 | `opCount` (`u32`) |
| … | `opCount` operations |

Each operation begins with a 1-byte `opKind` and its key:

| Size | Field |
| --- | --- |
| 1 | `opKind` |
| 4 | `keyLen` (`u32`) |
| `keyLen` | key bytes |

Operation-specific fields follow the key:

| `opKind` | Operation | Fields after key |
| --- | --- | --- |
| `1` | Put | `[4 dataLen][dataLen bytes]`: replacement value for the key. |
| `2` | Del | *(none)* |
| `3` | Patch | `[4 offset][4 dataLen][dataLen bytes]`: overwrite bytes starting at `offset`. |
| `4` | DelRange | `[4 hasStop][4 stopLen][stopLen bytes]`: delete keys in `[key, stop)`. `hasStop` is `0` or `1`; when `0`, the range is open-ended and `stopLen` is `0`. |
| `5` | Clone | `[4 dstLen][dstLen bytes]`: copy-on-write clone from `key` to `dst`. |

Operations must consume `payloadLen` exactly. A valid `frameCrc32c` containing an unknown `opKind` indicates a newer format and returns `cowUnsupportedFormat`.

### 3.3 Frame rules

- Above the snapshot, consecutive frames increment `frameSeq` by exactly `1` (same rule for replication streams).
- All frames in one history share a non-zero `lineageId`.
- Frames with `frameSeq <= snapshot.lastFrameSeq` are obsolete and ignored by recovery.

### 3.4 Recovery of `wal.cow`

Recovery scans frames sequentially from offset `0` until the first non-intact frame:

- EOF inside a frame with a valid header CRC is a torn tail.
- A bad header or frame CRC with no intact frame following it is a torn tail.
- Writable opens truncate torn tails (`ftruncate` + `fsync`); read-only opens stop in memory without touching disk.
- If an intact frame (with `frameSeq >= lastGoodSeq + 2`) follows bad bytes, the bad bytes represent mid-WAL corruption: `openVolume` fails with `cowCorrupt` without modifying disk. Only an explicit `recoverCorruptWal` truncates at mid-WAL damage.
- A valid newer-version header (Section 1.2) following bad bytes also counts as an intact frame, preventing silent truncation across version boundaries.

## 4. `CSNP` snapshot

A snapshot captures the full state of a volume at `lastFrameSeq`. Keys sharing a physical block in memory (via `clone`) reference the same block index in the image.

### 4.1 Snapshot header (40 bytes, format v2)

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0..3 | 4 | `magic` | `"CSNP"` |
| 4..7 | 4 | `version` | `u32`, `2` |
| 8..11 | 4 | `flags` | `u32`, `0` |
| 12..19 | 8 | `lineageId` | `u64` |
| 20..27 | 8 | `lastFrameSeq` | `u64`: last WAL frame folded into this image (never `2^64 - 1`). |
| 28..35 | 8 | `modRev` | `u64`: volume-wide monotonic modification revision at snapshot time. |
| 36..39 | 4 | `headerCrc32c` | CRC32C of bytes `0..35`. |

(`0.1.0` wrote `CSNP` v1 with a 32-byte header omitting `modRev` and placing `headerCrc32c` at bytes `28..31`. `0.2.0` readers detect a valid v1 header CRC and return `cowUnsupportedFormat` cleanly without treating it as bit rot.)

### 4.2 Snapshot body

| Size | Field |
| --- | --- |
| 4 | `blockCount` (`u32`) |
| … | `blockCount` × `[4 valLen][valLen bytes]` |
| 4 | `entryCount` (`u32`) |
| … | `entryCount` × `[4 keyLen][keyLen bytes][8 version][4 blockIdx]` |
| 4 | `footerCrc32c` |

- `version` (`u64`) is the key's volume-wide monotonic revision when written (persisted across compactions and reopens so `putIfVersion` is ABA-free even across delete-and-recreate).
- `blockIdx` (`u32`) indexes into the block table (`< blockCount`).
- Every key appears at most once.
- `footerCrc32c` is the CRC32C of bytes `0..35` continued through bytes `40 .. end - 5` (skipping `headerCrc32c`).
- Minimum valid snapshot size is 52 bytes (40-byte header, two zero counts, 4-byte footer).

A snapshot and WAL with conflicting non-zero `lineageId` values fail open with `cowCorrupt`.

## 5. Segment store directory

A disk `SegmentStore` occupies a single directory (`<id>` is the segment ID formatted as 16 lowercase hex digits):

| File | Contents |
| --- | --- |
| `seg_<id>.dat` | Segment data: `CSEG` header (Section 6) followed by `CREC` records (Section 7). |
| `seg_<id>.idx` | Sealed sidecar index: one `CIDX` frame (Section 8). Its presence marks the segment sealed. |
| `seg_<id>.drop` | Empty crash marker left by an interrupted `dropSegment`; treated as deleted and finalized on writable open. |
| `meta_<name>.meta` | Atomic metadata blob: one `CMET` frame (Section 9). `<name>` is 1–128 chars from `a..z`, `0..9`, `_`, `-`, `.`. |
| `seg_<id>.idx.tmp`, `meta_<name>.meta.tmp` | Atomic-write staging files; removed on writable open. |
| `*.tomb.*` | Windows only: unlinked file renamed aside while open readers finish. |
| `.lock` | Same exclusive/shared lock file as Section 2. |

A `SegmentLoc` is a 32-byte in-memory record locator (not an on-disk file) carrying `segId`, `offset`, `len`, `incarnation`, `payloadCrc`, and `tailTruncCount`.

## 6. `CSEG` segment header (56 bytes)

Every `.dat` file starts with two 28-byte header slots: Slot 0 at bytes `0..27` and Slot 1 at bytes `28..55`.

### 6.1 Header slot (28 bytes)

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0..3 | 4 | `magic` | `"CSEG"` |
| 4..7 | 4 | `version` | `u32`, `1` |
| 8..11 | 4 | `flags` | `u32`, `0` |
| 12..19 | 8 | `incarnation` | `u64`: random non-zero ID for this segment file. |
| 20..23 | 4 | `tailTruncCount` | `u32`: count of tail repairs that truncated records. |
| 24..27 | 4 | `headerCrc32c` | CRC32C of slot bytes `0..23`. |

### 6.2 Slot rules

- Newly created `.dat` files write identical slots in both positions.
- Before truncating a torn tail, a repair writes the next identity into a single slot and `fsync`s it, leaving the other slot intact if power fails mid-write.
- The next identity preserves `incarnation` and increments `tailTruncCount` (wrapping from `2^32 - 1` to a fresh random `incarnation` with `tailTruncCount = 0`).
- A repair to count `c` writes slot `c and 1`.
- Readers select the valid slot with the higher `tailTruncCount`. Two valid slots must share `incarnation`, except across wrap where count `0` supersedes count `2^32 - 1`.
- A valid slot CRC with unknown `version` or non-zero `flags` returns `cowUnsupportedFormat` (Section 1.2).
- Writable opens mirror the winning slot over any damaged partner slot.

## 7. `CREC` record (24-byte header)

Records follow the `CSEG` header back-to-back starting at offset 56.

### 7.1 Record header

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0..3 | 4 | `magic` | `"CREC"` |
| 4..7 | 4 | `flags` | `u32`, `0` |
| 8..11 | 4 | `payloadLen` | `u32` |
| 12..15 | 4 | `truncGen` | `u32`: the segment's `tailTruncCount` when this record was appended. |
| 16..19 | 4 | `headerCrc32c` | CRC32C of bytes `0..15`. |
| 20..23 | 4 | `payloadCrc32c` | CRC32C of the 4 `payloadLen` bytes (`8..11`) continued through the payload. |

`payloadLen` payload bytes immediately follow the header.

Records inherit the enclosing `CSEG` header's `version`. A record header with a valid `headerCrc32c` and non-zero `flags` indicates a newer format: v1 readers return `cowUnsupportedFormat` and never truncate it or subsequent bytes.

### 7.2 Locator validation

Reading via a `SegmentLoc` with non-zero `incarnation` verifies:

- Segment `incarnation` matches `loc.incarnation`.
- Record `truncGen <= loc.tailTruncCount` (since only a tail repair frees an offset, any replacement record written later carries a higher `truncGen`).
- Record `payloadCrc32c` matches `loc.payloadCrc`.

Any mismatch returns `cowStaleHandle`. A wildcard locator (`incarnation == 0`) validates only bounds and checksums.

### 7.3 Recovery of an unsealed segment

- A record with a valid header CRC whose payload runs past EOF is a torn tail.
- A bad record with no intact record after it is a torn tail.
- Writable opens advance the header slot (Section 6.2) before truncating a torn tail.
- A bad record followed by an intact record (including a newer-format header from Section 7.1) is mid-segment corruption and returns `cowCorrupt`.
- Sealed segments are never truncated; any damaged record returns `cowCorrupt`.

## 8. `CIDX` sealed index (`.idx`)

### 8.1 Index header (32 bytes)

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0..3 | 4 | `magic` | `"CIDX"` |
| 4..7 | 4 | `version` | `u32`, `1` |
| 8..11 | 4 | `flags` | `u32`, `0` |
| 12..19 | 8 | `datIncarnation` | `u64`: sealed `.dat` `incarnation`. |
| 20..27 | 8 | `datSize` | `u64`: sealed `.dat` byte length. |
| 28..31 | 4 | `datTailTruncCount` | `u32`: sealed `.dat` `tailTruncCount`. |

Application index bytes follow the header, terminated by a 4-byte CRC32C over all preceding bytes (bad CRC returns `cowCorrupt` on open and `cowBitRot` from `readIndex`).

The three `dat*` fields bind the sidecar to its exact `.dat` file; any mismatch fails open with `cowCorrupt`. `preadIndexBody` offsets are relative to byte 32.

## 9. `CMET` metadata frame (`.meta`)

### 9.1 Metadata header (12 bytes)

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0..3 | 4 | `magic` | `"CMET"` |
| 4..7 | 4 | `version` | `u32`, `1` |
| 8..11 | 4 | `flags` | `u32`, `0` |

The metadata body follows the header, terminated by a 4-byte CRC32C over all preceding bytes (bad CRC returns `cowBitRot`). `CIDX` shares this 12-byte prefix and appends 20 bytes of `.dat` binding fields.

## 10. Value encoding (RFC 8949 CBOR)

`cow/codec` encodes `Collection[T]` records, index catalogs, and zone map manifests as deterministic RFC 8949 CBOR. Raw `Volume` values are arbitrary uninterpreted byte slices, except keys updated by `Volume.inc`, which store an 8-byte little-endian two's-complement `int64`.

Encoding rules:

- Definite lengths only, using the shortest head encoding for every integer and length.
- Unsigned integers and `char`: major type 0. Signed integers: major type 0 or 1.
- `float32` uses `0xFA` and `float64` uses `0xFB`; decoding also accepts half floats (`0xF9`). Integers never decode as floats, nor floats as integers.
- `bool` uses `0xF4` (`false`) and `0xF5` (`true`).
- Valid UTF-8 `string` encodes as a text string (major type 3); non-UTF-8 `string` encodes as a byte string (major type 2).
- `seq[byte]` and `array[N, byte]` encode as byte strings.
- `enum` encodes as a text string containing its member name.
- `seq`, `array`, `tuple`, `set`, `HashSet`, and `OrderedSet` encode as arrays; `Table` and `OrderedTable` encode as maps.
- `object` encodes as a text-keyed map in field declaration order; `case` objects include fixed fields, discriminators, and active branch fields only.
- `none` encodes as `null` (`0xF6`); `some(x)` encodes `x` directly unless `x` is itself an `Option`/`Opt`, in which case tag `27999` wraps `x`.
- `Time` uses tag `27997` and `Duration` uses tag `27998`, each wrapping `[seconds, nanoseconds]`.

Tags `27997`–`27999` are unassigned IANA tags. Decoding rejects indefinite lengths, duplicate map keys, duplicate set elements, and trailing bytes.

Example — `Point(x: 5, name: "a")` (`x: int32`, `name: string`):

```
A2 61 78 05 64 6E 61 6D 65 61 61     {"x": 5, "name": "a"}
```

## 11. Key encoding

### 11.1 Volume keys

A `Volume` key is an arbitrary byte string ordered lexicographically by unsigned byte value. Numeric `cowKey` helpers produce fixed-width big-endian keys:

| Helper | Bytes |
| --- | --- |
| `cowKey(x: uint64)` | 8 bytes, big-endian |
| `cowKey(x: int64)` | 8 bytes, big-endian `x xor 0x8000000000000000` |
| `cowKey(x: uint32)` | 4 bytes, big-endian |

### 11.2 Tuple keys (FoundationDB Tuple Layer)

`cow/keyenc` encodes composite keys in FoundationDB Tuple Layer format so raw byte order equals tuple order. Each element starts with a typecode:

| Typecode | Element |
| --- | --- |
| `0x00` | null |
| `0x01` | byte string: `0x00` escapes to `0x00 0xFF`, terminated by `0x00`. |
| `0x02` | text string: same escaping and terminator. |
| `0x0C..0x13` | negative integer: `0x14 - typecode` big-endian bytes of the ones' complement of the magnitude. |
| `0x14` | zero |
| `0x15..0x1C` | positive integer: `typecode - 0x14` big-endian bytes without leading zero bytes. |
| `0x20` | `float32`: big-endian IEEE 754 bits, flipping all bits if negative or only the sign bit otherwise. |
| `0x21` | `float64`: same rule. |
| `0x26`, `0x27` | `false`, `true` |
| `0xFE` | descending element (`nim-cow` extension) |

`nim-cow` conventions:

- Every Nim `string` uses typecode `0x02`, even if not valid UTF-8, preserving raw byte order.
- Integers span `-2^63 .. 2^64 - 1`, encoded independently of the Nim integer width.
- Floats canonicalize `-0.0` to `+0.0` and all NaNs to a single quiet NaN sorting after `+Inf`.
- A descending element is `0xFE` followed by the bitwise NOT of every byte of the ascending element, with an extra trailing `0xFF` for byte/text strings (yielding escape `0xFF 0x00` and terminator `0xFF 0xFF`).
- Descending elements cannot nest.
- Decoders accept canonical encodings only.

Examples:

```
("users", "d", 42)   02 75 73 65 72 73 00 02 64 00 15 2A
("t", desc(1))       02 74 00 FE EA FE
(-1)                 13 FE
```

### 11.3 `Collection[T]` keys

A `Collection[T]` under namespace `ns` stores four tuple prefixes inside its `Volume`:

| Key | Value |
| --- | --- |
| `(ns, "d", pk)` | Record payload: CBOR (Section 10) or custom codec bytes. |
| `(ns, "i", index, gen, value, pk)` | Non-unique secondary index entry (empty value; `gen` is an integer element, all others strings). |
| `(ns, "i", index, gen, value)` | Unique secondary index entry (`unique = true`), storing the raw `pk` bytes as the value so uniqueness checks are a single point read in `VolumeTx`. |
| `(ns, "m")` | CBOR index catalog. |
| `(ns, "q")` | `nextSequence` counter: 8-byte little-endian `uint64` holding the last issued ID (missing = `0`). |

`uint64` primary keys encode automatically as `cowKey(x)` (Section 11.1) so records sort numerically; signed `int64` keys use explicit `cowKey(i)`.

Catalog CBOR map fields:

| Field | Type | Contents |
| --- | --- | --- |
| `formatVer` | unsigned integer | `2` (any other value, including `0.1.0`'s `1`, returns `cowUnsupportedFormat`). |
| `nextGen` | unsigned integer | Monotonic generation counter. |
| `entries` | array | Maps `{"name": text, "version": unsigned, "gen": unsigned, "unique": bool}` sorted by `name`. |

A `unique` index permits at most one primary key per indexed value. Namespace/index range scans use `[p, p & 0xFF)` for tuple prefix `p`.

## 12. Zone map manifest

`saveZoneMaps` writes a store's zone maps as a single `CMET` frame (`meta_<name>.meta`, default `zonemaps`) containing one CBOR map (Section 10):

```
{"format": "cow-zonemap", "version": 1, "maps": [{"segId": 1, "segByteLen": 0,
  "segFingerprint": 0, "recordCount": 0, "hasIntRange": true, "minInt": 3,
  "maxInt": 3, "hasKeyRange": false, "minKey": "", "maxKey": "", "blooms": [],
  "stale": false}]}
```

- `format` must equal `"cow-zonemap"` (otherwise `cowCorrupt`).
- `version` must equal `1` (otherwise `cowUnsupportedFormat`).
- Each `blooms` entry is `{"field": text, "filter": {"bits": bytes}}`.
- Unknown fields are skipped.

### 12.1 Segment fingerprint

`segFingerprint` equals `mixSegmentFingerprint(incarnation, datSize, tailTruncCount)` (all arithmetic mod `2^64`):

```
splitMix64(x):
  z = x + 0x9E3779B97F4A7C15
  z = (z xor (z shr 30)) * 0xBF58476D1CE4E5B9
  z = (z xor (z shr 27)) * 0x94D049BB133111EB
  return z xor (z shr 31)

mixSegmentFingerprint(inc, size, ttc):
  if inc == 0 or size <= 56: return 0
  h = splitMix64(inc xor splitMix64(size * 0x9E3779B97F4A7C15))
  if ttc != 0: h = splitMix64(h xor (ttc * 0xD6E8FEB86659FD93))
  if h == 0: return 1
  return h
```

Any map whose `segByteLen` or `segFingerprint` differs from the live segment is marked stale and conservatively matches all queries.

### 12.2 Bloom filters (Apache Parquet SBBF)

Each filter follows the Apache Parquet Split-Block Bloom Filter (SBBF) specification:

- `bits` contains `1 .. 2^20` contiguous 32-byte blocks (8 little-endian `u32` words each).
- Values hash with `h = xxHash64(value)` using seed `0` (`xxHash64("") == 0xEF46DB3751D8E999`).
- Block index: `((h shr 32) * numBlocks) shr 32`.
- Using `k = uint32(h)`, word `i` sets bit `(k * salt[i]) shr 27` (32-bit multiplication).
- Salts: `0x47B6137B`, `0x44974D91`, `0x8824AD5B`, `0xA2B7289D`, `0x705495C7`, `0x2DF1424B`, `0x9EFC4947`, `0x5C6BFB31`.

`bits` therefore matches the standard Parquet SBBF bitset byte-for-byte.

## 13. Examples

These dumps come from `nim-cow` `0.2.0`. All bytes are hexadecimal.

A `CWAL` frame with `frameSeq = 7`, `lineageId = 0x1122334455667788`, `timestampNs = 1766150000000000000` and one Put of `"k"` = `"v"`:

```
 0..3   magic          43 57 41 4C
 4..7   version        01 00 00 00
 8..11  flags          00 00 00 00
12..19  lineageId      88 77 66 55 44 33 22 11
20..27  frameSeq       07 00 00 00 00 00 00 00
28..35  timestampNs    00 60 0E 4A 11 A0 82 18
36..39  payloadLen     0F 00 00 00
40..43  headerCrc32c   DF 98 41 1A
44..47  frameCrc32c    68 C0 C3 AA
48..51  opCount        01 00 00 00
52      opKind (Put)   01
53..56  keyLen         01 00 00 00
57      key            6B
58..61  dataLen        01 00 00 00
62      data           76
```

A `CSNP` v2 image with `lastFrameSeq = 7`, `modRev = 3`, the same `lineageId`, and the key `"k"` (version 3) with the value `"v"`:

```
 0..3   magic          43 53 4E 50
 4..7   version        02 00 00 00
 8..11  flags          00 00 00 00
12..19  lineageId      88 77 66 55 44 33 22 11
20..27  lastFrameSeq   07 00 00 00 00 00 00 00
28..35  modRev         03 00 00 00 00 00 00 00
36..39  headerCrc32c   A9 3D DC E5
40..43  blockCount     01 00 00 00
44..47  valLen         01 00 00 00
48      val            76
49..52  entryCount     01 00 00 00
53..56  keyLen         01 00 00 00
57      key            6B
58..65  key version    03 00 00 00 00 00 00 00
66..69  blockIdx       00 00 00 00
70..73  footerCrc32c   A7 D1 C5 72
```

A `.dat` file with one record `"hello"` (the `incarnation` is random):

```
 0..3   slot 0 magic           43 53 45 47
 4..7   slot 0 version         01 00 00 00
 8..11  slot 0 flags           00 00 00 00
12..19  slot 0 incarnation     DB 2C 0D 0C 07 B9 5D F6
20..23  slot 0 tailTruncCount  00 00 00 00
24..27  slot 0 headerCrc32c    D2 62 91 6A
28..55  slot 1                 (the same 28 bytes)
56..59  record magic           43 52 45 43
60..63  record flags           00 00 00 00
64..67  record payloadLen      05 00 00 00
68..71  record truncGen        00 00 00 00
72..75  record headerCrc32c    1B 8D CE 4C
76..79  record payloadCrc32c   A1 B1 17 4E
80..84  record payload         68 65 6C 6C 6F
```

The `.idx` file that seals this segment with the body `"ix"`:

```
 0..3   magic              43 49 44 58
 4..7   version            01 00 00 00
 8..11  flags              00 00 00 00
12..19  datIncarnation     DB 2C 0D 0C 07 B9 5D F6
20..27  datSize            55 00 00 00 00 00 00 00
28..31  datTailTruncCount  00 00 00 00
32..33  body               69 78
34..37  crc32c             6B BE 64 73
```

A `.meta` file with the body `"mt"`:

```
 0..3   magic    43 4D 45 54
 4..7   version  01 00 00 00
 8..11  flags    00 00 00 00
12..13  body     6D 74
14..17  crc32c   7E 0D 52 6E
```
