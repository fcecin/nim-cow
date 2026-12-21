## `nim-cow` — Embedded Copy-on-Write persistent memory and cold segment archives for Nim.
##
## ```
##        ^__^
##        (oo)\_______
##        (__)\       )\/\
##            ||----w |
##            ||     ||
## ```
##
## Combines an off-GC Copy-on-Write in-memory key-value `Volume` (24-byte
## generational `BlockRef` handles, O(1) MVCC snapshots, O(1) `reflink` clones,
## serializable OCC `VolumeTx` transactions, checked raw-FD CRC32C WAL,
## streaming non-blocking CoW `compact()`, and secondary-indexed `Collection[T]`
## using RFC 8949 CBOR via `cow/codec`) with an append-only `SegmentStore`
## cold archive layer using unlocked concurrent `pread()`.
##
## `import cow` provides the non-raising `{.raises: [].}` core: every fallible
## operation returns `Result[T, CowError]`. It exports `cow/types`,
## `cow/volume`, `cow/index`, `cow/segments`, and the primary entry points of
## `cow/codec`. Import additional layers as needed:
##
## * `cow/sugar` — re-exports `cow` and adds the `CowException` layer:
##   `withVolume`, `vol["k"] = "v"`, `vol["k"]`, `"k" in vol`, iterators.
## * `cow/hooks` — `VolumeMux` / `SegmentMux` hook multiplexers and the
##   built-in policies (`coalescedFlush`, `syncOnRotate`, `retentionBudget`).
## * `cow/keyenc` — FoundationDB Tuple Layer keys (`encodeTuple`, `formatTuple`).
## * `cow/zonemap` — segment zone maps, Bloom filters and `xxHash64`.
## * `cow/codec` — the full codec (`encodeInto`, `decodeFrom`, the CBOR tags).
## * `cow/btree` — the standalone off-GC persistent B-tree.
## * `cow/crc32` — CRC32C (Castagnoli) helpers.
## * `cow/testing` — fault injection for tests (`crash`, `injectBitRot`,
##   `crashesSimulated`).

import ./cow/[types, codec, volume, index, segments]

export results
export types except cowErrResult
export cowEncode, cowEncodeResult, cowDecode, cowInspectObject, cowCborToJson,
  cowCborToDiag, CowCborKind, CowFieldRaw, DefaultMaxCodecBytes
export volume except getOrCreateNsLock, enterExternalHookScope, leaveExternalHookScope,
  replaceEpoch, commitAtEpoch
export index
export segments except segmentDataSnapshot, segmentDataInfo, segmentNeedsSync, segmentDirtySince,
  enterExternalHookScope, leaveExternalHookScope, mixSegmentFingerprint,
  SegDataMagic, SegRecMagic, SegIdxMagic, SegMetaMagic,
  SegFormatVersion, SegHeaderSize, SegHeaderSlotSize, SegRecordHeaderSize,
  SegIdxHeaderSize, SegTaggedHeaderSize
