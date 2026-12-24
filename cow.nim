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
## * `cow/hooks` — `chainVolumeHooks` / `chainSegmentHooks` combinators and
##   built-in policies (`coalescedFlush`, `manualFlush`, `retentionBudget`).
## * `cow/keyenc` — FoundationDB Tuple Layer keys (`encodeTuple`, `formatTuple`).
## * `cow/zonemap` — segment zone maps, Bloom filters and `xxHash64`.
## * `cow/codec` — the full codec (`encodeInto`, `decodeFrom`, the CBOR tags).
## * `cow/crc32` — CRC32C (Castagnoli) helpers.
## * `cow/testing` — fault injection for tests (`crash`, `injectBitRot`,
##   `crashesSimulated`).

import ./cow/[types, codec, volume, index, segments]

export results
export types except cowErrResult, toRawKey
export cowEncode, cowEncodeResult, cowDecode, cowInspectObject, cowCborToJson,
  cowCborToDiag, CowCborKind, CowFieldRaw, DefaultMaxCodecBytes
export volume except NsLockBox, getOrCreateNsLock, acquireNsExclusive, releaseNsExclusive,
  acquireNsShared, releaseNsShared, colWriteDepth, incColWriteDepth, decColWriteDepth,
  txAddNsLock, txVolId, txSnap, txStat, txEnsureRead,
  usesSyncCommit, isDiscardClosing,
  runDeferredAutoCompact, commitDeferCompact, applySnapshotFromFileNoCache,
  replaceEpoch, commitAtEpoch, validateSyncFlag
export index
export segments except segmentDataSnapshot, segmentDataInfo,
  mixSegmentFingerprint, dropSegmentOffline,
  SegDataMagic, SegRecMagic, SegIdxMagic, SegMetaMagic,
  SegFormatVersion, SegHeaderSize, SegHeaderSlotSize, SegRecordHeaderSize,
  SegIdxHeaderSize, SegTaggedHeaderSize
