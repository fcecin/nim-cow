## Persisted key-layout tags, FoundationDB tuple typecodes, and on-disk store
## filename grammar (`cow/private/layout.nim`).
##
## Zero-dependency shared definitions imported by `keyenc`, `fsops`, `volume`,
## `segments`, `index`, and `tools/cowctl.nim`.

{.push raises: [].}

const
  # FoundationDB tuple typecodes & Collection key-layout tags
  TupleTagBytes* = 0x01'u8      ## FoundationDB Tuple Layer byte-string typecode.
  TupleTagString* = 0x02'u8     ## FoundationDB Tuple Layer text-string typecode.
  TupleTagStringStop* = 0x03'u8 ## Exclusive upper-bound byte after all text-string keys.

  ColDataTag* = "d"     ## Primary record subspace: `(ns, "d", pk)`.
  ColIndexTag* = "i"    ## Secondary index subspace: `(ns, "i", index, gen, value, pk)`.
  ColCatalogTag* = "m"  ## Index catalog key: `(ns, "m")`.
  ColSequenceTag* = "q" ## Durable sequence counter key: `(ns, "q")`.

  # Shared store lock & Volume on-disk filenames
  LockFileName* = ".lock"
  SnapFileName* = "snapshot.cow"
  SnapTmpFileName* = "snapshot.cow.tmp"
  WalFileName* = "wal.cow"
  WalTmpFileName* = "wal.cow.tmp"
  RollbackFileName* = "rollback.cow"
  RollbackTmpFileName* = "rollback.cow.tmp"
  VolumeOwnedFileNames* = [
    SnapFileName, SnapTmpFileName, WalFileName, WalTmpFileName,
    RollbackFileName, RollbackTmpFileName, LockFileName,
  ]

  # SegmentStore on-disk filename grammar
  SegFilePrefix* = "seg_"
  SegMetaPrefix* = "meta_"
  SegDatExt* = ".dat"
  SegIdxExt* = ".idx"
  SegIdxTmpExt* = ".idx.tmp"
  SegDropExt* = ".drop"
  SegMetaExt* = ".meta"
  SegMetaTmpExt* = ".meta.tmp"
  SegTombInfix* = ".tomb."
  SegHexLen* = 16
