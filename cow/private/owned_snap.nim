# ==============================================================================
# RAII Snapshot Ownership Guard (`OwnedSnapshot`)
# ==============================================================================
# Included by `cow/volume.nim` and `cow/index.nim` (module-private visibility;
# zero extra public exports on `Volume` or `Collection`).
#
# Invariants:
# - Non-copyable RAII guard (`=copy`/`=dup` disabled) that releases its pinned
#   `SnapId` on explicit `release()` or ARC/ORC destruction.
# ==============================================================================

type
  OwnedSnapshot = object
    ## Releases an owned `SnapId` on `release()` or destruction.
    vol: Volume
    snap: SnapId
    active: bool

proc `=copy`(dest: var OwnedSnapshot, src: OwnedSnapshot) {.error.}
proc `=dup`(src: OwnedSnapshot): OwnedSnapshot {.error.}

proc `=destroy`(o: OwnedSnapshot) =
  if o.active and not o.snap.isNil and not o.vol.isNil:
    discard o.vol.releaseSnapshot(o.snap)
  `=destroy`(o.vol)

proc release(o: var OwnedSnapshot) =
  if o.active:
    o.active = false
    if not o.snap.isNil and not o.vol.isNil:
      discard o.vol.releaseSnapshot(o.snap)
