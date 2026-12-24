## Fault injection for tests and simulations (`cow/testing.nim`).
##
## `import cow/testing` provides destructive fault-injection helpers for tests,
## fuzzers, and deterministic simulations. They are excluded from `import cow`
## so they never pollute production APIs:
##
## * `crash(vol)` simulates a power loss and a reboot of a `Volume`.
## * `injectBitRot(vol, h)` flips one stored bit of a block.
## * `crashesSimulated(vol)` counts the `crash(vol)` calls of a volume.
## * `crash(segs)` simulates a power loss of a `SegmentStore`.
##
## .. code-block:: nim
##   import cow, cow/testing
##
##   let vol = openMemoryVolume(VolumeConfig(durability: durManual)).get()
##   vol.put("k", "v").get()
##   discard vol.crash().get() # `k` was not flushed, so it is lost
##   doAssert not vol.exists("k")

{.push raises: [], gcsafe.}

import ./types
import ./volume {.all.}
import ./segments {.all.}

proc crash*(
    v: Volume,
    corruptTail = false,
    extraGarbage: openArray[byte] = [],
): Result[tuple[recoveredSeq: uint64, truncatedTail: bool], CowError] =
  ## Simulates an abrupt power loss and a reboot of `v`:
  ## 1. Drops all unflushed buffered writes (`pendingOps`), volatile `alloc()`
  ##    scratch blocks, and in-memory `SnapId`s.
  ## 2. Optionally injects a torn partial frame (`corruptTail = true`) or custom
  ##    garbage tail bytes into the WAL.
  ## 3. Advances all slot generations (invalidating pre-crash `BlockRef`s) and
  ##    recovers cleanly from the durable snapshot + surviving CRC32C WAL frames.
  ##
  ## Fires `VolumeHooks.onCrash` with the recovered sequence. A read-only
  ## volume returns `cowReadOnly`.
  crashImpl(v, corruptTail, extraGarbage)

proc crashesSimulated*(v: Volume): uint64 =
  ## Returns the number of `crash(v)` calls that started a simulated power
  ## loss of `v` since it opened (`0` for a nil volume).
  crashesSimulatedImpl(v)

proc injectBitRot*(v: Volume, h: BlockRef): Result[void, CowError] =
  ## Flips 1 bit in `h`'s stored block without updating its CRC32C, so the
  ## next read detects bit-rot cleanly (`cowBitRot`). Must not be called
  ## concurrently with active unlocked readers on the same block.
  injectBitRotImpl(v, h)

proc crash*(
    s: SegmentStore, corruptSegId: uint64 = 0'u64, corruptTail = false
): Result[void, CowError] =
  ## Deterministic power-loss fault injection: closes open handles and
  ## optionally appends a torn partial record frame to `corruptSegId` (or the
  ## latest unsealed segment when `corruptSegId == 0`), so tests can run
  ## `recoverSegment`. Fires `SegmentHooks.onCrash`. A read-only store returns
  ## `cowReadOnly`.
  crashImpl(s, corruptSegId, corruptTail)
