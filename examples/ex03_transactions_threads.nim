## Example 3: concurrent optimistic transactions across OS threads.
## Each worker thread receives its own copy of the off-GC `Volume` handle.
## `withTx` commits atomically if no other thread modified any read key, and
## retries automatically on conflict.
##
## Run with: `nim c -r --threads:on examples/ex03_transactions_threads.nim`

import std/os
import cow/sugar

when not compileOption("threads"):
  {.error: "This example needs --threads:on".}

const
  Accounts = 5
  Workers = 4
  TransfersPerWorker = 200

type Teller = tuple[vol: Volume, seed: int]

func acct(i: int): string = "acct:" & $i

proc teller(t: Teller) {.thread.} =
  for n in 0 ..< TransfersPerWorker:
    let src = (t.seed + n) mod Accounts
    let dst = (src + 1 + n mod (Accounts - 1)) mod Accounts
    t.vol.withTx(tx, maxRetries = 1000):
      let a = tx.readVal(acct(src), int64).unwrapOrRaise()
      let b = tx.readVal(acct(dst), int64).unwrapOrRaise()
      if a >= 10: # No account goes below zero.
        tx.putVal(acct(src), a - 10)
        tx.putVal(acct(dst), b + 10)

let dir = getTempDir() / "cow_example_03_transactions_threads"
wipeVolumeDir(dir).get() # Start each run with an empty volume.
withVolume(vol, dir):
  for i in 0 ..< Accounts:
    vol.putVal(acct(i), 1_000'i64).get()
  var threads: array[Workers, Thread[Teller]]
  for w in 0 ..< Workers:
    createThread(threads[w], teller, (vol, w)) # Each thread gets a copy of the handle.
  joinThreads(threads)
  var total = 0'i64
  for i in 0 ..< Accounts:
    total += vol.readVal(acct(i), int64).get()
  doAssert total == Accounts * 1_000
  let st = vol.stats() # Concurrent durable commits share `fsync` calls (group commit).
  echo "total: ", total, ", commits: ", st.txCommits, ", conflicts: ", st.txConflicts,
    ", fsync calls: ", st.fsyncCount
removeDir(dir)
