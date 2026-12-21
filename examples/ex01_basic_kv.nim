## Example 1: durable key-value store in a single directory.
##
## Run with: `nim c -r examples/ex01_basic_kv.nim`

import std/[algorithm, os]
import cow/sugar

let dir = getTempDir() / "cow_example_01_basic_kv"
wipeVolumeDir(dir).get() # Start each run from an empty volume.

withVolume(vol, dir):
  vol["eggs"] = "6" # Durable on return under the default `durSync` mode.
  vol.put("milk", "2").get() # Equivalent non-raising `Result` call.
  vol.withSnapshot(snap): # O(1) frozen MVCC snapshot of the entire volume.
    vol["eggs"] = "9"
    echo "snapshot: ", vol[snap, "eggs"], ", live: ", vol.get("eggs").get()
  echo "compacted through frame ", vol.compact().get() # Fold `wal.cow` into `snapshot.cow`.

withVolume(vol, dir): # Reopen from disk to confirm durability.
  echo "after reopen: eggs = ", vol["eggs"], ", milk = ", vol["milk"]
  var files: seq[string]
  for _, path in walkDir(dir):
    files.add(path.extractFilename)
  echo "files: ", files.sorted()
removeDir(dir)
