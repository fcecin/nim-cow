## Example 4: cold append-only archive with automatic segment rotation, zone
## maps (min/max range + Apache Parquet split-block Bloom filter), and hot
## online backup.
##
## Run with: `nim c -r examples/ex04_cold_archive.nim`

import std/[os, strutils]
import cow/sugar
import cow/zonemap

const crops = ["oats", "apples", "rye", "pears"] # One crop each year.

let dir = getTempDir() / "cow_example_04_cold_archive"
let backup = dir & "_backup"
wipeSegmentStoreDir(dir).get() # Start each run with an empty store.
removeDir(backup)

withSegmentStore(
  segs, dir, SegmentStoreConfig(targetSegmentBytes: 16 * 1024, sealOnRotate: false)
):
  # Seal each rotated segment's zone map directly into its own `seg_<id>.idx`
  # file in O(1) (avoiding O(S^2) monolithic manifest rewrites), and keep only
  # the active segment's zone map in memory until rotation or close.
  var activeMap = initZoneMap(0'u64)
  var hasActive = false
  for day in 0 ..< 10 * 365: # Ten years of daily harvest logs, 2015 to 2024.
    let year = 2015 + day div 365
    let crop = crops[year mod crops.len]
    let loc = segs.appendAuto($year & " day " & $(day mod 365) & ": " & crop & " 42 kg").get()
    if not hasActive or activeMap.segId != loc.segId:
      if hasActive:
        segs.sealZoneMapIndex(activeMap).get()
      activeMap = initZoneMap(loc.segId, [(field: "crop", expectedItems: 8, fpRate: 0.01)])
      hasActive = true
    activeMap.observeLoc(loc)
    activeMap.observeInt(year)
    activeMap.observeField("crop", crop)
  if hasActive:
    segs.sealZoneMapIndex(activeMap).get()
  var q = ZoneQuery(hasMinInt: true, minInt: 2020, hasMaxInt: true, maxInt: 2024)
  q.addFieldEq("crop", "rye")
  let candidates = segs.pruneSegments(segs.loadZoneMapIndexes().get(), q)
  var ryeDays = 0
  for segId in candidates: # A zone map only rules segments out, so check each record.
    for rec in segs.records(segId):
      let line = cowString(rec.data)
      if parseInt(line[0 .. 3]) >= 2020 and ": rye " in line:
        inc ryeDays
  echo "rye since 2020: read ", candidates.len, " of ", segs.listSegments().len,
    " segments, found ", ryeDays, " days"
  let report = segs.backupTo(backup).get() # Readers and writers continue.
  echo "backup: ", report.segmentsBackedUp, " segments, ", report.totalBytes, " bytes"

withSegmentStore(copy, backup):
  echo "backup verify: ", copy.verify().get().recordsChecked, " records"
removeDir(dir)
removeDir(backup)
