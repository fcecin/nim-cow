# Package
version       = "0.2.0"
author        = "Fabiana Cecin"
description   = "Durable off-GC shared memory for Nim threads: a Copy-on-Write key-value Volume in RAM with CRC32C WAL and snapshots, typed CBOR Collection[T] records with secondary indexes and multi-collection transactions, plus a SegmentStore cold archive with zone maps."
license       = "Unlicense"
skipDirs      = @["tests", "examples", "benchmarks", "docs", "tools", "local", "build", "tmp"]
skipFiles     = @["config.nims"]

# Dependencies
requires "nim >= 2.2.0"
requires "results >= 0.5.0 & < 0.6.0"

import std/[algorithm, strutils]

const tests = [
  "test_cow_core",
  "test_cow_persistence",
  "test_cow_faults",
  "test_cow_mt",
  "test_cow_btree",
  "test_cow_segments",
  "test_cow_hardening",
  "test_cow_query",
  "test_cow_query_mt",
  "test_cow_hooks",
  "test_cow_sugar",
  "test_cow_crash_model",
  "test_cow_sigkill",
  "test_cow_fuzz_mt",
  "test_cow_vopr",
  "test_cow_regressions",
  "test_cow_codec",
  "test_cow_ops",
  "test_cow_cowctl",
  "test_cow_examples",
]

proc runExamples() =
  ## Compiles and runs every program in `examples/`, in name order.
  var files: seq[string]
  for f in listFiles("examples"):
    if f.endsWith(".nim"):
      files.add(f)
  files.sort()
  for f in files:
    exec "nim c -r --threads:on --path:. --outdir:build --hints:off " & f

task test, "Run all test suites and examples (--threads:on)":
  # Nim 2 enables threads by default; pass `--threads:on` explicitly so the
  # suite still runs even when a user config disables threads.
  for t in tests:
    exec "nim c -r --threads:on --outdir:build --hints:off tests/" & t & ".nim"
  runExamples()

task examples, "Compile and run every program in examples/":
  runExamples()

task cowctl, "Build the cowctl command-line tool into build/cowctl (-d:release)":
  exec "nim c -d:release --path:. --outdir:build --hints:off tools/cowctl.nim"

task bench, "Run the benchmarks (-d:release --threads:on); see benchmarks/bench_cow.nim":
  exec "nim c -r -d:release --threads:on --path:. --outdir:build --hints:off benchmarks/bench_cow.nim"
