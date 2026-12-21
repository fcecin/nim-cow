## Internal prefix-to-range helper (`cow/private/prefix.nim`).
##
## Shared by `cow/volume`, `cow/index`, and `tools/cowctl` without widening
## any public module's exported symbol surface.

{.push raises: [].}

import ../types

func prefixOptBounds*(prefix: string): tuple[startKey, stopKey: Opt[string]] {.inline.} =
  ## Converts a binary key prefix into inclusive-start / exclusive-stop `Opt`
  ## range bounds using `prefixStop`.
  let (hasStop, stopKey) = prefixStop(prefix)
  (
    startKey: if prefix.len > 0: Opt.some(prefix) else: Opt.none(string),
    stopKey: if hasStop: Opt.some(stopKey) else: Opt.none(string),
  )
