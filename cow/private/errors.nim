## Shared private error constructors and context wrapper (`cow/private/errors.nim`).
##
## Centralizes cross-module `CowError` constructors and defect classifications
## shared by `arena`, `wal`, `fsops`, `volume`, `segments`, `index`, and
## `cowctl` without adding public API exports.

{.push raises: [].}

import ../types

const
  ScrubDefectKinds* = {cowCorrupt, cowBitRot, cowUnsupportedFormat}
    ## Error kinds treated as file/format defects (not OS I/O failures) by
    ## offline scrubbers and `cowctl`.

func wrapErr*(e: CowError, ctx: string): CowError {.inline.} =
  ## Prepends `ctx & ": "` to `e` while preserving its `kind` and `osCode`.
  cowErr(e.kind, ctx & ": " & $e, e.osCode)

# --- Shared Volume, arena, WAL & snapshot error constructors -----------------

func volNilErr*(): CowError {.inline.} =
  cowErr(cowInvalidArg, "volume is nil")

func volFullErr*(): CowError {.inline.} =
  cowErr(cowFull, "volume full (ENOSPC)")

func volFullWithSnapsErr*(liveSnapshots: int): CowError {.inline.} =
  if liveSnapshots > 0:
    cowErr(
      cowFull,
      "volume full (ENOSPC; " & $liveSnapshots &
      " open snapshot(s) may be pinning overwritten blocks)",
    )
  else:
    volFullErr()

func volBlockTooLargeErr*(): CowError {.inline.} =
  cowErr(cowFull, "block exceeds maximum 4 GiB size")

func walDisabledErr*(): CowError {.inline.} =
  cowErr(cowInvalidArg, "WAL tracking is disabled on this RAM volume")

func patchBlockTooLargeErr*(): CowError {.inline.} =
  cowErr(cowFull, "patched block exceeds maximum 4 GiB size")

func negativePatchOffsetErr*(): CowError {.inline.} =
  cowErr(cowInvalidArg, "negative patch offset")

func patchOffsetLimitErr*(): CowError {.inline.} =
  cowErr(cowFull, "patch offset exceeds 4 GiB limit")

func negativeScanLimitErr*(): CowError {.inline.} =
  cowErr(cowInvalidArg, "negative scan limit")

func snapBodyTruncatedErr*(): CowError {.inline.} =
  ## Used by snapshot body readers (`SnapMemReader` / `SnapStreamReader`).
  cowErr(cowCorrupt, "truncated snapshot")

func snapTooShortErr*(): CowError {.inline.} =
  ## Used by snapshot header and minimum-file-size checks.
  cowErr(cowCorrupt, "snapshot truncated")

# --- Shared cross-engine directory & scrub error constructors ----------------

func scrubReadIoErr*(label: string): CowError {.inline.} =
  cowErr(cowIo, "I/O error while the scrub read " & label)

func dirNotFoundErr*(label, absDir: string): CowError {.inline.} =
  cowErr(cowNotFound, label & " directory does not exist: `" & absDir & "`")
