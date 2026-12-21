## Helper module for cross-module private-field `object of RootObj` RTTI tests.
import results

type
  PrivRttiBase* = object of RootObj
    baseId: int

  PrivRttiChild* = object of PrivRttiBase
    childTag: string

  PrivOptRttiBase* = object of RootObj
    baseQty: Positive

  PrivOptRttiChild* = object of PrivOptRttiBase
    childNote: Opt[string]

  WrapPrivOptRtti* = object
    inner: PrivOptRttiChild

proc makePrivRttiChild*(id: int, tag: string): PrivRttiChild =
  PrivRttiChild(baseId: id, childTag: tag)

proc privRttiVals*(c: PrivRttiChild): (int, string) =
  (c.baseId, c.childTag)

proc makePrivOptRttiChild*(qty: Positive, note: Opt[string]): PrivOptRttiChild =
  PrivOptRttiChild(baseQty: qty, childNote: note)

proc privOptRttiVals*(c: PrivOptRttiChild): (Positive, Opt[string]) =
  (c.baseQty, c.childNote)

proc makeWrapPrivOptRtti*(qty: Positive, note: Opt[string]): WrapPrivOptRtti =
  WrapPrivOptRtti(inner: PrivOptRttiChild(baseQty: qty, childNote: note))

proc isPrivRttiChild*(b: var PrivRttiBase): bool =
  b of PrivRttiChild

proc isPrivOptRttiChild*(b: var PrivOptRttiBase): bool =
  b of PrivOptRttiChild

proc checkWrapPrivOptRtti*(w: var WrapPrivOptRtti): bool =
  isPrivOptRttiChild(w.inner)

method describePrivRtti*(b: PrivRttiBase): string {.base.} =
  "base"

method describePrivRtti*(b: PrivRttiChild): string =
  "child:" & b.childTag

type
  PrivCaseKind* = enum
    pckNone
    pckText
    pckNums

  PrivCaseRec* = object of RootObj
    ## A `case` object with only private fields, for codec tests in another module.
    caseId: int
    case caseKind: PrivCaseKind
    of pckNone: discard
    of pckText: caseText: string
    of pckNums:
      caseNums: seq[int]
      caseQty: Positive

proc makePrivCaseText*(id: int, text: string): PrivCaseRec =
  PrivCaseRec(caseId: id, caseKind: pckText, caseText: text)

proc makePrivCaseNums*(id: int, nums: seq[int], qty: Positive): PrivCaseRec =
  PrivCaseRec(caseId: id, caseKind: pckNums, caseNums: nums, caseQty: qty)

proc privCaseText*(r: PrivCaseRec): string =
  $r

proc isPrivCaseRec*(b: var RootObj): bool =
  b of PrivCaseRec

type
  PrivInhBase* {.inheritable.} = object
    baseVal: int

  PrivInhChild* = object of PrivInhBase
    childName: string

  PrivInhFinal* {.final.} = object of PrivInhBase
    finalTag: string

  PrivPureInhBase* {.inheritable, pure.} = object
    pureVal: int

  PrivPureInhChild* = object of PrivPureInhBase
    pureTag: int

when (NimMajor, NimMinor, NimPatch) >= (2, 2, 2):
  # Nim 2.2.0 had a compiler codegen bug emitting `.Sup.m_type` inside `=sink`
  # for subtypes of `{.inheritable, pure.}` objects that hold managed fields.
  type
    PrivPureInhStrChild* = object of PrivPureInhBase
      pureName: string

  proc makePrivPureInhStrChild*(v: int, name: string): PrivPureInhStrChild =
    PrivPureInhStrChild(pureVal: v, pureName: name)

  proc privPureInhStrChildVals*(c: PrivPureInhStrChild): (int, string) =
    (c.pureVal, c.pureName)

proc makePrivInhChild*(v: int, name: string): PrivInhChild =
  PrivInhChild(baseVal: v, childName: name)

proc makePrivInhFinal*(v: int, tag: string): PrivInhFinal =
  PrivInhFinal(baseVal: v, finalTag: tag)

proc makePrivPureInhChild*(v: int, tag: int): PrivPureInhChild =
  PrivPureInhChild(pureVal: v, pureTag: tag)

proc privInhChildVals*(c: PrivInhChild): (int, string) =
  (c.baseVal, c.childName)

proc privInhFinalVals*(c: PrivInhFinal): (int, string) =
  (c.baseVal, c.finalTag)

proc privPureInhChildVals*(c: PrivPureInhChild): (int, int) =
  (c.pureVal, c.pureTag)

proc isPrivInhChild*(b: var PrivInhBase): bool =
  b of PrivInhChild

proc isPrivInhFinal*(b: var PrivInhBase): bool =
  b of PrivInhFinal
