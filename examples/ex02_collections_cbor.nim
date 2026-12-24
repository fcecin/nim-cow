## Example 2: typed records in a `Collection[T]`.
## Demonstrates encoding a `case` object as RFC 8949 CBOR, enforcing a unique
## secondary index, generating durable sequence IDs, running a ZigZag
## multi-index intersection, and inspecting CBOR as JSON without the Nim type.
##
## Run with: `nim c -r examples/ex02_collections_cbor.nim`

import std/json
import cow/sugar

type
  Species = enum cattle, hen

  Animal = object
    name, earTag, pasture: string
    case species: Species
    of cattle: litersPerDay: float64
    of hen: eggsPerWeek: int

withMemoryVolume(vol):
  let herd = openCollection[Animal](vol, "herd", indexes = [
    indexDef[Animal]("by_tag", func(a: Animal): seq[string] = @[a.earTag], unique = true),
    indexDef[Animal]("by_pasture", func(a: Animal): seq[string] = @[a.pasture]),
    indexDef[Animal]("by_species", func(a: Animal): seq[string] = @[$a.species]),
  ]).get()
  for a in [
    Animal(name: "Mimosa", earTag: "BR-01", pasture: "north", species: cattle, litersPerDay: 21.5),
    Animal(name: "Estrela", earTag: "BR-02", pasture: "south", species: cattle, litersPerDay: 18.0),
    Animal(name: "Pintada", earTag: "BR-03", pasture: "north", species: hen, eggsPerWeek: 6),
    Animal(name: "Bonita", earTag: "BR-04", pasture: "north", species: cattle, litersPerDay: 19.2),
  ]:
    discard herd.insert(a).get() # Allocates ID 1..4 and writes record + indexes in one commit.

  # A duplicate earTag is rejected without modifying the collection or consuming an ID.
  let dup = herd.insert(Animal(name: "Copy", earTag: "BR-01"))
  echo "second BR-01: ", dup.error.kind

  let northCattle = herd.intersect([eqTerm("by_pasture", "north"), eqTerm("by_species", "cattle")]).get()
  for hit in northCattle.items:
    echo "north cattle #", cowKeyToU64(hit.pk).get(), ": ", hit.val.name, ", ", hit.val.litersPerDay, " L/day"

  # Records are stored as standard RFC 8949 CBOR readable by any CBOR tool.
  echo cowCborToJson(cowEncode(herd[3'u64])).get()
