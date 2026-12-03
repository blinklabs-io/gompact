// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package impact

import (
	"fmt"
	"math/bits"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	"github.com/blinklabs-io/gompact/internal/ledger8/fab"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	maxArrayLength = 16
	maxTreeHeight  = 32
)

// StateKind identifies an Impact state value variant.
type StateKind uint8

const (
	StateNull StateKind = iota
	StateCell
	StateMap
	StateArray
	StateBoundedMerkleTree
)

// MapEntry is one Impact map entry.
type MapEntry struct {
	Key   fab.AlignedValue
	Value StateValue
}

// StateValue is the in-memory semantic form of an Impact state value. Durable
// Merkle storage is deliberately a separate layer.
type StateValue struct {
	kind       StateKind
	cell       fab.AlignedValue
	mapEntries []MapEntry
	array      []StateValue
	treeHeight uint8
	treeLeaves map[uint64][32]byte
}

// Null returns an Impact null value.
func Null() StateValue {
	return StateValue{kind: StateNull}
}

// Cell returns an Impact cell containing value.
func Cell(value fab.AlignedValue) StateValue {
	return StateValue{kind: StateCell, cell: cloneAligned(value)}
}

// EmptyMap returns an empty Impact map.
func EmptyMap() StateValue {
	return StateValue{kind: StateMap}
}

// Array returns a fixed-size Impact array initialized with null values.
func Array(length uint8) (StateValue, error) {
	if length > maxArrayLength {
		return StateValue{}, fmt.Errorf(
			"array length %d exceeds %d",
			length,
			maxArrayLength,
		)
	}
	return StateValue{
		kind:  StateArray,
		array: make([]StateValue, length),
	}, nil
}

// BoundedMerkleTree returns a blank bounded Merkle tree descriptor.
func BoundedMerkleTree(height uint8) (StateValue, error) {
	if height == 0 || height > maxTreeHeight {
		return StateValue{}, fmt.Errorf(
			"tree height %d is outside 1..%d",
			height,
			maxTreeHeight,
		)
	}
	return StateValue{kind: StateBoundedMerkleTree, treeHeight: height}, nil
}

// Kind returns the state variant.
func (v StateValue) Kind() StateKind {
	return v.kind
}

// CellValue returns a snapshot of the cell value.
func (v StateValue) CellValue() (fab.AlignedValue, bool) {
	if v.kind != StateCell {
		return fab.AlignedValue{}, false
	}
	return cloneAligned(v.cell), true
}

// Size returns the container size used by the Impact size operation.
func (v StateValue) Size() (uint64, bool) {
	switch v.kind {
	case StateMap:
		return uint64(len(v.mapEntries)), true
	case StateArray:
		return uint64(len(v.array)), true
	case StateBoundedMerkleTree:
		return uint64(v.treeHeight), true
	default:
		return 0, false
	}
}

func (v StateValue) logSize() uint64 {
	switch v.kind {
	case StateNull:
		return 0
	case StateCell:
		size, err := alignedValueSize(v.cell)
		if err != nil {
			return 0
		}
		return ceilLog2(size)
	case StateMap:
		return ceilLog2(uint64(len(v.mapEntries)))
	case StateArray:
		return ceilLog2(uint64(len(v.array)))
	case StateBoundedMerkleTree:
		return uint64(v.treeHeight)
	default:
		return 0
	}
}

func ceilLog2(value uint64) uint64 {
	if value <= 1 {
		return 0
	}
	return uint64(
		bits.Len64(value - 1),
	) // #nosec G115 -- bits.Len64 returns 0..64
}

// TypeTag returns the Impact type operation's compact tag.
func (v StateValue) TypeTag() (uint8, error) {
	switch v.kind {
	case StateCell:
		return 0, nil
	case StateNull:
		return 1, nil
	case StateMap:
		return 2, nil
	case StateArray:
		if len(v.array) > maxArrayLength {
			return 0, fmt.Errorf(
				"array length %d exceeds %d",
				len(v.array),
				maxArrayLength,
			)
		}
		// The length check above proves that the narrowing is exact.
		return 3 + uint8(len(v.array))*8, nil // #nosec G115
	case StateBoundedMerkleTree:
		return 4 + (v.treeHeight-1)*8, nil
	default:
		return 0, fmt.Errorf("unknown state kind %d", v.kind)
	}
}

// MapContains reports whether the map contains key.
func (v StateValue) MapContains(key fab.AlignedValue) (bool, error) {
	if v.kind != StateMap {
		return false, fmt.Errorf("expected map, got state kind %d", v.kind)
	}
	for _, entry := range v.mapEntries {
		if entry.Key.Equal(key) {
			return true, nil
		}
	}
	return false, nil
}

// MapInsert returns a map with key set to value.
func (v StateValue) MapInsert(
	key fab.AlignedValue,
	value StateValue,
) (StateValue, error) {
	if v.kind != StateMap {
		return StateValue{}, fmt.Errorf(
			"expected map, got state kind %d",
			v.kind,
		)
	}
	result := v.Clone()
	for i := range result.mapEntries {
		if result.mapEntries[i].Key.Equal(key) {
			result.mapEntries[i].Value = value.Clone()
			return result, nil
		}
	}
	result.mapEntries = append(result.mapEntries, MapEntry{
		Key:   cloneAligned(key),
		Value: value.Clone(),
	})
	return result, nil
}

func (v StateValue) mapLookup(key fab.AlignedValue) (StateValue, error) {
	if v.kind != StateMap {
		return StateValue{}, fmt.Errorf(
			"expected map, got state kind %d",
			v.kind,
		)
	}
	for _, entry := range v.mapEntries {
		if entry.Key.Equal(key) {
			return entry.Value.Clone(), nil
		}
	}
	return Null(), nil
}

func (v StateValue) mapRemove(key fab.AlignedValue) (StateValue, error) {
	if v.kind != StateMap {
		return StateValue{}, fmt.Errorf(
			"expected map, got state kind %d",
			v.kind,
		)
	}
	result := v.Clone()
	for i, entry := range result.mapEntries {
		if entry.Key.Equal(key) {
			result.mapEntries = append(
				result.mapEntries[:i],
				result.mapEntries[i+1:]...)
			break
		}
	}
	return result, nil
}

func (v StateValue) arrayLookup(index uint8) (StateValue, error) {
	if v.kind != StateArray {
		return StateValue{}, fmt.Errorf(
			"expected array, got state kind %d",
			v.kind,
		)
	}
	if int(index) >= len(v.array) {
		return StateValue{}, fmt.Errorf(
			"array index %d exceeds length %d",
			index,
			len(v.array),
		)
	}
	return v.array[index].Clone(), nil
}

func (v StateValue) arrayInsert(
	index uint8,
	value StateValue,
) (StateValue, error) {
	if v.kind != StateArray {
		return StateValue{}, fmt.Errorf(
			"expected array, got state kind %d",
			v.kind,
		)
	}
	if int(index) >= len(v.array) {
		return StateValue{}, fmt.Errorf(
			"array index %d exceeds length %d",
			index,
			len(v.array),
		)
	}
	result := v.Clone()
	result.array[index] = value.Clone()
	return result, nil
}

func (v StateValue) treeLookup(index uint64) ([32]byte, bool, error) {
	if v.kind != StateBoundedMerkleTree {
		return [32]byte{}, false, fmt.Errorf(
			"expected bounded Merkle tree, got state kind %d",
			v.kind,
		)
	}
	if index >= uint64(1)<<v.treeHeight {
		return [32]byte{}, false, fmt.Errorf(
			"merkle tree index %d is out of bounds",
			index,
		)
	}
	hash, ok := v.treeLeaves[index]
	return hash, ok, nil
}

func (v StateValue) treeUpdate(
	index uint64,
	hash [32]byte,
) (StateValue, error) {
	if _, _, err := v.treeLookup(index); err != nil {
		return StateValue{}, err
	}
	result := v.Clone()
	if result.treeLeaves == nil {
		result.treeLeaves = make(map[uint64][32]byte)
	}
	result.treeLeaves[index] = hash
	return result, nil
}

func (v StateValue) treeRoot() (blsfr.Element, error) {
	if v.kind != StateBoundedMerkleTree {
		return blsfr.Element{}, fmt.Errorf(
			"expected bounded Merkle tree, got state kind %d",
			v.kind,
		)
	}
	level := make(map[uint64]blsfr.Element, len(v.treeLeaves))
	for index, hash := range v.treeLeaves {
		level[index] = ledgercrypto.DegradePersistentHash(hash)
	}
	for range v.treeHeight {
		parents := make(map[uint64]blsfr.Element, (len(level)+1)/2)
		visited := make(map[uint64]bool, len(level))
		for index := range level {
			parent := index >> 1
			if visited[parent] {
				continue
			}
			visited[parent] = true
			left := level[parent<<1]
			right := level[parent<<1|1]
			parents[parent] = ledgercrypto.PoseidonHash2(left, right)
		}
		level = parents
	}
	return level[0], nil
}

// Clone returns an independently mutable state snapshot.
func (v StateValue) Clone() StateValue {
	result := StateValue{
		kind:       v.kind,
		treeHeight: v.treeHeight,
	}
	if v.kind == StateCell {
		result.cell = cloneAligned(v.cell)
	}
	if v.mapEntries != nil {
		result.mapEntries = make([]MapEntry, len(v.mapEntries))
		for i, entry := range v.mapEntries {
			result.mapEntries[i] = MapEntry{
				Key:   cloneAligned(entry.Key),
				Value: entry.Value.Clone(),
			}
		}
	}
	if v.array != nil {
		result.array = make([]StateValue, len(v.array))
		for i := range v.array {
			result.array[i] = v.array[i].Clone()
		}
	}
	if v.treeLeaves != nil {
		result.treeLeaves = make(map[uint64][32]byte, len(v.treeLeaves))
		for index, hash := range v.treeLeaves {
			result.treeLeaves[index] = hash
		}
	}
	return result
}

func cloneAligned(value fab.AlignedValue) fab.AlignedValue {
	result, ok := fab.NewAlignedValue(value.Value(), value.Alignment())
	if !ok {
		panic("existing aligned value must remain valid when cloned")
	}
	return result
}
