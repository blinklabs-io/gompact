// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
)

// Object is one immutable storage object before graph normalization.
type Object struct {
	data     []byte
	children []*Object
}

// NewObject snapshots data and its child list.
func NewObject(data []byte, children ...*Object) *Object {
	return &Object{
		data:     append([]byte(nil), data...),
		children: append([]*Object(nil), children...),
	}
}

type objectHash [sha256.Size]byte

type diskObject struct {
	data     []byte
	children []objectHash
}

// BuildGraph content-addresses root and returns Midnight's canonical
// topological graph ordering.
func BuildGraph(root *Object) (Graph, error) {
	if root == nil {
		return Graph{}, fmt.Errorf("%w: nil root", ErrInvalidGraph)
	}
	seenPointers := make(map[*Object]bool)
	validateFrontier := []*Object{root}
	for len(validateFrontier) > 0 {
		last := len(validateFrontier) - 1
		object := validateFrontier[last]
		validateFrontier = validateFrontier[:last]
		if object == nil {
			return Graph{}, fmt.Errorf("%w: nil child", ErrInvalidGraph)
		}
		if seenPointers[object] {
			continue
		}
		seenPointers[object] = true
		if uint64(len(object.data)) > math.MaxUint32 {
			return Graph{}, fmt.Errorf("%w: object data is too large", ErrInvalidGraph)
		}
		validateFrontier = append(validateFrontier, object.children...)
	}
	hashCache := make(map[*Object]objectHash)
	var hashObject func(*Object) objectHash
	hashObject = func(object *Object) objectHash {
		if result, ok := hashCache[object]; ok {
			return result
		}
		hasher := sha256.New()
		var length [4]byte
		binary.LittleEndian.PutUint32(length[:], uint32(len(object.data))) // #nosec G115 -- validated above
		_, _ = hasher.Write(length[:])
		_, _ = hasher.Write(object.data)
		for _, child := range object.children {
			childHash := hashObject(child)
			_, _ = hasher.Write(childHash[:])
		}
		var result objectHash
		copy(result[:], hasher.Sum(nil))
		hashCache[object] = result
		return result
	}

	rootHash := hashObject(root)
	incoming := make(map[objectHash]uint64)
	objects := make(map[objectHash]diskObject)
	frontier := []*Object{root}
	for len(frontier) > 0 {
		last := len(frontier) - 1
		object := frontier[last]
		frontier = frontier[:last]
		hash := hashObject(object)
		if _, ok := objects[hash]; ok {
			continue
		}
		children := make([]objectHash, len(object.children))
		for i, child := range object.children {
			childHash := hashObject(child)
			children[i] = childHash
			incoming[childHash]++
			frontier = append(frontier, child)
		}
		objects[hash] = diskObject{
			data:     append([]byte(nil), object.data...),
			children: children,
		}
	}

	indices := make(map[objectHash]uint64)
	ready := []objectHash{rootHash}
	for len(ready) > 0 {
		last := len(ready) - 1
		hash := ready[last]
		ready = ready[:last]
		if _, ok := indices[hash]; ok {
			continue
		}
		object, ok := objects[hash]
		if !ok {
			return Graph{}, fmt.Errorf("%w: missing object", ErrInvalidGraph)
		}
		indices[hash] = uint64(len(indices))
		for _, child := range object.children {
			incoming[child]--
			if incoming[child] == 0 {
				ready = append(ready, child)
			}
		}
	}
	if len(indices) != len(objects) {
		return Graph{}, fmt.Errorf("%w: object graph contains a cycle", ErrInvalidGraph)
	}

	count := uint64(len(indices))
	nodes := make([]Node, len(indices))
	for hash, forwardIndex := range indices {
		object := objects[hash]
		children := make([]uint64, len(object.children))
		for i, child := range object.children {
			children[i] = count - 1 - indices[child]
		}
		nodes[count-1-forwardIndex] = Node{
			Children: children,
			Data:     object.data,
		}
	}
	return NewGraph(nodes)
}
