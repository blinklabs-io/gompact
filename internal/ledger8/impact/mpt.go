// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package impact

import (
	"crypto/sha256"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/fab"
	ledgerencoding "github.com/blinklabs-io/gompact/internal/ledger8/serialize"
	"github.com/blinklabs-io/gompact/internal/ledger8/storage"
)

const (
	mptEmpty uint8 = iota
	mptLeaf
	mptBranch
	mptExtension
	mptMidBranchLeaf
)

func encodeArrayTrie(values []StateValue) (*storage.Object, error) {
	valueObjects := make([]*storage.Object, len(values))
	for i, value := range values {
		object, err := encodeStateObject(value)
		if err != nil {
			return nil, err
		}
		valueObjects[i] = object
	}
	return encodeMPTObjects(valueObjects)
}

func encodeMPTObjects(valueObjects []*storage.Object) (*storage.Object, error) {
	empty := storage.NewObject([]byte{mptEmpty})
	if len(valueObjects) == 0 {
		return empty, nil
	}
	if len(valueObjects) == 1 {
		return mptLeafObject(valueObjects[0]), nil
	}

	var child *storage.Object
	if len(valueObjects) == 2 {
		leaf := mptLeafObject(valueObjects[1])
		var writer ledgerencoding.Writer
		writer.Uint8(mptExtension)
		writer.ScaleUint64(1)
		writer.Uint8(1)
		if err := writer.ScaleBytes([]byte{0x10}); err != nil {
			return nil, err
		}
		child = storage.NewObject(writer.BytesValue(), leaf)
	} else {
		children := make([]*storage.Object, 16)
		for i := range children {
			children[i] = empty
		}
		for i := 1; i < len(valueObjects); i++ {
			children[i] = mptLeafObject(valueObjects[i])
		}
		var writer ledgerencoding.Writer
		writer.Uint8(mptBranch)
		writer.ScaleUint64(uint64(len(valueObjects) - 1)) // #nosec G115 -- array length is at most 16
		child = storage.NewObject(writer.BytesValue(), children...)
	}

	var writer ledgerencoding.Writer
	writer.Uint8(mptMidBranchLeaf)
	writer.ScaleUint64(uint64(len(valueObjects)))
	return storage.NewObject(writer.BytesValue(), valueObjects[0], child), nil
}

func mptLeafObject(value *storage.Object) *storage.Object {
	var writer ledgerencoding.Writer
	writer.Uint8(mptLeaf)
	writer.ScaleUint64(1)
	return storage.NewObject(writer.BytesValue(), value)
}

type mptBuildEntry struct {
	path  []byte
	value *storage.Object
}

func buildMPT(entries []mptBuildEntry) (*storage.Object, error) {
	if len(entries) == 0 {
		return storage.NewObject([]byte{mptEmpty}), nil
	}
	if len(entries) == 1 {
		leaf := mptLeafObject(entries[0].value)
		if len(entries[0].path) == 0 {
			return leaf, nil
		}
		return mptExtensionObject(entries[0].path, leaf, 1)
	}

	common := len(entries[0].path)
	for _, entry := range entries[1:] {
		limit := min(common, len(entry.path))
		common = 0
		for common < limit && entry.path[common] == entries[0].path[common] {
			common++
		}
	}
	if common > 0 {
		stripped := make([]mptBuildEntry, len(entries))
		for i, entry := range entries {
			stripped[i] = mptBuildEntry{
				path:  entry.path[common:],
				value: entry.value,
			}
		}
		child, err := buildMPT(stripped)
		if err != nil {
			return nil, err
		}
		return mptExtensionObject(
			entries[0].path[:common],
			child,
			uint64(len(entries)),
		)
	}

	var atRoot *storage.Object
	groups := make([][]mptBuildEntry, 16)
	for _, entry := range entries {
		if len(entry.path) == 0 {
			if atRoot != nil {
				return nil, fmt.Errorf(
					"%w: duplicate MPT path",
					ErrInvalidOperationEncoding,
				)
			}
			atRoot = entry.value
			continue
		}
		nibble := entry.path[0]
		if nibble >= 16 {
			return nil, fmt.Errorf(
				"%w: MPT nibble %d",
				ErrInvalidOperationEncoding,
				nibble,
			)
		}
		group := groups[nibble]  // #nosec G602 -- nibble is checked above
		groups[nibble] = append( // #nosec G602 -- nibble is checked above
			group,
			mptBuildEntry{ // #nosec G602 -- nibble is checked above
				path:  entry.path[1:],
				value: entry.value,
			},
		)
	}

	empty := storage.NewObject([]byte{mptEmpty})
	children := make([]*storage.Object, 16)
	nonEmpty := 0
	for i, group := range groups {
		if len(group) == 0 {
			children[i] = empty
			continue
		}
		child, err := buildMPT(group)
		if err != nil {
			return nil, err
		}
		children[i] = child
		nonEmpty++
	}
	if nonEmpty == 0 {
		return mptLeafObject(atRoot), nil
	}

	var child *storage.Object
	if nonEmpty == 1 {
		for i, group := range groups {
			if len(group) == 0 {
				continue
			}
			childEntry := make([]mptBuildEntry, len(group))
			for j, entry := range group {
				childEntry[j] = mptBuildEntry{
					path:  append([]byte{byte(i)}, entry.path...),
					value: entry.value,
				}
			}
			var err error
			child, err = buildMPT(childEntry)
			if err != nil {
				return nil, err
			}
			break
		}
	} else {
		var writer ledgerencoding.Writer
		writer.Uint8(mptBranch)
		writer.ScaleUint64(uint64(len(entries) - boolInt(atRoot != nil))) // #nosec G115 -- int cannot exceed uint64
		child = storage.NewObject(writer.BytesValue(), children...)
	}
	if atRoot == nil {
		return child, nil
	}
	var writer ledgerencoding.Writer
	writer.Uint8(mptMidBranchLeaf)
	writer.ScaleUint64(uint64(len(entries)))
	return storage.NewObject(writer.BytesValue(), atRoot, child), nil
}

func mptExtensionObject(
	path []byte,
	child *storage.Object,
	size uint64,
) (*storage.Object, error) {
	if len(path) == 0 || len(path) > 255 {
		return nil, fmt.Errorf(
			"%w: MPT extension length %d",
			ErrInvalidOperationEncoding,
			len(path),
		)
	}
	compressed := make([]byte, (len(path)+1)/2)
	for i, nibble := range path {
		if nibble >= 16 {
			return nil, fmt.Errorf(
				"%w: MPT nibble %d",
				ErrInvalidOperationEncoding,
				nibble,
			)
		}
		if i%2 == 0 {
			compressed[i/2] = nibble << 4
		} else {
			compressed[i/2] |= nibble
		}
	}
	var writer ledgerencoding.Writer
	writer.Uint8(mptExtension)
	writer.ScaleUint64(size)
	writer.Uint8(uint8(len(path))) // #nosec G115 -- bounded above
	if err := writer.ScaleBytes(compressed); err != nil {
		return nil, err
	}
	return storage.NewObject(writer.BytesValue(), child), nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func encodeMapTrie(entries []MapEntry) (*storage.Object, error) {
	buildEntries := make([]mptBuildEntry, len(entries))
	seen := make(map[[sha256.Size]byte]bool)
	for i, entry := range entries {
		if !entry.Key.IsFieldCanonical() {
			return nil, fmt.Errorf(
				"%w: map key has a non-canonical field atom",
				ErrInvalidOperationEncoding,
			)
		}
		key, err := fab.EncodeAlignedValue(entry.Key)
		if err != nil {
			return nil, err
		}
		hash := sha256.Sum256(key)
		if seen[hash] {
			return nil, fmt.Errorf(
				"%w: duplicate map key hash",
				ErrInvalidOperationEncoding,
			)
		}
		seen[hash] = true
		path := make([]byte, 0, sha256.Size*2)
		for _, value := range hash {
			path = append(path, value>>4, value&0x0f)
		}
		stateData, stateChildren, err := encodeState(entry.Value)
		if err != nil {
			return nil, err
		}
		tupleData := append(append([]byte(nil), key...), stateData...)
		buildEntries[i] = mptBuildEntry{
			path:  path,
			value: storage.NewObject(tupleData, stateChildren...),
		}
	}
	return buildMPT(buildEntries)
}

func encodeStateObject(value StateValue) (*storage.Object, error) {
	data, children, err := encodeState(value)
	if err != nil {
		return nil, err
	}
	return storage.NewObject(data, children...), nil
}

type mptEntry[T any] struct {
	path  []byte
	value T
}

func decodeArrayTrie(
	graph storage.Graph,
	root uint64,
) ([]StateValue, error) {
	entries, err := decodeMPTEntries(graph, root, decodeStateNode)
	if err != nil {
		return nil, err
	}
	if len(entries) > maxArrayLength {
		return nil, fmt.Errorf(
			"array length %d exceeds %d",
			len(entries),
			maxArrayLength,
		)
	}
	values := make([]StateValue, len(entries))
	seen := make([]bool, len(entries))
	for _, entry := range entries {
		var index int
		switch len(entry.path) {
		case 0:
			index = 0
		case 1:
			index = int(entry.path[0])
		default:
			return nil, fmt.Errorf(
				"%w: array path %x is not canonical",
				ErrInvalidOperationEncoding,
				entry.path,
			)
		}
		if index >= len(entries) || seen[index] {
			return nil, fmt.Errorf(
				"%w: array index %d is not contiguous",
				ErrInvalidOperationEncoding,
				index,
			)
		}
		seen[index] = true
		values[index] = entry.value
	}
	return values, nil
}

func decodeMapTrie(graph storage.Graph, root uint64) ([]MapEntry, error) {
	entries, err := decodeMPTEntries(graph, root, decodeMapEntryNode)
	if err != nil {
		return nil, err
	}
	result := make([]MapEntry, len(entries))
	for i, entry := range entries {
		if len(entry.path) != sha256.Size*2 {
			return nil, fmt.Errorf(
				"%w: map key path has %d nibbles",
				ErrInvalidOperationEncoding,
				len(entry.path),
			)
		}
		var encodedHash [sha256.Size]byte
		for j := range encodedHash {
			high := entry.path[j*2]
			low := entry.path[j*2+1]
			if high >= 16 || low >= 16 {
				return nil, fmt.Errorf(
					"%w: invalid map key path nibble",
					ErrInvalidOperationEncoding,
				)
			}
			encodedHash[j] = high<<4 | low
		}
		keyBytes, encodeErr := fab.EncodeAlignedValue(entry.value.Key)
		if encodeErr != nil {
			return nil, encodeErr
		}
		if sha256.Sum256(keyBytes) != encodedHash {
			return nil, fmt.Errorf(
				"%w: map key does not match trie path",
				ErrInvalidOperationEncoding,
			)
		}
		result[i] = MapEntry{
			Key:   cloneAligned(entry.value.Key),
			Value: entry.value.Value.Clone(),
		}
	}
	return result, nil
}

func decodeMapEntryNode(graph storage.Graph, index uint64) (MapEntry, error) {
	node, ok := graph.Node(index)
	if !ok {
		return MapEntry{}, fmt.Errorf(
			"%w: missing map entry node %d",
			ErrInvalidOperationEncoding,
			index,
		)
	}
	key, consumed, err := fab.DecodeAlignedValuePrefix(node.Data)
	if err != nil {
		return MapEntry{}, err
	}
	if !key.IsFieldCanonical() {
		return MapEntry{}, fmt.Errorf(
			"%w: map key has a non-canonical field atom",
			ErrInvalidOperationEncoding,
		)
	}
	reader := ledgerencoding.NewReader(node.Data[consumed:])
	value, childOffset, err := decodeState(reader, graph, node.Children, 0)
	if err != nil {
		return MapEntry{}, err
	}
	if err := reader.Done(); err != nil {
		return MapEntry{}, err
	}
	if childOffset != len(node.Children) {
		return MapEntry{}, fmt.Errorf(
			"%w: unused map entry children",
			ErrInvalidOperationEncoding,
		)
	}
	return MapEntry{Key: key, Value: value}, nil
}

func decodeMPTEntries[T any](
	graph storage.Graph,
	root uint64,
	decodeValue func(storage.Graph, uint64) (T, error),
) ([]mptEntry[T], error) {
	entries := make([]mptEntry[T], 0)
	_, err := walkMPT(
		graph,
		root,
		nil,
		&entries,
		make(map[uint64]bool),
		decodeValue,
	)
	return entries, err
}

func walkMPT[T any](
	graph storage.Graph,
	index uint64,
	path []byte,
	entries *[]mptEntry[T],
	active map[uint64]bool,
	decodeValue func(storage.Graph, uint64) (T, error),
) (uint64, error) {
	if active[index] {
		return 0, fmt.Errorf("%w: MPT cycle", ErrInvalidOperationEncoding)
	}
	active[index] = true
	defer delete(active, index)
	node, ok := graph.Node(index)
	if !ok {
		return 0, fmt.Errorf(
			"%w: missing MPT node %d",
			ErrInvalidOperationEncoding,
			index,
		)
	}
	reader := ledgerencoding.NewReader(node.Data)
	kind, err := reader.Uint8()
	if err != nil {
		return 0, err
	}
	switch kind {
	case mptEmpty:
		if len(node.Children) != 0 {
			return 0, fmt.Errorf(
				"%w: empty MPT node has children",
				ErrInvalidOperationEncoding,
			)
		}
		if err := reader.Done(); err != nil {
			return 0, err
		}
		return 0, nil
	case mptLeaf:
		annotation, readErr := reader.ScaleUint64()
		if readErr != nil {
			return 0, readErr
		}
		if annotation != 1 || len(node.Children) != 1 {
			return 0, fmt.Errorf(
				"%w: invalid MPT leaf",
				ErrInvalidOperationEncoding,
			)
		}
		value, decodeErr := decodeValue(graph, node.Children[0])
		if decodeErr != nil {
			return 0, decodeErr
		}
		*entries = append(
			*entries,
			mptEntry[T]{path: append([]byte(nil), path...), value: value},
		)
		if err := reader.Done(); err != nil {
			return 0, err
		}
		return 1, nil
	case mptBranch:
		annotation, readErr := reader.ScaleUint64()
		if readErr != nil {
			return 0, readErr
		}
		if len(node.Children) != 16 {
			return 0, fmt.Errorf(
				"%w: MPT branch has %d children",
				ErrInvalidOperationEncoding,
				len(node.Children),
			)
		}
		var size uint64
		var nonEmpty int
		for childIndex, child := range node.Children {
			childPath := append(append([]byte(nil), path...), byte(childIndex))
			childSize, childErr := walkMPT(
				graph,
				child,
				childPath,
				entries,
				active,
				decodeValue,
			)
			if childErr != nil {
				return 0, childErr
			}
			if childSize > 0 {
				nonEmpty++
			}
			size += childSize
		}
		if annotation != size || nonEmpty < 2 {
			return 0, fmt.Errorf(
				"%w: invalid MPT branch annotation",
				ErrInvalidOperationEncoding,
			)
		}
		if err := reader.Done(); err != nil {
			return 0, err
		}
		return size, nil
	case mptExtension:
		annotation, readErr := reader.ScaleUint64()
		if readErr != nil {
			return 0, readErr
		}
		pathLength, readErr := reader.Uint8()
		if readErr != nil {
			return 0, readErr
		}
		compressed, readErr := reader.ScaleBytes()
		if readErr != nil {
			return 0, readErr
		}
		if pathLength == 0 || len(compressed) != (int(pathLength)+1)/2 ||
			len(node.Children) != 1 {
			return 0, fmt.Errorf(
				"%w: invalid MPT extension",
				ErrInvalidOperationEncoding,
			)
		}
		extension := make([]byte, pathLength)
		for i := range pathLength {
			if i%2 == 0 {
				extension[i] = compressed[i/2] >> 4
			} else {
				extension[i] = compressed[i/2] & 0x0f
			}
		}
		if pathLength%2 == 1 && compressed[len(compressed)-1]&0x0f != 0 {
			return 0, fmt.Errorf(
				"%w: non-canonical MPT extension padding",
				ErrInvalidOperationEncoding,
			)
		}
		childPath := append(append([]byte(nil), path...), extension...)
		size, childErr := walkMPT(
			graph,
			node.Children[0],
			childPath,
			entries,
			active,
			decodeValue,
		)
		if childErr != nil {
			return 0, childErr
		}
		if annotation != size {
			return 0, fmt.Errorf(
				"%w: invalid MPT extension annotation",
				ErrInvalidOperationEncoding,
			)
		}
		if err := reader.Done(); err != nil {
			return 0, err
		}
		return size, nil
	case mptMidBranchLeaf:
		annotation, readErr := reader.ScaleUint64()
		if readErr != nil {
			return 0, readErr
		}
		if len(node.Children) != 2 {
			return 0, fmt.Errorf(
				"%w: invalid mid-branch leaf",
				ErrInvalidOperationEncoding,
			)
		}
		value, decodeErr := decodeValue(graph, node.Children[0])
		if decodeErr != nil {
			return 0, decodeErr
		}
		*entries = append(
			*entries,
			mptEntry[T]{path: append([]byte(nil), path...), value: value},
		)
		childSize, childErr := walkMPT(
			graph,
			node.Children[1],
			path,
			entries,
			active,
			decodeValue,
		)
		if childErr != nil {
			return 0, childErr
		}
		if annotation != childSize+1 {
			return 0, fmt.Errorf(
				"%w: invalid mid-branch annotation",
				ErrInvalidOperationEncoding,
			)
		}
		if err := reader.Done(); err != nil {
			return 0, err
		}
		return childSize + 1, nil
	default:
		return 0, fmt.Errorf(
			"%w: MPT node kind %d",
			ErrInvalidOperationEncoding,
			kind,
		)
	}
}

func decodeStateNode(graph storage.Graph, index uint64) (StateValue, error) {
	node, ok := graph.Node(index)
	if !ok {
		return StateValue{}, fmt.Errorf(
			"%w: missing state node %d",
			ErrInvalidOperationEncoding,
			index,
		)
	}
	reader := ledgerencoding.NewReader(node.Data)
	value, childOffset, err := decodeState(reader, graph, node.Children, 0)
	if err != nil {
		return StateValue{}, err
	}
	if err := reader.Done(); err != nil {
		return StateValue{}, err
	}
	if childOffset != len(node.Children) {
		return StateValue{}, fmt.Errorf(
			"%w: unused state children",
			ErrInvalidOperationEncoding,
		)
	}
	return value, nil
}
