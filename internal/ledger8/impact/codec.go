// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package impact

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/fab"
	ledgerencoding "github.com/blinklabs-io/gompact/internal/ledger8/serialize"
	"github.com/blinklabs-io/gompact/internal/ledger8/storage"
)

const opTag = "impact-op[v1]"

var ErrInvalidOperationEncoding = errors.New(
	"invalid Impact operation encoding",
)

// EncodeTaggedOp returns the canonical tagged ledger-8 encoding of op.
func EncodeTaggedOp(op Op) ([]byte, error) {
	graph, err := encodeOpGraph(op)
	if err != nil {
		return nil, err
	}
	payload, err := graph.Encode()
	if err != nil {
		return nil, err
	}
	return ledgerencoding.Tagged(opTag, payload), nil
}

// DecodeTaggedOp decodes one canonical tagged ledger-8 operation.
func DecodeTaggedOp(data []byte) (Op, error) {
	payload, err := ledgerencoding.Untagged(data, opTag)
	if err != nil {
		return Op{}, err
	}
	graph, err := storage.DecodeGraph(payload)
	if err != nil {
		return Op{}, err
	}
	op, err := decodeOpGraph(graph)
	if err != nil {
		return Op{}, err
	}
	encoded, err := EncodeTaggedOp(op)
	if err != nil {
		return Op{}, err
	}
	if !bytes.Equal(encoded, data) {
		return Op{}, fmt.Errorf(
			"%w: storage graph is not in normal form",
			ErrInvalidOperationEncoding,
		)
	}
	return op, nil
}

func encodeOpGraph(op Op) (storage.Graph, error) {
	if err := validateOp(op); err != nil {
		return storage.Graph{}, err
	}
	var writer ledgerencoding.Writer
	writer.Uint8(uint8(op.Code))
	children := make([]*storage.Object, 0)
	switch op.Code {
	case OpNoop:
		writer.ScaleUint32(op.N)
	case OpLt, OpEq, OpType, OpSize, OpNew, OpAnd, OpOr, OpNeg, OpLog,
		OpRoot, OpPop, OpAdd, OpSub, OpMember, OpCkpt:
	case OpPopeq:
		writer.Bool(op.Cached)
		encoded, err := fab.EncodeAlignedValue(op.Result)
		if err != nil {
			return storage.Graph{}, err
		}
		writer.Fixed(encoded)
	case OpAddi, OpSubi:
		writer.ScaleUint32(op.Immediate)
	case OpPush:
		writer.Bool(op.Storage)
		if err := validatePushState(op.Value); err != nil {
			return storage.Graph{}, err
		}
		stateData, stateChildren, err := encodeState(op.Value)
		if err != nil {
			return storage.Graph{}, err
		}
		writer.Fixed(stateData)
		children = append(children, stateChildren...)
	case OpBranch, OpJmp, OpConcat:
		if op.Code == OpConcat {
			writer.Bool(op.Cached)
		}
		writer.ScaleUint32(op.N)
	case OpRem:
		writer.Bool(op.Cached)
	case OpDup, OpSwap, OpIns:
		if op.Code == OpIns {
			writer.Bool(op.Cached)
		}
		writer.Uint8(uint8(op.N)) // #nosec G115 -- validateOp bounds N
	case OpIdx:
		writer.Bool(op.Cached)
		writer.Bool(op.PushPath)
		path, err := encodeKeyTrie(op.Path)
		if err != nil {
			return storage.Graph{}, err
		}
		children = append(children, path)
	default:
		return storage.Graph{}, fmt.Errorf(
			"%w: opcode %d",
			ErrInvalidOperationEncoding,
			op.Code,
		)
	}
	return storage.BuildGraph(
		storage.NewObject(writer.BytesValue(), children...),
	)
}

func decodeOpGraph(graph storage.Graph) (Op, error) {
	root, ok := graph.Root()
	if !ok {
		return Op{}, fmt.Errorf("%w: missing root", ErrInvalidOperationEncoding)
	}
	reader := ledgerencoding.NewReader(root.Data)
	code, err := reader.Uint8()
	if err != nil {
		return Op{}, err
	}
	op := Op{Code: OpCode(code)}
	childOffset := 0
	switch op.Code {
	case OpNoop:
		op.N, err = reader.ScaleUint32()
	case OpLt, OpEq, OpType, OpSize, OpNew, OpAnd, OpOr, OpNeg, OpLog,
		OpRoot, OpPop, OpAdd, OpSub, OpMember, OpCkpt:
	case OpPopeq:
		op.Cached, err = reader.Bool()
		if err == nil {
			op.Result, err = fab.DecodeAlignedValue(reader.Rest())
		}
	case OpAddi, OpSubi:
		op.Immediate, err = reader.ScaleUint32()
	case OpPush:
		op.Storage, err = reader.Bool()
		if err == nil {
			op.Value, childOffset, err = decodeState(
				reader,
				graph,
				root.Children,
				childOffset,
			)
		}
	case OpBranch, OpJmp, OpConcat:
		if op.Code == OpConcat {
			op.Cached, err = reader.Bool()
		}
		if err == nil {
			op.N, err = reader.ScaleUint32()
		}
	case OpRem:
		op.Cached, err = reader.Bool()
	case OpDup, OpSwap, OpIns:
		if op.Code == OpIns {
			op.Cached, err = reader.Bool()
		}
		if err == nil {
			var n uint8
			n, err = reader.Uint8()
			op.N = uint32(n)
		}
	case OpIdx:
		op.Cached, err = reader.Bool()
		if err == nil {
			op.PushPath, err = reader.Bool()
		}
		if err == nil {
			if childOffset >= len(root.Children) {
				return Op{}, fmt.Errorf(
					"%w: idx is missing its path child",
					ErrInvalidOperationEncoding,
				)
			}
			op.Path, err = decodeKeyTrie(graph, root.Children[childOffset])
			childOffset++
		}
	default:
		return Op{}, fmt.Errorf(
			"%w: opcode %d",
			ErrInvalidOperationEncoding,
			op.Code,
		)
	}
	if err != nil {
		return Op{}, err
	}
	if err := reader.Done(); err != nil {
		return Op{}, err
	}
	if childOffset != len(root.Children) {
		return Op{}, fmt.Errorf(
			"%w: %d unused root children",
			ErrInvalidOperationEncoding,
			len(root.Children)-childOffset,
		)
	}
	if err := validateOp(op); err != nil {
		return Op{}, err
	}
	return op, nil
}

func encodeKeyTrie(keys []Key) (*storage.Object, error) {
	objects := make([]*storage.Object, len(keys))
	for i, key := range keys {
		var writer ledgerencoding.Writer
		writer.Uint8(uint8(key.kind))
		switch key.kind {
		case KeyValue:
			if !key.value.IsFieldCanonical() {
				return nil, fmt.Errorf(
					"%w: path key has a non-canonical field atom",
					ErrInvalidOperationEncoding,
				)
			}
			encoded, err := fab.EncodeAlignedValue(key.value)
			if err != nil {
				return nil, err
			}
			writer.Fixed(encoded)
		case KeyStack:
		default:
			return nil, fmt.Errorf(
				"%w: key kind %d",
				ErrInvalidOperationEncoding,
				key.kind,
			)
		}
		objects[i] = storage.NewObject(writer.BytesValue())
	}
	return encodeMPTObjects(objects)
}

func decodeKeyTrie(graph storage.Graph, root uint64) ([]Key, error) {
	entries, err := decodeMPTEntries(graph, root, decodeKeyNode)
	if err != nil {
		return nil, err
	}
	keys := make([]Key, len(entries))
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
				"%w: path-key index %x is not canonical",
				ErrInvalidOperationEncoding,
				entry.path,
			)
		}
		if index >= len(entries) || seen[index] {
			return nil, fmt.Errorf(
				"%w: path-key index %d is not contiguous",
				ErrInvalidOperationEncoding,
				index,
			)
		}
		seen[index] = true
		keys[index] = entry.value
	}
	return keys, nil
}

func decodeKeyNode(graph storage.Graph, index uint64) (Key, error) {
	node, ok := graph.Node(index)
	if !ok || len(node.Children) != 0 {
		return Key{}, fmt.Errorf(
			"%w: invalid path-key node",
			ErrInvalidOperationEncoding,
		)
	}
	reader := ledgerencoding.NewReader(node.Data)
	kind, err := reader.Uint8()
	if err != nil {
		return Key{}, err
	}
	var key Key
	switch KeyKind(kind) {
	case KeyValue:
		value, decodeErr := fab.DecodeAlignedValue(reader.Rest())
		if decodeErr != nil {
			return Key{}, decodeErr
		}
		if !value.IsFieldCanonical() {
			return Key{}, fmt.Errorf(
				"%w: path key has a non-canonical field atom",
				ErrInvalidOperationEncoding,
			)
		}
		key = ValueKey(value)
	case KeyStack:
		key = StackKey()
	default:
		return Key{}, fmt.Errorf(
			"%w: key kind %d",
			ErrInvalidOperationEncoding,
			kind,
		)
	}
	if err := reader.Done(); err != nil {
		return Key{}, err
	}
	return key, nil
}

func validateOp(op Op) error {
	switch op.Code {
	case OpDup, OpSwap, OpIns:
		if op.N >= 16 {
			return fmt.Errorf(
				"%w: stack argument %d is outside 0..15",
				ErrInvalidOperationEncoding,
				op.N,
			)
		}
	case OpIdx:
		if len(op.Path) < 1 || len(op.Path) > 16 {
			return fmt.Errorf(
				"%w: path length %d is outside 1..16",
				ErrInvalidOperationEncoding,
				len(op.Path),
			)
		}
	}
	return nil
}

func encodeState(value StateValue) ([]byte, []*storage.Object, error) {
	var writer ledgerencoding.Writer
	writer.Uint8(uint8(value.kind))
	switch value.kind {
	case StateNull:
		return writer.BytesValue(), nil, nil
	case StateCell:
		if !value.cell.IsFieldCanonical() {
			return nil, nil, fmt.Errorf(
				"%w: state cell has a non-canonical field atom",
				ErrInvalidOperationEncoding,
			)
		}
		encoded, err := fab.EncodeAlignedValue(value.cell)
		if err != nil {
			return nil, nil, err
		}
		return writer.BytesValue(), []*storage.Object{
			storage.NewObject(encoded),
		}, nil
	case StateMap:
		trie, err := encodeMapTrie(value.mapEntries)
		if err != nil {
			return nil, nil, err
		}
		return writer.BytesValue(), []*storage.Object{trie}, nil
	case StateArray:
		trie, err := encodeArrayTrie(value.array)
		if err != nil {
			return nil, nil, err
		}
		return writer.BytesValue(), []*storage.Object{trie}, nil
	case StateBoundedMerkleTree:
		node, err := encodeBMT(value)
		if err != nil {
			return nil, nil, err
		}
		writer.Fixed(node.data)
		return writer.BytesValue(), node.children, nil
	default:
		return nil, nil, fmt.Errorf(
			"%w: state kind %d",
			ErrInvalidOperationEncoding,
			value.kind,
		)
	}
}

func decodeState(
	reader *ledgerencoding.Reader,
	graph storage.Graph,
	children []uint64,
	childOffset int,
) (StateValue, int, error) {
	kind, err := reader.Uint8()
	if err != nil {
		return StateValue{}, childOffset, err
	}
	switch StateKind(kind) {
	case StateNull:
		return Null(), childOffset, nil
	case StateCell:
		if childOffset >= len(children) {
			return StateValue{}, childOffset, fmt.Errorf(
				"%w: cell is missing its child",
				ErrInvalidOperationEncoding,
			)
		}
		node, ok := graph.Node(children[childOffset])
		if !ok || len(node.Children) != 0 {
			return StateValue{}, childOffset, fmt.Errorf(
				"%w: invalid cell child",
				ErrInvalidOperationEncoding,
			)
		}
		value, decodeErr := fab.DecodeAlignedValue(node.Data)
		if decodeErr != nil {
			return StateValue{}, childOffset, decodeErr
		}
		if !value.IsFieldCanonical() {
			return StateValue{}, childOffset, fmt.Errorf(
				"%w: state cell has a non-canonical field atom",
				ErrInvalidOperationEncoding,
			)
		}
		return Cell(value), childOffset + 1, nil
	case StateMap:
		if childOffset >= len(children) {
			return StateValue{}, childOffset, fmt.Errorf(
				"%w: container is missing its trie child",
				ErrInvalidOperationEncoding,
			)
		}
		entries, decodeErr := decodeMapTrie(graph, children[childOffset])
		if decodeErr != nil {
			return StateValue{}, childOffset, decodeErr
		}
		return StateValue{
			kind:       StateMap,
			mapEntries: entries,
		}, childOffset + 1, nil
	case StateArray:
		if childOffset >= len(children) {
			return StateValue{}, childOffset, fmt.Errorf(
				"%w: array is missing its trie child",
				ErrInvalidOperationEncoding,
			)
		}
		values, decodeErr := decodeArrayTrie(graph, children[childOffset])
		if decodeErr != nil {
			return StateValue{}, childOffset, decodeErr
		}
		return StateValue{kind: StateArray, array: values}, childOffset + 1, nil
	case StateBoundedMerkleTree:
		merkleKind, readErr := reader.Uint8()
		if readErr != nil {
			return StateValue{}, childOffset, readErr
		}
		if merkleKind != 2 {
			return StateValue{}, childOffset, fmt.Errorf(
				"%w: pushed Merkle tree is not blank",
				ErrInvalidOperationEncoding,
			)
		}
		height, readErr := reader.Uint8()
		if readErr != nil {
			return StateValue{}, childOffset, readErr
		}
		value, treeErr := BoundedMerkleTree(height)
		return value, childOffset, treeErr
	default:
		return StateValue{}, childOffset, fmt.Errorf(
			"%w: state kind %d",
			ErrInvalidOperationEncoding,
			kind,
		)
	}
}
