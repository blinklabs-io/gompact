// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

// Package impact implements the ledger-8 Impact stack machine.
package impact

import (
	"errors"
	"fmt"
	"math"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	"github.com/blinklabs-io/gompact/internal/ledger8/fab"
	"github.com/blinklabs-io/gompact/internal/ledger8/storage"
)

const (
	cellBound      = 1 << 15
	maxLogSize     = 1 << 19
	maxStackHeight = 1 << 16
)

var (
	// ErrArithmeticOverflow reports an Impact integer overflow or underflow.
	ErrArithmeticOverflow = errors.New("impact arithmetic overflow")
	// ErrRanOffStack reports an operation with too few stack values.
	ErrRanOffStack = errors.New("impact program ran off stack")
	// ErrRanPastProgramEnd reports a branch outside the program.
	ErrRanPastProgramEnd = errors.New("impact program ran past end")
	// ErrStackOverflow reports a stack exceeding the protocol bound.
	ErrStackOverflow = errors.New("impact stack overflow")
	// ErrTooLongForEqual reports two oversized equality operands.
	ErrTooLongForEqual = errors.New("impact equality operands are too long")
	// ErrBoundsExceeded reports an invalid container index or cell bound.
	ErrBoundsExceeded = errors.New("impact bounds exceeded")
	// ErrCacheMiss reports use of a cached operation before the value was read.
	ErrCacheMiss = errors.New("impact cache miss")
	// ErrLogBoundExceeded reports a log value above the protocol size bound.
	ErrLogBoundExceeded = errors.New("impact log bound exceeded")
	// ErrReadMismatch reports a popeq result different from the transcript.
	ErrReadMismatch        = errors.New("impact read result mismatch")
	errCellBoundExceeded   = errors.New("impact cell bound exceeded")
	errConcatBoundExceeded = errors.New("impact concat bound exceeded")
	errExpectedBool        = errors.New("impact operation expected a boolean cell")
	errExpectedCell        = errors.New("impact operation expected a cell")
	errExpectedContainer   = errors.New("impact size expects a container")
	errExpectedUint64      = errors.New("impact operation expected a uint64 cell")
)

// Strength tracks whether a VM value is storage-backed.
type Strength uint8

const (
	Weak Strength = iota
	Strong
)

// VMValue is one value on the Impact stack.
type VMValue struct {
	Strength Strength
	Value    StateValue
}

// OpCode identifies an Impact operation.
type OpCode uint8

const (
	OpNoop OpCode = iota
	OpLt
	OpEq
	OpType
	OpSize
	OpNew
	OpAnd
	OpOr
	OpNeg
	OpLog
	OpRoot
	OpPop
	OpPopeq
	OpAddi
	OpSubi
	OpPush
	OpBranch
	OpJmp
	OpAdd
	OpSub
	OpConcat
	OpMember
	OpRem
	OpDup
	OpSwap
	OpIdx
	OpIns
	OpCkpt
)

// Op is one decoded Impact operation. Fields not used by Code are ignored.
type Op struct {
	Code      OpCode
	N         uint32
	Immediate uint32
	Storage   bool
	Cached    bool
	PushPath  bool
	Value     StateValue
	Result    fab.AlignedValue
	Path      []Key
}

// KeyKind identifies one Impact container path component.
type KeyKind uint8

const (
	KeyValue KeyKind = iota
	KeyStack
)

// Key is either a literal aligned value or a value read from the VM stack.
type Key struct {
	kind  KeyKind
	value fab.AlignedValue
}

// ValueKey returns a literal path key.
func ValueKey(value fab.AlignedValue) Key {
	return Key{kind: KeyValue, value: cloneAligned(value)}
}

// StackKey returns a path key supplied by the VM stack.
func StackKey() Key {
	return Key{kind: KeyStack}
}

// Kind returns the path key variant.
func (k Key) Kind() KeyKind {
	return k.kind
}

// Value returns a snapshot of a literal path key.
func (k Key) Value() (fab.AlignedValue, bool) {
	if k.kind != KeyValue {
		return fab.AlignedValue{}, false
	}
	return cloneAligned(k.value), true
}

// Result is the final stack after execution.
type Result struct {
	Stack  []VMValue
	Events []StateValue
}

type cacheKey struct {
	root int
	path []fab.AlignedValue
	set  bool
}

type cachedValue struct {
	value VMValue
	key   cacheKey
}

type cacheNode struct {
	complete bool
	children map[string]*cacheNode
}

// Run verifies and executes a ledger-8 Impact program.
func Run(initial []VMValue, program []Op) (Result, error) {
	stack := make([]cachedValue, len(initial))
	cache := make([]*cacheNode, len(initial))
	for i, value := range initial {
		stack[i] = cachedValue{
			value: cloneVMValue(value),
			key:   cacheKey{root: i, set: true},
		}
		cache[i] = &cacheNode{
			complete: value.Strength == Weak,
			children: make(map[string]*cacheNode),
		}
	}
	events := make([]StateValue, 0)
	for pc := 0; pc < len(program); {
		op := program[pc]
		if len(stack) < stackRequirement(op) {
			return Result{}, ErrRanOffStack
		}
		next := pc + 1
		var err error
		switch op.Code {
		case OpNoop, OpCkpt:
		case OpPush:
			strength := Weak
			if op.Storage {
				strength = Strong
			}
			stack = append(stack, cachedValue{value: VMValue{strength, op.Value.Clone()}})
		case OpPop:
			stack = stack[:len(stack)-1]
		case OpDup:
			index := len(stack) - int(op.N) - 1
			stack = append(stack, cloneCachedValue(stack[index]))
		case OpSwap:
			index := len(stack) - int(op.N) - 2
			stack[index], stack[len(stack)-1] = stack[len(stack)-1], stack[index]
		case OpBranch:
			var condition bool
			condition, stack, err = popCachedBranchCondition(stack)
			if err == nil && condition {
				next += int(op.N)
			}
		case OpJmp:
			next += int(op.N)
		case OpType:
			var value cachedValue
			value, stack = popCached(stack)
			var tag uint8
			tag, err = value.value.Value.TypeTag()
			if err == nil {
				stack = append(stack, newCachedStrongCell(fab.Uint8Value(tag)))
			}
		case OpSize:
			var value cachedValue
			value, stack = popCached(stack)
			var size uint64
			var ok bool
			size, ok = value.value.Value.Size()
			if !ok {
				err = errExpectedContainer
			} else {
				stack = append(stack, newCachedStrongCell(fab.Uint64Value(size)))
			}
		case OpNew:
			var descriptor uint64
			descriptor, stack, err = popCachedUint64(stack)
			if err == nil {
				var created StateValue
				created, err = newState(descriptor)
				if err == nil {
					stack = append(stack, cachedValue{value: VMValue{Strong, created}})
				}
			}
		case OpAnd, OpOr:
			var a, b bool
			a, stack, err = popCachedBool(stack)
			if err == nil {
				b, stack, err = popCachedBool(stack)
			}
			if err == nil {
				if op.Code == OpAnd {
					a = a && b
				} else {
					a = a || b
				}
				stack = append(stack, newCachedStrongCell(fab.BoolValue(a)))
			}
		case OpNeg:
			var value bool
			value, stack, err = popCachedBool(stack)
			if err == nil {
				stack = append(stack, newCachedStrongCell(fab.BoolValue(!value)))
			}
		case OpAddi, OpSubi:
			var value uint64
			value, stack, err = popCachedUint64(stack)
			if err == nil {
				if op.Code == OpAddi {
					value, err = add(value, uint64(op.Immediate))
				} else {
					value, err = sub(value, uint64(op.Immediate))
				}
			}
			if err == nil {
				stack = append(stack, newCachedStrongCell(fab.Uint64Value(value)))
			}
		case OpAdd, OpSub, OpLt:
			var a, b uint64
			a, stack, err = popCachedUint64(stack)
			if err == nil {
				b, stack, err = popCachedUint64(stack)
			}
			if err == nil {
				switch op.Code {
				case OpAdd:
					a, err = add(a, b)
					if err == nil {
						stack = append(stack, newCachedStrongCell(fab.Uint64Value(a)))
					}
				case OpSub:
					b, err = sub(b, a)
					if err == nil {
						stack = append(stack, newCachedStrongCell(fab.Uint64Value(b)))
					}
				case OpLt:
					stack = append(stack, newCachedStrongCell(fab.BoolValue(b < a)))
				}
			}
		case OpEq:
			var a, b fab.AlignedValue
			a, stack, err = popCachedCell(stack)
			if err == nil {
				b, stack, err = popCachedCell(stack)
			}
			if err == nil {
				var equal bool
				equal, err = equalCells(a, b)
				if err == nil {
					stack = append(stack, newCachedStrongCell(fab.BoolValue(equal)))
				}
			}
		case OpConcat:
			var a, b fab.AlignedValue
			a, stack, err = popCachedCell(stack)
			if err == nil {
				b, stack, err = popCachedCell(stack)
			}
			if err == nil {
				err = checkConcatBound(b, a, op.N)
			}
			if err == nil {
				stack = append(stack, newCachedStrongCell(fab.Concat(b, a)))
			}
		case OpMember:
			var key fab.AlignedValue
			key, stack, err = popCachedCell(stack)
			if err == nil {
				var container cachedValue
				container, stack = popCached(stack)
				var found bool
				found, err = container.value.Value.MapContains(key)
				if err == nil {
					stack = append(stack, newCachedStrongCell(fab.BoolValue(found)))
				}
			}
		case OpLog:
			var value cachedValue
			value, stack = popCached(stack)
			if impactLogSize(value.value.Value) > maxLogSize {
				err = ErrLogBoundExceeded
			} else {
				events = append(events, value.value.Value.Clone())
			}
		case OpRoot:
			var value cachedValue
			value, stack = popCached(stack)
			var rootValue fab.AlignedValue
			rootValue, err = treeRootValue(value.value.Value)
			if err == nil {
				stack = append(stack, newCachedStrongCell(rootValue))
			}
		case OpPopeq:
			var actual fab.AlignedValue
			actual, stack, err = popCachedCell(stack)
			if err == nil && !actual.Equal(op.Result) {
				err = ErrReadMismatch
			}
		case OpRem:
			stack, err = executeRem(stack, cache, op.Cached)
		case OpIdx:
			stack, err = executeIdx(stack, cache, op)
		case OpIns:
			stack, err = executeIns(stack, cache, op)
		default:
			err = fmt.Errorf("unknown impact opcode %d", op.Code)
		}
		if err != nil {
			return Result{}, err
		}
		if next > len(program) {
			return Result{}, ErrRanPastProgramEnd
		}
		if len(stack) > maxStackHeight {
			return Result{}, ErrStackOverflow
		}
		pc = next
	}
	resultStack := make([]VMValue, len(stack))
	for i, value := range stack {
		resultStack[i] = cloneVMValue(value.value)
	}
	return Result{Stack: resultStack, Events: cloneStateValues(events)}, nil
}

func stackRequirement(op Op) int {
	switch op.Code {
	case OpNoop, OpPush, OpJmp, OpCkpt:
		return 0
	case OpType, OpSize, OpNew, OpNeg, OpLog, OpRoot, OpPop, OpPopeq,
		OpAddi, OpSubi, OpBranch:
		return 1
	case OpLt, OpEq, OpAnd, OpOr, OpAdd, OpSub, OpConcat, OpMember, OpRem:
		return 2
	case OpDup:
		return int(op.N) + 1
	case OpSwap:
		return int(op.N) + 2
	case OpIdx:
		result := 1
		for _, key := range op.Path {
			if key.kind == KeyStack {
				result++
			}
		}
		return result
	case OpIns:
		return int(op.N)*2 + 1
	default:
		return 0
	}
}

func newCachedStrongCell(value fab.AlignedValue) cachedValue {
	return cachedValue{value: strongCell(value)}
}

func popCached(stack []cachedValue) (cachedValue, []cachedValue) {
	last := len(stack) - 1
	return stack[last], stack[:last]
}

func popCachedCell(
	stack []cachedValue,
) (fab.AlignedValue, []cachedValue, error) {
	value, stack := popCached(stack)
	cell, ok := value.value.Value.CellValue()
	if !ok {
		return fab.AlignedValue{}, stack, errExpectedCell
	}
	return cell, stack, nil
}

func popCachedUint64(stack []cachedValue) (uint64, []cachedValue, error) {
	cell, stack, err := popCachedCell(stack)
	if err != nil {
		return 0, stack, err
	}
	value, ok := cell.Uint64()
	if !ok {
		return 0, stack, errExpectedUint64
	}
	return value, stack, nil
}

func popCachedBool(stack []cachedValue) (bool, []cachedValue, error) {
	cell, stack, err := popCachedCell(stack)
	if err != nil {
		return false, stack, err
	}
	value, ok := cell.Bool()
	if !ok {
		return false, stack, errExpectedBool
	}
	return value, stack, nil
}

func popCachedBranchCondition(
	stack []cachedValue,
) (bool, []cachedValue, error) {
	cell, stack, err := popCachedCell(stack)
	if err != nil {
		return false, stack, err
	}
	atoms := cell.Value().Atoms()
	return len(atoms) != 1 || len(atoms[0].Bytes()) != 0, stack, nil
}

func executeIdx(
	stack []cachedValue,
	cache []*cacheNode,
	op Op,
) ([]cachedValue, error) {
	stackKeys := make([]cachedValue, 0)
	for _, key := range op.Path {
		if key.kind == KeyStack {
			var value cachedValue
			value, stack = popCached(stack)
			stackKeys = append(stackKeys, value)
		}
	}
	curr, stack := popCached(stack)
	stackKeyIndex := 0
	for _, pathKey := range op.Path {
		var key cachedValue
		if pathKey.kind == KeyStack {
			key = stackKeys[stackKeyIndex]
			stackKeyIndex++
		} else {
			key = cachedValue{value: VMValue{
				Strength: Weak,
				Value:    Cell(pathKey.value),
			}}
		}
		keyCell, ok := key.value.Value.CellValue()
		if !ok {
			return nil, errExpectedCell
		}
		if op.PushPath {
			stack = append(stack, cloneCachedValue(curr), cloneCachedValue(key))
		}
		nextKey := curr.key.withKey(keyCell)
		cacheHit := visitCache(cache, nextKey)
		var next StateValue
		var err error
		switch curr.value.Value.kind {
		case StateArray:
			index, indexErr := alignedUint8(keyCell)
			if indexErr != nil {
				return nil, indexErr
			}
			next, err = curr.value.Value.arrayLookup(index)
			if op.Cached && !cacheHit {
				return nil, ErrCacheMiss
			}
		case StateMap:
			next, err = curr.value.Value.mapLookup(keyCell)
			if op.Cached && !cacheHit {
				return nil, ErrCacheMiss
			}
		case StateBoundedMerkleTree:
			index, indexErr := alignedUint64(keyCell)
			if indexErr != nil {
				return nil, indexErr
			}
			hash, found, lookupErr := curr.value.Value.treeLookup(index)
			if lookupErr != nil {
				return nil, ErrBoundsExceeded
			}
			if found {
				next = Cell(hashValue(hash))
			} else {
				next = Null()
			}
		default:
			return nil, errExpectedContainer
		}
		if err != nil {
			return nil, ErrBoundsExceeded
		}
		curr = cachedValue{
			value: VMValue{Strength: curr.value.Strength, Value: next},
			key:   nextKey,
		}
	}
	return append(stack, curr), nil
}

func executeIns(
	stack []cachedValue,
	cache []*cacheNode,
	op Op,
) ([]cachedValue, error) {
	curr, stack := popCached(stack)
	for range op.N {
		key, remaining := popCached(stack)
		container, remaining := popCached(remaining)
		stack = remaining
		keyCell, ok := key.value.Value.CellValue()
		if !ok {
			return nil, errExpectedCell
		}
		cacheHit := visitCache(cache, container.key.withKey(keyCell))
		if op.Cached && !cacheHit && container.value.Value.kind != StateArray {
			return nil, ErrCacheMiss
		}
		var next StateValue
		var err error
		switch container.value.Value.kind {
		case StateArray:
			index, indexErr := alignedUint8(keyCell)
			if indexErr != nil {
				return nil, indexErr
			}
			next, err = container.value.Value.arrayInsert(index, curr.value.Value)
		case StateMap:
			next, err = container.value.Value.MapInsert(keyCell, curr.value.Value)
		case StateBoundedMerkleTree:
			index, indexErr := alignedUint64(keyCell)
			if indexErr != nil {
				return nil, indexErr
			}
			hash, hashErr := valueHash(curr.value.Value)
			if hashErr != nil {
				return nil, hashErr
			}
			next, err = container.value.Value.treeUpdate(index, hash)
		default:
			return nil, errExpectedContainer
		}
		if err != nil {
			return nil, ErrBoundsExceeded
		}
		strength := curr.value.Strength
		if container.value.Strength < strength {
			strength = container.value.Strength
		}
		curr = cachedValue{
			value: VMValue{Strength: strength, Value: next},
			key:   container.key,
		}
	}
	return append(stack, curr), nil
}

func executeRem(
	stack []cachedValue,
	cache []*cacheNode,
	cached bool,
) ([]cachedValue, error) {
	key, stack := popCached(stack)
	container, stack := popCached(stack)
	keyCell, ok := key.value.Value.CellValue()
	if !ok {
		return nil, errExpectedCell
	}
	cacheHit := visitCache(cache, container.key.withKey(keyCell))
	if cached && !cacheHit {
		return nil, ErrCacheMiss
	}
	var next StateValue
	var err error
	switch container.value.Value.kind {
	case StateMap:
		next, err = container.value.Value.mapRemove(keyCell)
	case StateBoundedMerkleTree:
		index, indexErr := alignedUint64(keyCell)
		if indexErr != nil {
			return nil, indexErr
		}
		next, err = container.value.Value.treeUpdate(index, [32]byte{})
	default:
		return nil, errExpectedContainer
	}
	if err != nil {
		return nil, ErrBoundsExceeded
	}
	container.value.Value = next
	return append(stack, container), nil
}

func alignedUint8(value fab.AlignedValue) (uint8, error) {
	decoded, err := alignedUint64(value)
	if err != nil || decoded > math.MaxUint8 {
		return 0, errExpectedUint64
	}
	return uint8(decoded), nil // #nosec G115 -- checked above
}

func alignedUint64(value fab.AlignedValue) (uint64, error) {
	decoded, ok := value.Uint64()
	if !ok {
		return 0, errExpectedUint64
	}
	return decoded, nil
}

func valueHash(value StateValue) ([32]byte, error) {
	cell, ok := value.CellValue()
	if !ok {
		return [32]byte{}, errExpectedCell
	}
	atoms := cell.Value().Atoms()
	if len(atoms) != 1 || len(atoms[0].Bytes()) > 32 {
		return [32]byte{}, errors.New("impact value is not a persistent hash")
	}
	var result [32]byte
	copy(result[:], atoms[0].Bytes())
	return result, nil
}

func hashValue(hash [32]byte) fab.AlignedValue {
	result, ok := fab.NewAlignedValue(
		fab.NewValue(fab.NewAtom(hash[:])),
		fab.NewAlignment(fab.AtomSegment(fab.BytesAlignment(32))),
	)
	if !ok {
		panic("persistent hash must fit its FAB alignment")
	}
	return result
}

func treeRootValue(value StateValue) (fab.AlignedValue, error) {
	root, err := value.treeRoot()
	if err != nil {
		return fab.AlignedValue{}, err
	}
	result, ok := fab.NewAlignedValue(
		fab.NewValue(fab.NewAtom(ledgercrypto.FieldLittleEndian(root))),
		fab.NewAlignment(fab.AtomSegment(fab.FieldAlignment())),
	)
	if !ok {
		panic("Merkle root must fit the field alignment")
	}
	return result, nil
}

func visitCache(cache []*cacheNode, key cacheKey) bool {
	if !key.set {
		return true
	}
	if key.root < 0 || key.root >= len(cache) {
		return false
	}
	node := cache[key.root]
	found := true
	for _, component := range key.path {
		if node.complete {
			continue
		}
		encoded, err := fab.EncodeAlignedValue(component)
		if err != nil {
			panic("valid aligned value must encode")
		}
		child, ok := node.children[string(encoded)]
		if !ok {
			child = &cacheNode{children: make(map[string]*cacheNode)}
			node.children[string(encoded)] = child
			found = false
		}
		node = child
	}
	return found
}

func (k cacheKey) withKey(value fab.AlignedValue) cacheKey {
	if !k.set {
		return cacheKey{}
	}
	result := cacheKey{root: k.root, set: true, path: make([]fab.AlignedValue, len(k.path), len(k.path)+1)}
	for i, component := range k.path {
		result.path[i] = cloneAligned(component)
	}
	return cacheKey{root: result.root, set: true, path: append(result.path, cloneAligned(value))}
}

func cloneCachedValue(value cachedValue) cachedValue {
	result := cachedValue{value: cloneVMValue(value.value), key: cacheKey{root: value.key.root, set: value.key.set}}
	result.key.path = make([]fab.AlignedValue, len(value.key.path))
	for i, component := range value.key.path {
		result.key.path[i] = cloneAligned(component)
	}
	return result
}

func cloneStateValues(values []StateValue) []StateValue {
	result := make([]StateValue, len(values))
	for i, value := range values {
		result[i] = value.Clone()
	}
	return result
}

func impactLogSize(value StateValue) int {
	data, children, err := encodeState(value)
	if err != nil {
		return maxLogSize + 1
	}
	graph, err := storage.BuildGraph(storage.NewObject(data, children...))
	if err != nil {
		return maxLogSize + 1
	}
	result := 0
	for index := 0; index < graph.Len(); index++ {
		node, _ := graph.Node(uint64(index)) // #nosec G115 -- index is non-negative
		result += 32 + len(node.Data)
	}
	return result
}

func newState(descriptor uint64) (StateValue, error) {
	if descriptor > math.MaxUint8 {
		return StateValue{}, fmt.Errorf("impact type descriptor %d exceeds uint8", descriptor)
	}
	value := uint8(descriptor) // #nosec G115 -- checked against MaxUint8 above
	switch value & 0b111 {
	case 0:
		return Cell(fab.UnitValue()), nil
	case 1:
		return Null(), nil
	case 2:
		return EmptyMap(), nil
	case 3:
		return Array(value >> 3)
	case 4:
		return BoundedMerkleTree((value >> 3) + 1)
	default:
		return StateValue{}, fmt.Errorf("invalid impact type tag %d", value&0b111)
	}
}

func strongCell(value fab.AlignedValue) VMValue {
	return VMValue{Strength: Strong, Value: Cell(value)}
}

func add(a, b uint64) (uint64, error) {
	if math.MaxUint64-a < b {
		return 0, ErrArithmeticOverflow
	}
	return a + b, nil
}

func sub(a, b uint64) (uint64, error) {
	if a < b {
		return 0, ErrArithmeticOverflow
	}
	return a - b, nil
}

func equalCells(a, b fab.AlignedValue) (bool, error) {
	aEncoded, err := fab.EncodeAlignedValue(a)
	if err != nil {
		return false, err
	}
	bEncoded, err := fab.EncodeAlignedValue(b)
	if err != nil {
		return false, err
	}
	if len(aEncoded) > 64 && len(bEncoded) > 64 {
		return false, ErrTooLongForEqual
	}
	if len(aEncoded) > 64 || len(bEncoded) > 64 {
		return false, nil
	}
	return a.Equal(b), nil
}

func checkConcatBound(a, b fab.AlignedValue, bound uint32) error {
	if bound > cellBound {
		return errCellBoundExceeded
	}
	aEncoded, err := fab.EncodeAlignedValue(a)
	if err != nil {
		return err
	}
	bEncoded, err := fab.EncodeAlignedValue(b)
	if err != nil {
		return err
	}
	if len(aEncoded)+len(bEncoded) > int(bound) {
		return errConcatBoundExceeded
	}
	return nil
}

func cloneVMValue(value VMValue) VMValue {
	return VMValue{Strength: value.Strength, Value: value.Value.Clone()}
}

func cloneStack(stack []VMValue) []VMValue {
	result := make([]VMValue, len(stack))
	for i := range stack {
		result[i] = cloneVMValue(stack[i])
	}
	return result
}
