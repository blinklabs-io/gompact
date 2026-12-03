// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

// Package impact implements the ledger-8 Impact stack machine.
package impact

import (
	"errors"
	"fmt"
	"math"

	"github.com/blinklabs-io/gompact/internal/ledger8/fab"
)

const (
	cellBound      = 1 << 15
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
	// ErrUnsupportedOperation reports an operation outside this foundation.
	ErrUnsupportedOperation = errors.New("impact operation is not implemented")
	errCellBoundExceeded    = errors.New("impact cell bound exceeded")
	errConcatBoundExceeded  = errors.New("impact concat bound exceeded")
	errExpectedBool         = errors.New("impact operation expected a boolean cell")
	errExpectedCell         = errors.New("impact operation expected a cell")
	errExpectedContainer    = errors.New("impact size expects a container")
	errExpectedUint64       = errors.New("impact operation expected a uint64 cell")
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
	Stack []VMValue
}

// Run executes the currently implemented ledger-8 operation foundation.
func Run(initial []VMValue, program []Op) (Result, error) {
	stack := cloneStack(initial)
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
			stack = append(stack, VMValue{strength, op.Value.Clone()})
		case OpPop:
			stack = stack[:len(stack)-1]
		case OpDup:
			index := len(stack) - int(op.N) - 1
			stack = append(stack, cloneVMValue(stack[index]))
		case OpSwap:
			index := len(stack) - int(op.N) - 2
			stack[index], stack[len(stack)-1] = stack[len(stack)-1], stack[index]
		case OpBranch:
			var condition bool
			condition, stack, err = popBranchCondition(stack)
			if err == nil && condition {
				next += int(op.N)
			}
		case OpJmp:
			next += int(op.N)
		case OpType:
			var value VMValue
			value, stack = pop(stack)
			var tag uint8
			tag, err = value.Value.TypeTag()
			if err == nil {
				stack = append(stack, strongCell(fab.Uint8Value(tag)))
			}
		case OpSize:
			var value VMValue
			value, stack = pop(stack)
			var size uint64
			var ok bool
			size, ok = value.Value.Size()
			if !ok {
				err = errExpectedContainer
			} else {
				stack = append(stack, strongCell(fab.Uint64Value(size)))
			}
		case OpNew:
			var descriptor uint64
			descriptor, stack, err = popUint64(stack)
			if err == nil {
				var created StateValue
				created, err = newState(descriptor)
				if err == nil {
					stack = append(stack, VMValue{Strong, created})
				}
			}
		case OpAnd, OpOr:
			var a, b bool
			a, stack, err = popBool(stack)
			if err == nil {
				b, stack, err = popBool(stack)
			}
			if err == nil {
				if op.Code == OpAnd {
					a = a && b
				} else {
					a = a || b
				}
				stack = append(stack, strongCell(fab.BoolValue(a)))
			}
		case OpNeg:
			var value bool
			value, stack, err = popBool(stack)
			if err == nil {
				stack = append(stack, strongCell(fab.BoolValue(!value)))
			}
		case OpAddi, OpSubi:
			var value uint64
			value, stack, err = popUint64(stack)
			if err == nil {
				if op.Code == OpAddi {
					value, err = add(value, uint64(op.Immediate))
				} else {
					value, err = sub(value, uint64(op.Immediate))
				}
			}
			if err == nil {
				stack = append(stack, strongCell(fab.Uint64Value(value)))
			}
		case OpAdd, OpSub, OpLt:
			var a, b uint64
			a, stack, err = popUint64(stack)
			if err == nil {
				b, stack, err = popUint64(stack)
			}
			if err == nil {
				switch op.Code {
				case OpAdd:
					a, err = add(a, b)
					if err == nil {
						stack = append(stack, strongCell(fab.Uint64Value(a)))
					}
				case OpSub:
					b, err = sub(b, a)
					if err == nil {
						stack = append(stack, strongCell(fab.Uint64Value(b)))
					}
				case OpLt:
					stack = append(stack, strongCell(fab.BoolValue(b < a)))
				}
			}
		case OpEq:
			var a, b fab.AlignedValue
			a, stack, err = popCell(stack)
			if err == nil {
				b, stack, err = popCell(stack)
			}
			if err == nil {
				var equal bool
				equal, err = equalCells(a, b)
				if err == nil {
					stack = append(stack, strongCell(fab.BoolValue(equal)))
				}
			}
		case OpConcat:
			var a, b fab.AlignedValue
			a, stack, err = popCell(stack)
			if err == nil {
				b, stack, err = popCell(stack)
			}
			if err == nil {
				err = checkConcatBound(b, a, op.N)
			}
			if err == nil {
				stack = append(stack, strongCell(fab.Concat(b, a)))
			}
		case OpMember:
			var key fab.AlignedValue
			key, stack, err = popCell(stack)
			if err == nil {
				var container VMValue
				container, stack = pop(stack)
				var found bool
				found, err = container.Value.MapContains(key)
				if err == nil {
					stack = append(stack, strongCell(fab.BoolValue(found)))
				}
			}
		default:
			err = fmt.Errorf("%w: opcode %d", ErrUnsupportedOperation, op.Code)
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
	return Result{Stack: cloneStack(stack)}, nil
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
		return 1
	case OpIns:
		return int(op.N)*2 + 1
	default:
		return 0
	}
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

func pop(stack []VMValue) (VMValue, []VMValue) {
	last := len(stack) - 1
	return stack[last], stack[:last]
}

func popCell(stack []VMValue) (fab.AlignedValue, []VMValue, error) {
	value, stack := pop(stack)
	cell, ok := value.Value.CellValue()
	if !ok {
		return fab.AlignedValue{}, stack, errExpectedCell
	}
	return cell, stack, nil
}

func popUint64(stack []VMValue) (uint64, []VMValue, error) {
	cell, stack, err := popCell(stack)
	if err != nil {
		return 0, stack, err
	}
	value, ok := cell.Uint64()
	if !ok {
		return 0, stack, errExpectedUint64
	}
	return value, stack, nil
}

func popBool(stack []VMValue) (bool, []VMValue, error) {
	cell, stack, err := popCell(stack)
	if err != nil {
		return false, stack, err
	}
	value, ok := cell.Bool()
	if !ok {
		return false, stack, errExpectedBool
	}
	return value, stack, nil
}

func popBranchCondition(stack []VMValue) (bool, []VMValue, error) {
	cell, stack, err := popCell(stack)
	if err != nil {
		return false, stack, err
	}
	atoms := cell.Value().Atoms()
	return len(atoms) != 1 || len(atoms[0].Bytes()) != 0, stack, nil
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
