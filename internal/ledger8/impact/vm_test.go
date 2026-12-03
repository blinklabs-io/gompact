// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package impact

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/fab"
)

func TestRunArithmeticAndBranch(t *testing.T) {
	program := []Op{
		{Code: OpPush, Value: Cell(fab.Uint64Value(40))},
		{Code: OpPush, Value: Cell(fab.Uint64Value(2))},
		{Code: OpAdd},
		{Code: OpPush, Value: Cell(fab.BoolValue(true))},
		{Code: OpBranch, N: 1},
		{Code: OpPush, Value: Cell(fab.Uint64Value(99))},
	}
	result, err := Run(nil, program)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Stack) != 1 {
		t.Fatalf("stack length = %d, want 1", len(result.Stack))
	}
	cell, ok := result.Stack[0].Value.CellValue()
	if !ok {
		t.Fatal("result is not a cell")
	}
	value, ok := cell.Uint64()
	if !ok || value != 42 {
		t.Fatalf("result = %d, %v; want 42, true", value, ok)
	}
}

func TestRunBranchUsesImpactTruthiness(t *testing.T) {
	result, err := Run(nil, []Op{
		{Code: OpPush, Value: Cell(fab.Uint8Value(2))},
		{Code: OpBranch, N: 1},
		{Code: OpPush, Value: Cell(fab.Uint64Value(99))},
		{Code: OpPush, Value: Cell(fab.Uint64Value(7))},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Stack) != 1 {
		t.Fatalf("stack length = %d, want 1", len(result.Stack))
	}
	assertCellUint64(t, result.Stack[0], 7)
}

func TestRunTypeAndNewArray(t *testing.T) {
	result, err := Run(nil, []Op{
		{Code: OpPush, Value: Cell(fab.Uint8Value(3 + 4*8))},
		{Code: OpNew},
		{Code: OpDup},
		{Code: OpType},
		{Code: OpSwap},
		{Code: OpSize},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Stack) != 2 {
		t.Fatalf("stack length = %d, want 2", len(result.Stack))
	}
	assertCellUint64(t, result.Stack[0], 35)
	assertCellUint64(t, result.Stack[1], 4)
}

func TestRunMapMember(t *testing.T) {
	key := fab.Uint64Value(7)
	container, err := EmptyMap().MapInsert(key, Cell(fab.Uint64Value(11)))
	if err != nil {
		t.Fatalf("MapInsert: %v", err)
	}
	result, err := Run(nil, []Op{
		{Code: OpPush, Value: container},
		{Code: OpPush, Value: Cell(key)},
		{Code: OpMember},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	cell, ok := result.Stack[0].Value.CellValue()
	if !ok {
		t.Fatal("result is not a cell")
	}
	found, ok := cell.Bool()
	if !ok || !found {
		t.Fatalf("member result = %v, %v; want true, true", found, ok)
	}
}

func TestRunRejectsOverflowAndUnderflow(t *testing.T) {
	_, err := Run(nil, []Op{{Code: OpPop}})
	if !errors.Is(err, ErrRanOffStack) {
		t.Fatalf("underflow error = %v", err)
	}

	_, err = Run(nil, []Op{
		{Code: OpPush, Value: Cell(fab.Uint64Value(math.MaxUint64))},
		{Code: OpAddi, Immediate: 1},
	})
	if !errors.Is(err, ErrArithmeticOverflow) {
		t.Fatalf("overflow error = %v", err)
	}
}

func TestRunLog(t *testing.T) {
	_, err := Run(nil, []Op{{Code: OpLog, Value: Null()}})
	if !errors.Is(err, ErrRanOffStack) {
		t.Fatalf("empty-stack log error = %v", err)
	}
	result, err := Run(
		[]VMValue{{Strength: Strong, Value: Null()}},
		[]Op{{Code: OpLog}},
	)
	if err != nil {
		t.Fatalf("Run log: %v", err)
	}
	if len(result.Stack) != 0 || len(result.Events) != 1 || result.Events[0].Kind() != StateNull {
		t.Fatalf("log result = %+v", result)
	}
}

func TestRunLogBound(t *testing.T) {
	makeCell := func(size int) StateValue {
		data := bytes.Repeat([]byte{1}, size)
		value, ok := fab.NewAlignedValue(
			fab.NewValue(fab.NewAtom(data)),
			fab.NewAlignment(fab.AtomSegment(fab.CompressAlignment())),
		)
		if !ok {
			t.Fatalf("construct %d-byte cell", size)
		}
		return Cell(value)
	}
	if _, err := Run(
		[]VMValue{{Strength: Strong, Value: makeCell(maxLogSize - 256)}},
		[]Op{{Code: OpLog}},
	); err != nil {
		t.Fatalf("Run below log bound: %v", err)
	}
	_, err := Run(
		[]VMValue{{Strength: Strong, Value: makeCell(maxLogSize)}},
		[]Op{{Code: OpLog}},
	)
	if !errors.Is(err, ErrLogBoundExceeded) {
		t.Fatalf("log bound error = %v", err)
	}
}

func TestRunPopeq(t *testing.T) {
	value := fab.Uint64Value(42)
	result, err := Run(nil, []Op{
		{Code: OpPush, Value: Cell(value)},
		{Code: OpPopeq, Result: value},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Stack) != 0 {
		t.Fatalf("stack length = %d, want 0", len(result.Stack))
	}
	_, err = Run(nil, []Op{
		{Code: OpPush, Value: Cell(value)},
		{Code: OpPopeq, Result: fab.Uint64Value(41)},
	})
	if !errors.Is(err, ErrReadMismatch) {
		t.Fatalf("mismatch error = %v", err)
	}
}

func TestRunIdxAndCache(t *testing.T) {
	key := fab.Uint8Value(7)
	value := Cell(fab.Uint64Value(11))
	container, err := EmptyMap().MapInsert(key, value)
	if err != nil {
		t.Fatalf("MapInsert: %v", err)
	}
	initial := []VMValue{{Strength: Strong, Value: container}}
	_, err = Run(initial, []Op{{Code: OpIdx, Cached: true, Path: []Key{ValueKey(key)}}})
	if !errors.Is(err, ErrCacheMiss) {
		t.Fatalf("initial cached idx error = %v", err)
	}
	result, err := Run(initial, []Op{
		{Code: OpDup},
		{Code: OpIdx, Path: []Key{ValueKey(key)}},
		{Code: OpSwap, N: 0},
		{Code: OpIdx, Cached: true, Path: []Key{ValueKey(key)}},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Stack) != 2 {
		t.Fatalf("stack length = %d, want 2", len(result.Stack))
	}
	assertCellUint64(t, result.Stack[0], 11)
	assertCellUint64(t, result.Stack[1], 11)
}

func TestRunIdxStackKeyAndPushPath(t *testing.T) {
	array, err := Array(2)
	if err != nil {
		t.Fatalf("Array: %v", err)
	}
	array, err = array.arrayInsert(1, Cell(fab.Uint64Value(9)))
	if err != nil {
		t.Fatalf("arrayInsert: %v", err)
	}
	result, err := Run(nil, []Op{
		{Code: OpPush, Value: array},
		{Code: OpPush, Value: Cell(fab.Uint8Value(1))},
		{Code: OpIdx, PushPath: true, Path: []Key{StackKey()}},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Stack) != 3 || result.Stack[0].Value.Kind() != StateArray {
		t.Fatalf("idxp stack = %+v", result.Stack)
	}
	assertCellUint64(t, result.Stack[1], 1)
	assertCellUint64(t, result.Stack[2], 9)
}

func TestRunInsAndRemMap(t *testing.T) {
	key := fab.Uint8Value(3)
	result, err := Run(nil, []Op{
		{Code: OpPush, Value: EmptyMap()},
		{Code: OpPush, Value: Cell(key)},
		{Code: OpPush, Value: Cell(fab.Uint64Value(12))},
		{Code: OpIns, N: 1},
		{Code: OpDup},
		{Code: OpIdx, Path: []Key{ValueKey(key)}},
	})
	if err != nil {
		t.Fatalf("Run ins: %v", err)
	}
	assertCellUint64(t, result.Stack[1], 12)
	result, err = Run(result.Stack[:1], []Op{
		{Code: OpPush, Value: Cell(key)},
		{Code: OpRem},
		{Code: OpIdx, Path: []Key{ValueKey(key)}},
	})
	if err != nil {
		t.Fatalf("Run rem: %v", err)
	}
	if result.Stack[0].Value.Kind() != StateNull {
		t.Fatalf("removed lookup kind = %d, want null", result.Stack[0].Value.Kind())
	}
}

func TestRunBoundedMerkleTree(t *testing.T) {
	tree, err := BoundedMerkleTree(2)
	if err != nil {
		t.Fatalf("BoundedMerkleTree: %v", err)
	}
	var hash [32]byte
	hash[0] = 5
	result, err := Run(nil, []Op{
		{Code: OpPush, Value: tree},
		{Code: OpPush, Value: Cell(fab.Uint64Value(1))},
		{Code: OpPush, Value: Cell(hashValue(hash))},
		{Code: OpIns, N: 1},
		{Code: OpDup},
		{Code: OpLog},
		{Code: OpDup},
		{Code: OpRoot},
		{Code: OpSwap, N: 0},
		{Code: OpIdx, Path: []Key{ValueKey(fab.Uint64Value(1))}},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Events) != 1 || result.Events[0].Kind() != StateBoundedMerkleTree {
		t.Fatalf("events = %+v", result.Events)
	}
	root, ok := result.Stack[0].Value.CellValue()
	if !ok || !root.IsFieldCanonical() {
		t.Fatalf("root = %v, %v", root, ok)
	}
	gotHash, err := valueHash(result.Stack[1].Value)
	if err != nil || gotHash != hash {
		t.Fatalf("indexed hash = %x, %v", gotHash, err)
	}
}

func assertCellUint64(t *testing.T, value VMValue, want uint64) {
	t.Helper()
	cell, ok := value.Value.CellValue()
	if !ok {
		t.Fatal("value is not a cell")
	}
	got, ok := cell.Uint64()
	if !ok || got != want {
		t.Fatalf("cell = %d, %v; want %d, true", got, ok, want)
	}
}
