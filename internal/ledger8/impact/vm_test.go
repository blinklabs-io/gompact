// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package impact

import (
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

func TestRunRejectsUnsupportedOperation(t *testing.T) {
	_, err := Run(nil, []Op{{Code: OpLog, Value: Null()}})
	if !errors.Is(err, ErrRanOffStack) {
		t.Fatalf("empty-stack log error = %v", err)
	}
	_, err = Run(
		[]VMValue{{Strength: Strong, Value: Null()}},
		[]Op{{Code: OpLog}},
	)
	if !errors.Is(err, ErrUnsupportedOperation) {
		t.Fatalf("log error = %v", err)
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
