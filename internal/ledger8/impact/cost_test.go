// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package impact

import (
	"errors"
	"math"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/fab"
	"github.com/blinklabs-io/gompact/internal/ledger8/storage"
)

func TestCostArithmeticSaturates(t *testing.T) {
	if got := CostDuration(math.MaxUint64).add(1); got != CostDuration(
		math.MaxUint64,
	) {
		t.Fatalf("saturating add = %d", got)
	}
	if got := CostDuration(math.MaxUint64).mul(2); got != CostDuration(
		math.MaxUint64,
	) {
		t.Fatalf("saturating multiply = %d", got)
	}
	cost := RunningCost{
		ReadTime:     CostDuration(math.MaxUint64),
		ComputeTime:  CostDuration(math.MaxUint64),
		BytesWritten: math.MaxUint64,
		BytesDeleted: math.MaxUint64,
	}.add(RunningCost{
		ReadTime:     1,
		ComputeTime:  1,
		BytesWritten: 1,
		BytesDeleted: 1,
	})
	if cost.ReadTime != CostDuration(math.MaxUint64) ||
		cost.ComputeTime != CostDuration(math.MaxUint64) ||
		cost.BytesWritten != math.MaxUint64 ||
		cost.BytesDeleted != math.MaxUint64 {
		t.Fatalf("saturated cost = %+v", cost)
	}
}

func TestRunWithCostEnforcesComputeLimit(t *testing.T) {
	model := CostModel{NoopConstant: 10, NoopCoeffArg: 3}
	result, err := RunWithCost(nil, []Op{{Code: OpNoop, N: 4}}, nil, model)
	if err != nil {
		t.Fatalf("RunWithCost: %v", err)
	}
	if result.GasCost != (RunningCost{ComputeTime: 22}) {
		t.Fatalf("gas cost = %+v, want 22 compute", result.GasCost)
	}
	limit := RunningCost{ComputeTime: 21}
	_, err = RunWithCost(nil, []Op{{Code: OpNoop, N: 4}}, &limit, model)
	if !errors.Is(err, ErrOutOfGas) {
		t.Fatalf("limit error = %v", err)
	}
	limit.ComputeTime = 22
	if _, err := RunWithCost(nil, []Op{{Code: OpNoop, N: 4}}, &limit, model); err != nil {
		t.Fatalf("exact-limit run: %v", err)
	}
}

func TestRunUsesInitialCostModel(t *testing.T) {
	result, err := Run(nil, []Op{{Code: OpNoop, N: 2}})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.GasCost.ComputeTime != 58_049 {
		t.Fatalf("noop compute = %d, want 58049", result.GasCost.ComputeTime)
	}
	initial := InitialCostModel()
	if initial.ReadTimeBatched4K != 2_000_000 ||
		initial.ReadTimeSynchronous4K != 85_000_000 {
		t.Fatalf("initial read costs = %+v", initial)
	}
}

func TestRunLogChargesStorageChurn(t *testing.T) {
	model := CostModel{LogNullConstant: 7, LogNullCoeffValueSize: 5}
	result, err := RunWithCost(
		[]VMValue{{Strength: Strong, Value: Null()}},
		[]Op{{Code: OpLog}},
		nil,
		model,
	)
	if err != nil {
		t.Fatalf("RunWithCost: %v", err)
	}
	const logSize = 33
	want := RunningCost{
		ComputeTime:  7 + 5*logSize,
		BytesWritten: logSize,
		BytesDeleted: logSize,
	}
	if result.GasCost != want {
		t.Fatalf("log gas = %+v, want %+v", result.GasCost, want)
	}
}

func TestRunUncachedIdxChargesContainerAndValueReads(t *testing.T) {
	array, err := Array(1)
	if err != nil {
		t.Fatalf("Array: %v", err)
	}
	model := CostModel{
		IdxArray:              7,
		ReadTimeBatched4K:     10,
		ReadTimeSynchronous4K: 100,
	}
	program := []Op{{Code: OpIdx, Path: []Key{ValueKey(fab.Uint8Value(0))}}}
	initial := []VMValue{{Strength: Strong, Value: array}}
	result, err := RunWithCost(initial, program, nil, model)
	if err != nil {
		t.Fatalf("RunWithCost: %v", err)
	}
	want := RunningCost{ReadTime: 200, ComputeTime: 207}
	if result.GasCost != want {
		t.Fatalf("idx gas = %+v, want %+v", result.GasCost, want)
	}
	limit := RunningCost{ReadTime: 199, ComputeTime: 207}
	_, err = RunWithCost(initial, program, &limit, model)
	if !errors.Is(err, ErrOutOfGas) {
		t.Fatalf("read limit error = %v", err)
	}
}

func TestReadCostRoundsToStorageBlocks(t *testing.T) {
	model := CostModel{ReadTimeBatched4K: 10, ReadTimeSynchronous4K: 100}
	for _, test := range []struct {
		name        string
		size        uint64
		synchronous bool
		want        RunningCost
	}{
		{name: "empty synchronous", synchronous: true, want: RunningCost{ReadTime: 100, ComputeTime: 100}},
		{name: "one block synchronous", size: 4096, synchronous: true, want: RunningCost{ReadTime: 100, ComputeTime: 100}},
		{name: "two blocks synchronous", size: 4097, synchronous: true, want: RunningCost{ReadTime: 110, ComputeTime: 110}},
		{name: "three blocks batched", size: 8193, want: RunningCost{ReadTime: 30}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := model.readCell(test.size, test.synchronous); got != test.want {
				t.Fatalf("read cost = %+v, want %+v", got, test.want)
			}
		})
	}
}

func TestIdxKeyCostUsesSerializedState(t *testing.T) {
	key := fab.Uint8Value(3)
	value := Cell(fab.Uint64Value(12))
	container, err := EmptyMap().MapInsert(key, value)
	if err != nil {
		t.Fatalf("MapInsert: %v", err)
	}
	rawKey, err := fab.EncodeAlignedValue(key)
	if err != nil {
		t.Fatalf("EncodeAlignedValue: %v", err)
	}
	// A cell state graph has a two-node vector: an aligned-value leaf and a
	// one-child state root. All lengths and the child index fit one-byte SCALE.
	keyStateSize := uint64(len(rawKey) + 7)
	model := CostModel{IdxMapConstant: 1, IdxMapCoeffKeySize: 2}
	result, err := RunWithCost(
		[]VMValue{{Strength: Weak, Value: container}},
		[]Op{{Code: OpIdx, Path: []Key{ValueKey(key)}}},
		nil,
		model,
	)
	if err != nil {
		t.Fatalf("RunWithCost: %v", err)
	}
	want := CostDuration(1 + 2*keyStateSize)
	if result.GasCost.ComputeTime != want {
		t.Fatalf("idx compute = %d, want %d", result.GasCost.ComputeTime, want)
	}
}

func TestSerializedGraphSizeUsesScaleIntegers(t *testing.T) {
	graph, err := storage.NewGraph([]storage.Node{
		{Data: []byte{1, 2}},
		{Children: []uint64{0}, Data: []byte{3}},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	if got := serializedGraphSize(graph); got != 9 {
		t.Fatalf("serialized graph size = %d, want 9", got)
	}
	for value, want := range map[uint64]uint64{
		0: 1, 63: 1, 64: 2, 16_383: 2, 16_384: 4,
		1<<30 - 1: 4, 1 << 30: 5, math.MaxUint64: 9,
	} {
		if got := compactUintSize(value); got != want {
			t.Errorf("compact size %d = %d, want %d", value, got, want)
		}
	}
}
