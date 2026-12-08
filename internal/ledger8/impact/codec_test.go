// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package impact

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strconv"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/fab"
)

// Golden encodings are tagged Serializable outputs from midnight-ledger
// e9107686ad4ca0d4d4a2ad88715a81465c84f8ba.
func TestOpCodecGoldenNoop(t *testing.T) {
	op := Op{Code: OpNoop, N: 0x12345678}
	want := decodeHex(
		t,
		"6d69646e696768743a696d706163742d6f705b76315d3a04001400e259d148",
	)
	assertOpRoundTrip(t, op, want)
}

func TestOpCodecGoldenPushCell(t *testing.T) {
	op := Op{Code: OpPush, Value: Cell(fab.Uint8Value(1))}
	want := decodeHex(
		t,
		"6d69646e696768743a696d706163742d6f705b76315d3a080008010104000c0f0001",
	)
	assertOpRoundTrip(t, op, want)
}

func TestOpCodecRejectsInvalidStackArgument(t *testing.T) {
	_, err := EncodeTaggedOp(Op{Code: OpDup, N: 16})
	if !errors.Is(err, ErrInvalidOperationEncoding) {
		t.Fatalf("EncodeTaggedOp error = %v", err)
	}
}

func TestOpCodecRejectsFieldAliasInCheckedState(t *testing.T) {
	modulus := []byte{
		0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
		0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
		0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33,
		0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x73,
	}
	alias, ok := fab.NewAlignedValue(
		fab.NewValue(fab.NewAtom(modulus)),
		fab.NewAlignment(fab.AtomSegment(fab.FieldAlignment())),
	)
	if !ok {
		t.Fatal("construct field alias")
	}
	_, err := EncodeTaggedOp(Op{Code: OpPush, Value: Cell(alias)})
	if !errors.Is(err, ErrInvalidOperationEncoding) {
		t.Fatalf("Push field alias error = %v", err)
	}
	if _, err := EncodeTaggedOp(Op{Code: OpPopeq, Result: alias}); err != nil {
		t.Fatalf("Popeq unchecked result: %v", err)
	}
}

func TestOpCodecGoldenPushEmptyMap(t *testing.T) {
	op := Op{Code: OpPush, Storage: true, Value: EmptyMap()}
	want := decodeHex(
		t,
		"6d69646e696768743a696d706163742d6f705b76315d3a0800040004000c0f0102",
	)
	assertOpRoundTrip(t, op, want)
}

func TestOpCodecGoldenPushArray(t *testing.T) {
	op := Op{
		Code:    OpPush,
		Storage: true,
		Value: StateValue{
			kind:  StateArray,
			array: []StateValue{Null(), Null(), Null()},
		},
	}
	want := decodeHex(
		t,
		"6d69646e696768743a696d706163742d6f705b76315d3a140004000400080104400004040000000000000000000000000008020808000808040c040c0c0f0103",
	)
	assertOpRoundTrip(t, op, want)
}

func TestOpCodecPushArray(t *testing.T) {
	array := StateValue{
		kind: StateArray,
		array: []StateValue{
			Null(),
			Null(),
			Cell(fab.Uint64Value(0)),
		},
	}
	encoded, err := EncodeTaggedOp(
		Op{Code: OpPush, Storage: true, Value: array},
	)
	if err != nil {
		t.Fatalf("EncodeTaggedOp: %v", err)
	}
	decoded, err := DecodeTaggedOp(encoded)
	if err != nil {
		t.Fatalf("DecodeTaggedOp: %v", err)
	}
	if decoded.Value.kind != StateArray || len(decoded.Value.array) != 3 {
		t.Fatalf("decoded array = %+v", decoded.Value)
	}
	cell, ok := decoded.Value.array[2].CellValue()
	if !ok {
		t.Fatal("array element 2 is not a cell")
	}
	value, ok := cell.Uint64()
	if !ok || value != 0 {
		t.Fatalf("array cell = %d, %v; want 0, true", value, ok)
	}
}

func TestOpCodecPushBlankBoundedMerkleTree(t *testing.T) {
	tree, err := BoundedMerkleTree(8)
	if err != nil {
		t.Fatalf("BoundedMerkleTree: %v", err)
	}
	encoded, err := EncodeTaggedOp(Op{Code: OpPush, Storage: true, Value: tree})
	if err != nil {
		t.Fatalf("EncodeTaggedOp: %v", err)
	}
	decoded, err := DecodeTaggedOp(encoded)
	if err != nil {
		t.Fatalf("DecodeTaggedOp: %v", err)
	}
	if decoded.Value.kind != StateBoundedMerkleTree ||
		decoded.Value.treeHeight != 8 {
		t.Fatalf("decoded tree = %+v", decoded.Value)
	}
}

func TestOpCodecRejectsPopulatedBoundedMerkleTree(t *testing.T) {
	tree, err := BoundedMerkleTree(2)
	if err != nil {
		t.Fatalf("BoundedMerkleTree: %v", err)
	}
	tree, err = tree.treeUpdate(0, [32]byte{1})
	if err != nil {
		t.Fatalf("treeUpdate: %v", err)
	}
	_, err = EncodeTaggedOp(Op{Code: OpPush, Value: tree})
	if !errors.Is(err, ErrInvalidOperationEncoding) {
		t.Fatalf("EncodeTaggedOp error = %v", err)
	}
}

func TestOpCodecPushPopulatedMap(t *testing.T) {
	inner := EmptyMap()
	var err error
	inner, err = inner.MapInsert(fab.Uint8Value(9), Cell(fab.BoolValue(true)))
	if err != nil {
		t.Fatalf("inner MapInsert: %v", err)
	}
	value := EmptyMap()
	value, err = value.MapInsert(fab.Uint8Value(2), inner)
	if err != nil {
		t.Fatalf("MapInsert inner: %v", err)
	}
	value, err = value.MapInsert(fab.Uint8Value(1), Null())
	if err != nil {
		t.Fatalf("MapInsert null: %v", err)
	}

	encoded, err := EncodeTaggedOp(
		Op{Code: OpPush, Storage: true, Value: value},
	)
	if err != nil {
		t.Fatalf("EncodeTaggedOp: %v", err)
	}
	decoded, err := DecodeTaggedOp(encoded)
	if err != nil {
		t.Fatalf("DecodeTaggedOp: %v", err)
	}
	if decoded.Value.kind != StateMap || len(decoded.Value.mapEntries) != 2 {
		t.Fatalf("decoded map = %+v", decoded.Value)
	}
	for _, key := range []fab.AlignedValue{fab.Uint8Value(1), fab.Uint8Value(2)} {
		contains, containsErr := decoded.Value.MapContains(key)
		if containsErr != nil || !contains {
			t.Fatalf("MapContains(%v) = %v, %v", key, contains, containsErr)
		}
	}
}

func TestOpCodecSupportsEveryOpcode(t *testing.T) {
	result := fab.Uint8Value(7)
	tests := []Op{
		{Code: OpNoop, N: 1},
		{Code: OpLt},
		{Code: OpEq},
		{Code: OpType},
		{Code: OpSize},
		{Code: OpNew},
		{Code: OpAnd},
		{Code: OpOr},
		{Code: OpNeg},
		{Code: OpLog},
		{Code: OpRoot},
		{Code: OpPop},
		{Code: OpPopeq, Cached: true, Result: result},
		{Code: OpAddi, Immediate: 2},
		{Code: OpSubi, Immediate: 3},
		{Code: OpPush, Storage: true, Value: Cell(result)},
		{Code: OpBranch, N: 4},
		{Code: OpJmp, N: 5},
		{Code: OpAdd},
		{Code: OpSub},
		{Code: OpConcat, Cached: true, N: 6},
		{Code: OpMember},
		{Code: OpRem, Cached: true},
		{Code: OpDup, N: 7},
		{Code: OpSwap, N: 8},
		{Code: OpIdx, Cached: true, PushPath: true, Path: []Key{StackKey()}},
		{Code: OpIns, Cached: true, N: 9},
		{Code: OpCkpt},
	}
	for _, op := range tests {
		t.Run(strconv.Itoa(int(op.Code)), func(t *testing.T) {
			encoded, err := EncodeTaggedOp(op)
			if err != nil {
				t.Fatalf("EncodeTaggedOp: %v", err)
			}
			decoded, err := DecodeTaggedOp(encoded)
			if err != nil {
				t.Fatalf("DecodeTaggedOp: %v", err)
			}
			if decoded.Code != op.Code {
				t.Fatalf("decoded opcode = %d, want %d", decoded.Code, op.Code)
			}
		})
	}
}

func TestOpCodecIdxPath(t *testing.T) {
	op := Op{
		Code:     OpIdx,
		Cached:   true,
		PushPath: true,
		Path: []Key{
			ValueKey(fab.Uint8Value(2)),
			StackKey(),
		},
	}
	encoded, err := EncodeTaggedOp(op)
	if err != nil {
		t.Fatalf("EncodeTaggedOp: %v", err)
	}
	decoded, err := DecodeTaggedOp(encoded)
	if err != nil {
		t.Fatalf("DecodeTaggedOp: %v", err)
	}
	if !decoded.Cached || !decoded.PushPath || len(decoded.Path) != 2 {
		t.Fatalf("decoded idx = %+v", decoded)
	}
	value, ok := decoded.Path[0].Value()
	if !ok {
		t.Fatal("path 0 is not a value key")
	}
	got, ok := value.Uint64()
	if !ok || got != 2 {
		t.Fatalf("path 0 = %d, %v; want 2, true", got, ok)
	}
	if decoded.Path[1].Kind() != KeyStack {
		t.Fatalf("path 1 kind = %d, want stack", decoded.Path[1].Kind())
	}
}

func assertOpRoundTrip(t *testing.T, op Op, want []byte) {
	t.Helper()
	encoded, err := EncodeTaggedOp(op)
	if err != nil {
		t.Fatalf("EncodeTaggedOp: %v", err)
	}
	if !bytes.Equal(encoded, want) {
		t.Fatalf("encoded = %x, want %x", encoded, want)
	}
	decoded, err := DecodeTaggedOp(want)
	if err != nil {
		t.Fatalf("DecodeTaggedOp: %v", err)
	}
	reencoded, err := EncodeTaggedOp(decoded)
	if err != nil {
		t.Fatalf("re-encode: %v", err)
	}
	if !bytes.Equal(reencoded, want) {
		t.Fatalf("re-encoded = %x, want %x", reencoded, want)
	}
}

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("decode vector: %v", err)
	}
	return decoded
}

func FuzzTaggedOpCodec(f *testing.F) {
	for _, op := range []Op{
		{Code: OpNoop, N: 3},
		{Code: OpPush, Storage: true, Value: Cell(fab.Uint8Value(1))},
		{Code: OpIdx, Path: []Key{StackKey()}},
	} {
		encoded, err := EncodeTaggedOp(op)
		if err != nil {
			f.Fatalf("seed EncodeTaggedOp: %v", err)
		}
		f.Add(encoded)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		op, err := DecodeTaggedOp(data)
		if err != nil {
			return
		}
		encoded, err := EncodeTaggedOp(op)
		if err != nil {
			t.Fatalf("EncodeTaggedOp: %v", err)
		}
		if !bytes.Equal(encoded, data) {
			t.Fatalf("non-canonical round trip: got %x, want %x", encoded, data)
		}
	})
}
