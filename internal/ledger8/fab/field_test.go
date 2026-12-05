// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package fab

import (
	"encoding/hex"
	"errors"
	"testing"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestAlignedValueFieldElementsRustVector(t *testing.T) {
	alignment := NewAlignment(
		AtomSegment(BytesAlignment(40)),
		AtomSegment(CompressAlignment()),
		AtomSegment(FieldAlignment()),
		OptionSegment(
			NewAlignment(AtomSegment(BytesAlignment(1))),
			NewAlignment(
				AtomSegment(BytesAlignment(4)),
				AtomSegment(BytesAlignment(35)),
			),
		),
	)
	bytesValue := make([]byte, 35)
	for index := range bytesValue {
		bytesValue[index] = byte(index + 1)
	}
	value, ok := NewAlignedValue(
		NewValue(
			NewAtom(bytesValue),
			NewAtom([]byte("abc")),
			NewAtom([]byte{5}),
			AtomFromUint64(0),
			NewAtom([]byte{9}),
		),
		alignment,
	)
	if !ok {
		t.Fatal("construct reference aligned value")
	}
	fields, err := value.FieldElements()
	if err != nil {
		t.Fatalf("FieldElements(): %v", err)
	}
	want := []string{
		"0400000000000000000000000000000000000000000000000000000000000000",
		"2800000000000000000000000000000000000000000000000000000000000000",
		"00000000fffffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73",
		"fffffffffefffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73",
		"fefffffffefffffffe5bfeff02a4bd5305d8a10908d83933487d9d2953a7ed73",
		"0200000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"0200000000000000000000000000000000000000000000000000000000000000",
		"0400000000000000000000000000000000000000000000000000000000000000",
		"2300000000000000000000000000000000000000000000000000000000000000",
		"2021222300000000000000000000000000000000000000000000000000000000",
		"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00",
		"ed781c2d244082c6845c0bf8fb2606f46ee727c3dac8ba2ab4a4071c2f02c70b",
		"0500000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0900000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000000",
	}
	if len(fields) != len(want) {
		t.Fatalf("field count = %d, want %d", len(fields), len(want))
	}
	for index, field := range fields {
		if got := fabFieldHex(field); got != want[index] {
			t.Fatalf("field %d = %s, want %s", index, got, want[index])
		}
	}
	valueFields, err := value.ValueFieldElements()
	if err != nil {
		t.Fatalf("ValueFieldElements(): %v", err)
	}
	if len(valueFields) != 8 {
		t.Fatalf("value field count = %d, want 8", len(valueFields))
	}
	for index, field := range valueFields {
		if got := fabFieldHex(field); got != want[index+11] {
			t.Fatalf("value field %d = %s, want %s", index, got, want[index+11])
		}
	}
}

func TestAlignedValueFieldElementsRejectNonCanonicalField(t *testing.T) {
	value, ok := NewAlignedValue(
		NewValue(NewAtom(blsScalarModulusLE[:])),
		NewAlignment(AtomSegment(FieldAlignment())),
	)
	if !ok {
		t.Fatal("construct field-aligned value")
	}
	if _, err := value.FieldElements(); !errors.Is(
		err,
		ErrInvalidFieldRepresentation,
	) {
		t.Fatalf("FieldElements() error = %v", err)
	}
}

func TestEmptyCompressedAtomIsZero(t *testing.T) {
	value, ok := NewAlignedValue(
		NewValue(NewAtom(nil)),
		NewAlignment(AtomSegment(CompressAlignment())),
	)
	if !ok {
		t.Fatal("construct compressed value")
	}
	fields, err := value.ValueFieldElements()
	if err != nil || len(fields) != 1 || !fields[0].IsZero() {
		t.Fatalf("ValueFieldElements() = %v, %v", fields, err)
	}
}

func fabFieldHex(value blsfr.Element) string {
	encoded := ledgercrypto.FieldLittleEndian(value)
	result := make([]byte, blsfr.Bytes)
	copy(result, encoded)
	return hex.EncodeToString(result)
}
