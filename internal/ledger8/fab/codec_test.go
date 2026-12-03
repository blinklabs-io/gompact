// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package fab

import (
	"bytes"
	"testing"
)

func TestAtomSnapshotsAndNormalizes(t *testing.T) {
	input := []byte{1, 2, 0, 0}
	atom := NewAtom(input)
	input[0] = 9

	got := atom.Bytes()
	got[1] = 9

	want := []byte{1, 2}
	if !bytes.Equal(atom.Bytes(), want) {
		t.Fatalf("atom bytes = %x, want %x", atom.Bytes(), want)
	}
}

func TestAlignmentFits(t *testing.T) {
	choiceOne := AtomFromUint64(1)
	value := NewValue(choiceOne, NewAtom([]byte{7, 8}))
	alignment := NewAlignment(OptionSegment(
		NewAlignment(AtomSegment(BytesAlignment(1))),
		NewAlignment(AtomSegment(BytesAlignment(2))),
	))
	if !alignment.Fits(value) {
		t.Fatal("valid option value did not fit")
	}

	invalidChoice := NewValue(AtomFromUint64(2), NewAtom([]byte{7, 8}))
	if alignment.Fits(invalidChoice) {
		t.Fatal("out-of-range option discriminant fit")
	}

	trailing := NewValue(choiceOne, NewAtom([]byte{7, 8}), NewAtom(nil))
	if alignment.Fits(trailing) {
		t.Fatal("value with trailing atom fit")
	}
}

func TestValueCodecGolden(t *testing.T) {
	tests := []struct {
		name  string
		value Value
		want  []byte
	}{
		{"empty", NewValue(), []byte{0x80}},
		{"zero-atom", NewValue(NewAtom(nil)), []byte{0x40}},
		{"inline-atom", NewValue(NewAtom([]byte{1})), []byte{0x01}},
		{"inline-limit", NewValue(NewAtom([]byte{31})), []byte{0x1f}},
		{"length-form", NewValue(NewAtom([]byte{32})), []byte{0x41, 0x20}},
		{
			"pair",
			NewValue(NewAtom([]byte{1}), NewAtom([]byte{2})),
			[]byte{0x82, 0x01, 0x02},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := EncodeValue(test.value)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(encoded, test.want) {
				t.Fatalf("encoded = %x, want %x", encoded, test.want)
			}
			decoded, err := DecodeValue(test.want)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !decoded.Equal(test.value) {
				t.Fatalf("decoded value does not match input")
			}
		})
	}
}

func TestAlignmentCodecGolden(t *testing.T) {
	tests := []struct {
		name      string
		alignment Alignment
		want      []byte
	}{
		{"empty", NewAlignment(), []byte{0xc0}},
		{
			"bytes",
			NewAlignment(AtomSegment(BytesAlignment(8))),
			[]byte{0x08},
		},
		{
			"compress",
			NewAlignment(AtomSegment(CompressAlignment())),
			[]byte{0x40},
		},
		{
			"field",
			NewAlignment(AtomSegment(FieldAlignment())),
			[]byte{0x41},
		},
		{
			"sequence",
			NewAlignment(
				AtomSegment(BytesAlignment(8)),
				AtomSegment(FieldAlignment()),
			),
			[]byte{0xc2, 0x08, 0x41},
		},
		{
			"option",
			NewAlignment(OptionSegment(
				NewAlignment(AtomSegment(BytesAlignment(1))),
				NewAlignment(AtomSegment(FieldAlignment())),
			)),
			[]byte{0x82, 0x01, 0x41},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := EncodeAlignment(test.alignment)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(encoded, test.want) {
				t.Fatalf("encoded = %x, want %x", encoded, test.want)
			}
			decoded, err := DecodeAlignment(test.want)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !decoded.equal(test.alignment) {
				t.Fatal("decoded alignment does not match input")
			}
		})
	}
}

func TestAlignedValueTaggedCodec(t *testing.T) {
	value, ok := NewAlignedValue(
		NewValue(NewAtom([]byte{1})),
		NewAlignment(AtomSegment(BytesAlignment(1))),
	)
	if !ok {
		t.Fatal("test value is not aligned")
	}
	encoded, err := EncodeTaggedAlignedValue(value)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	want := []byte("midnight:fab-aligned-value[v1]:")
	want = append(want, 0x01, 0x01)
	if !bytes.Equal(encoded, want) {
		t.Fatalf("encoded = %x, want %x", encoded, want)
	}
	decoded, err := DecodeTaggedAlignedValue(encoded)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !decoded.Equal(value) {
		t.Fatal("decoded aligned value does not match input")
	}
}

func TestDecodeAlignedValuePrefix(t *testing.T) {
	value := Uint64Value(42)
	encoded, err := EncodeAlignedValue(value)
	if err != nil {
		t.Fatalf("EncodeAlignedValue: %v", err)
	}
	input := append(append([]byte(nil), encoded...), 0xaa, 0xbb)
	decoded, consumed, err := DecodeAlignedValuePrefix(input)
	if err != nil {
		t.Fatalf("DecodeAlignedValuePrefix: %v", err)
	}
	if consumed != len(encoded) || !decoded.Equal(value) {
		t.Fatalf("decoded = %+v, consumed = %d; want value, %d", decoded, consumed, len(encoded))
	}
}

func TestAlignedValueFieldCanonicality(t *testing.T) {
	modulus := []byte{
		0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
		0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
		0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33,
		0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x73,
	}
	field := NewAlignment(AtomSegment(FieldAlignment()))
	canonicalBytes := append([]byte(nil), modulus...)
	canonicalBytes[0]--
	canonical, ok := NewAlignedValue(
		NewValue(NewAtom(canonicalBytes)),
		field,
	)
	if !ok || !canonical.IsFieldCanonical() {
		t.Fatal("field modulus minus one should be canonical")
	}
	alias, ok := NewAlignedValue(NewValue(NewAtom(modulus)), field)
	if !ok {
		t.Fatal("unchecked field value should fit the FAB alignment")
	}
	if alias.IsFieldCanonical() {
		t.Fatal("field modulus should not be canonical")
	}
}

func TestDecodeRejectsNonCanonicalEncodings(t *testing.T) {
	invalidValues := [][]byte{
		{0x00},             // zero must use the length form
		{0x41, 0x01},       // small atom must use the inline form
		{0x41, 0x00},       // atoms cannot end in zero
		{0x81, 0x01},       // singleton values do not use sequence form
		{0x21, 0x00, 0x01}, // overlong flagged integer
		{0x01, 0x01},       // trailing input
	}
	for _, data := range invalidValues {
		if _, err := DecodeValue(data); err == nil {
			t.Fatalf("DecodeValue(%x) succeeded", data)
		}
	}

	invalidAlignments := [][]byte{
		{0xc1, 0x01}, // singleton alignment does not use sequence form
		{0x42},       // unknown special alignment atom
		{0x01, 0x01}, // trailing input
	}
	for _, data := range invalidAlignments {
		if _, err := DecodeAlignment(data); err == nil {
			t.Fatalf("DecodeAlignment(%x) succeeded", data)
		}
	}
}

func FuzzValueCodec(f *testing.F) {
	f.Add([]byte{0x40})
	f.Add([]byte{0x82, 0x01, 0x02})
	f.Add([]byte{0x41, 0x20})
	f.Fuzz(func(t *testing.T, data []byte) {
		value, err := DecodeValue(data)
		if err != nil {
			return
		}
		encoded, err := EncodeValue(value)
		if err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		if !bytes.Equal(encoded, data) {
			t.Fatalf("non-canonical round trip: got %x, want %x", encoded, data)
		}
	})
}

func FuzzAlignmentCodec(f *testing.F) {
	f.Add([]byte{0xc0})
	f.Add([]byte{0xc2, 0x08, 0x41})
	f.Add([]byte{0x82, 0x01, 0x41})
	f.Fuzz(func(t *testing.T, data []byte) {
		alignment, err := DecodeAlignment(data)
		if err != nil {
			return
		}
		encoded, err := EncodeAlignment(alignment)
		if err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		if !bytes.Equal(encoded, data) {
			t.Fatalf("non-canonical round trip: got %x, want %x", encoded, data)
		}
	})
}
