// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package serialize

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestPrimitiveCodec(t *testing.T) {
	var writer Writer
	writer.Uint8(7)
	writer.Bool(true)
	writer.Uint32(0x12345678)
	writer.Uint64(0x0123456789abcdef)
	if err := writer.Bytes([]byte{1, 2, 3}); err != nil {
		t.Fatalf("Bytes: %v", err)
	}

	reader := NewReader(writer.BytesValue())
	if got, err := reader.Uint8(); err != nil || got != 7 {
		t.Fatalf("Uint8 = %d, %v; want 7, nil", got, err)
	}
	if got, err := reader.Bool(); err != nil || !got {
		t.Fatalf("Bool = %v, %v; want true, nil", got, err)
	}
	if got, err := reader.Uint32(); err != nil || got != 0x12345678 {
		t.Fatalf("Uint32 = %x, %v", got, err)
	}
	if got, err := reader.Uint64(); err != nil || got != 0x0123456789abcdef {
		t.Fatalf("Uint64 = %x, %v", got, err)
	}
	got, err := reader.Bytes()
	if err != nil || !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Fatalf("Bytes = %x, %v", got, err)
	}
	if err := reader.Done(); err != nil {
		t.Fatalf("Done: %v", err)
	}
}

func TestReaderRejectsMalformedValues(t *testing.T) {
	if _, err := NewReader([]byte{2}).Bool(); !errors.Is(
		err,
		ErrInvalidEncoding,
	) {
		t.Fatalf("Bool error = %v", err)
	}
	if _, err := NewReader([]byte{1, 2, 3}).Uint32(); !errors.Is(
		err,
		io.ErrUnexpectedEOF,
	) {
		t.Fatalf("Uint32 error = %v", err)
	}
	if err := NewReader([]byte{1}).Done(); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("Done error = %v", err)
	}
}

func TestTaggedCodec(t *testing.T) {
	encoded := Tagged("test[v1]", []byte{1, 2})
	want := []byte("midnight:test[v1]:\x01\x02")
	if !bytes.Equal(encoded, want) {
		t.Fatalf("Tagged = %x, want %x", encoded, want)
	}
	payload, err := Untagged(encoded, "test[v1]")
	if err != nil {
		t.Fatalf("Untagged: %v", err)
	}
	if !bytes.Equal(payload, []byte{1, 2}) {
		t.Fatalf("payload = %x", payload)
	}
	if _, err := Untagged(encoded, "other"); !errors.Is(
		err,
		ErrInvalidEncoding,
	) {
		t.Fatalf("wrong-tag error = %v", err)
	}
}

func TestScaleBigIntRoundTrip(t *testing.T) {
	testCases := [][]byte{
		{},
		{0x3f},
		{0x40},
		{0xff, 0x3f},
		{0x00, 0x40},
		{0xff, 0xff, 0xff, 0x3f},
		{0x00, 0x00, 0x00, 0x40},
		{1, 2, 3, 4, 5},
	}
	for _, testCase := range testCases {
		var writer Writer
		if err := writer.ScaleBigInt(testCase); err != nil {
			t.Fatalf("ScaleBigInt(%x): %v", testCase, err)
		}
		reader := NewReader(writer.BytesValue())
		decoded, err := reader.ScaleBigInt(max(len(testCase), 1))
		if err != nil {
			t.Fatalf("decode ScaleBigInt(%x): %v", testCase, err)
		}
		want := make([]byte, max(len(testCase), 1))
		copy(want, testCase)
		if !bytes.Equal(decoded, want) {
			t.Fatalf("ScaleBigInt(%x) = %x", testCase, decoded)
		}
		if err := reader.Done(); err != nil {
			t.Fatalf("ScaleBigInt(%x) trailing data: %v", testCase, err)
		}
	}
}

func TestScaleBigIntRejectsMalformedValues(t *testing.T) {
	for _, encoded := range [][]byte{
		{1, 0},
		{2, 0, 0, 0},
		{3, 1, 2, 0, 0},
		{7, 1, 2, 3, 0, 0},
	} {
		if _, err := NewReader(encoded).ScaleBigInt(8); !errors.Is(
			err,
			ErrInvalidEncoding,
		) {
			t.Fatalf("ScaleBigInt(%x) error = %v", encoded, err)
		}
	}
	if _, err := NewReader([]byte{3, 1, 2, 3, 4}).ScaleBigInt(3); !errors.Is(
		err,
		ErrInvalidEncoding,
	) {
		t.Fatalf("oversized ScaleBigInt error = %v", err)
	}
	var writer Writer
	if err := writer.ScaleBigInt(make([]byte, 68)); !errors.Is(
		err,
		ErrInvalidEncoding,
	) {
		t.Fatalf("large ScaleBigInt error = %v", err)
	}
}

func TestScaleUnsignedCodec(t *testing.T) {
	for value, want := range map[uint64][]byte{
		0:          {0x00},
		63:         {0xfc},
		64:         {0x01, 0x01},
		16_383:     {0xfd, 0xff},
		16_384:     {0x02, 0x00, 0x01, 0x00},
		1<<30 - 1:  {0xfe, 0xff, 0xff, 0xff},
		1 << 30:    {0x03, 0x00, 0x00, 0x00, 0x40},
		^uint64(0): {0x13, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	} {
		var writer Writer
		writer.ScaleUint64(value)
		if got := writer.BytesValue(); !bytes.Equal(got, want) {
			t.Errorf("ScaleUint64(%d) = %x, want %x", value, got, want)
		}
		reader := NewReader(want)
		got, err := reader.ScaleUint64()
		if err != nil || got != value {
			t.Errorf(
				"read ScaleUint64(%x) = %d, %v; want %d",
				want,
				got,
				err,
				value,
			)
		}
	}

	var writer Writer
	writer.ScaleUint32(^uint32(0))
	reader := NewReader(writer.BytesValue())
	if got, err := reader.ScaleUint32(); err != nil || got != ^uint32(0) {
		t.Fatalf("ScaleUint32 maximum = %d, %v", got, err)
	}

	writer = Writer{}
	if err := writer.ScaleBytes([]byte{1, 2, 3}); err != nil {
		t.Fatalf("ScaleBytes: %v", err)
	}
	if got := writer.BytesValue(); !bytes.Equal(got, []byte{0x0c, 1, 2, 3}) {
		t.Fatalf("ScaleBytes = %x", got)
	}
	decoded, err := NewReader(writer.BytesValue()).ScaleBytes()
	if err != nil || !bytes.Equal(decoded, []byte{1, 2, 3}) {
		t.Fatalf("read ScaleBytes = %x, %v", decoded, err)
	}
}
