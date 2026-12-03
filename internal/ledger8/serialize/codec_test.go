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
	if _, err := NewReader([]byte{2}).Bool(); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("Bool error = %v", err)
	}
	if _, err := NewReader([]byte{1, 2, 3}).Uint32(); !errors.Is(err, io.ErrUnexpectedEOF) {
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
	if _, err := Untagged(encoded, "other"); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("wrong-tag error = %v", err)
	}
}
