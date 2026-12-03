// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

// Package serialize implements the primitive ledger-8 binary format.
package serialize

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

const globalTag = "midnight:"

var ErrInvalidEncoding = errors.New("invalid ledger encoding")

// Reader consumes fixed-width little-endian ledger values.
type Reader struct {
	data []byte
	off  int
}

// NewReader returns a reader over data.
func NewReader(data []byte) *Reader {
	return &Reader{data: data}
}

// Remaining returns the number of unread bytes.
func (r *Reader) Remaining() int {
	return len(r.data) - r.off
}

// Done rejects trailing input.
func (r *Reader) Done() error {
	if r.Remaining() != 0 {
		return fmt.Errorf("%w: %d trailing bytes", ErrInvalidEncoding, r.Remaining())
	}
	return nil
}

// Uint8 reads one byte.
func (r *Reader) Uint8() (uint8, error) {
	data, err := r.Fixed(1)
	if err != nil {
		return 0, err
	}
	return data[0], nil
}

// Bool reads a canonical boolean byte.
func (r *Reader) Bool() (bool, error) {
	value, err := r.Uint8()
	if err != nil {
		return false, err
	}
	switch value {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, fmt.Errorf("%w: boolean value %d", ErrInvalidEncoding, value)
	}
}

// Uint32 reads a little-endian uint32.
func (r *Reader) Uint32() (uint32, error) {
	data, err := r.Fixed(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(data), nil
}

// Uint64 reads a little-endian uint64.
func (r *Reader) Uint64() (uint64, error) {
	data, err := r.Fixed(8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(data), nil
}

// Fixed reads size bytes without copying them.
func (r *Reader) Fixed(size uint64) ([]byte, error) {
	if size > math.MaxInt || int(size) > r.Remaining() { // #nosec G115 -- conversion is guarded
		return nil, io.ErrUnexpectedEOF
	}
	start := r.off
	r.off += int(size) // #nosec G115 -- conversion is guarded above
	return r.data[start:r.off], nil
}

// Rest consumes and returns all unread bytes without copying them.
func (r *Reader) Rest() []byte {
	start := r.off
	r.off = len(r.data)
	return r.data[start:]
}

// Bytes reads a uint32-length-prefixed byte sequence and returns a snapshot.
func (r *Reader) Bytes() ([]byte, error) {
	length, err := r.Uint32()
	if err != nil {
		return nil, err
	}
	data, err := r.Fixed(uint64(length))
	if err != nil {
		return nil, err
	}
	result := make([]byte, len(data))
	copy(result, data)
	return result, nil
}

// Writer appends primitive ledger values to a byte buffer.
type Writer struct {
	data []byte
}

// Uint8 appends one byte.
func (w *Writer) Uint8(value uint8) {
	w.data = append(w.data, value)
}

// Bool appends a canonical boolean byte.
func (w *Writer) Bool(value bool) {
	if value {
		w.Uint8(1)
		return
	}
	w.Uint8(0)
}

// Uint32 appends a little-endian uint32.
func (w *Writer) Uint32(value uint32) {
	w.data = binary.LittleEndian.AppendUint32(w.data, value)
}

// Uint64 appends a little-endian uint64.
func (w *Writer) Uint64(value uint64) {
	w.data = binary.LittleEndian.AppendUint64(w.data, value)
}

// Fixed appends data without a length prefix.
func (w *Writer) Fixed(data []byte) {
	w.data = append(w.data, data...)
}

// Bytes appends a uint32-length-prefixed byte sequence.
func (w *Writer) Bytes(data []byte) error {
	if uint64(len(data)) > uint64(^uint32(0)) {
		return fmt.Errorf("%w: byte sequence is too large", ErrInvalidEncoding)
	}
	w.Uint32(uint32(len(data))) // #nosec G115 -- bounded above
	w.Fixed(data)
	return nil
}

// BytesValue returns a snapshot of the encoded bytes.
func (w *Writer) BytesValue() []byte {
	result := make([]byte, len(w.data))
	copy(result, w.data)
	return result
}

// Tagged prefixes payload with Midnight's global tag and a type tag.
func Tagged(tag string, payload []byte) []byte {
	result := make([]byte, 0, len(globalTag)+len(tag)+1+len(payload))
	result = append(result, globalTag...)
	result = append(result, tag...)
	result = append(result, ':')
	return append(result, payload...)
}

// Untagged validates tag and returns a snapshot of the payload.
func Untagged(data []byte, tag string) ([]byte, error) {
	prefix := []byte(globalTag + tag + ":")
	if !bytes.HasPrefix(data, prefix) {
		return nil, fmt.Errorf("%w: expected tag %q", ErrInvalidEncoding, prefix)
	}
	result := make([]byte, len(data)-len(prefix))
	copy(result, data[len(prefix):])
	return result, nil
}
