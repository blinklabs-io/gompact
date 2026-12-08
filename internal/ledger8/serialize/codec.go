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
		return fmt.Errorf(
			"%w: %d trailing bytes",
			ErrInvalidEncoding,
			r.Remaining(),
		)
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
		return false, fmt.Errorf(
			"%w: boolean value %d",
			ErrInvalidEncoding,
			value,
		)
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

// ScaleUint32 reads a canonical SCALE compact uint32.
func (r *Reader) ScaleUint32() (uint32, error) {
	data, err := r.ScaleBigInt(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(data), nil
}

// ScaleUint64 reads a canonical SCALE compact uint64.
func (r *Reader) ScaleUint64() (uint64, error) {
	data, err := r.ScaleBigInt(8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(data), nil
}

// Fixed reads size bytes without copying them.
func (r *Reader) Fixed(size uint64) ([]byte, error) {
	if size > math.MaxInt ||
		int(size) > r.Remaining() { // #nosec G115 -- conversion is guarded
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

// ScaleBytes reads a SCALE-uint32-length-prefixed byte sequence and returns a
// snapshot.
func (r *Reader) ScaleBytes() ([]byte, error) {
	length, err := r.ScaleUint32()
	if err != nil {
		return nil, err
	}
	data, err := r.Fixed(uint64(length))
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), data...), nil
}

// ScaleBigInt reads Midnight's canonical SCALE compact integer into a
// zero-padded little-endian byte string of size bytes.
func (r *Reader) ScaleBigInt(size int) ([]byte, error) {
	if size < 0 || size > 67 {
		return nil, fmt.Errorf(
			"%w: invalid SCALE integer size %d",
			ErrInvalidEncoding,
			size,
		)
	}
	first, err := r.Uint8()
	if err != nil {
		return nil, err
	}
	result := make([]byte, 67)
	switch first & 0x03 {
	case 0:
		result[0] = first >> 2
	case 1:
		second, readErr := r.Uint8()
		if readErr != nil {
			return nil, readErr
		}
		if second == 0 {
			return nil, fmt.Errorf(
				"%w: non-canonical SCALE integer",
				ErrInvalidEncoding,
			)
		}
		result[0] = first>>2 | second<<6
		result[1] = second >> 2
	case 2:
		encoded, readErr := r.Fixed(3)
		if readErr != nil {
			return nil, readErr
		}
		if encoded[1] == 0 && encoded[2] == 0 {
			return nil, fmt.Errorf(
				"%w: non-canonical SCALE integer",
				ErrInvalidEncoding,
			)
		}
		result[0] = first>>2 | encoded[0]<<6
		result[1] = encoded[0]>>2 | encoded[1]<<6
		result[2] = encoded[1]>>2 | encoded[2]<<6
		result[3] = encoded[2] >> 2
	case 3:
		length := int(first>>2) + 4
		encoded, readErr := r.Fixed(uint64(length))
		if readErr != nil {
			return nil, readErr
		}
		if encoded[length-1] == 0 || length == 4 && encoded[3] < 64 {
			return nil, fmt.Errorf(
				"%w: non-canonical SCALE integer",
				ErrInvalidEncoding,
			)
		}
		copy(result, encoded)
	}
	for _, value := range result[size:] {
		if value != 0 {
			return nil, fmt.Errorf(
				"%w: SCALE integer exceeds destination",
				ErrInvalidEncoding,
			)
		}
	}
	return result[:size], nil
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

// ScaleUint32 appends a canonical SCALE compact uint32.
func (w *Writer) ScaleUint32(value uint32) {
	w.ScaleUint64(uint64(value))
}

// ScaleUint64 appends a canonical SCALE compact uint64.
func (w *Writer) ScaleUint64(value uint64) {
	switch {
	case value < 1<<6:
		w.Uint8(uint8(value << 2))
	case value < 1<<14:
		w.Uint8(uint8(value<<2) | 1) // #nosec G115 -- low encoded byte
		w.Uint8(uint8(value >> 6))
	case value < 1<<30:
		w.Uint32(uint32(value<<2) | 2)
	default:
		occupied := 8
		for occupied > 4 && value>>(8*(occupied-1)) == 0 {
			occupied--
		}
		w.Uint8(uint8(occupied-4)<<2 | 3) // #nosec G115 -- occupied is 4..8
		for index := range occupied {
			w.Uint8(
				uint8(value >> (8 * index)),
			) // #nosec G115 -- one encoded byte
		}
	}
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

// ScaleBytes appends a SCALE-uint32-length-prefixed byte sequence.
func (w *Writer) ScaleBytes(data []byte) error {
	if uint64(len(data)) > uint64(^uint32(0)) {
		return fmt.Errorf("%w: byte sequence is too large", ErrInvalidEncoding)
	}
	w.ScaleUint32(uint32(len(data))) // #nosec G115 -- bounded above
	w.Fixed(data)
	return nil
}

// ScaleBigInt appends a canonical SCALE compact integer from a little-endian
// byte string.
func (w *Writer) ScaleBigInt(data []byte) error {
	if len(data) > 67 {
		return fmt.Errorf("%w: SCALE integer is too large", ErrInvalidEncoding)
	}
	occupied := len(data)
	for occupied > 0 && data[occupied-1] == 0 {
		occupied--
	}
	canSqueeze := occupied == 0 || data[occupied-1] < 64
	switch {
	case occupied == 0 || occupied == 1 && canSqueeze:
		var value byte
		if occupied != 0 {
			value = data[0]
		}
		w.Uint8(value << 2)
	case occupied == 1 || occupied == 2 && canSqueeze:
		var value uint16
		for index := 0; index < occupied; index++ {
			value |= uint16(data[index]) << (8 * index)
		}
		w.Uint8(byte(value<<2) | 1)
		w.Uint8(byte(value >> 6))
	case occupied <= 3 || occupied == 4 && canSqueeze:
		var value uint32
		for index := 0; index < occupied; index++ {
			value |= uint32(data[index]) << (8 * index)
		}
		encoded := value<<2 | 2
		w.Uint32(encoded)
	default:
		header := uint8(occupied - 4) // #nosec G115 -- occupied is at most 67
		w.Uint8(header<<2 | 3)
		w.Fixed(data[:occupied])
	}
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
		return nil, fmt.Errorf(
			"%w: expected tag %q",
			ErrInvalidEncoding,
			prefix,
		)
	}
	result := make([]byte, len(data)-len(prefix))
	copy(result, data[len(prefix):])
	return result, nil
}
