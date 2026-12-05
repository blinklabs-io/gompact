// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
)

// PersistentHashSize is the byte length of a persistent hash.
const PersistentHashSize = sha256.Size

// BinaryValue is a value's canonical representation for persistent hashing.
// Implementations append bytes without a length prefix or type tag.
type BinaryValue interface {
	AppendBinary([]byte) []byte
}

// BinaryBytes is a fixed byte sequence. Its representation is the bytes
// themselves, without a length prefix.
type BinaryBytes []byte

func (value BinaryBytes) AppendBinary(dst []byte) []byte {
	return append(dst, value...)
}

// BinaryBool is a boolean encoded as one byte, zero or one.
type BinaryBool bool

func (value BinaryBool) AppendBinary(dst []byte) []byte {
	if value {
		return append(dst, 1)
	}
	return append(dst, 0)
}

// BinaryUint8 is an unsigned 8-bit integer.
type BinaryUint8 uint8

func (value BinaryUint8) AppendBinary(dst []byte) []byte {
	return append(dst, byte(value))
}

// BinaryUint16 is a little-endian unsigned 16-bit integer.
type BinaryUint16 uint16

func (value BinaryUint16) AppendBinary(dst []byte) []byte {
	return binary.LittleEndian.AppendUint16(dst, uint16(value))
}

// BinaryUint32 is a little-endian unsigned 32-bit integer.
type BinaryUint32 uint32

func (value BinaryUint32) AppendBinary(dst []byte) []byte {
	return binary.LittleEndian.AppendUint32(dst, uint32(value))
}

// BinaryUint64 is a little-endian unsigned 64-bit integer.
type BinaryUint64 uint64

func (value BinaryUint64) AppendBinary(dst []byte) []byte {
	return binary.LittleEndian.AppendUint64(dst, uint64(value))
}

// BinaryUint128 stores an unsigned 128-bit integer as low and high limbs.
type BinaryUint128 struct {
	Low  uint64
	High uint64
}

func (value BinaryUint128) AppendBinary(dst []byte) []byte {
	dst = binary.LittleEndian.AppendUint64(dst, value.Low)
	return binary.LittleEndian.AppendUint64(dst, value.High)
}

// BinaryInt8 is a two's-complement signed 8-bit integer.
type BinaryInt8 int8

func (value BinaryInt8) AppendBinary(dst []byte) []byte {
	return append(
		dst,
		byte(value),
	) // #nosec G115 -- preserves two's-complement bits
}

// BinaryInt16 is a little-endian two's-complement signed 16-bit integer.
type BinaryInt16 int16

func (value BinaryInt16) AppendBinary(dst []byte) []byte {
	return binary.LittleEndian.AppendUint16(
		dst,
		uint16(value), // #nosec G115 -- preserves two's-complement bits
	)
}

// BinaryInt32 is a little-endian two's-complement signed 32-bit integer.
type BinaryInt32 int32

func (value BinaryInt32) AppendBinary(dst []byte) []byte {
	return binary.LittleEndian.AppendUint32(
		dst,
		uint32(value), // #nosec G115 -- preserves two's-complement bits
	)
}

// BinaryInt64 is a little-endian two's-complement signed 64-bit integer.
type BinaryInt64 int64

func (value BinaryInt64) AppendBinary(dst []byte) []byte {
	return binary.LittleEndian.AppendUint64(
		dst,
		uint64(value), // #nosec G115 -- preserves two's-complement bits
	)
}

// BinaryInt128 stores a two's-complement signed 128-bit integer as low and
// high limbs.
type BinaryInt128 struct {
	Low  uint64
	High int64
}

func (value BinaryInt128) AppendBinary(dst []byte) []byte {
	dst = binary.LittleEndian.AppendUint64(dst, value.Low)
	return binary.LittleEndian.AppendUint64(
		dst,
		uint64(value.High), // #nosec G115 -- preserves two's-complement bits
	)
}

// BinaryTuple concatenates its elements without separators.
type BinaryTuple []BinaryValue

func (value BinaryTuple) AppendBinary(dst []byte) []byte {
	for _, element := range value {
		dst = element.AppendBinary(dst)
	}
	return dst
}

// PersistentHash computes the stable SHA-256 hash used for durable ledger
// identifiers.
func PersistentHash(data []byte) [PersistentHashSize]byte {
	return sha256.Sum256(data)
}

// PersistentCommit hashes opening followed by value's canonical binary
// representation.
func PersistentCommit(
	value BinaryValue,
	opening [PersistentHashSize]byte,
) [PersistentHashSize]byte {
	data := make([]byte, 0, PersistentHashSize)
	data = append(data, opening[:]...)
	data = value.AppendBinary(data)
	return PersistentHash(data)
}

// PersistentHashWriter incrementally computes a persistent hash. Its zero
// value is ready for use.
type PersistentHashWriter struct {
	digest hash.Hash
}

// NewPersistentHashWriter returns an empty persistent hash writer.
func NewPersistentHashWriter() *PersistentHashWriter {
	return &PersistentHashWriter{digest: sha256.New()}
}

func (writer *PersistentHashWriter) initialize() {
	if writer.digest == nil {
		writer.digest = sha256.New()
	}
}

// Write adds data to the hash and always returns a nil error.
func (writer *PersistentHashWriter) Write(data []byte) (int, error) {
	writer.initialize()
	return writer.digest.Write(data)
}

// Reset discards all data written so far.
func (writer *PersistentHashWriter) Reset() {
	writer.initialize()
	writer.digest.Reset()
}

// Sum returns the hash of all data written so far without changing the
// writer's state.
func (writer *PersistentHashWriter) Sum() [PersistentHashSize]byte {
	writer.initialize()
	encoded := writer.digest.Sum(nil)
	var result [PersistentHashSize]byte
	copy(result[:], encoded)
	return result
}
