// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
)

const AmountSize = 16

var ErrInvalidAmount = errors.New("invalid ledger-8 token amount")

// AmountFromUint64 returns a token amount from value.
func AmountFromUint64(value uint64) Amount {
	return Amount{Low: value}
}

// ParseAmount decodes a fixed-width little-endian unsigned 128-bit amount.
func ParseAmount(data []byte) (Amount, error) {
	if len(data) != AmountSize {
		return Amount{}, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidAmount,
			len(data),
			AmountSize,
		)
	}
	return Amount{
		Low:  binary.LittleEndian.Uint64(data[:8]),
		High: binary.LittleEndian.Uint64(data[8:]),
	}, nil
}

// MarshalBinary returns the canonical little-endian amount representation.
func (value Amount) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(make([]byte, 0, AmountSize)), nil
}

// IsZero reports whether value is zero.
func (value Amount) IsZero() bool {
	return value.Low == 0 && value.High == 0
}

// Compare returns -1, 0, or 1 when value is less than, equal to, or greater
// than other.
func (value Amount) Compare(other Amount) int {
	if value.High < other.High {
		return -1
	}
	if value.High > other.High {
		return 1
	}
	if value.Low < other.Low {
		return -1
	}
	if value.Low > other.Low {
		return 1
	}
	return 0
}

// Add returns value + other and reports whether the result fits in 128 bits.
func (value Amount) Add(other Amount) (Amount, bool) {
	low, carry := bits.Add64(value.Low, other.Low, 0)
	high, overflow := bits.Add64(value.High, other.High, carry)
	if overflow != 0 {
		return Amount{}, false
	}
	return Amount{Low: low, High: high}, true
}

// Sub returns value - other and reports whether the result is non-negative.
func (value Amount) Sub(other Amount) (Amount, bool) {
	low, borrow := bits.Sub64(value.Low, other.Low, 0)
	high, underflow := bits.Sub64(value.High, other.High, borrow)
	if underflow != 0 {
		return Amount{}, false
	}
	return Amount{Low: low, High: high}, true
}
