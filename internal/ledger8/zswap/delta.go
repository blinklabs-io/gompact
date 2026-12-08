// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

// Package zswap implements Ledger-8 shielded transfer structures.
package zswap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"sort"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

const (
	SignedAmountSize = 16
	DeltaSize        = coin.IdentifierSize + SignedAmountSize
)

var ErrInvalidDelta = errors.New("invalid ledger-8 Zswap delta")

// SignedAmount stores a two's-complement signed 128-bit quantity as low and
// high limbs.
type SignedAmount struct {
	Low  uint64
	High int64
}

// SignedAmountFromInt64 sign-extends value to 128 bits.
func SignedAmountFromInt64(value int64) SignedAmount {
	high := int64(0)
	if value < 0 {
		high = -1
	}
	return SignedAmount{
		Low:  uint64(value),
		High: high,
	} // #nosec G115 -- sign extension
}

// MaxSignedAmount returns the largest signed 128-bit value.
func MaxSignedAmount() SignedAmount {
	return SignedAmount{Low: math.MaxUint64, High: math.MaxInt64}
}

// MinSignedAmount returns the smallest signed 128-bit value.
func MinSignedAmount() SignedAmount {
	return SignedAmount{High: math.MinInt64}
}

// IsZero reports whether value is zero.
func (value SignedAmount) IsZero() bool {
	return value.Low == 0 && value.High == 0
}

// Compare returns -1, 0, or 1 according to value's signed ordering.
func (value SignedAmount) Compare(other SignedAmount) int {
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

// AddSaturating adds other and clamps signed overflow to the 128-bit bounds.
func (value SignedAmount) AddSaturating(other SignedAmount) SignedAmount {
	result, ok := value.AddChecked(other)
	if ok {
		return result
	}
	if value.High < 0 {
		return MinSignedAmount()
	}
	return MaxSignedAmount()
}

// AddChecked adds other and reports whether the result fits in signed 128
// bits.
func (value SignedAmount) AddChecked(other SignedAmount) (SignedAmount, bool) {
	low, carry := bits.Add64(value.Low, other.Low, 0)
	highBits, _ := bits.Add64(
		uint64(value.High), // #nosec G115 -- preserves two's-complement bits
		uint64(other.High), // #nosec G115 -- preserves two's-complement bits
		carry,
	)
	high := int64(highBits) // #nosec G115 -- restores two's-complement bits
	valueNegative := value.High < 0
	otherNegative := other.High < 0
	resultNegative := high < 0
	if valueNegative == otherNegative && resultNegative != valueNegative {
		return SignedAmount{}, false
	}
	return SignedAmount{Low: low, High: high}, true
}

// SubChecked subtracts other and reports whether the result fits in signed
// 128 bits.
func (value SignedAmount) SubChecked(other SignedAmount) (SignedAmount, bool) {
	low, borrow := bits.Sub64(value.Low, other.Low, 0)
	highBits, _ := bits.Sub64(
		uint64(value.High), // #nosec G115 -- preserves two's-complement bits
		uint64(other.High), // #nosec G115 -- preserves two's-complement bits
		borrow,
	)
	high := int64(highBits) // #nosec G115 -- restores two's-complement bits
	valueNegative := value.High < 0
	otherNegative := other.High < 0
	resultNegative := high < 0
	if valueNegative != otherNegative && resultNegative != valueNegative {
		return SignedAmount{}, false
	}
	return SignedAmount{Low: low, High: high}, true
}

// IsNegative reports whether value is below zero.
func (value SignedAmount) IsNegative() bool {
	return value.High < 0
}

// UnsignedAbs returns the unsigned magnitude of value.
func (value SignedAmount) UnsignedAbs() coin.Amount {
	if !value.IsNegative() {
		high := uint64(value.High) // #nosec G115 -- value is non-negative
		return coin.Amount{Low: value.Low, High: high}
	}
	low := ^value.Low + 1
	// Conversion preserves the two's-complement bits before negation.
	highBits := uint64(value.High) // #nosec G115
	high := ^highBits
	if low == 0 {
		high++
	}
	return coin.Amount{Low: low, High: high}
}

// AppendBinary appends the canonical little-endian two's-complement encoding.
func (value SignedAmount) AppendBinary(dst []byte) []byte {
	return ledgercrypto.BinaryInt128{
		Low:  value.Low,
		High: value.High,
	}.AppendBinary(dst)
}

// ParseSignedAmount decodes a strictly sized signed 128-bit quantity.
func ParseSignedAmount(data []byte) (SignedAmount, error) {
	if len(data) != SignedAmountSize {
		return SignedAmount{}, fmt.Errorf(
			"%w: signed amount has %d bytes, want %d",
			ErrInvalidDelta,
			len(data),
			SignedAmountSize,
		)
	}
	return SignedAmount{
		Low: binary.LittleEndian.Uint64(data[:8]),
		High: int64( // #nosec G115 -- decodes two's-complement bits
			binary.LittleEndian.Uint64(data[8:]),
		),
	}, nil
}

// Delta is one shielded token's net value in a Zswap offer.
type Delta struct {
	TokenType coin.ShieldedTokenType
	Value     SignedAmount
}

// AppendBinary appends the canonical delta representation.
func (value Delta) AppendBinary(dst []byte) []byte {
	dst = value.TokenType.AppendBinary(dst)
	return value.Value.AppendBinary(dst)
}

// MarshalBinary returns the canonical delta representation.
func (value Delta) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(make([]byte, 0, DeltaSize)), nil
}

// ParseDelta decodes a strictly sized Zswap delta.
func ParseDelta(data []byte) (Delta, error) {
	if len(data) != DeltaSize {
		return Delta{}, fmt.Errorf(
			"%w: delta has %d bytes, want %d",
			ErrInvalidDelta,
			len(data),
			DeltaSize,
		)
	}
	tokenType, err := coin.ParseShieldedTokenType(data[:coin.IdentifierSize])
	if err != nil {
		return Delta{}, fmt.Errorf("%w: %w", ErrInvalidDelta, err)
	}
	value, err := ParseSignedAmount(data[coin.IdentifierSize:])
	if err != nil {
		return Delta{}, err
	}
	return Delta{TokenType: tokenType, Value: value}, nil
}

// NormalizeDeltas combines duplicate token types in input order with
// saturating arithmetic, drops zero balances, and sorts by token identifier.
func NormalizeDeltas(input []Delta) []Delta {
	values := make(map[coin.ShieldedTokenType]SignedAmount, len(input))
	for _, delta := range input {
		values[delta.TokenType] = values[delta.TokenType].AddSaturating(
			delta.Value,
		)
	}
	result := make([]Delta, 0, len(values))
	for tokenType, value := range values {
		if !value.IsZero() {
			result = append(result, Delta{TokenType: tokenType, Value: value})
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return bytes.Compare(result[i].TokenType[:], result[j].TokenType[:]) < 0
	})
	return result
}
