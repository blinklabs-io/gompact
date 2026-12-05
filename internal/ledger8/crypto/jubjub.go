// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	jubjub "github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
)

const JubjubEncodingSize = blsfr.Bytes

var (
	ErrInvalidJubjubPoint  = errors.New("invalid ledger-8 Jubjub point")
	ErrInvalidJubjubScalar = errors.New("invalid ledger-8 Jubjub scalar")
	jubjubScalarOrder      = func() *big.Int {
		order := jubjub.GetEdwardsCurve().Order
		return new(big.Int).Set(&order)
	}()
)

// JubjubPoint is a point in Midnight's embedded prime-order subgroup. Its zero
// value is the group identity.
type JubjubPoint struct {
	point jubjub.PointAffine
}

// JubjubScalar is a canonical little-endian scalar for the embedded subgroup.
type JubjubScalar [JubjubEncodingSize]byte

func jubjubIdentityAffine() jubjub.PointAffine {
	var result jubjub.PointAffine
	result.X.SetZero()
	result.Y.SetOne()
	return result
}

func (value JubjubPoint) affine() jubjub.PointAffine {
	if !value.point.IsOnCurve() {
		return jubjubIdentityAffine()
	}
	return value.point
}

// ParseJubjubPoint decodes Midnight's little-endian compressed point format,
// validates the curve equation, and requires prime-subgroup membership.
func ParseJubjubPoint(data []byte) (JubjubPoint, error) {
	if len(data) != JubjubEncodingSize {
		return JubjubPoint{}, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidJubjubPoint,
			len(data),
			JubjubEncodingSize,
		)
	}
	var encoded [JubjubEncodingSize]byte
	copy(encoded[:], data)
	parity := encoded[len(encoded)-1] >> 7
	encoded[len(encoded)-1] &= 0x7f
	var canonical [JubjubEncodingSize]byte
	for index := range encoded {
		canonical[len(canonical)-1-index] = encoded[index]
	}
	var y blsfr.Element
	if err := y.SetBytesCanonical(canonical[:]); err != nil {
		return JubjubPoint{}, fmt.Errorf(
			"%w: non-canonical y-coordinate: %w",
			ErrInvalidJubjubPoint,
			err,
		)
	}
	var point jubjub.PointAffine
	if _, err := point.SetBytes(encoded[:]); err != nil {
		return JubjubPoint{}, fmt.Errorf("%w: %w", ErrInvalidJubjubPoint, err)
	}
	x := point.X.Bytes()
	if x[len(x)-1]&1 != parity {
		point.X.Neg(&point.X)
	}
	if point.X.IsZero() && parity != 0 {
		return JubjubPoint{}, fmt.Errorf(
			"%w: non-canonical identity sign",
			ErrInvalidJubjubPoint,
		)
	}
	if !point.IsOnCurve() || !point.IsInSubGroup() {
		return JubjubPoint{}, fmt.Errorf(
			"%w: point is outside the prime subgroup",
			ErrInvalidJubjubPoint,
		)
	}
	return JubjubPoint{point: point}, nil
}

// JubjubIdentity returns the group identity.
func JubjubIdentity() JubjubPoint {
	return JubjubPoint{point: jubjubIdentityAffine()}
}

// JubjubGenerator returns Midnight's embedded subgroup generator.
func JubjubGenerator() JubjubPoint {
	const encoded = "\xcb\x55\x0c\xd5\x38\xea\x0c\xc1" +
		"\x13\x84\x80\x40\x8e\x6e\xaa\xb9" +
		"\xb3\x6c\x61\x3f\x0d\xd3\xf7\x78" +
		"\x4f\xdb\x6e\xea\x83\x7b\x13\xd7"
	result, err := ParseJubjubPoint([]byte(encoded))
	if err != nil {
		panic("invalid static Midnight Jubjub generator")
	}
	return result
}

// Bytes returns Midnight's compressed point encoding, whose sign bit is the
// least significant bit of the little-endian x-coordinate.
func (value JubjubPoint) Bytes() [JubjubEncodingSize]byte {
	point := value.affine()
	y := point.Y.Bytes()
	var result [JubjubEncodingSize]byte
	for index := range y {
		result[index] = y[len(y)-1-index]
	}
	x := point.X.Bytes()
	result[len(result)-1] |= (x[len(x)-1] & 1) << 7
	return result
}

// Equal reports whether value and other are the same group point.
func (value JubjubPoint) Equal(other JubjubPoint) bool {
	left := value.affine()
	right := other.affine()
	return left.Equal(&right)
}

// IsIdentity reports whether value is the group identity.
func (value JubjubPoint) IsIdentity() bool {
	point := value.affine()
	return point.IsZero()
}

// Coordinates returns affine coordinates, or false for the identity.
func (value JubjubPoint) Coordinates() (blsfr.Element, blsfr.Element, bool) {
	point := value.affine()
	if point.IsZero() {
		return blsfr.Element{}, blsfr.Element{}, false
	}
	return point.X, point.Y, true
}

// Add returns value plus other.
func (value JubjubPoint) Add(other JubjubPoint) JubjubPoint {
	left := value.affine()
	right := other.affine()
	var result jubjub.PointAffine
	result.Add(&left, &right)
	return JubjubPoint{point: result}
}

// Neg returns the additive inverse of value.
func (value JubjubPoint) Neg() JubjubPoint {
	point := value.affine()
	var result jubjub.PointAffine
	result.Neg(&point)
	return JubjubPoint{point: result}
}

// Sub returns value minus other.
func (value JubjubPoint) Sub(other JubjubPoint) JubjubPoint {
	return value.Add(other.Neg())
}

// ScalarMul multiplies value by scalar.
func (value JubjubPoint) ScalarMul(scalar JubjubScalar) JubjubPoint {
	point := value.affine()
	var extended, resultExtended jubjub.PointExtended
	extended.FromAffine(&point)
	resultExtended.ScalarMultiplication(&extended, scalar.bigInt())
	var result jubjub.PointAffine
	result.FromExtended(&resultExtended)
	return JubjubPoint{point: result}
}

// ParseJubjubScalar decodes a canonical little-endian subgroup scalar.
func ParseJubjubScalar(data []byte) (JubjubScalar, error) {
	if len(data) != JubjubEncodingSize {
		return JubjubScalar{}, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidJubjubScalar,
			len(data),
			JubjubEncodingSize,
		)
	}
	var result JubjubScalar
	copy(result[:], data)
	if result.bigInt().Cmp(jubjubScalarOrder) >= 0 {
		return JubjubScalar{}, fmt.Errorf(
			"%w: scalar is outside the subgroup field",
			ErrInvalidJubjubScalar,
		)
	}
	return result, nil
}

// JubjubScalarFromUint64 returns scalar value.
func JubjubScalarFromUint64(value uint64) JubjubScalar {
	var result JubjubScalar
	binary.LittleEndian.PutUint64(result[:8], value)
	return result
}

// JubjubScalarFromUniform reduces a 64-byte little-endian value into the
// embedded scalar field.
func JubjubScalarFromUniform(value [64]byte) JubjubScalar {
	return jubjubScalarFromBigInt(littleEndianBigInt(value[:]))
}

// Add returns value plus other in the embedded scalar field.
func (value JubjubScalar) Add(other JubjubScalar) JubjubScalar {
	result := new(big.Int).Add(value.bigInt(), other.bigInt())
	return jubjubScalarFromBigInt(result)
}

// Mul returns value times other in the embedded scalar field.
func (value JubjubScalar) Mul(other JubjubScalar) JubjubScalar {
	result := new(big.Int).Mul(value.bigInt(), other.bigInt())
	return jubjubScalarFromBigInt(result)
}

// Neg returns the additive inverse of value.
func (value JubjubScalar) Neg() JubjubScalar {
	if value == (JubjubScalar{}) {
		return value
	}
	result := new(big.Int).Sub(jubjubScalarOrder, value.bigInt())
	return jubjubScalarFromBigInt(result)
}

func jubjubScalarFromBigInt(value *big.Int) JubjubScalar {
	reduced := new(big.Int).Mod(value, jubjubScalarOrder)
	encoded := reduced.Bytes()
	var result JubjubScalar
	for index := range encoded {
		result[index] = encoded[len(encoded)-1-index]
	}
	return result
}

func littleEndianBigInt(value []byte) *big.Int {
	encoded := make([]byte, len(value))
	for index := range value {
		encoded[index] = value[len(value)-1-index]
	}
	return new(big.Int).SetBytes(encoded)
}

func randomJubjubScalar(random io.Reader) (JubjubScalar, error) {
	if random == nil {
		return JubjubScalar{}, errors.New("nil entropy source")
	}
	for {
		var encoded [JubjubEncodingSize]byte
		if _, err := io.ReadFull(random, encoded[:]); err != nil {
			return JubjubScalar{}, err
		}
		result, err := ParseJubjubScalar(encoded[:])
		if err == nil && result != (JubjubScalar{}) {
			return result, nil
		}
	}
}

func (value JubjubScalar) bigInt() *big.Int {
	return littleEndianBigInt(value[:])
}

// Bytes returns the canonical little-endian scalar encoding.
func (value JubjubScalar) Bytes() [JubjubEncodingSize]byte {
	return value
}
