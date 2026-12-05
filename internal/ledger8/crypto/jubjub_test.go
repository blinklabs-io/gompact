// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"encoding/hex"
	"errors"
	"testing"
)

const (
	rustJubjubGenerator = "cb550cd538ea0cc1138480408e6eaab9" +
		"b36c613f0dd3f7784fdb6eea837b13d7"
	rustJubjubMultiple42 = "23cecb45b8d4dbdbbd6fc0c07bdd888d" +
		"43bbd08032a56271117e68eb50e1a6dd"
	rustJubjubIdentity = "01000000000000000000000000000000" +
		"00000000000000000000000000000000"
)

func TestJubjubRustVectors(t *testing.T) {
	generator := JubjubGenerator()
	generatorBytes := generator.Bytes()
	if got := hex.EncodeToString(generatorBytes[:]); got != rustJubjubGenerator {
		t.Fatalf("generator = %s, want %s", got, rustJubjubGenerator)
	}
	multiple := generator.ScalarMul(JubjubScalarFromUint64(42))
	multipleBytes := multiple.Bytes()
	if got := hex.EncodeToString(multipleBytes[:]); got != rustJubjubMultiple42 {
		t.Fatalf("multiple 42 = %s, want %s", got, rustJubjubMultiple42)
	}
	identity := JubjubIdentity()
	identityBytes := identity.Bytes()
	if got := hex.EncodeToString(identityBytes[:]); got != rustJubjubIdentity {
		t.Fatalf("identity = %s, want %s", got, rustJubjubIdentity)
	}
	var zero JubjubPoint
	if !zero.Equal(identity) || !zero.IsIdentity() ||
		zero.Bytes() != identity.Bytes() {
		t.Fatal("zero JubjubPoint is not the identity")
	}
}

func TestJubjubGroupOperations(t *testing.T) {
	generator := JubjubGenerator()
	two := generator.ScalarMul(JubjubScalarFromUint64(2))
	if !generator.Add(generator).Equal(two) {
		t.Fatal("point addition does not match scalar multiplication")
	}
	if !two.Sub(generator).Equal(generator) {
		t.Fatal("point subtraction did not recover generator")
	}
	if !generator.Add(generator.Neg()).IsIdentity() {
		t.Fatal("point plus inverse is not identity")
	}
	if _, _, ok := JubjubIdentity().Coordinates(); ok {
		t.Fatal("identity has affine coordinates")
	}
	if _, _, ok := generator.Coordinates(); !ok {
		t.Fatal("generator has no affine coordinates")
	}
	encoded := generator.Bytes()
	decoded, err := ParseJubjubPoint(encoded[:])
	if err != nil || !decoded.Equal(generator) {
		t.Fatalf("point round trip = %x, %v", decoded.Bytes(), err)
	}
}

func TestParseJubjubPointRejectsInvalidEncodings(t *testing.T) {
	modulus := [JubjubEncodingSize]byte{
		0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
		0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
		0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33,
		0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x73,
	}
	orderTwo := modulus
	orderTwo[0]--
	nonCanonicalIdentity, err := hex.DecodeString(rustJubjubIdentity)
	if err != nil {
		t.Fatalf("decode identity: %v", err)
	}
	nonCanonicalIdentity[len(nonCanonicalIdentity)-1] |= 0x80
	for _, encoded := range [][]byte{
		nil,
		modulus[:],
		orderTwo[:],
		nonCanonicalIdentity,
	} {
		if _, err := ParseJubjubPoint(encoded); !errors.Is(
			err,
			ErrInvalidJubjubPoint,
		) {
			t.Fatalf("ParseJubjubPoint(%x) error = %v", encoded, err)
		}
	}
}

func TestJubjubScalarParsing(t *testing.T) {
	value := JubjubScalarFromUint64(42)
	decoded, err := ParseJubjubScalar(value[:])
	if err != nil || decoded != value {
		t.Fatalf("scalar round trip = %x, %v", decoded, err)
	}
	orderBytes := jubjubScalarOrder.Bytes()
	orderLittleEndian := make([]byte, JubjubEncodingSize)
	for index := range orderBytes {
		orderLittleEndian[index] = orderBytes[len(orderBytes)-1-index]
	}
	if _, err := ParseJubjubScalar(orderLittleEndian); !errors.Is(
		err,
		ErrInvalidJubjubScalar,
	) {
		t.Fatalf("subgroup order error = %v", err)
	}
	orderMinusOne := append([]byte{}, orderLittleEndian...)
	orderMinusOne[0]--
	maximum, err := ParseJubjubScalar(orderMinusOne)
	if err != nil {
		t.Fatalf("parse order minus one: %v", err)
	}
	one := JubjubScalarFromUint64(1)
	if maximum.Add(one) != (JubjubScalar{}) {
		t.Fatal("scalar addition did not reduce at the subgroup order")
	}
	if maximum.Neg() != one {
		t.Fatal("scalar negation of order minus one is not one")
	}
	if one.Mul(JubjubScalarFromUint64(42)) != JubjubScalarFromUint64(42) {
		t.Fatal("scalar multiplication identity failed")
	}
	var wide [64]byte
	copy(wide[:], orderLittleEndian)
	if JubjubScalarFromUniform(wide) != (JubjubScalar{}) {
		t.Fatal("uniform scalar reduction did not reduce the subgroup order")
	}
	if _, err := ParseJubjubScalar(make([]byte, JubjubEncodingSize-1)); !errors.Is(
		err,
		ErrInvalidJubjubScalar,
	) {
		t.Fatalf("short scalar error = %v", err)
	}
}
