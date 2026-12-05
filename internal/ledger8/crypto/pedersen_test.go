// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const rustPedersenCommitment = "a8f41f5881e5e5b72542e6aaf26ecb91" +
	"d16251485538c7ce6d09d562c68b5340"

const rustPureGeneratorPedersen = "066491ca190d239dc483143289d4fa3a" +
	"62d44eb6497d9a62444904007fd4382a" +
	"22fbe047e9dacd6657a9dcf9580391da" +
	"28a6507c51754eae24ee4c1d55c98d0b" +
	"73cc2bafacf7b9b26bd76c2fc834c78e" +
	"61efcfd9d9757314996de3be036c70d20d"

func TestPedersenRustVector(t *testing.T) {
	commitment := CommitPedersen(
		[]blsfr.Element{blsfr.NewElement(7), blsfr.NewElement(9)},
		JubjubScalarFromUint64(13),
		JubjubScalarFromUint64(11),
	)
	encoded := commitment.Bytes()
	if got := hex.EncodeToString(encoded[:]); got != rustPedersenCommitment {
		t.Fatalf("commitment = %s, want %s", got, rustPedersenCommitment)
	}
	decoded, err := ParsePedersen(encoded[:])
	if err != nil || decoded.Bytes() != encoded {
		t.Fatalf("ParsePedersen() = %x, %v", decoded.Bytes(), err)
	}
	if _, err := ParsePedersen(nil); !errors.Is(err, ErrInvalidPedersen) {
		t.Fatalf("ParsePedersen(nil) error = %v", err)
	}
}

func TestPedersenHomomorphism(t *testing.T) {
	typeFields := []blsfr.Element{blsfr.NewElement(7), blsfr.NewElement(9)}
	left := CommitPedersen(
		typeFields,
		JubjubScalarFromUint64(3),
		JubjubScalarFromUint64(5),
	)
	right := CommitPedersen(
		typeFields,
		JubjubScalarFromUint64(7),
		JubjubScalarFromUint64(11),
	)
	want := CommitPedersen(
		typeFields,
		JubjubScalarFromUint64(10),
		JubjubScalarFromUint64(16),
	)
	if !left.Add(right).Point().Equal(want.Point()) {
		t.Fatal("summed commitments do not commit to summed openings")
	}
	if !want.Sub(right).Point().Equal(left.Point()) {
		t.Fatal("commitment subtraction did not recover the left operand")
	}
	if !want.Add(want.Neg()).Point().IsIdentity() {
		t.Fatal("commitment plus inverse is not the identity")
	}
	if !PedersenBlinding(JubjubScalarFromUint64(5)).Point().Equal(
		JubjubGenerator().ScalarMul(JubjubScalarFromUint64(5)),
	) {
		t.Fatal("blinding commitment does not use the Midnight generator")
	}
}

func TestPureGeneratorPedersenRustVector(t *testing.T) {
	encoded, err := hex.DecodeString(rustPureGeneratorPedersen)
	if err != nil {
		t.Fatalf("decode reference proof: %v", err)
	}
	proof, err := ParsePureGeneratorPedersen(encoded)
	if err != nil {
		t.Fatalf("ParsePureGeneratorPedersen(): %v", err)
	}
	if got := hex.EncodeToString(proof.Bytes()); got != rustPureGeneratorPedersen {
		t.Fatalf("proof round trip = %s", got)
	}
	if !proof.Valid([]byte("midnight ledger 8 binding")) {
		t.Fatal("reference binding proof is invalid")
	}
	if proof.Valid([]byte("midnight ledger 8 binding!")) {
		t.Fatal("reference binding proof accepted a different challenge")
	}
	commitment := proof.Commitment().Bytes()
	const wantCommitment = "066491ca190d239dc483143289d4fa3a" +
		"62d44eb6497d9a62444904007fd4382a"
	if got := hex.EncodeToString(commitment[:]); got != wantCommitment {
		t.Fatalf("proof commitment = %s, want %s", got, wantCommitment)
	}
}

func TestNewPureGeneratorPedersen(t *testing.T) {
	entropy := make([]byte, 2*JubjubEncodingSize)
	entropy[JubjubEncodingSize] = 19
	proof, err := NewPureGeneratorPedersen(
		bytes.NewReader(entropy),
		JubjubScalarFromUint64(17),
		[]byte("binding preimage"),
	)
	if err != nil {
		t.Fatalf("NewPureGeneratorPedersen(): %v", err)
	}
	if !proof.target.Equal(
		JubjubGenerator().ScalarMul(JubjubScalarFromUint64(19)),
	) {
		t.Fatal("binding proof accepted the zero nonce candidate")
	}
	if !proof.Valid([]byte("binding preimage")) {
		t.Fatal("new binding proof is invalid")
	}
	decoded, err := ParsePureGeneratorPedersen(proof.Bytes())
	if err != nil || !decoded.Valid([]byte("binding preimage")) {
		t.Fatalf("binding proof round trip = %v", err)
	}
	if _, err := NewPureGeneratorPedersen(
		bytes.NewReader(nil),
		JubjubScalarFromUint64(17),
		nil,
	); err == nil {
		t.Fatal("empty entropy source was accepted")
	}
}

func TestParsePureGeneratorPedersenRejectsMalformed(t *testing.T) {
	encoded, err := hex.DecodeString(rustPureGeneratorPedersen)
	if err != nil {
		t.Fatalf("decode reference proof: %v", err)
	}
	orderBigEndian := jubjubScalarOrder.Bytes()
	orderLittleEndian := make([]byte, JubjubEncodingSize)
	for index := range orderBigEndian {
		orderLittleEndian[index] = orderBigEndian[len(orderBigEndian)-1-index]
	}
	orderReply := append(append([]byte{}, encoded[:64]...), 0x73)
	orderReply = append(orderReply, orderLittleEndian...)
	for _, malformed := range [][]byte{
		nil,
		encoded[:len(encoded)-1],
		append(append([]byte{}, encoded...), 0),
		append(append([]byte{}, encoded[:64]...), 0, 0),
		orderReply,
	} {
		if _, err := ParsePureGeneratorPedersen(malformed); !errors.Is(
			err,
			ErrInvalidPedersen,
		) {
			t.Fatalf("ParsePureGeneratorPedersen(%x) error = %v", malformed, err)
		}
	}
}
