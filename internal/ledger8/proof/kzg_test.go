// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestLedger8VerifierParams(t *testing.T) {
	params := Ledger8VerifierParams()
	encoded := params.sG2.Bytes()
	if got := hex.EncodeToString(encoded[:]); got != ledger8SG2 {
		t.Fatalf("tau commitment = %s, want %s", got, ledger8SG2)
	}
}

func TestReadVerifierParams(t *testing.T) {
	_, _, g1, g2 := bls12381.Generators()
	var sG2 bls12381.G2Affine
	sG2.ScalarMultiplication(&g2, big.NewInt(7))

	var encoded bytes.Buffer
	if err := binary.Write(&encoded, binary.LittleEndian, uint32(0)); err != nil {
		t.Fatalf("write degree: %v", err)
	}
	g1Raw := g1.RawBytes()
	encoded.Write(g1Raw[:])
	encoded.Write(g1Raw[:])
	g2Raw := g2.RawBytes()
	encoded.Write(g2Raw[:])
	sG2Raw := sG2.RawBytes()
	encoded.Write(sG2Raw[:])

	params, err := ReadVerifierParams(bytes.NewReader(encoded.Bytes()))
	if err != nil {
		t.Fatalf("ReadVerifierParams() error = %v", err)
	}
	if !params.g2.Equal(&g2) {
		t.Fatal("ReadVerifierParams() returned a different G2 generator")
	}
	if !params.sG2.Equal(&sG2) {
		t.Fatal("ReadVerifierParams() returned a different tau commitment")
	}

	if _, err := ReadVerifierParams(
		bytes.NewReader(append(encoded.Bytes(), 0)),
	); err == nil {
		t.Fatal("ReadVerifierParams() accepted trailing bytes")
	}
}

func TestReadVerifierParamsRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{name: "empty"},
		{
			name: "excessive degree",
			input: []byte{
				ledger8ParamsDegree + 1, 0, 0, 0,
			},
		},
		{
			name:  "truncated points",
			input: []byte{0, 0, 0, 0},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ReadVerifierParams(
				bytes.NewReader(test.input),
			); err == nil {
				t.Fatal("ReadVerifierParams() accepted invalid input")
			}
		})
	}
}

func TestDualMSMCheckLedger8Vector(t *testing.T) {
	// g1Tau is the second monomial-basis G1 point in the exact ledger-8
	// bls_midnight_2p14 parameter artifact. It satisfies
	// e(G1, [tau]G2) = e([tau]G1, G2).
	g1Tau := mustG1FromHex(t,
		"b5b0ad63f4f9ff10cc0fac620048f8bc6386b85ba5526819"+
			"a7f02cf1166e1699419c08b30a8e4e80f3d1110d32a32df5",
	)
	_, _, g1, _ := bls12381.Generators()
	var one blsfr.Element
	one.SetOne()

	accumulator := DualMSM{}
	accumulator.Left.AppendTerm(one, g1)
	accumulator.Right.AppendTerm(one, g1Tau)
	params := Ledger8VerifierParams()
	valid, err := accumulator.Check(&params)
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	if !valid {
		t.Fatal("Check() rejected the ledger-8 KZG relation")
	}

	accumulator.Right = MSM{}
	accumulator.Right.AppendTerm(one, g1)
	valid, err = accumulator.Check(&params)
	if err != nil {
		t.Fatalf("Check() invalid relation error = %v", err)
	}
	if valid {
		t.Fatal("Check() accepted an invalid KZG relation")
	}
}

func TestMSMScaleAndAdd(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	var one, two, six blsfr.Element
	one.SetOne()
	two.SetUint64(2)
	six.SetUint64(6)

	left := MSM{}
	left.AppendTerm(one, generator)
	right := MSM{}
	right.AppendTerm(two, generator)
	left.Add(&right)
	left.Scale(&two)
	result, err := left.evaluate()
	if err != nil {
		t.Fatalf("evaluate() error = %v", err)
	}

	var expected bls12381.G1Affine
	expected.ScalarMultiplication(&generator, six.BigInt(new(big.Int)))
	if !result.Equal(&expected) {
		t.Fatal("scaled MSM result does not match six times the generator")
	}
}

func TestBatchCheck(t *testing.T) {
	g1Tau := mustG1FromHex(t,
		"b5b0ad63f4f9ff10cc0fac620048f8bc6386b85ba5526819"+
			"a7f02cf1166e1699419c08b30a8e4e80f3d1110d32a32df5",
	)
	_, _, generator, _ := bls12381.Generators()
	var one, two, three, five blsfr.Element
	one.SetOne()
	two.SetUint64(2)
	three.SetUint64(3)
	five.SetUint64(5)

	first := DualMSM{}
	first.Left.AppendTerm(one, generator)
	first.Right.AppendTerm(one, g1Tau)
	second := DualMSM{}
	second.Left.AppendTerm(two, generator)
	second.Right.AppendTerm(two, g1Tau)
	params := Ledger8VerifierParams()
	valid, err := BatchCheck(
		[]DualMSM{first, second},
		[]blsfr.Element{three, five},
		&params,
	)
	if err != nil {
		t.Fatalf("BatchCheck() error = %v", err)
	}
	if !valid {
		t.Fatal("BatchCheck() rejected valid KZG accumulators")
	}
	if !first.Left.scalars[0].Equal(&one) {
		t.Fatal("BatchCheck() mutated an input accumulator")
	}

	second.Right = MSM{}
	second.Right.AppendTerm(two, generator)
	valid, err = BatchCheck(
		[]DualMSM{first, second},
		[]blsfr.Element{three, five},
		&params,
	)
	if err != nil {
		t.Fatalf("BatchCheck() invalid batch error = %v", err)
	}
	if valid {
		t.Fatal("BatchCheck() accepted an invalid KZG accumulator")
	}
}

func TestBatchCheckRejectsInvalidInput(t *testing.T) {
	params := Ledger8VerifierParams()
	if _, err := BatchCheck(nil, nil, &params); !errors.Is(
		err,
		ErrInvalidProofBatch,
	) {
		t.Fatalf("BatchCheck() empty error = %v", err)
	}
	if _, err := BatchCheck(
		[]DualMSM{{}},
		nil,
		&params,
	); !errors.Is(err, ErrInvalidProofBatch) {
		t.Fatalf("BatchCheck() mismatched error = %v", err)
	}
	if _, err := BatchCheck(
		[]DualMSM{{}},
		[]blsfr.Element{{}},
		nil,
	); !errors.Is(err, ErrInvalidProofBatch) {
		t.Fatalf("BatchCheck() nil params error = %v", err)
	}
}

func mustG1FromHex(t *testing.T, value string) bls12381.G1Affine {
	t.Helper()
	encoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("decode G1 point: %v", err)
	}
	var point bls12381.G1Affine
	if _, err := point.SetBytes(encoded); err != nil {
		t.Fatalf("parse G1 point: %v", err)
	}
	return point
}
