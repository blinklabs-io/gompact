// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"math/big"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestPrepareProofRustVector(t *testing.T) {
	plan := emptyVerificationPlan(t)
	proof := emptyCircuitProof(t)
	prepared, err := PrepareProof(
		plan,
		scalarFromUint64(7),
		[]ProofInputs{{}},
		proof,
	)
	if err != nil {
		t.Fatalf("prepare proof: %v", err)
	}
	assertScalarEqual(
		t,
		prepared.Summary,
		"bee484b1c889c5bb53ee4dbd015b51222c9956b1204c5e8d8e2ddf3fadf33b2f",
	)
	if len(prepared.Accumulator.Left.scalars) == 0 ||
		len(prepared.Accumulator.Right.scalars) == 0 {
		t.Fatal("prepared proof has an empty KZG accumulator")
	}
}

func TestPrepareProofRejectsTrailingBytes(t *testing.T) {
	proof := append(emptyCircuitProof(t), 0)
	_, err := PrepareProof(
		emptyVerificationPlan(t),
		scalarFromUint64(7),
		[]ProofInputs{{}},
		proof,
	)
	if !errors.Is(err, ErrInvalidProofVerification) {
		t.Fatalf("error = %v", err)
	}
}

func TestPrepareProofRejectsInvalidInput(t *testing.T) {
	plan := emptyVerificationPlan(t)
	plan.publicInputs = 1
	tests := []struct {
		name   string
		plan   VerificationPlan
		inputs []ProofInputs
	}{
		{name: "plan", inputs: []ProofInputs{{}}},
		{name: "no inputs", plan: plan},
		{name: "public inputs", plan: plan, inputs: []ProofInputs{{}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := PrepareProof(
				test.plan,
				scalarFromUint64(7),
				test.inputs,
				emptyCircuitProof(t),
			)
			if !errors.Is(err, ErrInvalidProofVerification) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestVerifyProofRejectsNilParams(t *testing.T) {
	valid, err := VerifyProof(
		emptyVerificationPlan(t),
		scalarFromUint64(7),
		[]ProofInputs{{}},
		emptyCircuitProof(t),
		nil,
	)
	if valid || !errors.Is(err, ErrInvalidProofVerification) ||
		!errors.Is(err, ErrInvalidProofBatch) {
		t.Fatalf("valid = %t, error = %v", valid, err)
	}
}

func emptyVerificationPlan(t *testing.T) VerificationPlan {
	t.Helper()
	plan, err := CompileVerificationPlan(
		VerifierKey{K: 4},
		CircuitMetadata{},
	)
	if err != nil {
		t.Fatalf("compile empty verification plan: %v", err)
	}
	return plan
}

func emptyCircuitProof(t *testing.T) []byte {
	t.Helper()
	_, _, generator, _ := bls12381.Generators()
	point := func(multiple int64) bls12381.G1Affine {
		var result bls12381.G1Affine
		result.ScalarMultiplication(&generator, big.NewInt(multiple))
		return result
	}
	proof := make([]byte, 0, 304)
	for _, multiple := range []int64{1, 2, 3} {
		encoded := pointBytesPointer(point(multiple))
		proof = append(proof, encoded[:]...)
	}
	zero := scalarBytes(&blsfr.Element{})
	proof = append(proof, zero[:]...)
	encoded := pointBytesPointer(point(4))
	proof = append(proof, encoded[:]...)
	proof = append(proof, zero[:]...)
	encoded = pointBytesPointer(point(5))
	proof = append(proof, encoded[:]...)
	if len(proof) != 304 {
		t.Fatalf("empty proof length = %d, want 304", len(proof))
	}
	return proof
}

func pointBytesPointer(point bls12381.G1Affine) [pointSize]byte {
	return pointBytes(&point)
}
