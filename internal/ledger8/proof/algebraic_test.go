// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestPrepareAlgebraicConstraintsRustVector(t *testing.T) {
	domain, err := NewEvaluationDomain(3, 4)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	_, _, generator, _ := bls12381.Generators()
	trace := ProofTrace{
		Y: scalarFromUint64(13),
		X: scalarFromUint64(42),
		Vanishing: VanishingTrace{
			RandomCommitment:    generator,
			QuotientCommitments: []bls12381.G1Affine{generator, generator},
		},
	}
	gates := scalarMatrix([]uint64{1, 2}, []uint64{7, 8})
	permutation := scalarMatrix([]uint64{3}, []uint64{9})
	lookups := scalarMatrix([]uint64{4, 5}, []uint64{10, 11})
	trash := scalarMatrix([]uint64{6}, []uint64{12})

	constraints, err := PrepareAlgebraicConstraints(
		&domain,
		&trace,
		gates,
		permutation,
		lookups,
		trash,
	)
	if err != nil {
		t.Fatalf("prepare algebraic constraints: %v", err)
	}
	if len(constraints.Evaluations) != 12 {
		t.Fatalf("got %d evaluations, want 12", len(constraints.Evaluations))
	}
	for index := range constraints.Evaluations {
		want := scalarFromUint64(uint64(index + 1)) // #nosec G115 -- test bound
		if !constraints.Evaluations[index].Equal(&want) {
			t.Fatalf("evaluation %d is out of order", index)
		}
	}
	if len(constraints.VanishingQueries) != 2 {
		t.Fatalf(
			"got %d vanishing queries, want 2",
			len(constraints.VanishingQueries),
		)
	}
	assertScalarEqual(
		t,
		constraints.VanishingQueries[0].Evaluation,
		"5f57e83bc828daac2c5f760d4b58e41819b5e9a989c120eaa03df8bcb5974427",
	)

	gates[0][0].SetZero()
	if constraints.Evaluations[0].IsZero() {
		t.Fatal("constraint result retained caller-owned matrix storage")
	}
}

func TestPrepareAlgebraicConstraintsRejectsInvalidInput(t *testing.T) {
	domain, err := NewEvaluationDomain(2, 2)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	trace := ProofTrace{
		X: scalarFromUint64(3),
		Vanishing: VanishingTrace{
			QuotientCommitments: []bls12381.G1Affine{{}},
		},
	}
	emptyProof := [][]blsfr.Element{{}}

	tests := []struct {
		name        string
		domain      *EvaluationDomain
		trace       *ProofTrace
		gates       [][]blsfr.Element
		permutation [][]blsfr.Element
		lookups     [][]blsfr.Element
		trash       [][]blsfr.Element
	}{
		{name: "proofs", domain: &domain, trace: &trace},
		{
			name:        "counts",
			domain:      &domain,
			trace:       &trace,
			gates:       emptyProof,
			permutation: emptyProof,
			trash:       emptyProof,
		},
		{
			name:        "vanishing",
			trace:       &trace,
			gates:       emptyProof,
			permutation: emptyProof,
			lookups:     emptyProof,
			trash:       emptyProof,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := PrepareAlgebraicConstraints(
				test.domain,
				test.trace,
				test.gates,
				test.permutation,
				test.lookups,
				test.trash,
			)
			if !errors.Is(err, ErrInvalidAlgebraicConstraints) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func scalarMatrix(rows ...[]uint64) [][]blsfr.Element {
	result := make([][]blsfr.Element, len(rows))
	for rowIndex, row := range rows {
		result[rowIndex] = make([]blsfr.Element, len(row))
		for columnIndex, value := range row {
			result[rowIndex][columnIndex].SetUint64(value)
		}
	}
	return result
}
