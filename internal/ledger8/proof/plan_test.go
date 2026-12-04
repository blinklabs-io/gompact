// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

func TestCompileVerificationPlanRustVector(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	gateProduct, err := AdviceExpression(0).Multiply(AdviceExpression(1))
	if err != nil {
		t.Fatalf("construct gate expression: %v", err)
	}
	metadata := CircuitMetadata{
		AdvicePhases:    []uint8{0, 0},
		ChallengePhases: []uint8{0},
		InstanceColumns: 1,
		InstanceQueries: []InstanceQuery{{Column: 0}},
		AdviceQueries: []PolynomialQuery{
			{Column: 0},
			{Column: 0, Rotation: 1},
			{Column: 1},
		},
		FixedColumns: 1,
		FixedQueries: []PolynomialQuery{{Column: 0}},
		PermutationColumns: []PermutationColumn{
			{Kind: AdviceColumn, Evaluation: 0},
			{Kind: FixedColumn, Evaluation: 0},
			{Kind: InstanceColumn, Evaluation: 0},
		},
		GateExpressions: []Expression{
			gateProduct.Add(ChallengeExpression(0)),
		},
		LookupArguments: []LookupArgumentConfig{{
			Input: []Expression{AdviceExpression(2)},
			Table: []Expression{FixedExpression(0)},
		}},
	}
	key := VerifierKey{
		PublicInputs:     7,
		K:                4,
		FixedCommitments: []bls12381.G1Affine{generator},
		PermutationCommitments: []bls12381.G1Affine{
			generator,
			generator,
			generator,
		},
	}

	plan, err := CompileVerificationPlan(key, metadata)
	if err != nil {
		t.Fatalf("compile verification plan: %v", err)
	}
	if !plan.valid || plan.publicInputs != 7 || plan.domain.k != 4 ||
		plan.domain.quotientPolyDegree != 3 {
		t.Fatalf("unexpected verification plan: %+v", plan)
	}
	if plan.shape.quotientDegree != 3 || plan.shape.adviceQueries != 3 ||
		plan.shape.fixedQueries != 1 || plan.shape.permutationColumns != 3 ||
		plan.shape.lookups != 1 || plan.shape.trashArguments != 0 {
		t.Fatalf("unexpected proof shape: %+v", plan.shape)
	}
	if plan.permutation.degree != 4 || plan.permutation.blindingFactors != 5 ||
		plan.lookups.blindingFactors != 5 {
		t.Fatalf(
			"unexpected degree or blinding factors: permutation %+v, lookup %+v",
			plan.permutation,
			plan.lookups,
		)
	}
	if len(plan.gates.expressions) != 1 ||
		len(plan.opening.adviceQueries) != 3 ||
		len(plan.opening.fixedQueries) != 1 {
		t.Fatalf("unexpected compiled arguments: %+v", plan)
	}
}

func TestCompileVerificationPlanSnapshotsConfiguration(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	advicePhases := []uint8{0}
	adviceQueries := []PolynomialQuery{{Column: 0}}
	gateExpressions := []Expression{AdviceExpression(0)}
	commitments := []bls12381.G1Affine{generator}
	metadata := CircuitMetadata{
		AdvicePhases:    advicePhases,
		AdviceQueries:   adviceQueries,
		FixedColumns:    1,
		FixedQueries:    []PolynomialQuery{{Column: 0}},
		GateExpressions: gateExpressions,
	}
	plan, err := CompileVerificationPlan(VerifierKey{
		K:                4,
		FixedCommitments: commitments,
	}, metadata)
	if err != nil {
		t.Fatalf("compile verification plan: %v", err)
	}
	advicePhases[0] = 9
	adviceQueries[0].Column = 9
	gateExpressions[0].instructions[0].index = 9
	commitments[0].SetInfinity()
	if plan.shape.advicePhases[0] != 0 ||
		plan.opening.adviceQueries[0].Column != 0 ||
		plan.gates.expressions[0].instructions[0].index != 0 ||
		plan.opening.fixedCommitments[0].IsInfinity() {
		t.Fatal("verification plan retained caller-owned configuration storage")
	}
}

func TestCompileVerificationPlanRejectsInvalidInput(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	validMetadata := CircuitMetadata{
		AdvicePhases:       []uint8{0},
		InstanceColumns:    1,
		InstanceQueries:    []InstanceQuery{{Column: 0}},
		AdviceQueries:      []PolynomialQuery{{Column: 0}},
		FixedColumns:       1,
		FixedQueries:       []PolynomialQuery{{Column: 0}},
		PermutationColumns: []PermutationColumn{{Kind: AdviceColumn}},
		GateExpressions:    []Expression{AdviceExpression(0)},
	}
	validKey := VerifierKey{
		K:                      4,
		FixedCommitments:       []bls12381.G1Affine{generator},
		PermutationCommitments: []bls12381.G1Affine{generator},
	}

	tests := []struct {
		name     string
		key      VerifierKey
		metadata CircuitMetadata
	}{
		{
			name:     "fixed commitments",
			key:      VerifierKey{K: 4},
			metadata: validMetadata,
		},
		{
			name: "permutation commitments",
			key: VerifierKey{
				K:                4,
				FixedCommitments: []bls12381.G1Affine{generator},
			},
			metadata: validMetadata,
		},
		{
			name: "advice query",
			key:  validKey,
			metadata: CircuitMetadata{
				AdvicePhases: []uint8{0},
				AdviceQueries: []PolynomialQuery{{
					Column: 1,
				}},
			},
		},
		{
			name: "phase",
			key:  VerifierKey{K: 4},
			metadata: CircuitMetadata{
				AdvicePhases: []uint8{1},
			},
		},
		{
			name: "permutation evaluation",
			key:  validKey,
			metadata: CircuitMetadata{
				AdvicePhases:       []uint8{0},
				FixedColumns:       1,
				PermutationColumns: []PermutationColumn{{Kind: AdviceColumn}},
			},
		},
		{
			name: "expression",
			key: VerifierKey{
				K:                4,
				FixedCommitments: []bls12381.G1Affine{generator},
			},
			metadata: CircuitMetadata{
				FixedColumns:    1,
				GateExpressions: []Expression{FixedExpression(0)},
			},
		},
		{
			name: "domain rows",
			key: VerifierKey{
				K:                      2,
				FixedCommitments:       []bls12381.G1Affine{generator},
				PermutationCommitments: []bls12381.G1Affine{generator},
			},
			metadata: validMetadata,
		},
		{
			name: "minimum degree",
			key:  VerifierKey{K: 4},
			metadata: CircuitMetadata{
				MinimumDegree: -1,
			},
		},
		{
			name: "constant column",
			key: VerifierKey{
				K:                4,
				FixedCommitments: []bls12381.G1Affine{generator},
			},
			metadata: CircuitMetadata{
				FixedColumns: 1,
				Constants:    []int{1},
			},
		},
		{
			name: "duplicate constant",
			key: VerifierKey{
				K:                4,
				FixedCommitments: []bls12381.G1Affine{generator},
			},
			metadata: CircuitMetadata{
				FixedColumns: 1,
				Constants:    []int{0, 0},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := CompileVerificationPlan(test.key, test.metadata)
			if !errors.Is(err, ErrInvalidVerificationPlan) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}
