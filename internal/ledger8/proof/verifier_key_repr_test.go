// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestVerifierKeyRepresentationRustVector(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	point := func(multiple int64) bls12381.G1Affine {
		var result bls12381.G1Affine
		result.ScalarMultiplication(&generator, big.NewInt(multiple))
		return result
	}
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
		K:                4,
		FixedCommitments: []bls12381.G1Affine{point(2)},
		PermutationCommitments: []bls12381.G1Affine{
			point(3),
			point(4),
			point(5),
		},
	}

	plan, err := CompileVerificationPlan(key, metadata)
	if err != nil {
		t.Fatalf("compile verification plan: %v", err)
	}
	representation, err := plan.VerifierKeyRepresentation()
	if err != nil {
		t.Fatalf("derive verifier-key representation: %v", err)
	}
	assertScalarEqual(
		t,
		representation,
		"6958be80d023355a750d27e9d17b39dfbf322438c67d58791f88cb8ec9f5c548",
	)

	buffer := []byte{verifierKeyVersion, key.K}
	buffer = appendUint32LE(buffer, 1)
	buffer = appendRawCommitments(buffer, key.FixedCommitments)
	buffer = appendUint32LE(buffer, 3)
	buffer = appendRawCommitments(buffer, key.PermutationCommitments)
	buffer = append(buffer, formatPinnedDomain(plan.domain)...)
	pinnedCS, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		t.Fatalf("format pinned constraint system: %v", err)
	}
	buffer = append(buffer, pinnedCS...)
	if len(buffer) != 1688 {
		t.Fatalf("verifier-key representation buffer length = %d, want 1688", len(buffer))
	}
	digest := blake2bPersonalizedSum512(buffer, verifierKeyPersonalization)
	if got := hex.EncodeToString(digest[:]); got !=
		"e7ae4a74f8fa51903e321abe4205e5d03d03514f3d1d791327356ffe7617e021"+
			"a62d58e3c0e3f107a7c551e10ea862d99f6f239a403e0c0d3bbb42c6952183f4" {
		t.Fatalf("verifier-key digest = %s", got)
	}
}

func TestVerifierKeyRepresentationRejectsInvalidPlan(t *testing.T) {
	_, err := (VerificationPlan{}).VerifierKeyRepresentation()
	if !errors.Is(err, ErrInvalidVerifierKeyRepresentation) {
		t.Fatalf("error = %v", err)
	}
}

func TestFormatPinnedConstraintSystemRustVector(t *testing.T) {
	var seven, nine blsfr.Element
	seven.SetUint64(7)
	nine.SetUint64(9)
	metadata := CircuitMetadata{
		AdvicePhases: []uint8{0},
		AdviceQueries: []PolynomialQuery{
			{Column: 0},
			{Column: 0, Rotation: -1},
		},
		FixedColumns: 2,
		FixedQueries: []PolynomialQuery{
			{Column: 0},
			{Column: 0, Rotation: 1},
			{Column: 1},
		},
		PermutationColumns: []PermutationColumn{{
			Kind:       FixedColumn,
			Evaluation: 0,
		}},
		GateExpressions: []Expression{
			AdviceExpression(0).Scale(seven).
				Add(FixedExpression(1).Negated()).
				Add(ConstantExpression(nine)),
		},
		TrashArguments: []TrashArgumentConfig{{
			Selector:    FixedExpression(2),
			Constraints: []Expression{AdviceExpression(1)},
		}},
		Constants:     []int{0},
		MinimumDegree: 5,
	}

	got, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		t.Fatalf("format pinned constraint system: %v", err)
	}
	sevenDebug := "Fq(0x" + strings.Repeat("0", 63) + "7)"
	nineDebug := "Fq(0x" + strings.Repeat("0", 63) + "9)"
	want := "PinnedConstraintSystem { num_fixed_columns: 2, " +
		"num_advice_columns: 1, num_instance_columns: 0, num_selectors: 0, " +
		"gates: [Sum(Sum(Scaled(Advice { query_index: 0, column_index: 0, " +
		"rotation: Rotation(0) }, " + sevenDebug + "), Negated(Fixed { query_index: 1, " +
		"column_index: 0, rotation: Rotation(1) })), Constant(" + nineDebug +
		"))], advice_queries: [(Column { index: 0, " +
		"column_type: Advice }, Rotation(0)), (Column { index: 0, column_type: Advice }, " +
		"Rotation(-1))], instance_queries: [], fixed_queries: [(Column { index: 0, " +
		"column_type: Fixed }, Rotation(0)), (Column { index: 0, column_type: Fixed }, " +
		"Rotation(1)), (Column { index: 1, column_type: Fixed }, Rotation(0))], " +
		"permutation: Argument { columns: [Column { index: 0, column_type: Fixed }] }, " +
		"lookups: [], trashcans: [Argument { name: \"\", selector: Fixed { " +
		"query_index: 2, column_index: 1, rotation: Rotation(0) }, " +
		"constraint_expressions: [Advice { query_index: 1, column_index: 0, " +
		"rotation: Rotation(-1) }] }], constants: [Column { index: 0, column_type: Fixed }], " +
		"minimum_degree: Some(5) }"
	if got != want {
		t.Fatalf("pinned constraint system:\n got: %s\nwant: %s", got, want)
	}
}

func TestFormatPinnedConstraintSystemPhaseRustVector(t *testing.T) {
	metadata := CircuitMetadata{
		AdvicePhases:    []uint8{0, 1},
		ChallengePhases: []uint8{0},
		AdviceQueries:   []PolynomialQuery{{Column: 1}},
		GateExpressions: []Expression{AdviceExpression(0)},
	}
	got, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		t.Fatalf("format pinned constraint system: %v", err)
	}
	want := "PinnedConstraintSystem { num_fixed_columns: 0, " +
		"num_advice_columns: 2, num_instance_columns: 0, num_selectors: 0, " +
		"num_challenges: 1, advice_column_phase: [Phase(0), Phase(1)], " +
		"challenge_phase: [Phase(0)], gates: [Advice { query_index: 0, " +
		"column_index: 1, rotation: Rotation(0), phase: Phase(1) }], " +
		"advice_queries: [(Column { index: 1, column_type: Advice { phase: Phase(1) } }, " +
		"Rotation(0))], instance_queries: [], fixed_queries: [], permutation: " +
		"Argument { columns: [] }, lookups: [], trashcans: [], constants: [], " +
		"minimum_degree: None }"
	if got != want {
		t.Fatalf("pinned constraint system:\n got: %s\nwant: %s", got, want)
	}
}
