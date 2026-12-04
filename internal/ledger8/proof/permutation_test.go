// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestEvaluatePermutationArgumentRustVector(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	plan, err := NewPermutationPlan(PermutationPlanConfig{
		Degree:          4,
		BlindingFactors: 2,
		Columns: []PermutationColumn{
			{Kind: AdviceColumn, Evaluation: 0},
			{Kind: FixedColumn, Evaluation: 0},
			{Kind: InstanceColumn, Evaluation: 0},
			{Kind: AdviceColumn, Evaluation: 1},
		},
		Commitments: []bls12381.G1Affine{
			generator,
			generator,
			generator,
			generator,
		},
	})
	if err != nil {
		t.Fatalf("construct permutation plan: %v", err)
	}
	domain, err := NewEvaluationDomain(4, 4)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	trace := ProofTrace{
		Beta:  scalarFromUint64(13),
		Gamma: scalarFromUint64(17),
		X:     scalarFromUint64(42),
		AdviceEvaluations: [][]blsfr.Element{
			{scalarFromUint64(3), scalarFromUint64(11)},
		},
		FixedEvaluations: []blsfr.Element{scalarFromUint64(5)},
		PermutationValues: []blsfr.Element{
			scalarFromUint64(19),
			scalarFromUint64(23),
			scalarFromUint64(29),
			scalarFromUint64(31),
		},
		Permutations: [][]PermutationTrace{{
			{
				ProductCommitment:     generator,
				ProductEvaluation:     scalarFromUint64(37),
				ProductNextEvaluation: scalarFromUint64(41),
				ProductLastEvaluation: scalarFromUint64(43),
				HasLastEvaluation:     true,
			},
			{
				ProductCommitment:     generator,
				ProductEvaluation:     scalarFromUint64(47),
				ProductNextEvaluation: scalarFromUint64(53),
			},
		}},
	}

	argument, err := EvaluatePermutationArgument(
		plan,
		&domain,
		&trace,
		[][]blsfr.Element{{scalarFromUint64(7)}},
	)
	if err != nil {
		t.Fatalf("evaluate permutation argument: %v", err)
	}
	want := []string{
		"39df1a3d8868a4007f83fa3f023bcefe0362390706626b26f61d365f7e3df256",
		"8078d1c724781eac4a16c9ce7f57847056b9e16b9eec3400573cadf80931493e",
		"fa5852c07ebbedff0d1000c00069ef54017668020276ce0c525f67cad469fb1c",
		"04833af4b5642bda7a53b8ffe463d8cc73668e96180f5711ebea707114f14059",
		"38354db87927ac92e63f1da34ff5aa834086fc9f2cdb0f24bca307818bb24963",
	}
	if len(argument.Constraints) != 1 ||
		len(argument.Constraints[0]) != len(want) {
		t.Fatalf("unexpected constraint shape: %v", argument.Constraints)
	}
	for index := range want {
		assertScalarEqual(t, argument.Constraints[0][index], want[index])
	}
	if len(argument.Queries) != 9 {
		t.Fatalf("got %d opening queries, want 9", len(argument.Queries))
	}
	if len(argument.ProofQueries) != 1 || len(argument.ProofQueries[0]) != 5 ||
		len(argument.CommonQueries) != 4 {
		t.Fatalf("unexpected grouped opening queries: %+v", argument)
	}
	assertScalarEqual(
		t,
		argument.Queries[1].Point,
		"c1f9f2908e0d74c47455f2b5fa54234c01bdf73f60841d13e4ca8bbc41b3f561",
	)
	assertScalarEqual(
		t,
		argument.Queries[4].Point,
		"3f410c5506a95d691c6301527cc54d6871487e3ab19e7da9a3199e7a4c48a524",
	)
	if argument.Queries[0].Commitment != argument.Queries[1].Commitment ||
		argument.Queries[0].Commitment != argument.Queries[4].Commitment ||
		argument.Queries[2].Commitment != argument.Queries[3].Commitment {
		t.Fatal("product queries do not share polynomial commitment identity")
	}
	assertScalarEqual(
		t,
		permutationDelta(),
		"d78901597934086c009ca0c6372450f66200bbfa54b3ca43f8aa21a00a4d6308",
	)
}

func TestPermutationPlanSnapshotsConfiguration(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	columns := []PermutationColumn{{Kind: AdviceColumn}}
	commitments := []bls12381.G1Affine{generator}
	plan, err := NewPermutationPlan(PermutationPlanConfig{
		Degree:      3,
		Columns:     columns,
		Commitments: commitments,
	})
	if err != nil {
		t.Fatalf("construct permutation plan: %v", err)
	}
	columns[0].Kind = PolynomialColumnKind(99)
	commitments[0].SetInfinity()
	if plan.columns[0].Kind != AdviceColumn ||
		plan.commitments[0].IsInfinity() {
		t.Fatal("permutation plan retained caller-owned configuration storage")
	}
}

func TestEvaluatePermutationArgumentRejectsInvalidInput(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	plan, err := NewPermutationPlan(PermutationPlanConfig{
		Degree:      3,
		Columns:     []PermutationColumn{{Kind: AdviceColumn}},
		Commitments: []bls12381.G1Affine{generator},
	})
	if err != nil {
		t.Fatalf("construct permutation plan: %v", err)
	}
	domain, err := NewEvaluationDomain(3, 3)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	trace := ProofTrace{
		AdviceEvaluations: [][]blsfr.Element{{scalarFromUint64(1)}},
		PermutationValues: []blsfr.Element{scalarFromUint64(2)},
		Permutations: [][]PermutationTrace{{{
			ProductEvaluation: scalarFromUint64(1),
		}}},
	}
	instances := [][]blsfr.Element{{}}
	badLast := trace
	badLast.Permutations = [][]PermutationTrace{{{
		ProductEvaluation: scalarFromUint64(1),
		HasLastEvaluation: true,
	}}}

	tests := []struct {
		name      string
		plan      PermutationPlan
		domain    *EvaluationDomain
		trace     *ProofTrace
		instances [][]blsfr.Element
	}{
		{name: "plan", domain: &domain, trace: &trace, instances: instances},
		{name: "domain", plan: plan, trace: &trace, instances: instances},
		{name: "trace", plan: plan, domain: &domain, instances: instances},
		{name: "proof count", plan: plan, domain: &domain, trace: &trace},
		{
			name:      "last evaluation",
			plan:      plan,
			domain:    &domain,
			trace:     &badLast,
			instances: instances,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := EvaluatePermutationArgument(
				test.plan,
				test.domain,
				test.trace,
				test.instances,
			)
			if !errors.Is(err, ErrInvalidPermutationArgument) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestNewPermutationPlanRejectsInvalidInput(t *testing.T) {
	tests := []PermutationPlanConfig{
		{Degree: 2},
		{Degree: 3, BlindingFactors: -1},
		{
			Degree:      3,
			Columns:     []PermutationColumn{{Kind: PolynomialColumnKind(99)}},
			Commitments: []bls12381.G1Affine{{}},
		},
		{
			Degree:      3,
			Columns:     []PermutationColumn{{Evaluation: -1}},
			Commitments: []bls12381.G1Affine{{}},
		},
		{Degree: 3, Columns: []PermutationColumn{{}}},
	}
	for _, config := range tests {
		if _, err := NewPermutationPlan(config); !errors.Is(
			err,
			ErrInvalidPermutationArgument,
		) {
			t.Fatalf("error = %v", err)
		}
	}
}
