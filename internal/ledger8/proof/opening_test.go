// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestAssembleOpeningQueriesRustVector(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	shape := openingTestShape(t, []InstanceQuery{
		{Column: 0, Rotation: -1},
		{Column: 1},
	})
	domain, err := NewEvaluationDomain(4, 4)
	if err != nil {
		t.Fatalf("construct evaluation domain: %v", err)
	}
	plan, err := NewOpeningPlan(OpeningPlanConfig{
		AdviceQueries: []PolynomialQuery{
			{Column: 1, Rotation: 1},
			{Column: 0},
		},
		FixedQueries: []PolynomialQuery{
			{Column: 1, Rotation: -1},
			{Column: 0, Rotation: 1},
		},
		FixedCommitments: []bls12381.G1Affine{generator, generator},
	})
	if err != nil {
		t.Fatalf("construct opening plan: %v", err)
	}
	inputs := []ProofInputs{
		{
			Committed: []bls12381.G1Affine{generator},
			Values:    [][]blsfr.Element{{}},
		},
		{
			Committed: []bls12381.G1Affine{generator},
			Values:    [][]blsfr.Element{{}},
		},
	}
	trace := ProofTrace{
		X: scalarFromUint64(42),
		AdviceCommitments: [][]bls12381.G1Affine{
			{generator, generator},
			{generator, generator},
		},
		AdviceEvaluations: [][]blsfr.Element{
			{scalarFromUint64(102), scalarFromUint64(103)},
			{scalarFromUint64(108), scalarFromUint64(109)},
		},
		FixedEvaluations: []blsfr.Element{
			scalarFromUint64(113),
			scalarFromUint64(114),
		},
	}
	instanceEvaluations := [][]blsfr.Element{
		{scalarFromUint64(101), scalarFromUint64(900)},
		{scalarFromUint64(107), scalarFromUint64(901)},
	}
	permutation := PermutationArgument{
		ProofQueries: [][]VerifierQuery{
			{openingTestQuery(trace.X, generator, 104)},
			{openingTestQuery(trace.X, generator, 110)},
		},
		CommonQueries: []VerifierQuery{
			openingTestQuery(trace.X, generator, 115),
		},
	}
	lookup := LookupArgument{ProofQueries: [][]VerifierQuery{
		{openingTestQuery(trace.X, generator, 105)},
		{openingTestQuery(trace.X, generator, 111)},
	}}
	trash := TrashArgument{ProofQueries: [][]VerifierQuery{
		{openingTestQuery(trace.X, generator, 106)},
		{openingTestQuery(trace.X, generator, 112)},
	}}
	algebraic := AlgebraicConstraints{VanishingQueries: []VerifierQuery{
		openingTestQuery(trace.X, generator, 116),
		openingTestQuery(trace.X, generator, 117),
	}}

	queries, err := AssembleOpeningQueries(
		plan,
		shape,
		&domain,
		inputs,
		&trace,
		instanceEvaluations,
		permutation,
		lookup,
		trash,
		algebraic,
	)
	if err != nil {
		t.Fatalf("assemble opening queries: %v", err)
	}
	if len(queries) != 17 {
		t.Fatalf("got %d opening queries, want 17", len(queries))
	}
	for index := range queries {
		want := scalarFromUint64(uint64(index + 101))
		if !queries[index].Evaluation.Equal(&want) {
			t.Fatalf(
				"query %d evaluation = %s, want %s",
				index,
				queries[index].Evaluation.String(),
				want.String(),
			)
		}
	}
	wantPoints := map[int]string{
		0:  "bbe5638eb79cd479f8905c9580bb9d79ad46bfef584658f072dfe2bb7be1b031",
		1:  "c1f9f2908e0d74c47455f2b5fa54234c01bdf73f60841d13e4ca8bbc41b3f561",
		2:  "2a00000000000000000000000000000000000000000000000000000000000000",
		6:  "bbe5638eb79cd479f8905c9580bb9d79ad46bfef584658f072dfe2bb7be1b031",
		7:  "c1f9f2908e0d74c47455f2b5fa54234c01bdf73f60841d13e4ca8bbc41b3f561",
		8:  "2a00000000000000000000000000000000000000000000000000000000000000",
		12: "bbe5638eb79cd479f8905c9580bb9d79ad46bfef584658f072dfe2bb7be1b031",
		13: "c1f9f2908e0d74c47455f2b5fa54234c01bdf73f60841d13e4ca8bbc41b3f561",
	}
	for index, want := range wantPoints {
		assertScalarEqual(t, queries[index].Point, want)
	}
}

func TestAssembleOpeningQueriesSharesCircuitCommitments(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	shape := openingTestShape(t, nil)
	domain, err := NewEvaluationDomain(4, 4)
	if err != nil {
		t.Fatalf("construct evaluation domain: %v", err)
	}
	plan, err := NewOpeningPlan(OpeningPlanConfig{
		AdviceQueries: []PolynomialQuery{{Column: 0}, {Column: 0, Rotation: 1}},
		FixedQueries: []PolynomialQuery{
			{Column: 0},
			{Column: 0, Rotation: -1},
		},
		FixedCommitments: []bls12381.G1Affine{
			generator,
		},
	})
	if err != nil {
		t.Fatalf("construct opening plan: %v", err)
	}
	trace := ProofTrace{
		X:                 scalarFromUint64(42),
		AdviceCommitments: [][]bls12381.G1Affine{{generator, generator}},
		AdviceEvaluations: [][]blsfr.Element{{{}, {}}},
		FixedEvaluations:  []blsfr.Element{{}, {}},
	}
	emptyProofQueries := [][]VerifierQuery{{}}
	queries, err := AssembleOpeningQueries(
		plan,
		shape,
		&domain,
		[]ProofInputs{{Values: [][]blsfr.Element{{}, {}}}},
		&trace,
		[][]blsfr.Element{{}},
		PermutationArgument{ProofQueries: emptyProofQueries},
		LookupArgument{ProofQueries: emptyProofQueries},
		TrashArgument{ProofQueries: emptyProofQueries},
		AlgebraicConstraints{VanishingQueries: []VerifierQuery{{}, {}}},
	)
	if err != nil {
		t.Fatalf("assemble opening queries: %v", err)
	}
	if queries[0].Commitment != queries[1].Commitment {
		t.Fatal("advice queries do not share commitment identity")
	}
	if queries[2].Commitment != queries[3].Commitment {
		t.Fatal("fixed queries do not share commitment identity")
	}
}

func TestOpeningPlanSnapshotsConfiguration(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	advice := []PolynomialQuery{{Column: 0}}
	fixed := []PolynomialQuery{{Column: 0}}
	commitments := []bls12381.G1Affine{generator}
	plan, err := NewOpeningPlan(OpeningPlanConfig{
		AdviceQueries:    advice,
		FixedQueries:     fixed,
		FixedCommitments: commitments,
	})
	if err != nil {
		t.Fatalf("construct opening plan: %v", err)
	}
	advice[0].Column = 9
	fixed[0].Column = 9
	commitments[0].SetInfinity()
	if plan.adviceQueries[0].Column != 0 || plan.fixedQueries[0].Column != 0 ||
		plan.fixedCommitments[0].IsInfinity() {
		t.Fatal("opening plan retained caller-owned configuration storage")
	}
}

func TestAssembleOpeningQueriesRejectsInvalidInput(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	shape := openingTestShape(t, nil)
	domain, err := NewEvaluationDomain(4, 4)
	if err != nil {
		t.Fatalf("construct evaluation domain: %v", err)
	}
	plan, err := NewOpeningPlan(OpeningPlanConfig{
		AdviceQueries: []PolynomialQuery{{Column: 0}, {Column: 1}},
		FixedQueries:  []PolynomialQuery{{Column: 0}, {Column: 1}},
		FixedCommitments: []bls12381.G1Affine{
			generator,
			generator,
		},
	})
	if err != nil {
		t.Fatalf("construct opening plan: %v", err)
	}
	inputs := []ProofInputs{{Values: [][]blsfr.Element{{}, {}}}}
	trace := ProofTrace{
		AdviceCommitments: [][]bls12381.G1Affine{{generator, generator}},
		AdviceEvaluations: [][]blsfr.Element{{{}, {}}},
		FixedEvaluations:  []blsfr.Element{{}, {}},
	}
	empty := [][]VerifierQuery{{}}
	permutation := PermutationArgument{ProofQueries: empty}
	lookup := LookupArgument{ProofQueries: empty}
	trash := TrashArgument{ProofQueries: empty}
	algebraic := AlgebraicConstraints{VanishingQueries: []VerifierQuery{{}, {}}}

	tests := []struct {
		name        string
		plan        OpeningPlan
		shape       ProofShape
		domain      *EvaluationDomain
		inputs      []ProofInputs
		trace       *ProofTrace
		instances   [][]blsfr.Element
		permutation PermutationArgument
		lookup      LookupArgument
		trash       TrashArgument
		algebraic   AlgebraicConstraints
	}{
		{
			name:        "plan",
			shape:       shape,
			domain:      &domain,
			inputs:      inputs,
			trace:       &trace,
			instances:   [][]blsfr.Element{{}},
			permutation: permutation,
			lookup:      lookup,
			trash:       trash,
			algebraic:   algebraic,
		},
		{
			name:        "shape",
			plan:        plan,
			domain:      &domain,
			inputs:      inputs,
			trace:       &trace,
			instances:   [][]blsfr.Element{{}},
			permutation: permutation,
			lookup:      lookup,
			trash:       trash,
			algebraic:   algebraic,
		},
		{
			name:        "domain",
			plan:        plan,
			shape:       shape,
			inputs:      inputs,
			trace:       &trace,
			instances:   [][]blsfr.Element{{}},
			permutation: permutation,
			lookup:      lookup,
			trash:       trash,
			algebraic:   algebraic,
		},
		{
			name:        "proof count",
			plan:        plan,
			shape:       shape,
			domain:      &domain,
			trace:       &trace,
			permutation: permutation,
			lookup:      lookup,
			trash:       trash,
			algebraic:   algebraic,
		},
		{
			name:        "vanishing",
			plan:        plan,
			shape:       shape,
			domain:      &domain,
			inputs:      inputs,
			trace:       &trace,
			instances:   [][]blsfr.Element{{}},
			permutation: permutation,
			lookup:      lookup,
			trash:       trash,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := AssembleOpeningQueries(
				test.plan,
				test.shape,
				test.domain,
				test.inputs,
				test.trace,
				test.instances,
				test.permutation,
				test.lookup,
				test.trash,
				test.algebraic,
			)
			if !errors.Is(err, ErrInvalidOpeningQueries) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestNewOpeningPlanRejectsInvalidInput(t *testing.T) {
	tests := []OpeningPlanConfig{
		{AdviceQueries: []PolynomialQuery{{Column: -1}}},
		{FixedQueries: []PolynomialQuery{{Column: -1}}},
		{FixedQueries: []PolynomialQuery{{Column: 0}}},
	}
	for _, config := range tests {
		if _, err := NewOpeningPlan(config); !errors.Is(
			err,
			ErrInvalidOpeningQueries,
		) {
			t.Fatalf("error = %v", err)
		}
	}
}

func openingTestShape(
	t *testing.T,
	instanceQueries []InstanceQuery,
) ProofShape {
	t.Helper()
	shape, err := NewProofShape(ProofShapeConfig{
		Degree:             4,
		AdvicePhases:       []uint8{0, 0},
		InstanceColumns:    2,
		InstanceQueries:    instanceQueries,
		AdviceQueries:      2,
		FixedQueries:       2,
		QuotientPolyDegree: 3,
	})
	if err != nil {
		t.Fatalf("construct proof shape: %v", err)
	}
	return shape
}

func openingTestQuery(
	point blsfr.Element,
	commitment bls12381.G1Affine,
	evaluation uint64,
) VerifierQuery {
	return NewVerifierQuery(
		point,
		NewCommitment(commitment),
		scalarFromUint64(evaluation),
	)
}
