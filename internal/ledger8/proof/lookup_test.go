// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestEvaluateLookupArgumentRustVector(t *testing.T) {
	plan, err := NewLookupPlan(LookupPlanConfig{
		BlindingFactors: 2,
		Arguments: []LookupArgumentConfig{{
			Input: []Expression{
				AdviceExpression(0),
				FixedExpression(0),
				InstanceExpression(0),
			},
			Table: []Expression{
				ChallengeExpression(0),
				AdviceExpression(1),
				ConstantExpression(scalarFromUint64(47)),
			},
		}},
	})
	if err != nil {
		t.Fatalf("construct lookup plan: %v", err)
	}
	domain, err := NewEvaluationDomain(5, 4)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	_, _, generator, _ := bls12381.Generators()
	trace := ProofTrace{
		Theta:      scalarFromUint64(11),
		Beta:       scalarFromUint64(13),
		Gamma:      scalarFromUint64(17),
		X:          scalarFromUint64(42),
		Challenges: []blsfr.Element{scalarFromUint64(41)},
		AdviceEvaluations: [][]blsfr.Element{
			{scalarFromUint64(3), scalarFromUint64(43)},
		},
		FixedEvaluations: []blsfr.Element{scalarFromUint64(5)},
		Lookups: [][]LookupTrace{{{
			PermutedInputCommitment: generator,
			PermutedTableCommitment: generator,
			ProductCommitment:       generator,
			ProductEvaluation:       scalarFromUint64(19),
			ProductNextEvaluation:   scalarFromUint64(23),
			PermutedInputEvaluation: scalarFromUint64(29),
			PermutedInputInverse:    scalarFromUint64(31),
			PermutedTableEvaluation: scalarFromUint64(37),
		}}},
	}

	argument, err := EvaluateLookupArgument(
		plan,
		&domain,
		&trace,
		[][]blsfr.Element{{scalarFromUint64(7)}},
	)
	if err != nil {
		t.Fatalf("evaluate lookup argument: %v", err)
	}
	want := []string{
		"9d6f8d9e43345200bf6ffc9f82ef45a9049d6d08079dd22c9fcd69c468f26f65",
		"c8c25d55291970172632352e54c2db045f09b6ee8c9bf0f7530e049d7d252a26",
		"9761594ea0a87c33288f105c6acb43f0be7661183995d24ef8c6611e47299c02",
		"0d4e5b7f01892400e33bfe7f01d2dea902ecd00404ec9c19a4bece94a9d3f639",
		"b57df46f9e4af350a33eb8d132ee41995ffa426577fac0d1e18f979567205b66",
	}
	if len(argument.Constraints) != 1 ||
		len(argument.Constraints[0]) != len(want) {
		t.Fatalf("unexpected constraint shape: %v", argument.Constraints)
	}
	for index := range want {
		assertScalarEqual(t, argument.Constraints[0][index], want[index])
	}
	if len(argument.Queries) != 5 {
		t.Fatalf("got %d opening queries, want 5", len(argument.Queries))
	}
	if len(argument.ProofQueries) != 1 || len(argument.ProofQueries[0]) != 5 {
		t.Fatalf(
			"unexpected grouped opening queries: %+v",
			argument.ProofQueries,
		)
	}
	assertScalarEqual(
		t,
		argument.Queries[3].Point,
		"bbe5638eb79cd479f8905c9580bb9d79ad46bfef584658f072dfe2bb7be1b031",
	)
	assertScalarEqual(
		t,
		argument.Queries[4].Point,
		"c1f9f2908e0d74c47455f2b5fa54234c01bdf73f60841d13e4ca8bbc41b3f561",
	)
	if argument.Queries[0].Commitment != argument.Queries[4].Commitment ||
		argument.Queries[1].Commitment != argument.Queries[3].Commitment {
		t.Fatal("rotated queries do not share polynomial commitment identity")
	}
}

func TestLookupPlanSnapshotsExpressions(t *testing.T) {
	input := []Expression{AdviceExpression(0)}
	table := []Expression{FixedExpression(0)}
	plan, err := NewLookupPlan(LookupPlanConfig{
		Arguments: []LookupArgumentConfig{{Input: input, Table: table}},
	})
	if err != nil {
		t.Fatalf("construct lookup plan: %v", err)
	}
	input[0].instructions[0].index = 9
	table[0] = Expression{}
	if plan.arguments[0].input[0].instructions[0].index != 0 ||
		len(plan.arguments[0].table[0].instructions) == 0 {
		t.Fatal("lookup plan retained caller-owned expression storage")
	}
}

func TestEvaluateLookupArgumentRejectsInvalidInput(t *testing.T) {
	plan, err := NewLookupPlan(LookupPlanConfig{})
	if err != nil {
		t.Fatalf("construct lookup plan: %v", err)
	}
	domain, err := NewEvaluationDomain(3, 3)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	trace := ProofTrace{
		AdviceEvaluations: [][]blsfr.Element{{}},
		Lookups:           [][]LookupTrace{{}},
	}
	instances := [][]blsfr.Element{{}}
	wrongCount := trace
	wrongCount.Lookups = [][]LookupTrace{{{}}}

	tests := []struct {
		name      string
		plan      LookupPlan
		domain    *EvaluationDomain
		trace     *ProofTrace
		instances [][]blsfr.Element
	}{
		{name: "plan", domain: &domain, trace: &trace, instances: instances},
		{name: "domain", plan: plan, trace: &trace, instances: instances},
		{name: "trace", plan: plan, domain: &domain, instances: instances},
		{name: "proof count", plan: plan, domain: &domain, trace: &trace},
		{
			name:      "lookup count",
			plan:      plan,
			domain:    &domain,
			trace:     &wrongCount,
			instances: instances,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := EvaluateLookupArgument(
				test.plan,
				test.domain,
				test.trace,
				test.instances,
			)
			if !errors.Is(err, ErrInvalidLookupArgument) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestNewLookupPlanRejectsInvalidInput(t *testing.T) {
	tests := []LookupPlanConfig{
		{BlindingFactors: -1},
		{Arguments: []LookupArgumentConfig{{}}},
		{
			Arguments: []LookupArgumentConfig{
				{Input: []Expression{AdviceExpression(0)}},
			},
		},
		{
			Arguments: []LookupArgumentConfig{
				{
					Input: []Expression{{}},
					Table: []Expression{FixedExpression(0)},
				},
			},
		},
	}
	for _, config := range tests {
		if _, err := NewLookupPlan(config); !errors.Is(
			err,
			ErrInvalidLookupArgument,
		) {
			t.Fatalf("error = %v", err)
		}
	}
}
