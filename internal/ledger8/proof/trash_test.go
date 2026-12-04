// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestEvaluateTrashArgumentRustVector(t *testing.T) {
	plan, err := NewTrashPlan([]TrashArgumentConfig{{
		Selector: ChallengeExpression(0),
		Constraints: []Expression{
			AdviceExpression(0),
			FixedExpression(0),
			InstanceExpression(0),
		},
	}})
	if err != nil {
		t.Fatalf("construct trash plan: %v", err)
	}
	_, _, generator, _ := bls12381.Generators()
	trace := ProofTrace{
		TrashChallenge:    scalarFromUint64(11),
		X:                 scalarFromUint64(42),
		Challenges:        []blsfr.Element{scalarFromUint64(13)},
		AdviceEvaluations: [][]blsfr.Element{{scalarFromUint64(3)}},
		FixedEvaluations:  []blsfr.Element{scalarFromUint64(5)},
		Trash: [][]TrashTrace{{{
			Commitment: generator,
			Evaluation: scalarFromUint64(17),
		}}},
	}

	argument, err := EvaluateTrashArgument(
		plan,
		&trace,
		[][]blsfr.Element{{scalarFromUint64(7)}},
	)
	if err != nil {
		t.Fatalf("evaluate trash argument: %v", err)
	}
	if len(argument.Constraints) != 1 || len(argument.Constraints[0]) != 1 {
		t.Fatalf("unexpected constraint shape: %v", argument.Constraints)
	}
	assertScalarEqual(
		t,
		argument.Constraints[0][0],
		"7502000000000000000000000000000000000000000000000000000000000000",
	)
	if len(argument.Queries) != 1 ||
		!argument.Queries[0].Point.Equal(&trace.X) ||
		!argument.Queries[0].Evaluation.Equal(&trace.Trash[0][0].Evaluation) {
		t.Fatalf("unexpected opening queries: %v", argument.Queries)
	}
	if len(argument.ProofQueries) != 1 || len(argument.ProofQueries[0]) != 1 {
		t.Fatalf(
			"unexpected grouped opening queries: %+v",
			argument.ProofQueries,
		)
	}
}

func TestTrashPlanSnapshotsExpressions(t *testing.T) {
	selector := AdviceExpression(0)
	constraints := []Expression{FixedExpression(0)}
	plan, err := NewTrashPlan([]TrashArgumentConfig{{
		Selector:    selector,
		Constraints: constraints,
	}})
	if err != nil {
		t.Fatalf("construct trash plan: %v", err)
	}
	selector.instructions[0].index = 9
	constraints[0].instructions[0].index = 9
	if plan.arguments[0].selector.instructions[0].index != 0 ||
		plan.arguments[0].constraints[0].instructions[0].index != 0 {
		t.Fatal("trash plan retained caller-owned expression storage")
	}
}

func TestEvaluateTrashArgumentRejectsInvalidInput(t *testing.T) {
	plan, err := NewTrashPlan(nil)
	if err != nil {
		t.Fatalf("construct trash plan: %v", err)
	}
	trace := ProofTrace{
		AdviceEvaluations: [][]blsfr.Element{{}},
		Trash:             [][]TrashTrace{{}},
	}
	instances := [][]blsfr.Element{{}}
	wrongCount := trace
	wrongCount.Trash = [][]TrashTrace{{{}}}

	tests := []struct {
		name      string
		plan      TrashPlan
		trace     *ProofTrace
		instances [][]blsfr.Element
	}{
		{name: "plan", trace: &trace, instances: instances},
		{name: "trace", plan: plan, instances: instances},
		{name: "proof count", plan: plan, trace: &trace},
		{
			name:      "trash count",
			plan:      plan,
			trace:     &wrongCount,
			instances: instances,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := EvaluateTrashArgument(
				test.plan,
				test.trace,
				test.instances,
			)
			if !errors.Is(err, ErrInvalidTrashArgument) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestNewTrashPlanRejectsInvalidInput(t *testing.T) {
	tests := [][]TrashArgumentConfig{
		{{}},
		{{Selector: AdviceExpression(0), Constraints: []Expression{{}}}},
	}
	for _, arguments := range tests {
		if _, err := NewTrashPlan(arguments); !errors.Is(
			err,
			ErrInvalidTrashArgument,
		) {
			t.Fatalf("error = %v", err)
		}
	}
}
