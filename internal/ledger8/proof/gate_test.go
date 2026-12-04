// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"testing"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestEvaluateGateArgumentRustVector(t *testing.T) {
	adviceFixed, err := AdviceExpression(0).Multiply(FixedExpression(0))
	if err != nil {
		t.Fatalf("construct advice-fixed expression: %v", err)
	}
	instanceChallenge, err := InstanceExpression(0).
		Multiply(ChallengeExpression(0))
	if err != nil {
		t.Fatalf("construct instance-challenge expression: %v", err)
	}
	gate0 := adviceFixed.Add(instanceChallenge).
		Subtract(ConstantExpression(scalarFromUint64(7)))
	gate1 := AdviceExpression(0).Negated().
		Add(FixedExpression(0).Scale(scalarFromUint64(2)))
	plan, err := NewGatePlan([]Expression{gate0, gate1})
	if err != nil {
		t.Fatalf("construct gate plan: %v", err)
	}
	trace := ProofTrace{
		Challenges:        []blsfr.Element{scalarFromUint64(13)},
		AdviceEvaluations: [][]blsfr.Element{{scalarFromUint64(3)}},
		FixedEvaluations:  []blsfr.Element{scalarFromUint64(5)},
	}

	constraints, err := EvaluateGateArgument(
		plan,
		&trace,
		[][]blsfr.Element{{scalarFromUint64(11)}},
	)
	if err != nil {
		t.Fatalf("evaluate gate argument: %v", err)
	}
	if len(constraints) != 1 || len(constraints[0]) != 2 {
		t.Fatalf("unexpected constraint shape: %v", constraints)
	}
	assertScalarEqual(
		t,
		constraints[0][0],
		"9700000000000000000000000000000000000000000000000000000000000000",
	)
	assertScalarEqual(
		t,
		constraints[0][1],
		"0700000000000000000000000000000000000000000000000000000000000000",
	)
}

func TestGatePlanSnapshotsExpressions(t *testing.T) {
	expressions := []Expression{AdviceExpression(0)}
	plan, err := NewGatePlan(expressions)
	if err != nil {
		t.Fatalf("construct gate plan: %v", err)
	}
	expressions[0].instructions[0].index = 9
	if plan.expressions[0].instructions[0].index != 0 {
		t.Fatal("gate plan retained caller-owned expression storage")
	}
}

func TestEvaluateGateArgumentRejectsInvalidInput(t *testing.T) {
	plan, err := NewGatePlan(nil)
	if err != nil {
		t.Fatalf("construct gate plan: %v", err)
	}
	trace := ProofTrace{AdviceEvaluations: [][]blsfr.Element{{}}}
	instances := [][]blsfr.Element{{}}

	tests := []struct {
		name      string
		plan      GatePlan
		trace     *ProofTrace
		instances [][]blsfr.Element
	}{
		{name: "plan", trace: &trace, instances: instances},
		{name: "trace", plan: plan, instances: instances},
		{name: "proof count", plan: plan, trace: &trace},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := EvaluateGateArgument(
				test.plan,
				test.trace,
				test.instances,
			)
			if !errors.Is(err, ErrInvalidGateArgument) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestNewGatePlanRejectsInvalidInput(t *testing.T) {
	if _, err := NewGatePlan([]Expression{{}}); !errors.Is(
		err,
		ErrInvalidGateArgument,
	) {
		t.Fatalf("error = %v", err)
	}
}
