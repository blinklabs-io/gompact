// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"strings"
	"testing"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestExpressionEvaluate(t *testing.T) {
	// ((advice[0] * fixed[1]) + instance[0]) * challenge[0] - 7
	product, err := AdviceExpression(0).Multiply(FixedExpression(1))
	if err != nil {
		t.Fatalf("build product: %v", err)
	}
	withChallenge, err := product.Add(InstanceExpression(0)).Multiply(
		ChallengeExpression(0),
	)
	if err != nil {
		t.Fatalf("build challenge product: %v", err)
	}
	expression := withChallenge.Subtract(ConstantExpression(scalarFromUint64(7)))
	if expression.Degree() != 2 {
		t.Fatalf("expression degree = %d, want 2", expression.Degree())
	}

	result, err := expression.Evaluate(ExpressionValues{
		Fixed:      []blsfr.Element{scalarFromUint64(0), scalarFromUint64(5)},
		Advice:     []blsfr.Element{scalarFromUint64(3)},
		Instance:   []blsfr.Element{scalarFromUint64(11)},
		Challenges: []blsfr.Element{scalarFromUint64(13)},
	})
	if err != nil {
		t.Fatalf("evaluate expression: %v", err)
	}
	want := scalarFromUint64(331)
	if !result.Equal(&want) {
		t.Fatalf("expression = %s, want %s", result.String(), want.String())
	}
}

func TestExpressionScaleAndNegate(t *testing.T) {
	expression := AdviceExpression(0).
		Scale(scalarFromUint64(9)).
		Negated()
	result, err := expression.Evaluate(ExpressionValues{
		Advice: []blsfr.Element{scalarFromUint64(4)},
	})
	if err != nil {
		t.Fatalf("evaluate expression: %v", err)
	}
	var want blsfr.Element
	want.SetInt64(-36)
	if !result.Equal(&want) || expression.Degree() != 1 {
		t.Fatalf("scaled expression = %s, degree %d", result.String(), expression.Degree())
	}
}

func TestExpressionSimplifiesConstantsLikeRust(t *testing.T) {
	zero := ConstantExpression(blsfr.Element{})
	one := ConstantExpression(scalarFromUint64(1))
	advice := AdviceExpression(0)
	tests := []struct {
		name string
		got  Expression
		want string
	}{
		{name: "zero plus", got: zero.Add(advice), want: "Advice"},
		{name: "plus zero", got: advice.Add(zero), want: "Advice"},
		{name: "zero minus", got: zero.Subtract(advice), want: "Negated"},
		{name: "minus zero", got: advice.Subtract(zero), want: "Advice"},
	}
	product, err := zero.Multiply(advice)
	if err != nil {
		t.Fatalf("multiply by zero: %v", err)
	}
	tests = append(tests, struct {
		name string
		got  Expression
		want string
	}{name: "zero product", got: product, want: "Constant"})
	product, err = one.Multiply(advice)
	if err != nil {
		t.Fatalf("multiply by one: %v", err)
	}
	tests = append(tests, struct {
		name string
		got  Expression
		want string
	}{name: "one product", got: product, want: "Advice"})

	metadata := CircuitMetadata{
		AdvicePhases:  []uint8{0},
		AdviceQueries: []PolynomialQuery{{Column: 0}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			formatted, err := formatExpression(test.got, metadata)
			if err != nil {
				t.Fatalf("format expression: %v", err)
			}
			if !strings.HasPrefix(formatted, test.want) {
				t.Fatalf("expression = %s, want %s prefix", formatted, test.want)
			}
		})
	}
}

func TestExpressionRejectsInvalidInput(t *testing.T) {
	_, err := FixedExpression(1).Evaluate(ExpressionValues{
		Fixed: []blsfr.Element{scalarFromUint64(1)},
	})
	if !errors.Is(err, ErrInvalidConstraintExpression) {
		t.Fatalf("missing query error = %v", err)
	}
	if _, err := (Expression{}).Evaluate(ExpressionValues{}); !errors.Is(
		err,
		ErrInvalidConstraintExpression,
	) {
		t.Fatalf("empty expression error = %v", err)
	}

	overflow := Expression{degree: ^uint32(0)}
	if _, err := overflow.Multiply(AdviceExpression(0)); !errors.Is(
		err,
		ErrInvalidConstraintExpression,
	) {
		t.Fatalf("degree overflow error = %v", err)
	}
}

func scalarFromUint64(value uint64) blsfr.Element {
	var result blsfr.Element
	result.SetUint64(value)
	return result
}
