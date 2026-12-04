// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidGateArgument = errors.New("invalid ledger-8 gate argument")

// GatePlan is an immutable ordered set of gate constraint expressions.
type GatePlan struct {
	valid       bool
	expressions []Expression
}

// NewGatePlan validates and snapshots an ordered gate expression set.
func NewGatePlan(expressions []Expression) (GatePlan, error) {
	result := make([]Expression, len(expressions))
	for index := range expressions {
		if len(expressions[index].instructions) == 0 {
			return GatePlan{}, fmt.Errorf(
				"%w: uninitialized expression %d",
				ErrInvalidGateArgument,
				index,
			)
		}
		result[index] = cloneExpression(expressions[index])
	}
	return GatePlan{valid: true, expressions: result}, nil
}

// EvaluateGateArgument evaluates every gate expression for each proof while
// preserving the configured expression order.
func EvaluateGateArgument(
	plan GatePlan,
	trace *ProofTrace,
	instanceEvaluations [][]blsfr.Element,
) ([][]blsfr.Element, error) {
	if !plan.valid {
		return nil, fmt.Errorf(
			"%w: uninitialized plan",
			ErrInvalidGateArgument,
		)
	}
	if trace == nil || len(trace.AdviceEvaluations) == 0 ||
		len(trace.AdviceEvaluations) != len(instanceEvaluations) {
		return nil, fmt.Errorf(
			"%w: invalid proof count",
			ErrInvalidGateArgument,
		)
	}

	constraints := make([][]blsfr.Element, len(trace.AdviceEvaluations))
	for proofIndex := range trace.AdviceEvaluations {
		constraints[proofIndex] = make(
			[]blsfr.Element,
			len(plan.expressions),
		)
		values := ExpressionValues{
			Fixed:      trace.FixedEvaluations,
			Advice:     trace.AdviceEvaluations[proofIndex],
			Instance:   instanceEvaluations[proofIndex],
			Challenges: trace.Challenges,
		}
		for expressionIndex := range plan.expressions {
			value, err := plan.expressions[expressionIndex].Evaluate(values)
			if err != nil {
				return nil, fmt.Errorf(
					"%w: proof %d expression %d: %w",
					ErrInvalidGateArgument,
					proofIndex,
					expressionIndex,
					err,
				)
			}
			constraints[proofIndex][expressionIndex] = value
		}
	}
	return constraints, nil
}
