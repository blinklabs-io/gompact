// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidTrashArgument = errors.New("invalid ledger-8 trash argument")

// TrashArgumentConfig describes one selector-relaxed constraint group.
type TrashArgumentConfig struct {
	Name        string
	Selector    Expression
	Constraints []Expression
}

type trashArgument struct {
	selector    Expression
	constraints []Expression
}

// TrashPlan is an immutable trash verification plan.
type TrashPlan struct {
	valid     bool
	arguments []trashArgument
}

// NewTrashPlan validates and snapshots a trash plan.
func NewTrashPlan(arguments []TrashArgumentConfig) (TrashPlan, error) {
	result := make([]trashArgument, len(arguments))
	for argumentIndex, argument := range arguments {
		if len(argument.Selector.instructions) == 0 {
			return TrashPlan{}, fmt.Errorf(
				"%w: argument %d has an uninitialized selector",
				ErrInvalidTrashArgument,
				argumentIndex,
			)
		}
		result[argumentIndex] = trashArgument{
			selector:    cloneExpression(argument.Selector),
			constraints: make([]Expression, len(argument.Constraints)),
		}
		for constraintIndex := range argument.Constraints {
			if len(argument.Constraints[constraintIndex].instructions) == 0 {
				return TrashPlan{}, fmt.Errorf(
					"%w: argument %d has an uninitialized constraint",
					ErrInvalidTrashArgument,
					argumentIndex,
				)
			}
			constraint := cloneExpression(argument.Constraints[constraintIndex])
			result[argumentIndex].constraints[constraintIndex] = constraint
		}
	}
	return TrashPlan{valid: true, arguments: result}, nil
}

// TrashArgument contains constraint evaluations and trash-polynomial opening
// queries grouped by proof. Queries retains the complete flattened order for
// callers that do not need to interleave other proof arguments.
type TrashArgument struct {
	Constraints  [][]blsfr.Element
	ProofQueries [][]VerifierQuery
	Queries      []VerifierQuery
}

// EvaluateTrashArgument derives trash constraints and opening queries from a
// decoded proof trace.
func EvaluateTrashArgument(
	plan TrashPlan,
	trace *ProofTrace,
	instanceEvaluations [][]blsfr.Element,
) (TrashArgument, error) {
	if !plan.valid {
		return TrashArgument{}, trashError("uninitialized plan")
	}
	if trace == nil || len(trace.Trash) == 0 ||
		len(trace.Trash) != len(trace.AdviceEvaluations) ||
		len(trace.Trash) != len(instanceEvaluations) {
		return TrashArgument{}, trashError("invalid proof count")
	}

	result := TrashArgument{
		Constraints:  make([][]blsfr.Element, len(trace.Trash)),
		ProofQueries: make([][]VerifierQuery, len(trace.Trash)),
	}
	for proofIndex, trashValues := range trace.Trash {
		if len(trashValues) != len(plan.arguments) {
			return TrashArgument{}, trashError(
				fmt.Sprintf("proof %d has an invalid trash count", proofIndex),
			)
		}
		result.Constraints[proofIndex] = make(
			[]blsfr.Element,
			len(trashValues),
		)
		values := ExpressionValues{
			Fixed:      trace.FixedEvaluations,
			Advice:     trace.AdviceEvaluations[proofIndex],
			Instance:   instanceEvaluations[proofIndex],
			Challenges: trace.Challenges,
		}
		for trashIndex, trashValue := range trashValues {
			argument := plan.arguments[trashIndex]
			compressed, err := compressExpressions(
				argument.constraints,
				values,
				trace.TrashChallenge,
			)
			if err != nil {
				return TrashArgument{}, trashExpressionError(
					proofIndex,
					trashIndex,
					err,
				)
			}
			selector, err := argument.selector.Evaluate(values)
			if err != nil {
				return TrashArgument{}, trashExpressionError(
					proofIndex,
					trashIndex,
					err,
				)
			}
			var one, inactive, correction blsfr.Element
			one.SetOne()
			inactive.Sub(&one, &selector)
			correction.Mul(&inactive, &trashValue.Evaluation)
			result.Constraints[proofIndex][trashIndex].Sub(
				&compressed,
				&correction,
			)
			result.ProofQueries[proofIndex] = append(
				result.ProofQueries[proofIndex],
				NewVerifierQuery(
					trace.X,
					NewCommitment(trashValue.Commitment),
					trashValue.Evaluation,
				),
			)
		}
		result.Queries = append(
			result.Queries,
			result.ProofQueries[proofIndex]...)
	}
	return result, nil
}

func trashExpressionError(proofIndex, trashIndex int, err error) error {
	return fmt.Errorf(
		"%w: proof %d trash %d: %w",
		ErrInvalidTrashArgument,
		proofIndex,
		trashIndex,
		err,
	)
}

func trashError(message string) error {
	return fmt.Errorf("%w: %s", ErrInvalidTrashArgument, message)
}
