// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"
	"math"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidLookupArgument = errors.New("invalid ledger-8 lookup argument")

// LookupArgumentConfig describes the input and table expressions compressed
// into one lookup argument.
type LookupArgumentConfig struct {
	Input []Expression
	Table []Expression
}

// LookupPlanConfig describes the circuit-dependent lookup arguments.
type LookupPlanConfig struct {
	BlindingFactors int
	Arguments       []LookupArgumentConfig
}

type lookupArgument struct {
	input []Expression
	table []Expression
}

// LookupPlan is an immutable lookup verification plan.
type LookupPlan struct {
	valid           bool
	blindingFactors int
	arguments       []lookupArgument
}

// NewLookupPlan validates and snapshots a lookup plan.
func NewLookupPlan(config LookupPlanConfig) (LookupPlan, error) {
	if config.BlindingFactors < 0 || config.BlindingFactors >= math.MaxInt32 {
		return LookupPlan{}, fmt.Errorf(
			"%w: invalid blinding-factor count %d",
			ErrInvalidLookupArgument,
			config.BlindingFactors,
		)
	}
	arguments := make([]lookupArgument, len(config.Arguments))
	for argumentIndex, argument := range config.Arguments {
		if len(argument.Input) == 0 ||
			len(argument.Input) != len(argument.Table) {
			return LookupPlan{}, fmt.Errorf(
				"%w: argument %d has %d input and %d table expressions",
				ErrInvalidLookupArgument,
				argumentIndex,
				len(argument.Input),
				len(argument.Table),
			)
		}
		arguments[argumentIndex] = lookupArgument{
			input: make([]Expression, len(argument.Input)),
			table: make([]Expression, len(argument.Table)),
		}
		for expressionIndex := range argument.Input {
			if len(argument.Input[expressionIndex].instructions) == 0 ||
				len(argument.Table[expressionIndex].instructions) == 0 {
				return LookupPlan{}, fmt.Errorf(
					"%w: argument %d has an uninitialized expression",
					ErrInvalidLookupArgument,
					argumentIndex,
				)
			}
			inputExpression := cloneExpression(argument.Input[expressionIndex])
			tableExpression := cloneExpression(argument.Table[expressionIndex])
			arguments[argumentIndex].input[expressionIndex] = inputExpression
			arguments[argumentIndex].table[expressionIndex] = tableExpression
		}
	}
	return LookupPlan{
		valid:           true,
		blindingFactors: config.BlindingFactors,
		arguments:       arguments,
	}, nil
}

// LookupArgument contains constraint evaluations and polynomial-opening
// queries grouped by proof. Queries retains the complete flattened order for
// callers that do not need to interleave other proof arguments.
type LookupArgument struct {
	Constraints  [][]blsfr.Element
	ProofQueries [][]VerifierQuery
	Queries      []VerifierQuery
}

// EvaluateLookupArgument derives lookup constraints and opening queries from
// a decoded proof trace.
func EvaluateLookupArgument(
	plan LookupPlan,
	domain *EvaluationDomain,
	trace *ProofTrace,
	instanceEvaluations [][]blsfr.Element,
) (LookupArgument, error) {
	if !plan.valid {
		return LookupArgument{}, lookupError("uninitialized plan")
	}
	if domain == nil || domain.n == 0 {
		return LookupArgument{}, lookupError("uninitialized evaluation domain")
	}
	blindingRows := uint64(
		plan.blindingFactors + 1,
	) // #nosec G115 -- count is validated
	if blindingRows >= domain.n {
		return LookupArgument{}, lookupError(
			"blinding factors consume the domain",
		)
	}
	if trace == nil || len(trace.Lookups) == 0 ||
		len(trace.Lookups) != len(trace.AdviceEvaluations) ||
		len(trace.Lookups) != len(instanceEvaluations) {
		return LookupArgument{}, lookupError("invalid proof count")
	}

	rotations := make([]int32, plan.blindingFactors+2)
	for index := range rotations {
		rotations[index] = int32(
			index - plan.blindingFactors - 1,
		) // #nosec G115 -- validated above
	}
	lagrange := domain.EvaluateLagrange(trace.X, rotations)
	lLast := lagrange[0]
	var lBlind blsfr.Element
	for index := 1; index <= plan.blindingFactors; index++ {
		lBlind.Add(&lBlind, &lagrange[index])
	}
	l0 := lagrange[len(lagrange)-1]
	var activeRows, one blsfr.Element
	activeRows.Add(&lLast, &lBlind)
	one.SetOne()
	activeRows.Sub(&one, &activeRows)

	result := LookupArgument{
		Constraints:  make([][]blsfr.Element, len(trace.Lookups)),
		ProofQueries: make([][]VerifierQuery, len(trace.Lookups)),
	}
	for proofIndex, lookups := range trace.Lookups {
		if len(lookups) != len(plan.arguments) {
			return LookupArgument{}, lookupError(
				fmt.Sprintf("proof %d has an invalid lookup count", proofIndex),
			)
		}
		result.Constraints[proofIndex] = make(
			[]blsfr.Element,
			0,
			5*len(lookups),
		)
		values := ExpressionValues{
			Fixed:      trace.FixedEvaluations,
			Advice:     trace.AdviceEvaluations[proofIndex],
			Instance:   instanceEvaluations[proofIndex],
			Challenges: trace.Challenges,
		}
		for lookupIndex, lookup := range lookups {
			constraints, err := evaluateLookupConstraints(
				plan.arguments[lookupIndex],
				lookup,
				values,
				trace,
				l0,
				lLast,
				activeRows,
			)
			if err != nil {
				return LookupArgument{}, fmt.Errorf(
					"%w: proof %d lookup %d: %w",
					ErrInvalidLookupArgument,
					proofIndex,
					lookupIndex,
					err,
				)
			}
			result.Constraints[proofIndex] = append(
				result.Constraints[proofIndex],
				constraints...,
			)
			productCommitment := NewCommitment(lookup.ProductCommitment)
			inputCommitment := NewCommitment(lookup.PermutedInputCommitment)
			tableCommitment := NewCommitment(lookup.PermutedTableCommitment)
			result.ProofQueries[proofIndex] = append(
				result.ProofQueries[proofIndex],
				NewVerifierQuery(
					trace.X,
					productCommitment,
					lookup.ProductEvaluation,
				),
				NewVerifierQuery(
					trace.X,
					inputCommitment,
					lookup.PermutedInputEvaluation,
				),
				NewVerifierQuery(
					trace.X,
					tableCommitment,
					lookup.PermutedTableEvaluation,
				),
				NewVerifierQuery(
					domain.Rotate(trace.X, -1),
					inputCommitment,
					lookup.PermutedInputInverse,
				),
				NewVerifierQuery(
					domain.Rotate(trace.X, 1),
					productCommitment,
					lookup.ProductNextEvaluation,
				),
			)
		}
		result.Queries = append(
			result.Queries,
			result.ProofQueries[proofIndex]...)
	}
	return result, nil
}

func evaluateLookupConstraints(
	argument lookupArgument,
	lookup LookupTrace,
	values ExpressionValues,
	trace *ProofTrace,
	l0 blsfr.Element,
	lLast blsfr.Element,
	activeRows blsfr.Element,
) ([]blsfr.Element, error) {
	input, err := compressExpressions(argument.input, values, trace.Theta)
	if err != nil {
		return nil, err
	}
	table, err := compressExpressions(argument.table, values, trace.Theta)
	if err != nil {
		return nil, err
	}

	constraints := make([]blsfr.Element, 5)
	var one blsfr.Element
	one.SetOne()
	constraints[0].Sub(&one, &lookup.ProductEvaluation)
	constraints[0].Mul(&constraints[0], &l0)
	constraints[1].Square(&lookup.ProductEvaluation)
	constraints[1].Sub(&constraints[1], &lookup.ProductEvaluation)
	constraints[1].Mul(&constraints[1], &lLast)

	var left, right, inputFactor, tableFactor blsfr.Element
	inputFactor.Add(&lookup.PermutedInputEvaluation, &trace.Beta)
	tableFactor.Add(&lookup.PermutedTableEvaluation, &trace.Gamma)
	left.Mul(&lookup.ProductNextEvaluation, &inputFactor)
	left.Mul(&left, &tableFactor)
	inputFactor.Add(&input, &trace.Beta)
	tableFactor.Add(&table, &trace.Gamma)
	right.Mul(&lookup.ProductEvaluation, &inputFactor)
	right.Mul(&right, &tableFactor)
	constraints[2].Sub(&left, &right)
	constraints[2].Mul(&constraints[2], &activeRows)
	constraints[3].Sub(
		&lookup.PermutedInputEvaluation,
		&lookup.PermutedTableEvaluation,
	)
	constraints[3].Mul(&constraints[3], &l0)
	var previousDifference blsfr.Element
	constraints[4].Sub(
		&lookup.PermutedInputEvaluation,
		&lookup.PermutedTableEvaluation,
	)
	previousDifference.Sub(
		&lookup.PermutedInputEvaluation,
		&lookup.PermutedInputInverse,
	)
	constraints[4].Mul(&constraints[4], &previousDifference)
	constraints[4].Mul(&constraints[4], &activeRows)
	return constraints, nil
}

func compressExpressions(
	expressions []Expression,
	values ExpressionValues,
	theta blsfr.Element,
) (blsfr.Element, error) {
	var compressed blsfr.Element
	for index := range expressions {
		evaluation, err := expressions[index].Evaluate(values)
		if err != nil {
			return blsfr.Element{}, err
		}
		compressed.Mul(&compressed, &theta)
		compressed.Add(&compressed, &evaluation)
	}
	return compressed, nil
}

func cloneExpression(expression Expression) Expression {
	return Expression{
		instructions: append(
			[]expressionInstruction(nil),
			expression.instructions...,
		),
		degree: expression.degree,
	}
}

func lookupError(message string) error {
	return fmt.Errorf("%w: %s", ErrInvalidLookupArgument, message)
}
