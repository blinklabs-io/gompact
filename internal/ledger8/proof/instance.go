// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"
	"math"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidInstanceEvaluation = errors.New("invalid ledger-8 instance evaluation")

// EvaluateInstanceQueries combines proof-claimed committed-instance
// evaluations with evaluations computed from ordinary instance columns. The
// returned matrix owns its storage; inputs and trace are borrowed only for the
// duration of the call.
func EvaluateInstanceQueries(
	shape ProofShape,
	domain *EvaluationDomain,
	inputs []ProofInputs,
	trace *ProofTrace,
) ([][]blsfr.Element, error) {
	if !shape.valid {
		return nil, fmt.Errorf(
			"%w: uninitialized proof shape",
			ErrInvalidInstanceEvaluation,
		)
	}
	if domain == nil || domain.n == 0 {
		return nil, fmt.Errorf(
			"%w: uninitialized evaluation domain",
			ErrInvalidInstanceEvaluation,
		)
	}
	// NewProofShape requires a positive quotient degree.
	if domain.quotientPolyDegree != uint64(shape.quotientDegree) { // #nosec G115
		return nil, fmt.Errorf(
			"%w: proof shape degree does not match evaluation domain",
			ErrInvalidInstanceEvaluation,
		)
	}
	if len(inputs) == 0 {
		return nil, fmt.Errorf(
			"%w: no proof inputs",
			ErrInvalidInstanceEvaluation,
		)
	}
	if trace == nil || len(trace.InstanceEvaluations) != len(inputs) ||
		len(trace.InstanceClaimed) != len(inputs) {
		return nil, fmt.Errorf(
			"%w: proof trace count does not match %d proofs",
			ErrInvalidInstanceEvaluation,
			len(inputs),
		)
	}

	committedColumns := len(inputs[0].Committed)
	maxInstanceLength := 0
	for proofIndex, input := range inputs {
		if len(input.Committed) != committedColumns ||
			len(input.Committed)+len(input.Values) != shape.instanceColumns {
			return nil, fmt.Errorf(
				"%w: proof %d has %d committed and %d ordinary instance columns",
				ErrInvalidInstanceEvaluation,
				proofIndex,
				len(input.Committed),
				len(input.Values),
			)
		}
		if len(trace.InstanceEvaluations[proofIndex]) != len(shape.instanceQueries) ||
			len(trace.InstanceClaimed[proofIndex]) != len(shape.instanceQueries) {
			return nil, fmt.Errorf(
				"%w: proof %d trace has an invalid query count",
				ErrInvalidInstanceEvaluation,
				proofIndex,
			)
		}
		for columnIndex, column := range input.Values {
			if uint64(len(column)) > domain.n {
				return nil, fmt.Errorf(
					"%w: proof %d instance column %d has %d values for a %d-row domain",
					ErrInvalidInstanceEvaluation,
					proofIndex,
					columnIndex,
					len(column),
					domain.n,
				)
			}
			maxInstanceLength = max(maxInstanceLength, len(column))
		}
	}

	minRotation, maxRotation := int32(0), int32(0)
	for _, query := range shape.instanceQueries {
		minRotation = min(minRotation, query.Rotation)
		maxRotation = max(maxRotation, query.Rotation)
	}
	rotationStart := -int64(maxRotation)
	rotationEnd := int64(maxInstanceLength)
	if minRotation < 0 {
		rotationEnd -= int64(minRotation)
	}
	if rotationStart < math.MinInt32 || rotationEnd > int64(math.MaxInt32)+1 {
		return nil, fmt.Errorf(
			"%w: instance query rotation range is too large",
			ErrInvalidInstanceEvaluation,
		)
	}
	rotations := make([]int32, 0, rotationEnd-rotationStart)
	for rotation := rotationStart; rotation < rotationEnd; rotation++ {
		rotations = append(rotations, int32(rotation))
	}
	lagrange := domain.EvaluateLagrange(trace.X, rotations)

	evaluations := make([][]blsfr.Element, len(inputs))
	for proofIndex, input := range inputs {
		evaluations[proofIndex] = make([]blsfr.Element, len(shape.instanceQueries))
		for queryIndex, query := range shape.instanceQueries {
			claimed := trace.InstanceClaimed[proofIndex][queryIndex]
			if query.Column < committedColumns {
				if !claimed {
					return nil, fmt.Errorf(
						"%w: proof %d committed query %d has no claimed evaluation",
						ErrInvalidInstanceEvaluation,
						proofIndex,
						queryIndex,
					)
				}
				claimedEvaluation := trace.InstanceEvaluations[proofIndex][queryIndex]
				evaluations[proofIndex][queryIndex] = claimedEvaluation
				continue
			}
			if claimed {
				return nil, fmt.Errorf(
					"%w: proof %d ordinary query %d has a claimed evaluation",
					ErrInvalidInstanceEvaluation,
					proofIndex,
					queryIndex,
				)
			}

			column := input.Values[query.Column-committedColumns]
			offset := int64(maxRotation) - int64(query.Rotation)
			end := offset + int64(len(column))
			if offset < 0 || end > int64(len(lagrange)) {
				return nil, fmt.Errorf(
					"%w: proof %d query %d is outside the Lagrange range",
					ErrInvalidInstanceEvaluation,
					proofIndex,
					queryIndex,
				)
			}
			for valueIndex := range column {
				var product blsfr.Element
				product.Mul(
					&column[valueIndex],
					&lagrange[int(offset)+valueIndex],
				)
				evaluations[proofIndex][queryIndex].Add(
					&evaluations[proofIndex][queryIndex],
					&product,
				)
			}
		}
	}
	return evaluations, nil
}
