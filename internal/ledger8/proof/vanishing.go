// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidVanishingArgument = errors.New("invalid ledger-8 vanishing argument")

// PrepareVanishingQueries folds the ordered constraint evaluations into the
// expected quotient evaluation and constructs the quotient and random
// polynomial opening queries. The returned commitments own their point data.
func PrepareVanishingQueries(
	domain *EvaluationDomain,
	trace *ProofTrace,
	constraints []blsfr.Element,
) ([]VerifierQuery, error) {
	if domain == nil || domain.n == 0 {
		return nil, fmt.Errorf(
			"%w: uninitialized evaluation domain",
			ErrInvalidVanishingArgument,
		)
	}
	if trace == nil {
		return nil, fmt.Errorf(
			"%w: nil proof trace",
			ErrInvalidVanishingArgument,
		)
	}
	if uint64(len(trace.Vanishing.QuotientCommitments)) !=
		domain.quotientPolyDegree { // #nosec G115 -- slice length is nonnegative
		return nil, fmt.Errorf(
			"%w: %d quotient commitments for degree %d",
			ErrInvalidVanishingArgument,
			len(trace.Vanishing.QuotientCommitments),
			domain.quotientPolyDegree,
		)
	}

	var expected blsfr.Element
	for index := range constraints {
		expected.Mul(&expected, &trace.Y)
		expected.Add(&expected, &constraints[index])
	}
	var denominator, one blsfr.Element
	denominator = powScalar(trace.X, domain.n)
	one.SetOne()
	denominator.Sub(&denominator, &one)
	if denominator.IsZero() {
		return nil, fmt.Errorf(
			"%w: evaluation challenge is in the circuit domain",
			ErrInvalidVanishingArgument,
		)
	}
	var denominatorInverse blsfr.Element
	denominatorInverse.Inverse(&denominator)
	expected.Mul(&expected, &denominatorInverse)

	quotientCommitment, err := NewChoppedCommitment(
		trace.Vanishing.QuotientCommitments,
		domain.n,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidVanishingArgument, err)
	}
	randomCommitment := NewCommitment(trace.Vanishing.RandomCommitment)
	return []VerifierQuery{
		NewVerifierQuery(trace.X, quotientCommitment, expected),
		NewVerifierQuery(
			trace.X,
			randomCommitment,
			trace.Vanishing.RandomEvaluation,
		),
	}, nil
}
