// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const scalarTwoAdicity = 32

var ErrInvalidEvaluationDomain = errors.New("invalid evaluation domain")

// EvaluationDomain contains the verifier-side constants for a ledger-8
// polynomial evaluation domain.
type EvaluationDomain struct {
	n                  uint64
	k                  uint8
	extendedK          uint8
	omega              blsfr.Element
	omegaInverse       blsfr.Element
	quotientPolyDegree uint64
	barycentricWeight  blsfr.Element
}

// NewEvaluationDomain constructs the domain used by a constraint system with
// the supplied degree and a circuit with 2^k rows.
func NewEvaluationDomain(degree uint32, k uint8) (EvaluationDomain, error) {
	if degree < 2 {
		return EvaluationDomain{}, fmt.Errorf(
			"%w: constraint-system degree %d is below 2",
			ErrInvalidEvaluationDomain,
			degree,
		)
	}
	if k > scalarTwoAdicity {
		return EvaluationDomain{}, fmt.Errorf(
			"%w: circuit size %d exceeds ledger-8 maximum %d",
			ErrInvalidEvaluationDomain,
			k,
			scalarTwoAdicity,
		)
	}

	n := uint64(1) << k
	quotientDegree := uint64(degree - 1)
	targetSize := n * quotientDegree
	extendedSize := n
	extendedK := k
	for extendedSize < targetSize {
		if extendedK == scalarTwoAdicity {
			return EvaluationDomain{}, fmt.Errorf(
				"%w: extended domain exceeds scalar-field capacity",
				ErrInvalidEvaluationDomain,
			)
		}
		extendedSize <<= 1
		extendedK++
	}

	omega, err := blsfr.Generator(n)
	if err != nil {
		return EvaluationDomain{}, fmt.Errorf(
			"%w: construct root of unity: %w",
			ErrInvalidEvaluationDomain,
			err,
		)
	}
	var omegaInverse blsfr.Element
	omegaInverse.Inverse(&omega)
	var cardinality blsfr.Element
	cardinality.SetUint64(n)
	var barycentricWeight blsfr.Element
	barycentricWeight.Inverse(&cardinality)

	return EvaluationDomain{
		n:                  n,
		k:                  k,
		extendedK:          extendedK,
		omega:              omega,
		omegaInverse:       omegaInverse,
		quotientPolyDegree: quotientDegree,
		barycentricWeight:  barycentricWeight,
	}, nil
}

// Size returns the number of circuit rows in the domain.
func (d *EvaluationDomain) Size() uint64 {
	return d.n
}

// K returns the base-two logarithm of Size.
func (d *EvaluationDomain) K() uint8 {
	return d.k
}

// ExtendedK returns the base-two logarithm of the quotient evaluation domain.
func (d *EvaluationDomain) ExtendedK() uint8 {
	return d.extendedK
}

// QuotientPolynomialDegree returns the number of domain-sized pieces in a
// quotient polynomial.
func (d *EvaluationDomain) QuotientPolynomialDegree() uint64 {
	return d.quotientPolyDegree
}

// Root returns the generator of the domain's multiplicative subgroup.
func (d *EvaluationDomain) Root() blsfr.Element {
	return d.omega
}

// Rotate multiplies value by the domain root raised to a signed rotation.
func (d *EvaluationDomain) Rotate(
	value blsfr.Element,
	rotation int32,
) blsfr.Element {
	root := d.omega
	var magnitude uint64
	if rotation < 0 {
		root = d.omegaInverse
		magnitude = uint64(-int64(rotation))
	} else {
		magnitude = uint64(rotation) // #nosec G115 -- rotation is nonnegative
	}
	factor := powScalar(root, magnitude)
	return *value.Mul(&value, &factor)
}

// EvaluateLagrange evaluates the requested Lagrange basis polynomials at x.
func (d *EvaluationDomain) EvaluateLagrange(
	x blsfr.Element,
	rotations []int32,
) []blsfr.Element {
	denominators := make([]blsfr.Element, len(rotations))
	var one blsfr.Element
	one.SetOne()
	for index, rotation := range rotations {
		root := d.Rotate(one, rotation)
		denominators[index].Sub(&x, &root)
	}
	results := blsfr.BatchInvert(denominators)

	xn := powScalar(x, d.n)
	xn.Sub(&xn, &one)
	var common blsfr.Element
	common.Mul(&xn, &d.barycentricWeight)
	for index, rotation := range rotations {
		results[index].Mul(&results[index], &common)
		results[index] = d.Rotate(results[index], rotation)
	}
	return results
}

func powScalar(base blsfr.Element, exponent uint64) blsfr.Element {
	var result blsfr.Element
	result.SetOne()
	for exponent > 0 {
		if exponent&1 == 1 {
			result.Mul(&result, &base)
		}
		base.Square(&base)
		exponent >>= 1
	}
	return result
}
