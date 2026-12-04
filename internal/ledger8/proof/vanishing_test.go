// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestPrepareVanishingQueriesRustVector(t *testing.T) {
	domain, err := NewEvaluationDomain(3, 4)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	_, _, generator, _ := bls12381.Generators()
	trace := ProofTrace{
		Y: scalarFromUint64(11),
		X: scalarFromUint64(42),
		Vanishing: VanishingTrace{
			RandomCommitment:    generator,
			QuotientCommitments: []bls12381.G1Affine{generator, generator},
			RandomEvaluation:    scalarFromUint64(17),
		},
	}
	constraints := []blsfr.Element{
		scalarFromUint64(3),
		scalarFromUint64(5),
		scalarFromUint64(7),
	}

	queries, err := PrepareVanishingQueries(&domain, &trace, constraints)
	if err != nil {
		t.Fatalf("prepare vanishing queries: %v", err)
	}
	if len(queries) != 2 {
		t.Fatalf("got %d queries, want 2", len(queries))
	}
	assertScalarEqual(
		t,
		queries[0].Evaluation,
		"e7b766b2b4e991fae2576e5ddbff28a114cbe63729941dd2991c3d4e7390861d",
	)
	if !queries[0].Point.Equal(&trace.X) ||
		!queries[1].Point.Equal(&trace.X) ||
		!queries[1].Evaluation.Equal(&trace.Vanishing.RandomEvaluation) {
		t.Fatal("vanishing query data does not match the proof trace")
	}

	terms, err := queries[0].Commitment.terms(&trace.X)
	if err != nil {
		t.Fatalf("construct quotient commitment terms: %v", err)
	}
	if len(terms) != 2 || !terms[0].scalar.IsOne() {
		t.Fatalf("unexpected quotient commitment terms: %v", terms)
	}
	assertScalarEqual(
		t,
		terms[1].scalar,
		"00807ed0696ee98bb1d801000000000000000000000000000000000000000000",
	)

	trace.Vanishing.QuotientCommitments[0].SetInfinity()
	trace.Vanishing.RandomCommitment.SetInfinity()
	if queries[0].Commitment.parts[0].IsInfinity() ||
		queries[1].Commitment.parts[0].IsInfinity() {
		t.Fatal("queries retained proof-trace commitment storage")
	}
}

func TestPrepareVanishingQueriesPreservesConstraintOrder(t *testing.T) {
	domain, err := NewEvaluationDomain(2, 2)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	trace := ProofTrace{
		Y: scalarFromUint64(2),
		X: scalarFromUint64(3),
		Vanishing: VanishingTrace{
			QuotientCommitments: []bls12381.G1Affine{{}},
		},
	}
	left, err := PrepareVanishingQueries(
		&domain,
		&trace,
		[]blsfr.Element{scalarFromUint64(1), scalarFromUint64(2)},
	)
	if err != nil {
		t.Fatalf("prepare ordered constraints: %v", err)
	}
	right, err := PrepareVanishingQueries(
		&domain,
		&trace,
		[]blsfr.Element{scalarFromUint64(2), scalarFromUint64(1)},
	)
	if err != nil {
		t.Fatalf("prepare reversed constraints: %v", err)
	}
	if left[0].Evaluation.Equal(&right[0].Evaluation) {
		t.Fatal("constraint order did not affect the quotient evaluation")
	}
}

func TestPrepareVanishingQueriesRejectsInvalidInput(t *testing.T) {
	domain, err := NewEvaluationDomain(2, 2)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	trace := ProofTrace{
		X: scalarFromUint64(3),
		Vanishing: VanishingTrace{
			QuotientCommitments: []bls12381.G1Affine{{}},
		},
	}
	wrongCommitments := trace
	wrongCommitments.Vanishing.QuotientCommitments = nil
	inDomain := trace
	inDomain.X.SetOne()

	tests := []struct {
		name   string
		domain *EvaluationDomain
		trace  *ProofTrace
	}{
		{name: "domain", trace: &trace},
		{name: "trace", domain: &domain},
		{name: "commitments", domain: &domain, trace: &wrongCommitments},
		{name: "challenge", domain: &domain, trace: &inDomain},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := PrepareVanishingQueries(test.domain, test.trace, nil)
			if !errors.Is(err, ErrInvalidVanishingArgument) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}
