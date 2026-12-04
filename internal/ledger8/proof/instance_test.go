// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestEvaluateInstanceQueriesRustVector(t *testing.T) {
	shape := mustInstanceShape(t, 5, 1, []InstanceQuery{
		{Column: 0, Rotation: -1},
		{Column: 0},
		{Column: 0, Rotation: 2},
	})
	domain, err := NewEvaluationDomain(5, 4)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	trace := ProofTrace{
		X:                   scalarFromUint64(42),
		InstanceEvaluations: [][]blsfr.Element{make([]blsfr.Element, 3)},
		InstanceClaimed:     [][]bool{make([]bool, 3)},
	}
	inputs := []ProofInputs{{Values: [][]blsfr.Element{{
		scalarFromUint64(3),
		scalarFromUint64(5),
		scalarFromUint64(7),
	}}}}

	evaluations, err := EvaluateInstanceQueries(shape, &domain, inputs, &trace)
	if err != nil {
		t.Fatalf("evaluate instance queries: %v", err)
	}
	want := []string{
		"872f47535c20a2cd3111a24813dd6b8e4fea4dbf16abcae58feba6f24fce2c53",
		"21660967ae373d55d0007c98182b341d609e2513b4a6cb497974c4819210a009",
		"15f09027d2522325a72a626b3c9cb9100f02db35b1bf16e77407e72057a57245",
	}
	for queryIndex := range want {
		assertScalarEqual(t, evaluations[0][queryIndex], want[queryIndex])
	}

	inputs[0].Values[0][0].SetZero()
	if evaluations[0][0].IsZero() {
		t.Fatal("evaluations retained caller-owned instance storage")
	}
}

func TestEvaluateInstanceQueriesCombinesCommittedAndOrdinaryValues(t *testing.T) {
	shape := mustInstanceShape(t, 3, 2, []InstanceQuery{
		{Column: 0},
		{Column: 1, Rotation: 1},
	})
	domain, err := NewEvaluationDomain(3, 3)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	claimed := scalarFromUint64(99)
	trace := ProofTrace{
		X: scalarFromUint64(42),
		InstanceEvaluations: [][]blsfr.Element{
			{claimed, {}},
			{claimed, {}},
		},
		InstanceClaimed: [][]bool{
			{true, false},
			{true, false},
		},
	}
	var identity bls12381.G1Affine
	inputs := []ProofInputs{
		{Committed: []bls12381.G1Affine{identity}, Values: [][]blsfr.Element{{scalarFromUint64(1)}}},
		{Committed: []bls12381.G1Affine{identity}, Values: [][]blsfr.Element{{scalarFromUint64(2)}}},
	}

	evaluations, err := EvaluateInstanceQueries(shape, &domain, inputs, &trace)
	if err != nil {
		t.Fatalf("evaluate instance queries: %v", err)
	}
	for proofIndex := range evaluations {
		if !evaluations[proofIndex][0].Equal(&claimed) {
			t.Fatalf("proof %d did not retain committed evaluation", proofIndex)
		}
	}
	if evaluations[0][1].Equal(&evaluations[1][1]) {
		t.Fatal("ordinary instance columns produced the same evaluation")
	}
}

func TestEvaluateInstanceQueriesRejectsInvalidInput(t *testing.T) {
	shape := mustInstanceShape(t, 3, 1, []InstanceQuery{{Column: 0}})
	domain, err := NewEvaluationDomain(3, 3)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	inputs := []ProofInputs{{Values: [][]blsfr.Element{{}}}}
	trace := ProofTrace{
		InstanceEvaluations: [][]blsfr.Element{{{}}},
		InstanceClaimed:     [][]bool{{false}},
	}

	tests := []struct {
		name   string
		shape  ProofShape
		domain *EvaluationDomain
		inputs []ProofInputs
		trace  *ProofTrace
	}{
		{name: "shape", domain: &domain, inputs: inputs, trace: &trace},
		{name: "domain", shape: shape, inputs: inputs, trace: &trace},
		{name: "inputs", shape: shape, domain: &domain, trace: &trace},
		{name: "trace", shape: shape, domain: &domain, inputs: inputs},
		{
			name:   "domain degree",
			shape:  mustInstanceShape(t, 4, 1, []InstanceQuery{{Column: 0}}),
			domain: &domain,
			inputs: inputs,
			trace:  &trace,
		},
		{
			name:   "input columns",
			shape:  shape,
			domain: &domain,
			inputs: []ProofInputs{{}},
			trace:  &trace,
		},
		{
			name:   "trace queries",
			shape:  shape,
			domain: &domain,
			inputs: inputs,
			trace: &ProofTrace{
				InstanceEvaluations: [][]blsfr.Element{{}},
				InstanceClaimed:     [][]bool{{}},
			},
		},
		{
			name:   "ordinary claim",
			shape:  shape,
			domain: &domain,
			inputs: inputs,
			trace: &ProofTrace{
				InstanceEvaluations: [][]blsfr.Element{{{}}},
				InstanceClaimed:     [][]bool{{true}},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := EvaluateInstanceQueries(
				test.shape,
				test.domain,
				test.inputs,
				test.trace,
			)
			if !errors.Is(err, ErrInvalidInstanceEvaluation) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func mustInstanceShape(
	t *testing.T,
	degree int,
	columns int,
	queries []InstanceQuery,
) ProofShape {
	t.Helper()
	shape, err := NewProofShape(ProofShapeConfig{
		Degree:             degree,
		InstanceColumns:    columns,
		InstanceQueries:    queries,
		QuotientPolyDegree: degree - 1,
	})
	if err != nil {
		t.Fatalf("construct shape: %v", err)
	}
	return shape
}
