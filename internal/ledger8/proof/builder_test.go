// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"strings"
	"testing"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestConstraintSystemBuilderRustVector(t *testing.T) {
	var builder ConstraintSystemBuilder
	advice0 := builder.AdviceColumn()
	advice1 := builder.AdviceColumn()
	fixed0 := builder.FixedColumn()
	instance0 := builder.InstanceColumn()
	challenge0 := builder.ChallengeUsableAfter(0)
	mustEnableEquality(t, &builder, advice0)
	mustEnableEquality(t, &builder, fixed0)
	mustEnableEquality(t, &builder, instance0)

	current := mustQueryColumn(t, &builder, advice0, 0)
	next := mustQueryColumn(t, &builder, advice0, 1)
	challenge := mustQueryChallenge(t, &builder, challenge0)
	product, err := current.Multiply(next)
	if err != nil {
		t.Fatalf("multiply gate expression: %v", err)
	}
	if err := builder.CreateGate([]CircuitConstraint{{
		Expression: product.Add(challenge),
	}}); err != nil {
		t.Fatalf("create gate: %v", err)
	}
	lookupInput := mustQueryColumn(t, &builder, advice1, 0)
	lookupTable := mustQueryColumn(t, &builder, fixed0, 0)
	if err := builder.LookupAny([]CircuitLookup{{
		Input: lookupInput,
		Table: lookupTable,
	}}); err != nil {
		t.Fatalf("create lookup: %v", err)
	}

	metadata, err := builder.Metadata()
	if err != nil {
		t.Fatalf("build metadata: %v", err)
	}
	want := CircuitMetadata{
		AdvicePhases:    []uint8{0, 0},
		ChallengePhases: []uint8{0},
		InstanceColumns: 1,
		InstanceQueries: []InstanceQuery{{Column: 0}},
		AdviceQueries: []PolynomialQuery{
			{Column: 0},
			{Column: 0, Rotation: 1},
			{Column: 1},
		},
		FixedColumns: 1,
		FixedQueries: []PolynomialQuery{{Column: 0}},
		PermutationColumns: []PermutationColumn{
			{Kind: AdviceColumn, Evaluation: 0},
			{Kind: FixedColumn, Evaluation: 0},
			{Kind: InstanceColumn, Evaluation: 0},
		},
		GateExpressions: []Expression{product.Add(challenge)},
		LookupArguments: []LookupArgumentConfig{{
			Input: []Expression{lookupInput},
			Table: []Expression{lookupTable},
		}},
	}
	assertPinnedMetadataEqual(t, metadata, want)
}

func TestConstraintSystemBuilderConvertsSelectors(t *testing.T) {
	var builder ConstraintSystemBuilder
	advice := builder.AdviceColumn()
	fixed := builder.FixedColumn()
	selector := builder.ComplexSelector()
	if err := builder.EnableConstant(fixed); err != nil {
		t.Fatalf("enable constant: %v", err)
	}
	if err := builder.SetMinimumDegree(5); err != nil {
		t.Fatalf("set minimum degree: %v", err)
	}

	var seven, nine blsfr.Element
	seven.SetUint64(7)
	nine.SetUint64(9)
	current := mustQueryColumn(t, &builder, advice, 0)
	fixedNext := mustQueryColumn(t, &builder, fixed, 1)
	gate := current.Scale(seven).
		Add(fixedNext.Negated()).
		Add(ConstantExpression(nine))
	if err := builder.CreateGate([]CircuitConstraint{{Expression: gate}}); err != nil {
		t.Fatalf("create gate: %v", err)
	}
	previous := mustQueryColumn(t, &builder, advice, -1)
	if err := builder.CreateAdditiveGate(
		selector,
		[]CircuitConstraint{{Expression: previous}},
	); err != nil {
		t.Fatalf("create additive gate: %v", err)
	}

	metadata, err := builder.Metadata()
	if err != nil {
		t.Fatalf("build metadata: %v", err)
	}
	want := CircuitMetadata{
		AdvicePhases: []uint8{0},
		AdviceQueries: []PolynomialQuery{
			{Column: 0},
			{Column: 0, Rotation: -1},
		},
		FixedColumns: 2,
		FixedQueries: []PolynomialQuery{
			{Column: 0},
			{Column: 0, Rotation: 1},
			{Column: 1},
		},
		PermutationColumns: []PermutationColumn{{
			Kind:       FixedColumn,
			Evaluation: 0,
		}},
		GateExpressions: []Expression{gate},
		TrashArguments: []TrashArgumentConfig{{
			Selector:    FixedExpression(2),
			Constraints: []Expression{previous},
		}},
		Constants:     []int{0},
		MinimumDegree: 5,
	}
	assertPinnedMetadataEqual(t, metadata, want)

	again, err := builder.Metadata()
	if err != nil {
		t.Fatalf("rebuild metadata: %v", err)
	}
	assertPinnedMetadataEqual(t, again, want)
}

func TestConstraintSystemBuilderMultipliesSelectedGates(t *testing.T) {
	var builder ConstraintSystemBuilder
	advice := builder.AdviceColumn()
	selector := builder.SimpleSelector()
	value := mustQueryColumn(t, &builder, advice, 0)
	if err := builder.CreateSelectedGate(
		selector,
		[]CircuitConstraint{{Expression: value}},
	); err != nil {
		t.Fatalf("create selected gate: %v", err)
	}
	metadata, err := builder.Metadata()
	if err != nil {
		t.Fatalf("build metadata: %v", err)
	}
	selected, err := FixedExpression(0).Multiply(value)
	if err != nil {
		t.Fatalf("construct expected selected expression: %v", err)
	}
	want := CircuitMetadata{
		AdvicePhases:    []uint8{0},
		AdviceQueries:   []PolynomialQuery{{Column: 0}},
		FixedColumns:    1,
		FixedQueries:    []PolynomialQuery{{Column: 0}},
		GateExpressions: []Expression{selected},
	}
	assertPinnedMetadataEqual(t, metadata, want)
}

func TestConstraintSystemBuilderRejectsInvalidInput(t *testing.T) {
	var builder ConstraintSystemBuilder
	advice := builder.AdviceColumn()
	fixed := builder.FixedColumn()
	simple := builder.SimpleSelector()
	simpleExpression, err := builder.QuerySelector(simple)
	if err != nil {
		t.Fatalf("query simple selector: %v", err)
	}
	adviceExpression := mustQueryColumn(t, &builder, advice, 0)

	tests := []struct {
		name string
		run  func() error
	}{
		{
			name: "empty gate",
			run: func() error {
				return builder.CreateGate(nil)
			},
		},
		{
			name: "column kind",
			run: func() error {
				_, err := builder.QueryAdvice(fixed, 0)
				return err
			},
		},
		{
			name: "zero column",
			run: func() error {
				_, err := builder.QueryColumn(CircuitColumn{}, 0)
				return err
			},
		},
		{
			name: "zero challenge",
			run: func() error {
				_, err := builder.QueryChallenge(CircuitChallenge{})
				return err
			},
		},
		{
			name: "zero selector",
			run: func() error {
				_, err := builder.QuerySelector(CircuitSelector{})
				return err
			},
		},
		{
			name: "minimum degree",
			run: func() error {
				return builder.SetMinimumDegree(-1)
			},
		},
		{
			name: "simple additive selector",
			run: func() error {
				return builder.CreateAdditiveGate(
					simple,
					[]CircuitConstraint{{Expression: adviceExpression}},
				)
			},
		},
		{
			name: "simple lookup selector",
			run: func() error {
				return builder.LookupAny([]CircuitLookup{{
					Input: simpleExpression,
					Table: adviceExpression,
				}})
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.run(); !errors.Is(err, ErrInvalidConstraintSystem) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestConstraintSystemBuilderRecordsZeroMinimumDegree(t *testing.T) {
	var builder ConstraintSystemBuilder
	if err := builder.SetMinimumDegree(0); err != nil {
		t.Fatalf("set minimum degree: %v", err)
	}
	metadata, err := builder.Metadata()
	if err != nil {
		t.Fatalf("build metadata: %v", err)
	}
	formatted, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		t.Fatalf("format metadata: %v", err)
	}
	if !strings.HasSuffix(formatted, "minimum_degree: Some(0) }") {
		t.Fatalf("metadata does not retain Some(0): %s", formatted)
	}
}

func TestConstraintSystemBuilderLookupTableColumn(t *testing.T) {
	var builder ConstraintSystemBuilder
	advice := builder.AdviceColumn()
	table := builder.LookupTableColumn()
	input := mustQueryColumn(t, &builder, advice, 0)
	if err := builder.Lookup([]CircuitTableLookup{{
		Input: input,
		Table: table,
	}}); err != nil {
		t.Fatalf("create table lookup: %v", err)
	}
	metadata, err := builder.Metadata()
	if err != nil {
		t.Fatalf("build metadata: %v", err)
	}
	want := CircuitMetadata{
		AdvicePhases:  []uint8{0},
		AdviceQueries: []PolynomialQuery{{Column: 0}},
		FixedColumns:  1,
		FixedQueries:  []PolynomialQuery{{Column: 0}},
		LookupArguments: []LookupArgumentConfig{{
			Input: []Expression{input},
			Table: []Expression{FixedExpression(0)},
		}},
	}
	assertPinnedMetadataEqual(t, metadata, want)

	if err := builder.Lookup([]CircuitTableLookup{{
		Input: input,
		Table: CircuitTableColumn{},
	}}); !errors.Is(err, ErrInvalidConstraintSystem) {
		t.Fatalf("zero table column error = %v", err)
	}
}

func TestConstraintSystemBuilderRejectsSimpleSelectorTableLookup(t *testing.T) {
	var builder ConstraintSystemBuilder
	table := builder.LookupTableColumn()
	selector := builder.SimpleSelector()
	input, err := builder.QuerySelector(selector)
	if err != nil {
		t.Fatalf("query selector: %v", err)
	}
	if err := builder.Lookup([]CircuitTableLookup{{
		Input: input,
		Table: table,
	}}); !errors.Is(err, ErrInvalidConstraintSystem) {
		t.Fatalf("simple selector lookup error = %v", err)
	}
	metadata, err := builder.Metadata()
	if err != nil {
		t.Fatalf("build metadata: %v", err)
	}
	if len(metadata.FixedQueries) != 1 {
		t.Fatalf(
			"fixed queries after rejected lookup = %d, want selector only",
			len(metadata.FixedQueries),
		)
	}
}

func mustEnableEquality(
	t *testing.T,
	builder *ConstraintSystemBuilder,
	column CircuitColumn,
) {
	t.Helper()
	if err := builder.EnableEquality(column); err != nil {
		t.Fatalf("enable equality: %v", err)
	}
}

func mustQueryColumn(
	t *testing.T,
	builder *ConstraintSystemBuilder,
	column CircuitColumn,
	rotation int32,
) Expression {
	t.Helper()
	expression, err := builder.QueryColumn(column, rotation)
	if err != nil {
		t.Fatalf("query column: %v", err)
	}
	return expression
}

func mustQueryChallenge(
	t *testing.T,
	builder *ConstraintSystemBuilder,
	challenge CircuitChallenge,
) Expression {
	t.Helper()
	expression, err := builder.QueryChallenge(challenge)
	if err != nil {
		t.Fatalf("query challenge: %v", err)
	}
	return expression
}

func assertPinnedMetadataEqual(
	t *testing.T,
	got CircuitMetadata,
	want CircuitMetadata,
) {
	t.Helper()
	gotPinned, err := formatPinnedConstraintSystem(got)
	if err != nil {
		t.Fatalf("format built metadata: %v", err)
	}
	wantPinned, err := formatPinnedConstraintSystem(want)
	if err != nil {
		t.Fatalf("format expected metadata: %v", err)
	}
	if gotPinned != wantPinned {
		t.Fatalf("pinned metadata:\n got: %s\nwant: %s", gotPinned, wantPinned)
	}
}
