// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"
	"math"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidVerificationPlan = errors.New(
	"invalid ledger-8 verification plan",
)

// CircuitMetadata contains the registered constraint-system data needed by
// proof verification after virtual selectors have been converted to fixed
// columns. CompileVerificationPlan borrows and validates all slices.
type CircuitMetadata struct {
	AdvicePhases       []uint8
	ChallengePhases    []uint8
	InstanceColumns    int
	InstanceQueries    []InstanceQuery
	AdviceQueries      []PolynomialQuery
	FixedColumns       int
	FixedQueries       []PolynomialQuery
	PermutationColumns []PermutationColumn
	GateExpressions    []Expression
	LookupArguments    []LookupArgumentConfig
	TrashArguments     []TrashArgumentConfig
	Constants          []int
	MinimumDegree      int
	HasMinimumDegree   bool
}

// VerificationPlan is an immutable collection of mutually compatible plans
// for one verifier key and registered circuit.
type VerificationPlan struct {
	valid        bool
	publicInputs uint32
	vkRepr       blsfr.Element
	domain       EvaluationDomain
	shape        ProofShape
	gates        GatePlan
	permutation  PermutationPlan
	lookups      LookupPlan
	trash        TrashPlan
	opening      OpeningPlan
}

// CompileVerificationPlan validates circuit metadata against a decoded
// verifier key and compiles every proof-verification component.
func CompileVerificationPlan(
	key VerifierKey,
	metadata CircuitMetadata,
) (VerificationPlan, error) {
	if err := validateCircuitMetadata(metadata); err != nil {
		return VerificationPlan{}, err
	}
	if len(key.FixedCommitments) != metadata.FixedColumns {
		return VerificationPlan{}, verificationPlanError(fmt.Sprintf(
			"%d fixed columns and %d commitments",
			metadata.FixedColumns,
			len(key.FixedCommitments),
		))
	}
	if len(key.PermutationCommitments) != len(metadata.PermutationColumns) {
		return VerificationPlan{}, verificationPlanError(fmt.Sprintf(
			"%d permutation columns and %d commitments",
			len(metadata.PermutationColumns),
			len(key.PermutationCommitments),
		))
	}

	degree := circuitDegree(metadata)
	if degree > math.MaxUint32 {
		return VerificationPlan{}, verificationPlanError(
			"constraint-system degree exceeds uint32",
		)
	}
	blindingFactors, err := circuitBlindingFactors(metadata)
	if err != nil {
		return VerificationPlan{}, err
	}
	domain, err := NewEvaluationDomain(
		uint32(degree),
		key.K,
	) // #nosec G115 -- bounded above
	if err != nil {
		return VerificationPlan{}, verificationPlanWrap(err)
	}
	minimumRows := uint64(blindingFactors + 3) // #nosec G115 -- bounded below
	if minimumRows > domain.n {
		return VerificationPlan{}, verificationPlanError(fmt.Sprintf(
			"%d-row domain is below the %d-row circuit minimum",
			domain.n,
			minimumRows,
		))
	}
	vkRepr, err := deriveVerifierKeyRepresentation(key, metadata, domain)
	if err != nil {
		return VerificationPlan{}, verificationPlanWrap(err)
	}

	shape, err := NewProofShape(ProofShapeConfig{
		Degree:             degree,
		AdvicePhases:       metadata.AdvicePhases,
		ChallengePhases:    metadata.ChallengePhases,
		InstanceColumns:    metadata.InstanceColumns,
		InstanceQueries:    metadata.InstanceQueries,
		AdviceQueries:      len(metadata.AdviceQueries),
		FixedQueries:       len(metadata.FixedQueries),
		PermutationColumns: len(metadata.PermutationColumns),
		Lookups:            len(metadata.LookupArguments),
		TrashArguments:     len(metadata.TrashArguments),
		QuotientPolyDegree: degree - 1,
	})
	if err != nil {
		return VerificationPlan{}, verificationPlanWrap(err)
	}
	gates, err := NewGatePlan(metadata.GateExpressions)
	if err != nil {
		return VerificationPlan{}, verificationPlanWrap(err)
	}
	permutation, err := NewPermutationPlan(PermutationPlanConfig{
		Degree:          degree,
		BlindingFactors: blindingFactors,
		Columns:         metadata.PermutationColumns,
		Commitments:     key.PermutationCommitments,
	})
	if err != nil {
		return VerificationPlan{}, verificationPlanWrap(err)
	}
	lookups, err := NewLookupPlan(LookupPlanConfig{
		BlindingFactors: blindingFactors,
		Arguments:       metadata.LookupArguments,
	})
	if err != nil {
		return VerificationPlan{}, verificationPlanWrap(err)
	}
	trash, err := NewTrashPlan(metadata.TrashArguments)
	if err != nil {
		return VerificationPlan{}, verificationPlanWrap(err)
	}
	opening, err := NewOpeningPlan(OpeningPlanConfig{
		AdviceQueries:    metadata.AdviceQueries,
		FixedQueries:     metadata.FixedQueries,
		FixedCommitments: key.FixedCommitments,
	})
	if err != nil {
		return VerificationPlan{}, verificationPlanWrap(err)
	}

	return VerificationPlan{
		valid:        true,
		publicInputs: key.PublicInputs,
		vkRepr:       vkRepr,
		domain:       domain,
		shape:        shape,
		gates:        gates,
		permutation:  permutation,
		lookups:      lookups,
		trash:        trash,
		opening:      opening,
	}, nil
}

func validateCircuitMetadata(metadata CircuitMetadata) error {
	counts := []struct {
		name  string
		value int
	}{
		{name: "instance columns", value: metadata.InstanceColumns},
		{name: "fixed columns", value: metadata.FixedColumns},
		{name: "minimum degree", value: metadata.MinimumDegree},
	}
	for _, count := range counts {
		if count.value < 0 {
			return verificationPlanError(fmt.Sprintf(
				"negative %s count %d",
				count.name,
				count.value,
			))
		}
	}
	if err := validateCircuitPhases(metadata); err != nil {
		return err
	}
	for index, query := range metadata.AdviceQueries {
		if query.Column < 0 || query.Column >= len(metadata.AdvicePhases) {
			return verificationPlanError(fmt.Sprintf(
				"advice query %d has an invalid column",
				index,
			))
		}
	}
	for index, query := range metadata.FixedQueries {
		if query.Column < 0 || query.Column >= metadata.FixedColumns {
			return verificationPlanError(fmt.Sprintf(
				"fixed query %d has an invalid column",
				index,
			))
		}
	}
	for index, query := range metadata.InstanceQueries {
		if query.Column < 0 || query.Column >= metadata.InstanceColumns {
			return verificationPlanError(fmt.Sprintf(
				"instance query %d has an invalid column",
				index,
			))
		}
	}
	seenConstants := make(map[int]struct{}, len(metadata.Constants))
	for index, column := range metadata.Constants {
		if column < 0 || column >= metadata.FixedColumns {
			return verificationPlanError(fmt.Sprintf(
				"constant %d has an invalid fixed column",
				index,
			))
		}
		if _, exists := seenConstants[column]; exists {
			return verificationPlanError(fmt.Sprintf(
				"constant %d repeats fixed column %d",
				index,
				column,
			))
		}
		seenConstants[column] = struct{}{}
	}
	if err := validatePermutationColumns(metadata); err != nil {
		return err
	}
	return validateCircuitExpressions(metadata)
}

func validateCircuitPhases(metadata CircuitMetadata) error {
	var phases [math.MaxUint8 + 1]bool
	for _, phase := range metadata.AdvicePhases {
		phases[phase] = true
	}
	for phase := 1; phase < len(phases); phase++ {
		if phases[phase] && !phases[phase-1] {
			return verificationPlanError(fmt.Sprintf(
				"advice phase %d has no preceding phase",
				phase,
			))
		}
	}
	for index, phase := range metadata.ChallengePhases {
		if !phases[phase] {
			return verificationPlanError(fmt.Sprintf(
				"challenge %d uses unavailable phase %d",
				index,
				phase,
			))
		}
	}
	return nil
}

func validatePermutationColumns(metadata CircuitMetadata) error {
	queryCounts := [...]int{
		AdviceColumn:   len(metadata.AdviceQueries),
		FixedColumn:    len(metadata.FixedQueries),
		InstanceColumn: len(metadata.InstanceQueries),
	}
	for index, column := range metadata.PermutationColumns {
		if column.Kind > InstanceColumn || column.Evaluation < 0 ||
			column.Evaluation >= queryCounts[column.Kind] {
			return verificationPlanError(fmt.Sprintf(
				"permutation column %d has an invalid evaluation",
				index,
			))
		}
	}
	return nil
}

func validateCircuitExpressions(metadata CircuitMetadata) error {
	values := ExpressionValues{
		Fixed:      make([]blsfr.Element, len(metadata.FixedQueries)),
		Advice:     make([]blsfr.Element, len(metadata.AdviceQueries)),
		Instance:   make([]blsfr.Element, len(metadata.InstanceQueries)),
		Challenges: make([]blsfr.Element, len(metadata.ChallengePhases)),
	}
	validate := func(kind string, expressions []Expression) error {
		for index := range expressions {
			if _, err := expressions[index].Evaluate(values); err != nil {
				return verificationPlanError(fmt.Sprintf(
					"%s expression %d: %v",
					kind,
					index,
					err,
				))
			}
		}
		return nil
	}
	if err := validate("gate", metadata.GateExpressions); err != nil {
		return err
	}
	for index, argument := range metadata.LookupArguments {
		inputKind := fmt.Sprintf("lookup %d input", index)
		if err := validate(inputKind, argument.Input); err != nil {
			return err
		}
		tableKind := fmt.Sprintf("lookup %d table", index)
		if err := validate(tableKind, argument.Table); err != nil {
			return err
		}
	}
	for index, argument := range metadata.TrashArguments {
		selectorKind := fmt.Sprintf("trash %d selector", index)
		selectors := []Expression{argument.Selector}
		if err := validate(selectorKind, selectors); err != nil {
			return err
		}
		constraintKind := fmt.Sprintf("trash %d constraint", index)
		if err := validate(constraintKind, argument.Constraints); err != nil {
			return err
		}
	}
	return nil
}

func circuitDegree(metadata CircuitMetadata) int {
	degree := max(3, metadata.MinimumDegree)
	for _, expression := range metadata.GateExpressions {
		degree = max(degree, int(expression.degree))
	}
	for _, argument := range metadata.LookupArguments {
		inputDegree, tableDegree := 1, 1
		for _, expression := range argument.Input {
			inputDegree = max(inputDegree, int(expression.degree))
		}
		for _, expression := range argument.Table {
			tableDegree = max(tableDegree, int(expression.degree))
		}
		degree = max(degree, max(4, 2+inputDegree+tableDegree))
	}
	for _, argument := range metadata.TrashArguments {
		required := 2
		for _, expression := range argument.Constraints {
			required = max(required, int(expression.degree))
		}
		degree = max(degree, required)
	}
	return degree
}

func circuitBlindingFactors(metadata CircuitMetadata) (int, error) {
	queryCounts := make([]int, len(metadata.AdvicePhases))
	for _, query := range metadata.AdviceQueries {
		queryCounts[query.Column]++
	}
	factors := 3
	for _, count := range queryCounts {
		factors = max(factors, count)
	}
	if len(metadata.TrashArguments) > math.MaxInt32-factors-2 {
		return 0, verificationPlanError("blinding-factor count overflows int32")
	}
	return factors + len(metadata.TrashArguments) + 2, nil
}

func verificationPlanWrap(err error) error {
	return fmt.Errorf("%w: %w", ErrInvalidVerificationPlan, err)
}

func verificationPlanError(message string) error {
	return fmt.Errorf("%w: %s", ErrInvalidVerificationPlan, message)
}
