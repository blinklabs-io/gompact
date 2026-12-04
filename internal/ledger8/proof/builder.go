// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"
	"math"
	"strings"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidConstraintSystem = errors.New(
	"invalid ledger-8 constraint system",
)

// CircuitColumn identifies one column allocated by a ConstraintSystemBuilder.
type CircuitColumn struct {
	valid bool
	kind  PolynomialColumnKind
	index int
	phase uint8
}

// CircuitSelector identifies one selector allocated by a
// ConstraintSystemBuilder. Simple selectors cannot be used by lookups or
// additive constraints.
type CircuitSelector struct {
	valid   bool
	index   int
	complex bool
}

// CircuitChallenge identifies one challenge and the phase after which it is
// available.
type CircuitChallenge struct {
	valid bool
	index int
	phase uint8
}

// CircuitTableColumn identifies a fixed column reserved for lookup-table
// assignments. Its underlying fixed column is intentionally opaque.
type CircuitTableColumn struct {
	valid bool
	index int
}

// CircuitConstraint associates the name used by additive constraints with
// its polynomial expression.
type CircuitConstraint struct {
	Name       string
	Expression Expression
}

// CircuitLookup pairs one lookup input expression with its table expression.
type CircuitLookup struct {
	Input Expression
	Table Expression
}

// CircuitTableLookup pairs one lookup input expression with an allocated
// lookup-table column.
type CircuitTableLookup struct {
	Input Expression
	Table CircuitTableColumn
}

// ConstraintSystemBuilder reproduces the allocation and query semantics of
// the ledger-8 midnight-proofs ConstraintSystem. Metadata converts selectors
// directly to distinct fixed columns, matching verifier-key decoding.
type ConstraintSystemBuilder struct {
	advicePhases       []uint8
	fixedColumns       int
	instanceColumns    int
	challengePhases    []uint8
	selectors          []CircuitSelector
	adviceQueries      []PolynomialQuery
	fixedQueries       []PolynomialQuery
	instanceQueries    []InstanceQuery
	permutationColumns []PermutationColumn
	permutationSources []CircuitColumn
	gates              []Expression
	lookups            []LookupArgumentConfig
	trash              []TrashArgumentConfig
	constants          []int
	tableColumns       []int
	minimumDegree      int
	hasMinimumDegree   bool
}

// AdviceColumn allocates a first-phase advice column.
func (builder *ConstraintSystemBuilder) AdviceColumn() CircuitColumn {
	return builder.AdviceColumnIn(0)
}

// AdviceColumnIn allocates an advice column in phase.
func (builder *ConstraintSystemBuilder) AdviceColumnIn(
	phase uint8,
) CircuitColumn {
	column := CircuitColumn{
		valid: true,
		kind:  AdviceColumn,
		index: len(builder.advicePhases),
		phase: phase,
	}
	builder.advicePhases = append(builder.advicePhases, phase)
	return column
}

// FixedColumn allocates a fixed column.
func (builder *ConstraintSystemBuilder) FixedColumn() CircuitColumn {
	column := CircuitColumn{
		valid: true,
		kind:  FixedColumn,
		index: builder.fixedColumns,
	}
	builder.fixedColumns++
	return column
}

// LookupTableColumn allocates an opaque fixed column reserved for a lookup
// table.
func (builder *ConstraintSystemBuilder) LookupTableColumn() CircuitTableColumn {
	column := builder.FixedColumn()
	builder.tableColumns = append(builder.tableColumns, column.index)
	return CircuitTableColumn{valid: true, index: column.index}
}

// InstanceColumn allocates an instance column.
func (builder *ConstraintSystemBuilder) InstanceColumn() CircuitColumn {
	column := CircuitColumn{
		valid: true,
		kind:  InstanceColumn,
		index: builder.instanceColumns,
	}
	builder.instanceColumns++
	return column
}

// ChallengeUsableAfter allocates a challenge available after phase.
func (builder *ConstraintSystemBuilder) ChallengeUsableAfter(
	phase uint8,
) CircuitChallenge {
	challenge := CircuitChallenge{
		valid: true,
		index: len(builder.challengePhases),
		phase: phase,
	}
	builder.challengePhases = append(builder.challengePhases, phase)
	return challenge
}

// SimpleSelector allocates a selector restricted to multiplicative gates.
func (builder *ConstraintSystemBuilder) SimpleSelector() CircuitSelector {
	return builder.selector(false)
}

// ComplexSelector allocates a selector that can appear in any expression.
func (builder *ConstraintSystemBuilder) ComplexSelector() CircuitSelector {
	return builder.selector(true)
}

func (builder *ConstraintSystemBuilder) selector(
	complex bool,
) CircuitSelector {
	selector := CircuitSelector{
		valid:   true,
		index:   len(builder.selectors),
		complex: complex,
	}
	builder.selectors = append(builder.selectors, selector)
	return selector
}

// QueryAdvice returns the expression for an advice column and rotation,
// reusing an earlier query index when present.
func (builder *ConstraintSystemBuilder) QueryAdvice(
	column CircuitColumn,
	rotation int32,
) (Expression, error) {
	if err := builder.validateColumn(column, AdviceColumn); err != nil {
		return Expression{}, err
	}
	index, err := appendPolynomialQuery(
		&builder.adviceQueries,
		PolynomialQuery{Column: column.index, Rotation: rotation},
	)
	if err != nil {
		return Expression{}, err
	}
	return AdviceExpression(index), nil
}

// QueryFixed returns the expression for a fixed column and rotation, reusing
// an earlier query index when present.
func (builder *ConstraintSystemBuilder) QueryFixed(
	column CircuitColumn,
	rotation int32,
) (Expression, error) {
	if err := builder.validateColumn(column, FixedColumn); err != nil {
		return Expression{}, err
	}
	index, err := appendPolynomialQuery(
		&builder.fixedQueries,
		PolynomialQuery{Column: column.index, Rotation: rotation},
	)
	if err != nil {
		return Expression{}, err
	}
	return FixedExpression(index), nil
}

// QueryInstance returns the expression for an instance column and rotation,
// reusing an earlier query index when present.
func (builder *ConstraintSystemBuilder) QueryInstance(
	column CircuitColumn,
	rotation int32,
) (Expression, error) {
	if err := builder.validateColumn(column, InstanceColumn); err != nil {
		return Expression{}, err
	}
	query := InstanceQuery{Column: column.index, Rotation: rotation}
	for index, existing := range builder.instanceQueries {
		if existing == query {
			return InstanceExpression(
				uint32(index),
			), nil // #nosec G115 -- existing slice index
		}
	}
	if len(builder.instanceQueries) > math.MaxUint32 {
		return Expression{}, constraintSystemError(
			"instance query count exceeds uint32",
		)
	}
	index := uint32(
		len(builder.instanceQueries),
	) // #nosec G115 -- checked above
	builder.instanceQueries = append(builder.instanceQueries, query)
	return InstanceExpression(index), nil
}

// QueryColumn returns the expression for any allocated column and rotation.
func (builder *ConstraintSystemBuilder) QueryColumn(
	column CircuitColumn,
	rotation int32,
) (Expression, error) {
	switch column.kind {
	case AdviceColumn:
		return builder.QueryAdvice(column, rotation)
	case FixedColumn:
		return builder.QueryFixed(column, rotation)
	case InstanceColumn:
		return builder.QueryInstance(column, rotation)
	default:
		return Expression{}, constraintSystemError("unknown column kind")
	}
}

// QueryChallenge returns the expression for an allocated challenge.
func (builder *ConstraintSystemBuilder) QueryChallenge(
	challenge CircuitChallenge,
) (Expression, error) {
	if !challenge.valid || challenge.index < 0 ||
		challenge.index >= len(builder.challengePhases) ||
		builder.challengePhases[challenge.index] != challenge.phase {
		return Expression{}, constraintSystemError("invalid challenge")
	}
	return ChallengeExpression(
		uint32(challenge.index),
	), nil // #nosec G115 -- validated above
}

// QuerySelector returns a temporary selector expression. Metadata replaces it
// with the fixed query allocated for that selector.
func (builder *ConstraintSystemBuilder) QuerySelector(
	selector CircuitSelector,
) (Expression, error) {
	if err := builder.validateSelector(selector); err != nil {
		return Expression{}, err
	}
	return newLeafExpression(
		expressionSelector,
		uint32(selector.index), // #nosec G115 -- allocated slice index
		blsfr.Element{},
		1,
	), nil
}

// EnableEquality registers a current-rotation query and adds column to the
// permutation argument once.
func (builder *ConstraintSystemBuilder) EnableEquality(
	column CircuitColumn,
) error {
	for _, existing := range builder.permutationSources {
		if existing == column {
			return nil
		}
	}
	expression, err := builder.QueryColumn(column, 0)
	if err != nil {
		return err
	}
	builder.permutationSources = append(builder.permutationSources, column)
	builder.permutationColumns = append(
		builder.permutationColumns,
		PermutationColumn{
			Kind:       column.kind,
			Evaluation: int(expression.instructions[0].index),
		},
	)
	return nil
}

// EnableConstant marks a fixed column for constant assignments and enables
// equality on it.
func (builder *ConstraintSystemBuilder) EnableConstant(
	column CircuitColumn,
) error {
	if err := builder.validateColumn(column, FixedColumn); err != nil {
		return err
	}
	for _, existing := range builder.constants {
		if existing == column.index {
			return nil
		}
	}
	builder.constants = append(builder.constants, column.index)
	return builder.EnableEquality(column)
}

// SetMinimumDegree sets a circuit-wide lower bound on constraint degree.
func (builder *ConstraintSystemBuilder) SetMinimumDegree(degree int) error {
	if degree < 0 {
		return constraintSystemError("minimum degree must be nonnegative")
	}
	builder.minimumDegree = degree
	builder.hasMinimumDegree = true
	return nil
}

// CreateGate adds always-enabled constraints.
func (builder *ConstraintSystemBuilder) CreateGate(
	constraints []CircuitConstraint,
) error {
	return builder.createGate(CircuitSelector{}, 0, constraints)
}

// CreateSelectedGate adds constraints multiplied by selector.
func (builder *ConstraintSystemBuilder) CreateSelectedGate(
	selector CircuitSelector,
	constraints []CircuitConstraint,
) error {
	return builder.createGate(selector, 1, constraints)
}

// CreateAdditiveGate adds selector-relaxed constraints to the trash argument.
func (builder *ConstraintSystemBuilder) CreateAdditiveGate(
	selector CircuitSelector,
	constraints []CircuitConstraint,
) error {
	return builder.createGate(selector, 2, constraints)
}

func (builder *ConstraintSystemBuilder) createGate(
	selector CircuitSelector,
	selectorMode uint8,
	constraints []CircuitConstraint,
) error {
	if len(constraints) == 0 {
		return constraintSystemError("gate has no constraints")
	}
	if selectorMode == 0 {
		for _, constraint := range constraints {
			if len(constraint.Expression.instructions) == 0 {
				return constraintSystemError(
					"gate has an uninitialized expression",
				)
			}
			if _, err := builder.validateSelectorRules(constraint.Expression); err != nil {
				return err
			}
			builder.gates = append(
				builder.gates,
				cloneExpression(constraint.Expression),
			)
		}
		return nil
	}
	query, err := builder.QuerySelector(selector)
	if err != nil {
		return err
	}
	if selectorMode == 1 {
		for _, constraint := range constraints {
			containsSimple, err := builder.validateSelectorRules(
				constraint.Expression,
			)
			if err != nil {
				return err
			}
			if !selector.complex && containsSimple {
				return constraintSystemError(
					"selected gate multiplies expressions containing simple selectors",
				)
			}
			product, err := query.Multiply(constraint.Expression)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrInvalidConstraintSystem, err)
			}
			builder.gates = append(builder.gates, product)
		}
		return nil
	}
	if !selector.complex {
		return constraintSystemError("additive gate uses a simple selector")
	}
	names := make([]string, len(constraints))
	expressions := make([]Expression, len(constraints))
	for index, constraint := range constraints {
		if len(constraint.Expression.instructions) == 0 {
			return constraintSystemError(
				"additive gate has an uninitialized expression",
			)
		}
		containsSimple, err := builder.validateSelectorRules(
			constraint.Expression,
		)
		if err != nil {
			return err
		}
		if containsSimple {
			return constraintSystemError(
				"additive gate constraint uses a simple selector",
			)
		}
		names[index] = constraint.Name
		expressions[index] = cloneExpression(constraint.Expression)
	}
	builder.trash = append(builder.trash, TrashArgumentConfig{
		Name:        strings.Join(names, "&"),
		Selector:    query,
		Constraints: expressions,
	})
	return nil
}

// LookupAny adds one lookup argument from expression pairs.
func (builder *ConstraintSystemBuilder) LookupAny(
	pairs []CircuitLookup,
) error {
	if len(pairs) == 0 {
		return constraintSystemError("lookup has no expression pairs")
	}
	argument := LookupArgumentConfig{
		Input: make([]Expression, len(pairs)),
		Table: make([]Expression, len(pairs)),
	}
	for index, pair := range pairs {
		if len(pair.Input.instructions) == 0 ||
			len(pair.Table.instructions) == 0 {
			return constraintSystemError(
				"lookup has an uninitialized expression",
			)
		}
		inputContainsSimple, err := builder.validateSelectorRules(pair.Input)
		if err != nil {
			return err
		}
		tableContainsSimple, err := builder.validateSelectorRules(pair.Table)
		if err != nil {
			return err
		}
		if inputContainsSimple || tableContainsSimple {
			return constraintSystemError("lookup uses a simple selector")
		}
		argument.Input[index] = cloneExpression(pair.Input)
		argument.Table[index] = cloneExpression(pair.Table)
	}
	builder.lookups = append(builder.lookups, argument)
	return nil
}

// Lookup adds one lookup argument whose table expressions are current-row
// queries of allocated lookup-table columns.
func (builder *ConstraintSystemBuilder) Lookup(
	pairs []CircuitTableLookup,
) error {
	if len(pairs) == 0 {
		return constraintSystemError("lookup has no expression pairs")
	}
	for _, pair := range pairs {
		if len(pair.Input.instructions) == 0 {
			return constraintSystemError(
				"lookup has an uninitialized expression",
			)
		}
		containsSimple, err := builder.validateSelectorRules(pair.Input)
		if err != nil {
			return err
		}
		if containsSimple {
			return constraintSystemError(
				"lookup uses a simple selector",
			)
		}
		if err := builder.validateTableColumn(pair.Table); err != nil {
			return err
		}
	}
	lookupPairs := make([]CircuitLookup, len(pairs))
	for index, pair := range pairs {
		table, err := builder.QueryFixed(CircuitColumn{
			valid: true,
			kind:  FixedColumn,
			index: pair.Table.index,
		}, 0)
		if err != nil {
			return err
		}
		lookupPairs[index] = CircuitLookup{
			Input: pair.Input,
			Table: table,
		}
	}
	return builder.LookupAny(lookupPairs)
}

// Metadata snapshots the configured circuit after replacing each selector
// with a distinct fixed column at the current rotation.
func (builder *ConstraintSystemBuilder) Metadata() (CircuitMetadata, error) {
	metadata := CircuitMetadata{
		AdvicePhases:    append([]uint8(nil), builder.advicePhases...),
		ChallengePhases: append([]uint8(nil), builder.challengePhases...),
		InstanceColumns: builder.instanceColumns,
		InstanceQueries: append(
			[]InstanceQuery(nil),
			builder.instanceQueries...),
		AdviceQueries: append(
			[]PolynomialQuery(nil),
			builder.adviceQueries...),
		FixedColumns: builder.fixedColumns,
		FixedQueries: append(
			[]PolynomialQuery(nil),
			builder.fixedQueries...),
		PermutationColumns: append(
			[]PermutationColumn(nil),
			builder.permutationColumns...),
		GateExpressions:  cloneExpressions(builder.gates),
		LookupArguments:  cloneLookupConfigs(builder.lookups),
		TrashArguments:   cloneTrashConfigs(builder.trash),
		Constants:        append([]int(nil), builder.constants...),
		MinimumDegree:    builder.minimumDegree,
		HasMinimumDegree: builder.hasMinimumDegree,
	}
	replacements := make([]Expression, len(builder.selectors))
	for index := range builder.selectors {
		column := metadata.FixedColumns
		metadata.FixedColumns++
		queryIndex, err := appendPolynomialQuery(
			&metadata.FixedQueries,
			PolynomialQuery{Column: column},
		)
		if err != nil {
			return CircuitMetadata{}, err
		}
		replacements[index] = FixedExpression(queryIndex)
	}
	var err error
	metadata.GateExpressions, err = replaceSelectorExpressions(
		metadata.GateExpressions,
		replacements,
	)
	if err != nil {
		return CircuitMetadata{}, err
	}
	for index := range metadata.LookupArguments {
		metadata.LookupArguments[index].Input, err = replaceSelectorExpressions(
			metadata.LookupArguments[index].Input,
			replacements,
		)
		if err != nil {
			return CircuitMetadata{}, err
		}
		metadata.LookupArguments[index].Table, err = replaceSelectorExpressions(
			metadata.LookupArguments[index].Table,
			replacements,
		)
		if err != nil {
			return CircuitMetadata{}, err
		}
	}
	for index := range metadata.TrashArguments {
		selectors, replaceErr := replaceSelectorExpressions(
			[]Expression{metadata.TrashArguments[index].Selector},
			replacements,
		)
		if replaceErr != nil {
			return CircuitMetadata{}, replaceErr
		}
		metadata.TrashArguments[index].Selector = selectors[0]
		metadata.TrashArguments[index].Constraints, err = replaceSelectorExpressions(
			metadata.TrashArguments[index].Constraints,
			replacements,
		)
		if err != nil {
			return CircuitMetadata{}, err
		}
	}
	if err := validateCircuitMetadata(metadata); err != nil {
		return CircuitMetadata{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidConstraintSystem,
			err,
		)
	}
	return metadata, nil
}

func (builder *ConstraintSystemBuilder) validateColumn(
	column CircuitColumn,
	kind PolynomialColumnKind,
) error {
	if !column.valid || column.kind != kind || column.index < 0 {
		return constraintSystemError("invalid column")
	}
	switch kind {
	case AdviceColumn:
		if column.index >= len(builder.advicePhases) ||
			builder.advicePhases[column.index] != column.phase {
			return constraintSystemError("invalid advice column")
		}
	case FixedColumn:
		if column.index >= builder.fixedColumns {
			return constraintSystemError("invalid fixed column")
		}
	case InstanceColumn:
		if column.index >= builder.instanceColumns {
			return constraintSystemError("invalid instance column")
		}
	default:
		return constraintSystemError("unknown column kind")
	}
	return nil
}

func (builder *ConstraintSystemBuilder) validateSelector(
	selector CircuitSelector,
) error {
	if !selector.valid || selector.index < 0 ||
		selector.index >= len(builder.selectors) ||
		builder.selectors[selector.index] != selector {
		return constraintSystemError("invalid selector")
	}
	return nil
}

func (builder *ConstraintSystemBuilder) validateTableColumn(
	column CircuitTableColumn,
) error {
	if !column.valid || column.index < 0 ||
		column.index >= builder.fixedColumns {
		return constraintSystemError("invalid lookup-table column")
	}
	for _, index := range builder.tableColumns {
		if index == column.index {
			return nil
		}
	}
	return constraintSystemError("invalid lookup-table column")
}

func (builder *ConstraintSystemBuilder) validateSelectorRules(
	expression Expression,
) (bool, error) {
	stack := make([]bool, 0, len(expression.instructions))
	for _, instruction := range expression.instructions {
		switch instruction.op {
		case expressionConstant, expressionFixed, expressionAdvice,
			expressionInstance, expressionChallenge:
			stack = append(stack, false)
		case expressionSelector:
			if uint64(instruction.index) >= uint64(len(builder.selectors)) {
				return false, constraintSystemError(
					"expression uses an invalid selector",
				)
			}
			stack = append(stack, !builder.selectors[instruction.index].complex)
		case expressionNegate, expressionScale:
			if len(stack) < 1 {
				return false, constraintSystemError(
					"expression stack underflow",
				)
			}
		case expressionAdd, expressionMultiply:
			if len(stack) < 2 {
				return false, constraintSystemError(
					"expression stack underflow",
				)
			}
			right := stack[len(stack)-1]
			left := stack[len(stack)-2]
			stack = stack[:len(stack)-2]
			if instruction.op == expressionAdd && (left || right) {
				return false, constraintSystemError(
					"addition contains a simple selector",
				)
			}
			if instruction.op == expressionMultiply && left && right {
				return false, constraintSystemError(
					"multiplication contains two simple selectors",
				)
			}
			stack = append(stack, left || right)
		default:
			return false, constraintSystemError(
				"expression has an unknown instruction",
			)
		}
	}
	if len(stack) != 1 {
		return false, constraintSystemError("invalid expression stack")
	}
	return stack[0], nil
}

func appendPolynomialQuery(
	queries *[]PolynomialQuery,
	query PolynomialQuery,
) (uint32, error) {
	for index, existing := range *queries {
		if existing == query {
			return uint32(index), nil // #nosec G115 -- existing slice index
		}
	}
	if len(*queries) > math.MaxUint32 {
		return 0, constraintSystemError("polynomial query count exceeds uint32")
	}
	index := uint32(len(*queries)) // #nosec G115 -- checked above
	*queries = append(*queries, query)
	return index, nil
}

func cloneExpressions(expressions []Expression) []Expression {
	result := make([]Expression, len(expressions))
	for index := range expressions {
		result[index] = cloneExpression(expressions[index])
	}
	return result
}

func cloneLookupConfigs(configs []LookupArgumentConfig) []LookupArgumentConfig {
	result := make([]LookupArgumentConfig, len(configs))
	for index, config := range configs {
		result[index] = LookupArgumentConfig{
			Input: cloneExpressions(config.Input),
			Table: cloneExpressions(config.Table),
		}
	}
	return result
}

func cloneTrashConfigs(configs []TrashArgumentConfig) []TrashArgumentConfig {
	result := make([]TrashArgumentConfig, len(configs))
	for index, config := range configs {
		result[index] = TrashArgumentConfig{
			Name:        config.Name,
			Selector:    cloneExpression(config.Selector),
			Constraints: cloneExpressions(config.Constraints),
		}
	}
	return result
}

func replaceSelectorExpressions(
	expressions []Expression,
	replacements []Expression,
) ([]Expression, error) {
	result := cloneExpressions(expressions)
	for expressionIndex := range result {
		for instructionIndex := range result[expressionIndex].instructions {
			instruction := &result[expressionIndex].instructions[instructionIndex]
			if instruction.op != expressionSelector {
				continue
			}
			if uint64(instruction.index) >= uint64(len(replacements)) {
				return nil, constraintSystemError(
					"expression uses an invalid selector",
				)
			}
			replacement := replacements[instruction.index]
			if len(replacement.instructions) != 1 {
				return nil, constraintSystemError(
					"selector replacement is not a leaf",
				)
			}
			*instruction = replacement.instructions[0]
		}
	}
	return result, nil
}

func constraintSystemError(message string) error {
	return fmt.Errorf("%w: %s", ErrInvalidConstraintSystem, message)
}
