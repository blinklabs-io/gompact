// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"fmt"
)

const (
	baseAdviceColumnCount    = 5
	baseFixedColumnCount     = baseAdviceColumnCount + 4
	parallelAddColumnCount   = 3
	maxRangeCheckColumnCount = baseAdviceColumnCount - 1
)

// BuildBaseCircuitMetadata constructs the always-enabled ledger-8 arithmetic
// and range-check constraint metadata. rangeCheckColumns is the number of
// parallel range-check lookups configured by the circuit architecture.
func BuildBaseCircuitMetadata(
	rangeCheckColumns uint8,
) (CircuitMetadata, error) {
	return BuildCircuitMetadata(Architecture{
		Pow2RangeColumns: rangeCheckColumns,
	})
}

// BuildCircuitMetadata constructs ledger-8 constraint metadata for a decoded
// verifier-key architecture.
func BuildCircuitMetadata(
	architecture Architecture,
) (CircuitMetadata, error) {
	rangeCheckColumns := architecture.Pow2RangeColumns
	if rangeCheckColumns == 0 ||
		rangeCheckColumns > maxRangeCheckColumnCount {
		return CircuitMetadata{}, constraintSystemError(fmt.Sprintf(
			"range-check column count %d is outside 1..%d",
			rangeCheckColumns,
			maxRangeCheckColumnCount,
		))
	}

	var builder ConstraintSystemBuilder
	adviceColumnCount := baseAdviceColumnCount
	if architecture.Jubjub {
		adviceColumnCount = jubjubAdviceColumnCount
	}
	if architecture.Poseidon && adviceColumnCount < poseidonAdviceColumnCount {
		adviceColumnCount = poseidonAdviceColumnCount
	}
	if architecture.SHA256 && adviceColumnCount < sha256AdviceColumnCount {
		adviceColumnCount = sha256AdviceColumnCount
	}
	if architecture.SHA512 && adviceColumnCount < sha512AdviceColumnCount {
		adviceColumnCount = sha512AdviceColumnCount
	}
	if (architecture.Keccak256 || architecture.SHA3_256) &&
		adviceColumnCount < packedKeccakAdviceColumnCount {
		adviceColumnCount = packedKeccakAdviceColumnCount
	}
	if architecture.Blake2b && adviceColumnCount < blake2bAdviceColumnCount {
		adviceColumnCount = blake2bAdviceColumnCount
	}
	if architecture.Secp256k1 {
		adviceColumnCount = max(
			adviceColumnCount,
			foreignECCColumnCount(secp256k1BaseParams()),
		)
	}
	if architecture.BLS12381 {
		adviceColumnCount = max(
			adviceColumnCount,
			foreignECCColumnCount(bls12381BaseParams()),
		)
	}
	adviceColumns := make([]CircuitColumn, adviceColumnCount)
	for index := range adviceColumns {
		adviceColumns[index] = builder.AdviceColumn()
	}
	fixedColumns := make([]CircuitColumn, baseFixedColumnCount)
	for index := range fixedColumns {
		fixedColumns[index] = builder.FixedColumn()
	}
	committedInstance := builder.InstanceColumn()
	instance := builder.InstanceColumn()

	if err := configureBaseArithmetic(
		&builder,
		adviceColumns[:baseAdviceColumnCount],
		fixedColumns,
		committedInstance,
		instance,
	); err != nil {
		return CircuitMetadata{}, err
	}
	if err := configureBaseRangeChecks(
		&builder,
		adviceColumns[1:1+int(rangeCheckColumns)],
	); err != nil {
		return CircuitMetadata{}, err
	}
	if architecture.Jubjub {
		if err := configureJubjub(&builder, adviceColumns); err != nil {
			return CircuitMetadata{}, err
		}
	}
	if architecture.SHA256 {
		if err := configureSHA256(
			&builder,
			adviceColumns,
			fixedColumns,
		); err != nil {
			return CircuitMetadata{}, err
		}
	}
	if architecture.SHA512 {
		if err := configureSHA512(
			&builder,
			adviceColumns,
			fixedColumns,
		); err != nil {
			return CircuitMetadata{}, err
		}
	}
	if architecture.Poseidon {
		if err := configurePoseidon(
			&builder,
			adviceColumns,
			fixedColumns,
		); err != nil {
			return CircuitMetadata{}, err
		}
	}
	if architecture.Secp256k1 {
		if _, err := configureForeignField(
			&builder,
			adviceColumns,
			secp256k1ScalarParams(),
		); err != nil {
			return CircuitMetadata{}, err
		}
		baseConfig, err := configureForeignField(
			&builder,
			adviceColumns,
			secp256k1BaseParams(),
		)
		if err != nil {
			return CircuitMetadata{}, err
		}
		if err := configureForeignECC(
			&builder,
			baseConfig,
			adviceColumns,
			secp256k1BaseParams(),
		); err != nil {
			return CircuitMetadata{}, err
		}
	}
	if architecture.BLS12381 {
		baseConfig, err := configureForeignField(
			&builder,
			adviceColumns,
			bls12381BaseParams(),
		)
		if err != nil {
			return CircuitMetadata{}, err
		}
		if err := configureForeignECC(
			&builder,
			baseConfig,
			adviceColumns,
			bls12381BaseParams(),
		); err != nil {
			return CircuitMetadata{}, err
		}
	}
	if architecture.Base64 {
		if err := configureBase64(&builder, adviceColumns); err != nil {
			return CircuitMetadata{}, err
		}
	}
	if architecture.Automaton {
		if err := configureAutomaton(&builder, adviceColumns); err != nil {
			return CircuitMetadata{}, err
		}
	}
	var externalConstantColumn CircuitColumn
	if architecture.Keccak256 || architecture.SHA3_256 || architecture.Blake2b {
		externalConstantColumn = builder.FixedColumn()
	}
	if architecture.Keccak256 || architecture.SHA3_256 {
		if err := configurePackedKeccak(
			&builder,
			externalConstantColumn,
			adviceColumns,
			fixedColumns,
		); err != nil {
			return CircuitMetadata{}, err
		}
	}
	if architecture.Blake2b {
		if err := configureBlake2b(
			&builder,
			externalConstantColumn,
			adviceColumns,
		); err != nil {
			return CircuitMetadata{}, err
		}
	}
	return builder.Metadata()
}

func configureBaseArithmetic(
	builder *ConstraintSystemBuilder,
	valueColumns []CircuitColumn,
	fixedColumns []CircuitColumn,
	committedInstance CircuitColumn,
	instance CircuitColumn,
) error {
	qArithmetic := builder.SimpleSelector()
	qBalance := builder.SimpleSelector()
	qParallelAdd := builder.SimpleSelector()
	qNextColumn := fixedColumns[0]
	multiplyABColumn := fixedColumns[1]
	multiplyACColumn := fixedColumns[2]
	constantColumn := fixedColumns[3]
	coefficientColumns := fixedColumns[4:]

	fixedValuesColumn := builder.FixedColumn()
	if err := builder.EnableEquality(fixedValuesColumn); err != nil {
		return err
	}
	for _, column := range valueColumns {
		if err := builder.EnableEquality(column); err != nil {
			return err
		}
	}
	if err := builder.EnableEquality(committedInstance); err != nil {
		return err
	}
	if err := builder.EnableEquality(instance); err != nil {
		return err
	}

	values, err := queryColumns(builder, valueColumns, 0)
	if err != nil {
		return err
	}
	nextValue, err := builder.QueryAdvice(valueColumns[0], 1)
	if err != nil {
		return err
	}
	coefficients, err := queryColumns(builder, coefficientColumns, 0)
	if err != nil {
		return err
	}
	qNext, err := builder.QueryFixed(qNextColumn, 0)
	if err != nil {
		return err
	}
	multiplyAB, err := builder.QueryFixed(multiplyABColumn, 0)
	if err != nil {
		return err
	}
	multiplyAC, err := builder.QueryFixed(multiplyACColumn, 0)
	if err != nil {
		return err
	}
	identity, err := builder.QueryFixed(constantColumn, 0)
	if err != nil {
		return err
	}
	for index := range values {
		term, err := coefficients[index].Multiply(values[index])
		if err != nil {
			return err
		}
		identity = identity.Add(term)
	}
	identity, err = addProduct(identity, qNext, nextValue)
	if err != nil {
		return err
	}
	identity, err = addTripleProduct(
		identity,
		multiplyAB,
		values[0],
		values[1],
	)
	if err != nil {
		return err
	}
	identity, err = addTripleProduct(
		identity,
		multiplyAC,
		values[0],
		values[2],
	)
	if err != nil {
		return err
	}
	if err := builder.CreateSelectedGate(
		qArithmetic,
		[]CircuitConstraint{{Expression: identity}},
	); err != nil {
		return err
	}

	balance := values[1].Add(values[2]).
		Subtract(values[3]).
		Subtract(values[4])
	if err := builder.CreateSelectedGate(
		qBalance,
		[]CircuitConstraint{{Expression: balance}},
	); err != nil {
		return err
	}

	parallelConstraints := make(
		[]CircuitConstraint,
		parallelAddColumnCount,
	)
	for index := range parallelAddColumnCount {
		result, err := builder.QueryAdvice(valueColumns[index], 1)
		if err != nil {
			return err
		}
		constant, err := builder.QueryFixed(coefficientColumns[index], 0)
		if err != nil {
			return err
		}
		parallelConstraints[index].Expression = values[index].
			Add(constant).
			Subtract(result)
	}
	return builder.CreateSelectedGate(qParallelAdd, parallelConstraints)
}

func configureBaseRangeChecks(
	builder *ConstraintSystemBuilder,
	valueColumns []CircuitColumn,
) error {
	selector := builder.ComplexSelector()
	tagColumn := builder.FixedColumn()
	tagTable := builder.LookupTableColumn()
	valueTable := builder.LookupTableColumn()

	selected, err := builder.QuerySelector(selector)
	if err != nil {
		return err
	}
	tag, err := builder.QueryFixed(tagColumn, 0)
	if err != nil {
		return err
	}
	for _, column := range valueColumns {
		value, err := builder.QueryAdvice(column, 0)
		if err != nil {
			return err
		}
		selectedValue, err := selected.Multiply(value)
		if err != nil {
			return err
		}
		if err := builder.Lookup([]CircuitTableLookup{
			{Input: tag, Table: tagTable},
			{Input: selectedValue, Table: valueTable},
		}); err != nil {
			return err
		}
	}
	return nil
}

func queryColumns(
	builder *ConstraintSystemBuilder,
	columns []CircuitColumn,
	rotation int32,
) ([]Expression, error) {
	expressions := make([]Expression, len(columns))
	for index, column := range columns {
		expression, err := builder.QueryColumn(column, rotation)
		if err != nil {
			return nil, err
		}
		expressions[index] = expression
	}
	return expressions, nil
}

func addProduct(
	accumulator Expression,
	left Expression,
	right Expression,
) (Expression, error) {
	product, err := multiplyExpressions(left, right)
	if err != nil {
		return Expression{}, err
	}
	return accumulator.Add(product), nil
}

func addTripleProduct(
	accumulator Expression,
	first Expression,
	second Expression,
	third Expression,
) (Expression, error) {
	product, err := multiplyExpressions(first, second, third)
	if err != nil {
		return Expression{}, err
	}
	return accumulator.Add(product), nil
}

func multiplyExpressions(
	expressions ...Expression,
) (Expression, error) {
	if len(expressions) < 2 {
		return Expression{}, constraintSystemError(
			"product needs at least two expressions",
		)
	}
	product := expressions[0]
	var err error
	for _, expression := range expressions[1:] {
		product, err = product.Multiply(expression)
		if err != nil {
			return Expression{}, err
		}
	}
	return product, nil
}
