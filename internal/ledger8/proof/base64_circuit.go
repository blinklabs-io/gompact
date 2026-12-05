// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"

const base64AdviceColumnCount = 4

func configureBase64(
	builder *ConstraintSystemBuilder,
	advice []CircuitColumn,
) error {
	if len(advice) < base64AdviceColumnCount {
		return constraintSystemError("Base64 requires four advice columns")
	}
	selector := builder.ComplexSelector()
	characterTable := builder.LookupTableColumn()
	valueTable := builder.LookupTableColumn()
	selected, err := builder.QuerySelector(selector)
	if err != nil {
		return err
	}
	first, err := builder.QueryAdvice(advice[0], 0)
	if err != nil {
		return err
	}
	second, err := builder.QueryAdvice(advice[1], 0)
	if err != nil {
		return err
	}
	shiftedFirst, err := multiplyExpressions(
		first,
		ConstantExpression(blsfr.NewElement(1<<8)),
	)
	if err != nil {
		return err
	}
	characters := shiftedFirst.Add(second)
	value, err := builder.QueryAdvice(advice[2], 0)
	if err != nil {
		return err
	}
	selectedCharacters, err := multiplyExpressions(selected, characters)
	if err != nil {
		return err
	}
	defaultCharacters, err := multiplyExpressions(
		ConstantExpression(blsfr.NewElement(1)).Subtract(selected),
		ConstantExpression(blsfr.NewElement(('A'<<8)^'A')),
	)
	if err != nil {
		return err
	}
	selectedValue, err := multiplyExpressions(selected, value)
	if err != nil {
		return err
	}
	return builder.Lookup([]CircuitTableLookup{
		{
			Input: selectedCharacters.Add(defaultCharacters),
			Table: characterTable,
		},
		{Input: selectedValue, Table: valueTable},
	})
}
