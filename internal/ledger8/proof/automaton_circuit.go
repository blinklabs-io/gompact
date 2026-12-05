// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

const automatonAdviceColumnCount = 3

func configureAutomaton(
	builder *ConstraintSystemBuilder,
	advice []CircuitColumn,
) error {
	if len(advice) < automatonAdviceColumnCount {
		return constraintSystemError("Automaton requires three advice columns")
	}
	selector := builder.ComplexSelector()
	sourceTable := builder.LookupTableColumn()
	letterTable := builder.LookupTableColumn()
	targetTable := builder.LookupTableColumn()
	outputTable := builder.LookupTableColumn()
	selected, err := builder.QuerySelector(selector)
	if err != nil {
		return err
	}
	source, err := builder.QueryAdvice(advice[0], 0)
	if err != nil {
		return err
	}
	letter, err := builder.QueryAdvice(advice[1], 0)
	if err != nil {
		return err
	}
	target, err := builder.QueryAdvice(advice[0], 1)
	if err != nil {
		return err
	}
	output, err := builder.QueryAdvice(advice[2], 0)
	if err != nil {
		return err
	}
	selectedSource, err := multiplyExpressions(selected, source)
	if err != nil {
		return err
	}
	selectedLetter, err := multiplyExpressions(selected, letter)
	if err != nil {
		return err
	}
	selectedTarget, err := multiplyExpressions(selected, target)
	if err != nil {
		return err
	}
	selectedOutput, err := multiplyExpressions(selected, output)
	if err != nil {
		return err
	}
	return builder.Lookup([]CircuitTableLookup{
		{Input: selectedSource, Table: sourceTable},
		{Input: selectedLetter, Table: letterTable},
		{Input: selectedTarget, Table: targetTable},
		{Input: selectedOutput, Table: outputTable},
	})
}
