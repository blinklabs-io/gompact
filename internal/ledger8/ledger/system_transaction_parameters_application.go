// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import "fmt"

const maximumBridgeFeeBasisPoints uint32 = 10_000

// ApplyOverwriteParametersSystemTransaction validates and returns the active
// parameters produced by a deployed ledger-8 parameter overwrite.
func ApplyOverwriteParametersSystemTransaction(
	transaction OverwriteParametersSystemTransaction,
) (LedgerParameters, error) {
	parameters := transaction.Parameters
	if parameters.CardanoToMidnightBridgeFeeBasisPoints >
		maximumBridgeFeeBasisPoints {
		return LedgerParameters{}, fmt.Errorf(
			"%w: %d",
			ErrInvalidBridgeFeeBasisPoints,
			parameters.CardanoToMidnightBridgeFeeBasisPoints,
		)
	}
	return parameters, nil
}
