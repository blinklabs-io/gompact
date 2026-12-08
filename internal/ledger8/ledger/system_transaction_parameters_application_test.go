// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"
)

func TestApplyOverwriteParametersSystemTransaction(t *testing.T) {
	for _, basisPoints := range []uint32{0, maximumBridgeFeeBasisPoints} {
		parameters := InitialLedgerParameters()
		parameters.CardanoToMidnightBridgeFeeBasisPoints = basisPoints
		got, err := ApplyOverwriteParametersSystemTransaction(
			OverwriteParametersSystemTransaction{Parameters: parameters},
		)
		if err != nil {
			t.Fatalf("apply %d basis points: %v", basisPoints, err)
		}
		if got != parameters {
			t.Fatalf("parameters differ for %d basis points", basisPoints)
		}
	}
}

func TestApplyOverwriteParametersSystemTransactionRejectsInvalidBasisPoints(
	t *testing.T,
) {
	parameters := InitialLedgerParameters()
	parameters.CardanoToMidnightBridgeFeeBasisPoints =
		maximumBridgeFeeBasisPoints + 1
	got, err := ApplyOverwriteParametersSystemTransaction(
		OverwriteParametersSystemTransaction{Parameters: parameters},
	)
	if !errors.Is(err, ErrInvalidBridgeFeeBasisPoints) {
		t.Fatalf("error = %v", err)
	}
	if got != (LedgerParameters{}) {
		t.Fatalf("rejected parameters returned nonzero state")
	}
}
