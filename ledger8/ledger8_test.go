// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger8_test

import (
	"testing"

	"github.com/blinklabs-io/gompact/ledger8"
)

func TestDownstreamSystemTransactionAPI(t *testing.T) {
	parameters := ledger8.InitialLedgerParameters()
	encodedParameters := ledger8.EncodeTaggedLedgerParameters(parameters)
	decodedParameters, err := ledger8.DecodeTaggedLedgerParameters(
		encodedParameters,
	)
	if err != nil {
		t.Fatalf("decode parameters: %v", err)
	}
	if decodedParameters != parameters {
		t.Fatalf("decoded parameters differ")
	}

	transaction := ledger8.DistributeReserveSystemTransaction{
		Amount: ledger8.AmountFromUint64(4),
	}
	encoded, err := ledger8.EncodeTaggedSystemTransaction(transaction)
	if err != nil {
		t.Fatalf("encode transaction: %v", err)
	}
	decoded, err := ledger8.DecodeTaggedSystemTransaction(encoded)
	if err != nil {
		t.Fatalf("decode transaction: %v", err)
	}
	state := ledger8.NewSystemTransactionState(
		parameters,
		ledger8.AmountFromUint64(10),
		ledger8.AmountFromUint64(20),
		ledger8.AmountFromUint64(30),
		ledger8.AmountFromUint64(40),
	)
	next, err := ledger8.ApplySystemTransaction(state, decoded, 0)
	if err != nil {
		t.Fatalf("apply transaction: %v", err)
	}
	if next.ReservePool != ledger8.AmountFromUint64(6) ||
		next.BlockRewardPool != ledger8.AmountFromUint64(24) {
		t.Fatalf("pool state = %#v", next)
	}
}
