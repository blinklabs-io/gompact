// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestOverwriteParametersSystemTransactionRustVector(t *testing.T) {
	want := initialOverwriteParametersRustVector(t)
	transaction := OverwriteParametersSystemTransaction{
		Parameters: InitialLedgerParameters(),
	}
	if got := EncodeTaggedOverwriteParametersSystemTransaction(transaction); !bytes.Equal(
		got,
		want,
	) {
		t.Fatalf("encoded transaction differs from Rust vector")
	}
	decoded, err := DecodeTaggedOverwriteParametersSystemTransaction(want)
	if err != nil {
		t.Fatalf("decode Rust vector: %v", err)
	}
	if decoded != transaction {
		t.Fatalf("decoded transaction differs from initial parameters")
	}
}

func TestOverwriteParametersSystemTransactionRejectsMalformed(t *testing.T) {
	valid := initialOverwriteParametersRustVector(t)
	prefix := len("midnight:" + systemTransactionTag + ":")
	nonCanonical := append([]byte(nil), valid...)
	copy(nonCanonical[prefix+1:prefix+5], []byte{0xfe, 0, 0, 0})
	tests := [][]byte{
		nil,
		valid[:len(valid)-1],
		append(append([]byte(nil), valid...), 0),
		append([]byte("midnight:system-transaction[v5]:"), valid[prefix:]...),
		append(
			append([]byte(nil), valid[:prefix]...),
			append(
				[]byte{distributeNightSystemTransaction},
				valid[prefix+1:]...)...,
		),
		nonCanonical,
	}
	for _, test := range tests {
		if _, err := DecodeTaggedOverwriteParametersSystemTransaction(test); !errors.Is(
			err,
			ErrInvalidOverwriteParametersSystemTransaction,
		) {
			t.Fatalf(
				"DecodeTaggedOverwriteParametersSystemTransaction(%x) error = %v",
				test,
				err,
			)
		}
	}
}

func initialOverwriteParametersRustVector(t *testing.T) []byte {
	t.Helper()
	parameters, err := hex.DecodeString(initialLedgerParametersRustVector)
	if err != nil {
		t.Fatalf("decode Rust parameter vector: %v", err)
	}
	parameterPrefix := len("midnight:" + ledgerParametersTag + ":")
	result := []byte("midnight:" + systemTransactionTag + ":")
	result = append(result, overwriteParametersSystemTransaction)
	return append(result, parameters[parameterPrefix:]...)
}
