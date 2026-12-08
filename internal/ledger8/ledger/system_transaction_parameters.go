// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

const overwriteParametersSystemTransaction uint8 = 0

var ErrInvalidOverwriteParametersSystemTransaction = errors.New(
	"invalid ledger-8 overwrite parameters system transaction",
)

// OverwriteParametersSystemTransaction replaces the active ledger parameters.
type OverwriteParametersSystemTransaction struct {
	Parameters LedgerParameters
}

// EncodeTaggedOverwriteParametersSystemTransaction returns the deployed tagged
// ledger-8 SystemTransaction::OverwriteParameters encoding.
func EncodeTaggedOverwriteParametersSystemTransaction(
	transaction OverwriteParametersSystemTransaction,
) []byte {
	var writer serialize.Writer
	writer.Uint8(overwriteParametersSystemTransaction)
	writer.Fixed(AppendLedgerParameters(nil, transaction.Parameters))
	return serialize.Tagged(systemTransactionTag, writer.BytesValue())
}

// DecodeTaggedOverwriteParametersSystemTransaction decodes the deployed tagged
// ledger-8 SystemTransaction::OverwriteParameters encoding.
func DecodeTaggedOverwriteParametersSystemTransaction(
	data []byte,
) (OverwriteParametersSystemTransaction, error) {
	payload, err := serialize.Untagged(data, systemTransactionTag)
	if err != nil {
		return OverwriteParametersSystemTransaction{},
			overwriteParametersSystemTransactionError(err)
	}
	reader := serialize.NewReader(payload)
	variant, err := reader.Uint8()
	if err != nil {
		return OverwriteParametersSystemTransaction{},
			overwriteParametersSystemTransactionError(err)
	}
	if variant != overwriteParametersSystemTransaction {
		return OverwriteParametersSystemTransaction{},
			overwriteParametersSystemTransactionError(fmt.Errorf(
				"system transaction variant %d",
				variant,
			))
	}
	parameters, err := ReadLedgerParameters(reader)
	if err != nil {
		return OverwriteParametersSystemTransaction{},
			overwriteParametersSystemTransactionError(err)
	}
	if err := reader.Done(); err != nil {
		return OverwriteParametersSystemTransaction{},
			overwriteParametersSystemTransactionError(err)
	}
	transaction := OverwriteParametersSystemTransaction{
		Parameters: parameters,
	}
	if !bytes.Equal(
		EncodeTaggedOverwriteParametersSystemTransaction(transaction),
		data,
	) {
		return OverwriteParametersSystemTransaction{},
			overwriteParametersSystemTransactionError(errors.New(
				"encoding is not in normal form",
			))
	}
	return transaction, nil
}

func overwriteParametersSystemTransactionError(err error) error {
	return fmt.Errorf(
		"%w: %w",
		ErrInvalidOverwriteParametersSystemTransaction,
		err,
	)
}
