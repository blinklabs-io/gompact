// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

const (
	systemTransactionTag                   = "system-transaction[v6]"
	distributeNightSystemTransaction uint8 = 1
)

var ErrInvalidDistributeNightSystemTransaction = errors.New(
	"invalid ledger-8 distribute NIGHT system transaction",
)

// DistributeNightSystemTransaction creates claimable NIGHT outputs from the
// block-reward or Cardano-bridge pool.
type DistributeNightSystemTransaction struct {
	Kind    ClaimKind
	Outputs []OutputInstructionUnshielded
}

// EncodeTaggedDistributeNightSystemTransaction returns the deployed tagged
// ledger-8 SystemTransaction::DistributeNight encoding.
func EncodeTaggedDistributeNightSystemTransaction(
	transaction DistributeNightSystemTransaction,
) ([]byte, error) {
	kind, err := transaction.Kind.MarshalBinary()
	if err != nil {
		return nil, distributeNightSystemTransactionError(err)
	}
	var writer serialize.Writer
	writer.Uint8(distributeNightSystemTransaction)
	writer.Fixed(kind)
	writer.ScaleUint64(uint64(len(transaction.Outputs)))
	for _, output := range transaction.Outputs {
		writer.Fixed(output.AppendBinary(nil))
	}
	return serialize.Tagged(systemTransactionTag, writer.BytesValue()), nil
}

// DecodeTaggedDistributeNightSystemTransaction decodes the deployed tagged
// ledger-8 SystemTransaction::DistributeNight encoding.
func DecodeTaggedDistributeNightSystemTransaction(
	data []byte,
) (DistributeNightSystemTransaction, error) {
	payload, err := serialize.Untagged(data, systemTransactionTag)
	if err != nil {
		return DistributeNightSystemTransaction{},
			distributeNightSystemTransactionError(err)
	}
	reader := serialize.NewReader(payload)
	variant, err := reader.Uint8()
	if err != nil {
		return DistributeNightSystemTransaction{},
			distributeNightSystemTransactionError(err)
	}
	if variant != distributeNightSystemTransaction {
		return DistributeNightSystemTransaction{},
			distributeNightSystemTransactionError(fmt.Errorf(
				"system transaction variant %d",
				variant,
			))
	}
	kindByte, err := reader.Uint8()
	if err != nil {
		return DistributeNightSystemTransaction{},
			distributeNightSystemTransactionError(err)
	}
	kind, err := ParseClaimKind([]byte{kindByte})
	if err != nil {
		return DistributeNightSystemTransaction{},
			distributeNightSystemTransactionError(err)
	}
	outputCount, err := reader.ScaleUint64()
	if err != nil {
		return DistributeNightSystemTransaction{},
			distributeNightSystemTransactionError(err)
	}
	const minimumOutputSize = coin.IdentifierSize*2 + 1
	remainingOutputCapacity := uint64(
		reader.Remaining() / minimumOutputSize,
	) // #nosec G115 -- Reader.Remaining is non-negative
	if outputCount > remainingOutputCapacity {
		return DistributeNightSystemTransaction{},
			distributeNightSystemTransactionError(fmt.Errorf(
				"%d outputs exceed remaining payload",
				outputCount,
			))
	}
	outputs := make(
		[]OutputInstructionUnshielded,
		int(outputCount), // #nosec G115 -- bounded by remaining input above
	)
	for index := range outputs {
		output, readErr := readOutputInstructionUnshielded(reader)
		if readErr != nil {
			return DistributeNightSystemTransaction{},
				distributeNightSystemTransactionError(fmt.Errorf(
					"output %d: %w",
					index,
					readErr,
				))
		}
		outputs[index] = output
	}
	if err := reader.Done(); err != nil {
		return DistributeNightSystemTransaction{},
			distributeNightSystemTransactionError(err)
	}
	transaction := DistributeNightSystemTransaction{
		Kind:    kind,
		Outputs: outputs,
	}
	encoded, err := EncodeTaggedDistributeNightSystemTransaction(transaction)
	if err != nil {
		return DistributeNightSystemTransaction{}, err
	}
	if !bytes.Equal(encoded, data) {
		return DistributeNightSystemTransaction{},
			distributeNightSystemTransactionError(errors.New(
				"encoding is not in normal form",
			))
	}
	return transaction, nil
}

func distributeNightSystemTransactionError(err error) error {
	return fmt.Errorf(
		"%w: %w",
		ErrInvalidDistributeNightSystemTransaction,
		err,
	)
}
