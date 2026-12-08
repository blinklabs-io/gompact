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
	payFromTreasuryShieldedSystemTransaction   uint8 = 3
	payFromTreasuryUnshieldedSystemTransaction uint8 = 4
)

var ErrInvalidTreasuryPaymentSystemTransaction = errors.New(
	"invalid ledger-8 treasury payment system transaction",
)

// PayFromTreasuryShieldedSystemTransaction creates shielded outputs from one
// treasury balance.
type PayFromTreasuryShieldedSystemTransaction struct {
	Outputs   []OutputInstructionShielded
	Nonce     [coin.IdentifierSize]byte
	TokenType coin.ShieldedTokenType
}

// PayFromTreasuryUnshieldedSystemTransaction creates public outputs from one
// treasury balance.
type PayFromTreasuryUnshieldedSystemTransaction struct {
	Outputs   []OutputInstructionUnshielded
	TokenType coin.UnshieldedTokenType
}

// EncodeTaggedPayFromTreasuryShieldedSystemTransaction returns the deployed
// tagged ledger-8 encoding.
func EncodeTaggedPayFromTreasuryShieldedSystemTransaction(
	transaction PayFromTreasuryShieldedSystemTransaction,
) ([]byte, error) {
	var writer serialize.Writer
	writer.Uint8(payFromTreasuryShieldedSystemTransaction)
	writer.ScaleUint64(uint64(len(transaction.Outputs)))
	for _, output := range transaction.Outputs {
		writer.Fixed(output.AppendBinary(nil))
	}
	writer.Fixed(transaction.Nonce[:])
	writer.Fixed(transaction.TokenType[:])
	return serialize.Tagged(systemTransactionTag, writer.BytesValue()), nil
}

// DecodeTaggedPayFromTreasuryShieldedSystemTransaction decodes the deployed
// tagged ledger-8 encoding.
func DecodeTaggedPayFromTreasuryShieldedSystemTransaction(
	data []byte,
) (PayFromTreasuryShieldedSystemTransaction, error) {
	payload, err := treasuryPaymentPayload(
		data,
		payFromTreasuryShieldedSystemTransaction,
	)
	if err != nil {
		return PayFromTreasuryShieldedSystemTransaction{}, err
	}
	reader := serialize.NewReader(payload)
	outputCount, err := treasuryPaymentOutputCount(
		reader,
		coin.IdentifierSize+1,
		coin.IdentifierSize*2,
	)
	if err != nil {
		return PayFromTreasuryShieldedSystemTransaction{}, err
	}
	outputs := make(
		[]OutputInstructionShielded,
		int(outputCount), // #nosec G115 -- bounded by remaining input
	)
	for index := range outputs {
		output, readErr := readOutputInstructionShielded(reader)
		if readErr != nil {
			return PayFromTreasuryShieldedSystemTransaction{},
				treasuryPaymentSystemTransactionError(fmt.Errorf(
					"output %d: %w",
					index,
					readErr,
				))
		}
		outputs[index] = output
	}
	nonceBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return PayFromTreasuryShieldedSystemTransaction{},
			treasuryPaymentSystemTransactionError(err)
	}
	var nonce [coin.IdentifierSize]byte
	copy(nonce[:], nonceBytes)
	tokenBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return PayFromTreasuryShieldedSystemTransaction{},
			treasuryPaymentSystemTransactionError(err)
	}
	tokenType, err := coin.ParseShieldedTokenType(tokenBytes)
	if err != nil {
		return PayFromTreasuryShieldedSystemTransaction{},
			treasuryPaymentSystemTransactionError(err)
	}
	if err := reader.Done(); err != nil {
		return PayFromTreasuryShieldedSystemTransaction{},
			treasuryPaymentSystemTransactionError(err)
	}
	transaction := PayFromTreasuryShieldedSystemTransaction{
		Outputs:   outputs,
		Nonce:     nonce,
		TokenType: tokenType,
	}
	encoded, err := EncodeTaggedPayFromTreasuryShieldedSystemTransaction(
		transaction,
	)
	if err != nil {
		return PayFromTreasuryShieldedSystemTransaction{}, err
	}
	if !bytes.Equal(encoded, data) {
		return PayFromTreasuryShieldedSystemTransaction{},
			treasuryPaymentSystemTransactionError(errors.New(
				"encoding is not in normal form",
			))
	}
	return transaction, nil
}

// EncodeTaggedPayFromTreasuryUnshieldedSystemTransaction returns the deployed
// tagged ledger-8 encoding.
func EncodeTaggedPayFromTreasuryUnshieldedSystemTransaction(
	transaction PayFromTreasuryUnshieldedSystemTransaction,
) ([]byte, error) {
	var writer serialize.Writer
	writer.Uint8(payFromTreasuryUnshieldedSystemTransaction)
	writer.ScaleUint64(uint64(len(transaction.Outputs)))
	for _, output := range transaction.Outputs {
		writer.Fixed(output.AppendBinary(nil))
	}
	writer.Fixed(transaction.TokenType[:])
	return serialize.Tagged(systemTransactionTag, writer.BytesValue()), nil
}

// DecodeTaggedPayFromTreasuryUnshieldedSystemTransaction decodes the deployed
// tagged ledger-8 encoding.
func DecodeTaggedPayFromTreasuryUnshieldedSystemTransaction(
	data []byte,
) (PayFromTreasuryUnshieldedSystemTransaction, error) {
	payload, err := treasuryPaymentPayload(
		data,
		payFromTreasuryUnshieldedSystemTransaction,
	)
	if err != nil {
		return PayFromTreasuryUnshieldedSystemTransaction{}, err
	}
	reader := serialize.NewReader(payload)
	outputCount, err := treasuryPaymentOutputCount(
		reader,
		coin.IdentifierSize*2+1,
		coin.IdentifierSize,
	)
	if err != nil {
		return PayFromTreasuryUnshieldedSystemTransaction{}, err
	}
	outputs := make(
		[]OutputInstructionUnshielded,
		int(outputCount), // #nosec G115 -- bounded by remaining input
	)
	for index := range outputs {
		output, readErr := readOutputInstructionUnshielded(reader)
		if readErr != nil {
			return PayFromTreasuryUnshieldedSystemTransaction{},
				treasuryPaymentSystemTransactionError(fmt.Errorf(
					"output %d: %w",
					index,
					readErr,
				))
		}
		outputs[index] = output
	}
	tokenBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return PayFromTreasuryUnshieldedSystemTransaction{},
			treasuryPaymentSystemTransactionError(err)
	}
	tokenType, err := coin.ParseUnshieldedTokenType(tokenBytes)
	if err != nil {
		return PayFromTreasuryUnshieldedSystemTransaction{},
			treasuryPaymentSystemTransactionError(err)
	}
	if err := reader.Done(); err != nil {
		return PayFromTreasuryUnshieldedSystemTransaction{},
			treasuryPaymentSystemTransactionError(err)
	}
	transaction := PayFromTreasuryUnshieldedSystemTransaction{
		Outputs:   outputs,
		TokenType: tokenType,
	}
	encoded, err := EncodeTaggedPayFromTreasuryUnshieldedSystemTransaction(
		transaction,
	)
	if err != nil {
		return PayFromTreasuryUnshieldedSystemTransaction{}, err
	}
	if !bytes.Equal(encoded, data) {
		return PayFromTreasuryUnshieldedSystemTransaction{},
			treasuryPaymentSystemTransactionError(errors.New(
				"encoding is not in normal form",
			))
	}
	return transaction, nil
}

func treasuryPaymentPayload(data []byte, wantVariant uint8) ([]byte, error) {
	payload, err := serialize.Untagged(data, systemTransactionTag)
	if err != nil {
		return nil, treasuryPaymentSystemTransactionError(err)
	}
	reader := serialize.NewReader(payload)
	variant, err := reader.Uint8()
	if err != nil {
		return nil, treasuryPaymentSystemTransactionError(err)
	}
	if variant != wantVariant {
		return nil, treasuryPaymentSystemTransactionError(fmt.Errorf(
			"system transaction variant %d, want %d",
			variant,
			wantVariant,
		))
	}
	return reader.Rest(), nil
}

func treasuryPaymentOutputCount(
	reader *serialize.Reader,
	minimumOutputSize int,
	trailingSize int,
) (uint64, error) {
	outputCount, err := reader.ScaleUint64()
	if err != nil {
		return 0, treasuryPaymentSystemTransactionError(err)
	}
	if reader.Remaining() < trailingSize {
		return 0, treasuryPaymentSystemTransactionError(errors.New(
			"missing trailing transaction fields",
		))
	}
	outputCapacity := uint64(
		(reader.Remaining() - trailingSize) / minimumOutputSize,
	) // #nosec G115 -- Reader.Remaining is non-negative
	if outputCount > outputCapacity {
		return 0, treasuryPaymentSystemTransactionError(fmt.Errorf(
			"%d outputs exceed remaining payload",
			outputCount,
		))
	}
	return outputCount, nil
}

func treasuryPaymentSystemTransactionError(err error) error {
	return fmt.Errorf(
		"%w: %w",
		ErrInvalidTreasuryPaymentSystemTransaction,
		err,
	)
}
