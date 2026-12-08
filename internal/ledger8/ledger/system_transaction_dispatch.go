// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

var (
	ErrInvalidSystemTransaction = errors.New(
		"invalid ledger-8 system transaction",
	)
	ErrUnsupportedSystemTransaction = errors.New(
		"unsupported ledger-8 system transaction",
	)
)

// SystemTransaction is a supported deployed ledger-8 system-transaction[v6]
// value.
type SystemTransaction interface {
	isSystemTransaction()
}

func (OverwriteParametersSystemTransaction) isSystemTransaction() {}

func (DistributeNightSystemTransaction) isSystemTransaction() {}

func (PayBlockRewardsToTreasurySystemTransaction) isSystemTransaction() {}

func (PayFromTreasuryShieldedSystemTransaction) isSystemTransaction() {}

func (PayFromTreasuryUnshieldedSystemTransaction) isSystemTransaction() {}

func (DistributeReserveSystemTransaction) isSystemTransaction() {}

func (CNightGeneratesDustUpdateSystemTransaction) isSystemTransaction() {}

// EncodeTaggedSystemTransaction returns the deployed tagged encoding of a
// supported system transaction.
func EncodeTaggedSystemTransaction(
	transaction SystemTransaction,
) ([]byte, error) {
	var (
		encoded []byte
		err     error
	)
	switch value := transaction.(type) {
	case OverwriteParametersSystemTransaction:
		encoded = EncodeTaggedOverwriteParametersSystemTransaction(value)
	case *OverwriteParametersSystemTransaction:
		if value == nil {
			return nil, invalidSystemTransactionType(transaction)
		}
		encoded = EncodeTaggedOverwriteParametersSystemTransaction(*value)
	case DistributeNightSystemTransaction:
		encoded, err = EncodeTaggedDistributeNightSystemTransaction(value)
	case *DistributeNightSystemTransaction:
		if value == nil {
			return nil, invalidSystemTransactionType(transaction)
		}
		encoded, err = EncodeTaggedDistributeNightSystemTransaction(*value)
	case PayBlockRewardsToTreasurySystemTransaction:
		encoded, err = EncodeTaggedPayBlockRewardsToTreasurySystemTransaction(
			value,
		)
	case *PayBlockRewardsToTreasurySystemTransaction:
		if value == nil {
			return nil, invalidSystemTransactionType(transaction)
		}
		encoded, err = EncodeTaggedPayBlockRewardsToTreasurySystemTransaction(
			*value,
		)
	case PayFromTreasuryShieldedSystemTransaction:
		encoded, err = EncodeTaggedPayFromTreasuryShieldedSystemTransaction(
			value,
		)
	case *PayFromTreasuryShieldedSystemTransaction:
		if value == nil {
			return nil, invalidSystemTransactionType(transaction)
		}
		encoded, err = EncodeTaggedPayFromTreasuryShieldedSystemTransaction(
			*value,
		)
	case PayFromTreasuryUnshieldedSystemTransaction:
		encoded, err = EncodeTaggedPayFromTreasuryUnshieldedSystemTransaction(
			value,
		)
	case *PayFromTreasuryUnshieldedSystemTransaction:
		if value == nil {
			return nil, invalidSystemTransactionType(transaction)
		}
		encoded, err = EncodeTaggedPayFromTreasuryUnshieldedSystemTransaction(
			*value,
		)
	case DistributeReserveSystemTransaction:
		encoded, err = EncodeTaggedDistributeReserveSystemTransaction(value)
	case *DistributeReserveSystemTransaction:
		if value == nil {
			return nil, invalidSystemTransactionType(transaction)
		}
		encoded, err = EncodeTaggedDistributeReserveSystemTransaction(*value)
	case CNightGeneratesDustUpdateSystemTransaction:
		encoded, err = EncodeTaggedCNightGeneratesDustUpdateSystemTransaction(value)
	case *CNightGeneratesDustUpdateSystemTransaction:
		if value == nil {
			return nil, invalidSystemTransactionType(transaction)
		}
		encoded, err = EncodeTaggedCNightGeneratesDustUpdateSystemTransaction(
			*value,
		)
	default:
		return nil, invalidSystemTransactionType(transaction)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSystemTransaction, err)
	}
	return encoded, nil
}

// DecodeTaggedSystemTransaction decodes any supported deployed ledger-8
// system-transaction[v6] value.
func DecodeTaggedSystemTransaction(data []byte) (SystemTransaction, error) {
	payload, err := serialize.Untagged(data, systemTransactionTag)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSystemTransaction, err)
	}
	reader := serialize.NewReader(payload)
	variant, err := reader.Uint8()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSystemTransaction, err)
	}
	var transaction SystemTransaction
	switch variant {
	case overwriteParametersSystemTransaction:
		transaction, err = DecodeTaggedOverwriteParametersSystemTransaction(
			data,
		)
	case distributeNightSystemTransaction:
		transaction, err = DecodeTaggedDistributeNightSystemTransaction(data)
	case payBlockRewardsToTreasurySystemTransaction:
		transaction, err = decodePayBlockRewardsSystemTransaction(data)
	case payFromTreasuryShieldedSystemTransaction:
		transaction, err = decodeTreasuryShieldedSystemTransaction(data)
	case payFromTreasuryUnshieldedSystemTransaction:
		transaction, err = decodeTreasuryUnshieldedSystemTransaction(data)
	case distributeReserveSystemTransaction:
		transaction, err = DecodeTaggedDistributeReserveSystemTransaction(data)
	case cNightGeneratesDustUpdateSystemTransaction:
		transaction, err = decodeDustUpdateSystemTransaction(data)
	default:
		return nil, fmt.Errorf(
			"%w: %w: variant %d",
			ErrInvalidSystemTransaction,
			ErrUnsupportedSystemTransaction,
			variant,
		)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSystemTransaction, err)
	}
	return transaction, nil
}

func decodePayBlockRewardsSystemTransaction(
	data []byte,
) (SystemTransaction, error) {
	return DecodeTaggedPayBlockRewardsToTreasurySystemTransaction(data)
}

func decodeTreasuryShieldedSystemTransaction(
	data []byte,
) (SystemTransaction, error) {
	return DecodeTaggedPayFromTreasuryShieldedSystemTransaction(data)
}

func decodeTreasuryUnshieldedSystemTransaction(
	data []byte,
) (SystemTransaction, error) {
	return DecodeTaggedPayFromTreasuryUnshieldedSystemTransaction(data)
}

func decodeDustUpdateSystemTransaction(
	data []byte,
) (SystemTransaction, error) {
	return DecodeTaggedCNightGeneratesDustUpdateSystemTransaction(data)
}

func invalidSystemTransactionType(transaction SystemTransaction) error {
	return fmt.Errorf(
		"%w: %w: %T",
		ErrInvalidSystemTransaction,
		ErrUnsupportedSystemTransaction,
		transaction,
	)
}
