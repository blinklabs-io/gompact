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
	payBlockRewardsToTreasurySystemTransaction uint8 = 2
	distributeReserveSystemTransaction         uint8 = 5
)

var ErrInvalidScalarPoolSystemTransaction = errors.New(
	"invalid ledger-8 scalar pool system transaction",
)

// PayBlockRewardsToTreasurySystemTransaction moves NIGHT from the block-reward
// pool to the treasury.
type PayBlockRewardsToTreasurySystemTransaction struct {
	Amount coin.Amount
}

// DistributeReserveSystemTransaction moves NIGHT from the reserve pool to the
// block-reward pool.
type DistributeReserveSystemTransaction struct {
	Amount coin.Amount
}

// EncodeTaggedPayBlockRewardsToTreasurySystemTransaction returns the deployed
// tagged ledger-8 encoding.
func EncodeTaggedPayBlockRewardsToTreasurySystemTransaction(
	transaction PayBlockRewardsToTreasurySystemTransaction,
) ([]byte, error) {
	return encodeTaggedScalarPoolSystemTransaction(
		payBlockRewardsToTreasurySystemTransaction,
		transaction.Amount,
	)
}

// DecodeTaggedPayBlockRewardsToTreasurySystemTransaction decodes the deployed
// tagged ledger-8 encoding.
func DecodeTaggedPayBlockRewardsToTreasurySystemTransaction(
	data []byte,
) (PayBlockRewardsToTreasurySystemTransaction, error) {
	amount, err := decodeTaggedScalarPoolSystemTransaction(
		data,
		payBlockRewardsToTreasurySystemTransaction,
	)
	if err != nil {
		return PayBlockRewardsToTreasurySystemTransaction{}, err
	}
	return PayBlockRewardsToTreasurySystemTransaction{Amount: amount}, nil
}

// EncodeTaggedDistributeReserveSystemTransaction returns the deployed tagged
// ledger-8 encoding.
func EncodeTaggedDistributeReserveSystemTransaction(
	transaction DistributeReserveSystemTransaction,
) ([]byte, error) {
	return encodeTaggedScalarPoolSystemTransaction(
		distributeReserveSystemTransaction,
		transaction.Amount,
	)
}

// DecodeTaggedDistributeReserveSystemTransaction decodes the deployed tagged
// ledger-8 encoding.
func DecodeTaggedDistributeReserveSystemTransaction(
	data []byte,
) (DistributeReserveSystemTransaction, error) {
	amount, err := decodeTaggedScalarPoolSystemTransaction(
		data,
		distributeReserveSystemTransaction,
	)
	if err != nil {
		return DistributeReserveSystemTransaction{}, err
	}
	return DistributeReserveSystemTransaction{Amount: amount}, nil
}

func encodeTaggedScalarPoolSystemTransaction(
	variant uint8,
	amount coin.Amount,
) ([]byte, error) {
	var writer serialize.Writer
	writer.Uint8(variant)
	if err := writer.ScaleBigInt(amount.AppendBinary(nil)); err != nil {
		return nil, scalarPoolSystemTransactionError(err)
	}
	return serialize.Tagged(systemTransactionTag, writer.BytesValue()), nil
}

func decodeTaggedScalarPoolSystemTransaction(
	data []byte,
	wantVariant uint8,
) (coin.Amount, error) {
	payload, err := serialize.Untagged(data, systemTransactionTag)
	if err != nil {
		return coin.Amount{}, scalarPoolSystemTransactionError(err)
	}
	reader := serialize.NewReader(payload)
	variant, err := reader.Uint8()
	if err != nil {
		return coin.Amount{}, scalarPoolSystemTransactionError(err)
	}
	if variant != wantVariant {
		return coin.Amount{}, scalarPoolSystemTransactionError(fmt.Errorf(
			"system transaction variant %d, want %d",
			variant,
			wantVariant,
		))
	}
	amountBytes, err := reader.ScaleBigInt(coin.AmountSize)
	if err != nil {
		return coin.Amount{}, scalarPoolSystemTransactionError(err)
	}
	amount, err := coin.ParseAmount(amountBytes)
	if err != nil {
		return coin.Amount{}, scalarPoolSystemTransactionError(err)
	}
	if err := reader.Done(); err != nil {
		return coin.Amount{}, scalarPoolSystemTransactionError(err)
	}
	encoded, err := encodeTaggedScalarPoolSystemTransaction(wantVariant, amount)
	if err != nil {
		return coin.Amount{}, err
	}
	if !bytes.Equal(encoded, data) {
		return coin.Amount{}, scalarPoolSystemTransactionError(errors.New(
			"encoding is not in normal form",
		))
	}
	return amount, nil
}

func scalarPoolSystemTransactionError(err error) error {
	return fmt.Errorf(
		"%w: %w",
		ErrInvalidScalarPoolSystemTransaction,
		err,
	)
}
