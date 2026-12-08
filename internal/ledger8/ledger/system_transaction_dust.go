// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

const cNightGeneratesDustUpdateSystemTransaction uint8 = 6

var (
	ErrInvalidDustPublicKey = errors.New(
		"invalid ledger-8 DUST public key",
	)
	ErrInvalidDustUpdateAction = errors.New(
		"invalid ledger-8 DUST update action",
	)
	ErrInvalidDustUpdateSystemTransaction = errors.New(
		"invalid ledger-8 DUST update system transaction",
	)
)

// DustPublicKey is the canonical little-endian BLS scalar used as a DUST
// owner.
type DustPublicKey [coin.IdentifierSize]byte

// DustInitialNonce identifies the NIGHT output from which DUST is generated.
type DustInitialNonce [coin.IdentifierSize]byte

// DustUpdateAction identifies whether NIGHT starts or stops generating DUST.
type DustUpdateAction uint8

const (
	CreateDustUpdate DustUpdateAction = iota
	DestroyDustUpdate
)

// DustUpdateEvent describes one cNIGHT-to-DUST generation update.
type DustUpdateEvent struct {
	Value  coin.Amount
	Owner  DustPublicKey
	Time   Timestamp
	Action DustUpdateAction
	Nonce  DustInitialNonce
}

// CNightGeneratesDustUpdateSystemTransaction carries DUST generation updates
// from Cardano.
type CNightGeneratesDustUpdateSystemTransaction struct {
	Events []DustUpdateEvent
}

// EncodeTaggedCNightGeneratesDustUpdateSystemTransaction returns the deployed
// tagged ledger-8 SystemTransaction::CNightGeneratesDustUpdate encoding.
func EncodeTaggedCNightGeneratesDustUpdateSystemTransaction(
	transaction CNightGeneratesDustUpdateSystemTransaction,
) ([]byte, error) {
	var writer serialize.Writer
	writer.Uint8(cNightGeneratesDustUpdateSystemTransaction)
	writer.ScaleUint64(uint64(len(transaction.Events)))
	for index, event := range transaction.Events {
		if err := appendDustUpdateEvent(&writer, event); err != nil {
			return nil, dustUpdateSystemTransactionError(fmt.Errorf(
				"event %d: %w",
				index,
				err,
			))
		}
	}
	return serialize.Tagged(systemTransactionTag, writer.BytesValue()), nil
}

// DecodeTaggedCNightGeneratesDustUpdateSystemTransaction decodes the deployed
// tagged ledger-8 SystemTransaction::CNightGeneratesDustUpdate encoding.
func DecodeTaggedCNightGeneratesDustUpdateSystemTransaction(
	data []byte,
) (CNightGeneratesDustUpdateSystemTransaction, error) {
	payload, err := serialize.Untagged(data, systemTransactionTag)
	if err != nil {
		return CNightGeneratesDustUpdateSystemTransaction{},
			dustUpdateSystemTransactionError(err)
	}
	reader := serialize.NewReader(payload)
	variant, err := reader.Uint8()
	if err != nil {
		return CNightGeneratesDustUpdateSystemTransaction{},
			dustUpdateSystemTransactionError(err)
	}
	if variant != cNightGeneratesDustUpdateSystemTransaction {
		return CNightGeneratesDustUpdateSystemTransaction{},
			dustUpdateSystemTransactionError(fmt.Errorf(
				"system transaction variant %d",
				variant,
			))
	}
	count, err := reader.ScaleUint64()
	if err != nil {
		return CNightGeneratesDustUpdateSystemTransaction{},
			dustUpdateSystemTransactionError(err)
	}
	const minimumDustUpdateEventSize = coin.IdentifierSize + 4
	capacity := uint64(
		reader.Remaining() / minimumDustUpdateEventSize,
	) // #nosec G115 -- Reader.Remaining is non-negative
	if count > capacity {
		return CNightGeneratesDustUpdateSystemTransaction{},
			dustUpdateSystemTransactionError(fmt.Errorf(
				"%d events exceed remaining payload",
				count,
			))
	}
	events := make(
		[]DustUpdateEvent,
		int(count), // #nosec G115 -- bounded by remaining input above
	)
	for index := range events {
		event, readErr := readDustUpdateEvent(reader)
		if readErr != nil {
			return CNightGeneratesDustUpdateSystemTransaction{},
				dustUpdateSystemTransactionError(fmt.Errorf(
					"event %d: %w",
					index,
					readErr,
				))
		}
		events[index] = event
	}
	if err := reader.Done(); err != nil {
		return CNightGeneratesDustUpdateSystemTransaction{},
			dustUpdateSystemTransactionError(err)
	}
	transaction := CNightGeneratesDustUpdateSystemTransaction{Events: events}
	encoded, err := EncodeTaggedCNightGeneratesDustUpdateSystemTransaction(
		transaction,
	)
	if err != nil {
		return CNightGeneratesDustUpdateSystemTransaction{}, err
	}
	if !bytes.Equal(encoded, data) {
		return CNightGeneratesDustUpdateSystemTransaction{},
			dustUpdateSystemTransactionError(errors.New(
				"encoding is not in normal form",
			))
	}
	return transaction, nil
}

func appendDustUpdateEvent(
	writer *serialize.Writer,
	event DustUpdateEvent,
) error {
	if writer == nil {
		return errors.New("nil writer")
	}
	if err := writer.ScaleBigInt(event.Value.AppendBinary(nil)); err != nil {
		return err
	}
	field, err := ledgercrypto.FieldFromLittleEndian(event.Owner[:])
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidDustPublicKey, err)
	}
	if err := writer.ScaleBigInt(ledgercrypto.FieldLittleEndian(field)); err != nil {
		return err
	}
	writer.ScaleUint64(uint64(event.Time))
	switch event.Action {
	case CreateDustUpdate, DestroyDustUpdate:
		writer.Uint8(uint8(event.Action))
	default:
		return fmt.Errorf("%w: %d", ErrInvalidDustUpdateAction, event.Action)
	}
	writer.Fixed(event.Nonce[:])
	return nil
}

func readDustUpdateEvent(reader *serialize.Reader) (DustUpdateEvent, error) {
	valueBytes, err := reader.ScaleBigInt(coin.AmountSize)
	if err != nil {
		return DustUpdateEvent{}, err
	}
	value, err := coin.ParseAmount(valueBytes)
	if err != nil {
		return DustUpdateEvent{}, err
	}
	ownerBytes, err := reader.ScaleBigInt(coin.IdentifierSize)
	if err != nil {
		return DustUpdateEvent{}, err
	}
	field, err := ledgercrypto.FieldFromLittleEndian(ownerBytes)
	if err != nil {
		return DustUpdateEvent{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidDustPublicKey,
			err,
		)
	}
	var owner DustPublicKey
	copy(owner[:], ledgercrypto.FieldLittleEndian(field))
	time, err := reader.ScaleUint64()
	if err != nil {
		return DustUpdateEvent{}, err
	}
	actionByte, err := reader.Uint8()
	if err != nil {
		return DustUpdateEvent{}, err
	}
	action := DustUpdateAction(actionByte)
	if action != CreateDustUpdate && action != DestroyDustUpdate {
		return DustUpdateEvent{}, fmt.Errorf(
			"%w: %d",
			ErrInvalidDustUpdateAction,
			action,
		)
	}
	nonceBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return DustUpdateEvent{}, err
	}
	var nonce DustInitialNonce
	copy(nonce[:], nonceBytes)
	return DustUpdateEvent{
		Value:  value,
		Owner:  owner,
		Time:   Timestamp(time),
		Action: action,
		Nonce:  nonce,
	}, nil
}

func dustUpdateSystemTransactionError(err error) error {
	return fmt.Errorf(
		"%w: %w",
		ErrInvalidDustUpdateSystemTransaction,
		err,
	)
}
