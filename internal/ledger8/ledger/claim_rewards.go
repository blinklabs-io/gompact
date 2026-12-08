// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

const (
	claimRewardsTag             = "claim-rewards-transaction[v1](signature[v1])"
	claimRewardsSignatureDomain = "midnight:sig-claim_rewards_transaction:"
)

var ErrInvalidClaimRewardsTransaction = errors.New(
	"invalid ledger-8 claim rewards transaction",
)

// ClaimRewardsTransaction claims NIGHT earned as a block reward or received
// through the Cardano bridge.
type ClaimRewardsTransaction struct {
	NetworkID string
	Value     coin.Amount
	Owner     ledgercrypto.VerifyingKey
	Nonce     coin.Nonce
	Signature ledgercrypto.Signature
	Kind      ClaimKind
}

// EncodeTaggedClaimRewardsTransaction returns the canonical tagged ledger-8
// storage encoding of transaction.
func EncodeTaggedClaimRewardsTransaction(
	transaction ClaimRewardsTransaction,
) ([]byte, error) {
	payload, err := encodeClaimRewardsPayload(transaction)
	if err != nil {
		return nil, err
	}
	graph, err := encodeStorableLeaf(payload)
	if err != nil {
		return nil, err
	}
	return serialize.Tagged(claimRewardsTag, graph), nil
}

// DecodeTaggedClaimRewardsTransaction decodes one canonical tagged ledger-8
// claim transaction.
func DecodeTaggedClaimRewardsTransaction(
	data []byte,
) (ClaimRewardsTransaction, error) {
	graph, err := serialize.Untagged(data, claimRewardsTag)
	if err != nil {
		return ClaimRewardsTransaction{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidClaimRewardsTransaction,
			err,
		)
	}
	payload, err := decodeStorableLeaf(graph)
	if err != nil {
		return ClaimRewardsTransaction{}, err
	}
	transaction, err := decodeClaimRewardsPayload(payload)
	if err != nil {
		return ClaimRewardsTransaction{}, err
	}
	canonical, err := EncodeTaggedClaimRewardsTransaction(transaction)
	if err != nil {
		return ClaimRewardsTransaction{}, err
	}
	if !bytes.Equal(canonical, data) {
		return ClaimRewardsTransaction{}, fmt.Errorf(
			"%w: storage graph is not in normal form",
			ErrInvalidClaimRewardsTransaction,
		)
	}
	return transaction, nil
}

// SigningMessage returns the domain-separated bytes authorized by Signature.
// Ledger-8 signs only the value, owner, and nonce fields.
func (transaction ClaimRewardsTransaction) SigningMessage() []byte {
	result := make(
		[]byte,
		0,
		len(claimRewardsSignatureDomain)+coin.AmountSize+
			ledgercrypto.SchnorrKeySize+coin.IdentifierSize,
	)
	result = append(result, claimRewardsSignatureDomain...)
	result = appendScaleAmount(result, transaction.Value)
	owner := transaction.Owner.Bytes()
	result = append(result, owner[:]...)
	return transaction.Nonce.AppendBinary(result)
}

func encodeClaimRewardsPayload(
	transaction ClaimRewardsTransaction,
) ([]byte, error) {
	if !utf8.ValidString(transaction.NetworkID) {
		return nil, fmt.Errorf(
			"%w: network identifier is not UTF-8",
			ErrInvalidClaimRewardsTransaction,
		)
	}
	if uint64(len(transaction.NetworkID)) > math.MaxUint32 {
		return nil, fmt.Errorf(
			"%w: network identifier is too large",
			ErrInvalidClaimRewardsTransaction,
		)
	}
	owner := transaction.Owner.Bytes()
	if _, err := ledgercrypto.ParseVerifyingKey(owner[:]); err != nil {
		return nil, fmt.Errorf(
			"%w: owner: %w",
			ErrInvalidClaimRewardsTransaction,
			err,
		)
	}
	signature := transaction.Signature.Bytes()
	if _, err := ledgercrypto.ParseSignature(signature[:]); err != nil {
		return nil, fmt.Errorf(
			"%w: signature: %w",
			ErrInvalidClaimRewardsTransaction,
			err,
		)
	}
	kind, err := transaction.Kind.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf(
			"%w: kind: %w",
			ErrInvalidClaimRewardsTransaction,
			err,
		)
	}
	payload := appendScaleUint64(nil, uint64(len(transaction.NetworkID)))
	payload = append(payload, transaction.NetworkID...)
	payload = appendScaleAmount(payload, transaction.Value)
	payload = append(payload, owner[:]...)
	payload = transaction.Nonce.AppendBinary(payload)
	payload = append(payload, signature[:]...)
	return append(payload, kind...), nil
}

func decodeClaimRewardsPayload(
	payload []byte,
) (ClaimRewardsTransaction, error) {
	reader := serialize.NewReader(payload)
	networkLength, err := readScaleUint64(reader)
	if err != nil {
		return ClaimRewardsTransaction{}, claimRewardsFieldError(
			"network identifier",
			err,
		)
	}
	networkBytes, err := reader.Fixed(networkLength)
	if err != nil {
		return ClaimRewardsTransaction{}, claimRewardsFieldError(
			"network identifier",
			err,
		)
	}
	if !utf8.Valid(networkBytes) {
		return ClaimRewardsTransaction{}, claimRewardsFieldError(
			"network identifier",
			errors.New("invalid UTF-8"),
		)
	}
	value, err := readScaleAmount(reader)
	if err != nil {
		return ClaimRewardsTransaction{}, claimRewardsFieldError("value", err)
	}
	ownerBytes, err := reader.Fixed(ledgercrypto.SchnorrKeySize)
	if err != nil {
		return ClaimRewardsTransaction{}, claimRewardsFieldError("owner", err)
	}
	owner, err := ledgercrypto.ParseVerifyingKey(ownerBytes)
	if err != nil {
		return ClaimRewardsTransaction{}, claimRewardsFieldError("owner", err)
	}
	nonceBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return ClaimRewardsTransaction{}, claimRewardsFieldError("nonce", err)
	}
	nonce, err := coin.ParseNonce(nonceBytes)
	if err != nil {
		return ClaimRewardsTransaction{}, claimRewardsFieldError("nonce", err)
	}
	signatureBytes, err := reader.Fixed(ledgercrypto.SchnorrSignatureSize)
	if err != nil {
		return ClaimRewardsTransaction{}, claimRewardsFieldError(
			"signature",
			err,
		)
	}
	signature, err := ledgercrypto.ParseSignature(signatureBytes)
	if err != nil {
		return ClaimRewardsTransaction{}, claimRewardsFieldError(
			"signature",
			err,
		)
	}
	kindByte, err := reader.Uint8()
	if err != nil {
		return ClaimRewardsTransaction{}, claimRewardsFieldError("kind", err)
	}
	kind, err := ParseClaimKind([]byte{kindByte})
	if err != nil {
		return ClaimRewardsTransaction{}, claimRewardsFieldError("kind", err)
	}
	if err := reader.Done(); err != nil {
		return ClaimRewardsTransaction{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidClaimRewardsTransaction,
			err,
		)
	}
	return ClaimRewardsTransaction{
		NetworkID: string(networkBytes),
		Value:     value,
		Owner:     owner,
		Nonce:     nonce,
		Signature: signature,
		Kind:      kind,
	}, nil
}

func encodeStorableLeaf(payload []byte) ([]byte, error) {
	if uint64(len(payload)) > math.MaxUint32 {
		return nil, fmt.Errorf(
			"%w: payload is too large",
			ErrInvalidClaimRewardsTransaction,
		)
	}
	result := appendScaleUint32(nil, 1)
	result = appendScaleUint32(result, 0)
	result = appendScaleUint32(
		result,
		uint32(len(payload)),
	) // #nosec G115 -- bounded above
	return append(result, payload...), nil
}

func decodeStorableLeaf(data []byte) ([]byte, error) {
	reader := serialize.NewReader(data)
	nodeCount, err := readScaleUint32(reader)
	if err != nil {
		return nil, claimRewardsGraphError(err)
	}
	if nodeCount != 1 {
		return nil, claimRewardsGraphError(fmt.Errorf(
			"got %d nodes, want 1",
			nodeCount,
		))
	}
	childCount, err := readScaleUint32(reader)
	if err != nil {
		return nil, claimRewardsGraphError(err)
	}
	if childCount != 0 {
		return nil, claimRewardsGraphError(fmt.Errorf(
			"leaf has %d children",
			childCount,
		))
	}
	payloadLength, err := readScaleUint32(reader)
	if err != nil {
		return nil, claimRewardsGraphError(err)
	}
	payload, err := reader.Fixed(uint64(payloadLength))
	if err != nil {
		return nil, claimRewardsGraphError(err)
	}
	if err := reader.Done(); err != nil {
		return nil, claimRewardsGraphError(err)
	}
	return append([]byte(nil), payload...), nil
}

func readScaleUint64(reader *serialize.Reader) (uint64, error) {
	data, err := reader.ScaleBigInt(8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(data), nil
}

func appendScaleUint64(dst []byte, value uint64) []byte {
	encoded := make([]byte, 8)
	binary.LittleEndian.PutUint64(encoded, value)
	return appendScaleBigInt(dst, encoded)
}

func claimRewardsFieldError(field string, err error) error {
	return fmt.Errorf(
		"%w: %s: %w",
		ErrInvalidClaimRewardsTransaction,
		field,
		err,
	)
}

func claimRewardsGraphError(err error) error {
	return fmt.Errorf(
		"%w: storage graph: %w",
		ErrInvalidClaimRewardsTransaction,
		err,
	)
}
