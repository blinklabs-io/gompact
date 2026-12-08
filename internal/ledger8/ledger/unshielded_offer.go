// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

var (
	ErrUnshieldedOfferNotNormalized = errors.New(
		"ledger-8 unshielded offer is not normalized",
	)
	ErrDuplicateUnshieldedInput = errors.New(
		"ledger-8 unshielded offer contains duplicate inputs",
	)
	ErrUnshieldedSignatureCount = errors.New(
		"ledger-8 unshielded input and signature counts differ",
	)
	ErrUnshieldedSignatureVerification = errors.New(
		"ledger-8 unshielded input signature verification failed",
	)
)

// UnshieldedOffer spends and creates public UTXOs. Each signature authorizes
// the input at the same index against the parent intent's signing message.
type UnshieldedOffer struct {
	Inputs     []UTXOSpend
	Outputs    []UTXOOutput
	Signatures []ledgercrypto.Signature
}

// VerifiedUnshieldedOffer is an immutable snapshot of an offer whose
// normalization, uniqueness, and input signatures have been verified.
type VerifiedUnshieldedOffer struct {
	offer      UnshieldedOffer
	intentHash IntentHash
}

// VerifyUnshieldedOffer verifies the ledger-8 stateless offer rules.
func VerifyUnshieldedOffer(
	offer UnshieldedOffer,
	intentSigningMessage []byte,
) (VerifiedUnshieldedOffer, error) {
	if !isSorted(offer.Inputs, compareUTXOSpend) ||
		!isSorted(offer.Outputs, compareUTXOOutput) {
		return VerifiedUnshieldedOffer{}, ErrUnshieldedOfferNotNormalized
	}
	for index := 1; index < len(offer.Inputs); index++ {
		if compareUTXOSpend(offer.Inputs[index-1], offer.Inputs[index]) == 0 {
			return VerifiedUnshieldedOffer{}, ErrDuplicateUnshieldedInput
		}
	}
	if len(offer.Inputs) != len(offer.Signatures) {
		return VerifiedUnshieldedOffer{}, fmt.Errorf(
			"%w: %d inputs, %d signatures",
			ErrUnshieldedSignatureCount,
			len(offer.Inputs),
			len(offer.Signatures),
		)
	}
	for index, input := range offer.Inputs {
		if !input.Owner.Verify(intentSigningMessage, offer.Signatures[index]) {
			return VerifiedUnshieldedOffer{}, fmt.Errorf(
				"%w: input %d",
				ErrUnshieldedSignatureVerification,
				index,
			)
		}
	}
	return VerifiedUnshieldedOffer{
		offer: cloneUnshieldedOffer(offer),
		intentHash: IntentHash(
			ledgercrypto.PersistentHash(intentSigningMessage),
		),
	}, nil
}

func cloneUnshieldedOffer(offer UnshieldedOffer) UnshieldedOffer {
	return UnshieldedOffer{
		Inputs:     append([]UTXOSpend(nil), offer.Inputs...),
		Outputs:    append([]UTXOOutput(nil), offer.Outputs...),
		Signatures: append([]ledgercrypto.Signature(nil), offer.Signatures...),
	}
}

func compareUTXOSpend(left, right UTXOSpend) int {
	if result := compareAmount(left.Value, right.Value); result != 0 {
		return result
	}
	leftOwner := left.Owner.Bytes()
	rightOwner := right.Owner.Bytes()
	if result := bytes.Compare(leftOwner[:], rightOwner[:]); result != 0 {
		return result
	}
	if result := bytes.Compare(left.Type[:], right.Type[:]); result != 0 {
		return result
	}
	if result := bytes.Compare(left.IntentHash[:], right.IntentHash[:]); result != 0 {
		return result
	}
	return compareUint32(left.OutputNo, right.OutputNo)
}

func compareUTXOOutput(left, right UTXOOutput) int {
	if result := compareAmount(left.Value, right.Value); result != 0 {
		return result
	}
	if result := bytes.Compare(left.Owner[:], right.Owner[:]); result != 0 {
		return result
	}
	return bytes.Compare(left.Type[:], right.Type[:])
}

func compareAmount(left, right coin.Amount) int {
	if left.High < right.High {
		return -1
	}
	if left.High > right.High {
		return 1
	}
	if left.Low < right.Low {
		return -1
	}
	if left.Low > right.Low {
		return 1
	}
	return 0
}

func compareUint32(left, right uint32) int {
	if left < right {
		return -1
	}
	if left > right {
		return 1
	}
	return 0
}

func isSorted[T any](values []T, compare func(T, T) int) bool {
	for index := 1; index < len(values); index++ {
		if compare(values[index-1], values[index]) > 0 {
			return false
		}
	}
	return true
}
