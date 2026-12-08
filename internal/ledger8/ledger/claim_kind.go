// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"
)

var ErrInvalidClaimKind = errors.New("invalid ledger-8 claim kind")

// ClaimKind identifies the source of a NIGHT claim.
type ClaimKind uint8

const (
	RewardClaim ClaimKind = iota
	CardanoBridgeClaim
)

// ParseClaimKind decodes a canonical claim-kind discriminator.
func ParseClaimKind(data []byte) (ClaimKind, error) {
	if len(data) != 1 {
		return 0, fmt.Errorf(
			"%w: got %d bytes, want 1",
			ErrInvalidClaimKind,
			len(data),
		)
	}
	value := ClaimKind(data[0])
	switch value {
	case RewardClaim, CardanoBridgeClaim:
		return value, nil
	default:
		return 0, fmt.Errorf(
			"%w: unknown discriminator %d",
			ErrInvalidClaimKind,
			data[0],
		)
	}
}

// MarshalBinary returns the canonical claim-kind discriminator.
func (value ClaimKind) MarshalBinary() ([]byte, error) {
	switch value {
	case RewardClaim, CardanoBridgeClaim:
		return []byte{byte(value)}, nil
	default:
		return nil, fmt.Errorf(
			"%w: unknown discriminator %d",
			ErrInvalidClaimKind,
			value,
		)
	}
}

// String returns the ledger-8 claim description.
func (value ClaimKind) String() string {
	switch value {
	case RewardClaim:
		return "rewards claim"
	case CardanoBridgeClaim:
		return "cardano bridge claim"
	default:
		return fmt.Sprintf("claim kind %d", value)
	}
}
