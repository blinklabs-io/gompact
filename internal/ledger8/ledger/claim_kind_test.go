// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"
)

func TestClaimKindRustVectors(t *testing.T) {
	testCases := []struct {
		name        string
		value       ClaimKind
		encoded     byte
		description string
	}{
		{
			name:        "reward",
			value:       RewardClaim,
			encoded:     0,
			description: "rewards claim",
		},
		{
			name:        "Cardano bridge",
			value:       CardanoBridgeClaim,
			encoded:     1,
			description: "cardano bridge claim",
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := test.value.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary(): %v", err)
			}
			if len(encoded) != 1 || encoded[0] != test.encoded {
				t.Fatalf("encoding = %x, want %02x", encoded, test.encoded)
			}
			decoded, err := ParseClaimKind(encoded)
			if err != nil {
				t.Fatalf("ParseClaimKind(): %v", err)
			}
			if decoded != test.value {
				t.Fatalf("decoded value = %d, want %d", decoded, test.value)
			}
			if decoded.String() != test.description {
				t.Fatalf(
					"String() = %q, want %q",
					decoded.String(),
					test.description,
				)
			}
		})
	}
}

func TestClaimKindRejectsMalformedEncoding(t *testing.T) {
	for _, data := range [][]byte{nil, {0, 0}, {2}, {255}} {
		if _, err := ParseClaimKind(data); !errors.Is(
			err,
			ErrInvalidClaimKind,
		) {
			t.Fatalf("ParseClaimKind(%x) error = %v", data, err)
		}
	}
	if got := ClaimKind(2).String(); got != "claim kind 2" {
		t.Fatalf("unknown String() = %q", got)
	}
	if _, err := ClaimKind(2).MarshalBinary(); !errors.Is(
		err,
		ErrInvalidClaimKind,
	) {
		t.Fatalf("unknown MarshalBinary() error = %v", err)
	}
}
