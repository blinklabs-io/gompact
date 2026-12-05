// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestBuildCircuitMetadataForeignCurveRustVectors(t *testing.T) {
	tests := []struct {
		name         string
		architecture Architecture
		length       int
		digest       string
		advice       int
		fixed        int
		permutation  int
		gates        int
		lookups      int
	}{
		{
			name: "Secp256k1",
			architecture: Architecture{
				Secp256k1:        true,
				Pow2RangeColumns: 4,
			},
			length: 98299,
			digest: "f0dd51f24672d6fb61a985944978cd01" +
				"81a2e564ecac39ffe1348d86a94bba51" +
				"baf64ff25dd2c30df29776fd9dde065d" +
				"d67a80608759f67ca15d969ab40d0ad6",
			advice:      9,
			fixed:       27,
			permutation: 12,
			gates:       22,
			lookups:     5,
		},
		{
			name: "BLS12-381",
			architecture: Architecture{
				BLS12381:         true,
				Pow2RangeColumns: 4,
			},
			length: 315400,
			digest: "425d0353384dd889f9d9364ae1da5f07" +
				"6a334c42695cc22a370f3da31b8db7da" +
				"5f3e1df92a2fdfd4f85f4a228301d196" +
				"51454450526ca0bb5eb9a30193872a0c",
			advice:      15,
			fixed:       25,
			permutation: 18,
			gates:       23,
			lookups:     5,
		},
		{
			name: "Secp256k1 and BLS12-381",
			architecture: Architecture{
				Secp256k1:        true,
				BLS12381:         true,
				Pow2RangeColumns: 4,
			},
			length: 406114,
			digest: "2c7639d9bd7c917106e884c8134d0de8" +
				"828cb11b17a0e4018f436bd60de56acc" +
				"c5a9c7225dce625104d0fddeec83a244" +
				"ad3abc0da84063c5dd421d951addf89b",
			advice:      15,
			fixed:       35,
			permutation: 18,
			gates:       40,
			lookups:     6,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			metadata, err := BuildCircuitMetadata(test.architecture)
			if err != nil {
				t.Fatalf("build foreign-curve circuit metadata: %v", err)
			}
			pinned, err := formatPinnedConstraintSystem(metadata)
			if err != nil {
				t.Fatalf("format foreign-curve circuit metadata: %v", err)
			}
			if len(pinned) != test.length {
				t.Fatalf(
					"pinned metadata length = %d, want %d (fixed=%d permutation=%d gates=%d lookups=%d)",
					len(pinned),
					test.length,
					metadata.FixedColumns,
					len(metadata.PermutationColumns),
					len(metadata.GateExpressions),
					len(metadata.LookupArguments),
				)
			}
			digest := blake2b.Sum512([]byte(pinned))
			if got := hex.EncodeToString(digest[:]); got != test.digest {
				t.Fatalf(
					"pinned metadata digest = %s, want %s",
					got,
					test.digest,
				)
			}
			if len(metadata.AdvicePhases) != test.advice {
				t.Fatalf(
					"advice columns = %d, want %d",
					len(metadata.AdvicePhases),
					test.advice,
				)
			}
			if metadata.FixedColumns != test.fixed {
				t.Fatalf(
					"fixed columns = %d, want %d",
					metadata.FixedColumns,
					test.fixed,
				)
			}
			if len(metadata.PermutationColumns) != test.permutation {
				t.Fatalf(
					"permutation columns = %d, want %d",
					len(metadata.PermutationColumns),
					test.permutation,
				)
			}
			if len(metadata.GateExpressions) != test.gates {
				t.Fatalf(
					"gate expressions = %d, want %d",
					len(metadata.GateExpressions),
					test.gates,
				)
			}
			if len(metadata.LookupArguments) != test.lookups {
				t.Fatalf(
					"lookup arguments = %d, want %d",
					len(metadata.LookupArguments),
					test.lookups,
				)
			}
			blinding, err := circuitBlindingFactors(metadata)
			if err != nil {
				t.Fatalf("compute blinding factors: %v", err)
			}
			if blinding != 5 {
				t.Fatalf("blinding factors = %d, want 5", blinding)
			}
		})
	}
}
