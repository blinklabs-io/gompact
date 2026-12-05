// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestBuildCircuitMetadataSHA256RustVector(t *testing.T) {
	tests := []struct {
		name           string
		architecture   Architecture
		length         int
		digest         string
		fixed          int
		gates          int
		trashArguments int
		blinding       int
	}{
		{
			name: "SHA-256",
			architecture: Architecture{
				SHA256:           true,
				Pow2RangeColumns: 4,
			},
			length: 33656,
			digest: "5c6549682f6f8dc82fdc4e53e3ec0338" +
				"ae41be06504995e12ce0be051de53f1c" +
				"ca83fd7278bbfb99b0e5386a736745b0" +
				"7ba4ed773d877a3b7597515297564788",
			fixed:          32,
			gates:          22,
			trashArguments: 0,
			blinding:       5,
		},
		{
			name: "SHA-256 and Poseidon",
			architecture: Architecture{
				Poseidon:         true,
				SHA256:           true,
				Pow2RangeColumns: 4,
			},
			length: 57751,
			digest: "f48d1f9f0fce774cc1d5d63cfef39de4" +
				"95e6ffba8b9f134d44ea96b59f1ec5f3" +
				"34038af3cb5070101c7b25ce48aa4210" +
				"fd783becc13e55000935026779677759",
			fixed:          34,
			gates:          28,
			trashArguments: 1,
			blinding:       6,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			metadata, err := BuildCircuitMetadata(test.architecture)
			if err != nil {
				t.Fatalf("build SHA-256 circuit metadata: %v", err)
			}
			pinned, err := formatPinnedConstraintSystem(metadata)
			if err != nil {
				t.Fatalf("format SHA-256 circuit metadata: %v", err)
			}
			if len(pinned) != test.length {
				t.Fatalf(
					"pinned metadata length = %d, want %d",
					len(pinned),
					test.length,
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
			if len(metadata.AdvicePhases) != sha256AdviceColumnCount {
				t.Fatalf(
					"advice columns = %d, want %d",
					len(metadata.AdvicePhases),
					sha256AdviceColumnCount,
				)
			}
			if metadata.FixedColumns != test.fixed {
				t.Fatalf(
					"fixed columns = %d, want %d",
					metadata.FixedColumns,
					test.fixed,
				)
			}
			if len(metadata.PermutationColumns) != 9 {
				t.Fatalf(
					"permutation columns = %d, want 9",
					len(metadata.PermutationColumns),
				)
			}
			if len(metadata.GateExpressions) != test.gates {
				t.Fatalf(
					"gate expressions = %d, want %d",
					len(metadata.GateExpressions),
					test.gates,
				)
			}
			if len(metadata.LookupArguments) != 6 {
				t.Fatalf(
					"lookup arguments = %d, want 6",
					len(metadata.LookupArguments),
				)
			}
			if len(metadata.TrashArguments) != test.trashArguments {
				t.Fatalf(
					"trash arguments = %d, want %d",
					len(metadata.TrashArguments),
					test.trashArguments,
				)
			}
			blinding, err := circuitBlindingFactors(metadata)
			if err != nil {
				t.Fatalf("compute blinding factors: %v", err)
			}
			if blinding != test.blinding {
				t.Fatalf(
					"blinding factors = %d, want %d",
					blinding,
					test.blinding,
				)
			}
		})
	}
}
