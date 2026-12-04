// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"errors"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestBuildBaseCircuitMetadataRustVectors(t *testing.T) {
	tests := []struct {
		name    string
		columns uint8
		length  int
		digest  string
	}{
		{
			name:    "legacy",
			columns: 1,
			length:  5290,
			digest: "2084a401aa8abc898bb45c8ae991f99b" +
				"2a705ac516f9529b439b81843a221c4d" +
				"cf51d6a2458f5b4a57b657a35497868a" +
				"630e63751caaed4a9239d525f5ccf9ac",
		},
		{
			name:    "parallel",
			columns: 4,
			length:  6499,
			digest: "9d12afe010aa272f5254b590b4960fb9" +
				"52efa463de2175e64d031d6560e4fb6f" +
				"d67d9073991dc330c7cec6f9e79a15c" +
				"e80ad2562e82329542a10e419895a7313",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			metadata, err := BuildBaseCircuitMetadata(test.columns)
			if err != nil {
				t.Fatalf("build base circuit metadata: %v", err)
			}
			pinned, err := formatPinnedConstraintSystem(metadata)
			if err != nil {
				t.Fatalf("format base circuit metadata: %v", err)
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
			if degree := circuitDegree(metadata); degree != 5 {
				t.Fatalf("circuit degree = %d, want 5", degree)
			}
			blindingFactors, err := circuitBlindingFactors(metadata)
			if err != nil {
				t.Fatalf("compute blinding factors: %v", err)
			}
			if blindingFactors != 5 {
				t.Fatalf("blinding factors = %d, want 5", blindingFactors)
			}
		})
	}
}

func TestBuildBaseCircuitMetadataRangeCheckColumns(t *testing.T) {
	for columns := uint8(1); columns <= 4; columns++ {
		t.Run(string(rune('0'+columns)), func(t *testing.T) {
			metadata, err := BuildBaseCircuitMetadata(columns)
			if err != nil {
				t.Fatalf("build base circuit metadata: %v", err)
			}
			if len(metadata.LookupArguments) != int(columns) {
				t.Fatalf(
					"lookup arguments = %d, want %d",
					len(metadata.LookupArguments),
					columns,
				)
			}
			if metadata.FixedColumns != 17 {
				t.Fatalf("fixed columns = %d, want 17", metadata.FixedColumns)
			}
			if len(metadata.AdvicePhases) != 5 {
				t.Fatalf(
					"advice columns = %d, want 5",
					len(metadata.AdvicePhases),
				)
			}
			if len(metadata.PermutationColumns) != 8 {
				t.Fatalf(
					"permutation columns = %d, want 8",
					len(metadata.PermutationColumns),
				)
			}
		})
	}
}

func TestBuildBaseCircuitMetadataRejectsInvalidRangeCheckColumns(t *testing.T) {
	for _, columns := range []uint8{0, 5, 255} {
		if _, err := BuildBaseCircuitMetadata(columns); !errors.Is(
			err,
			ErrInvalidConstraintSystem,
		) {
			t.Fatalf("column count %d: error = %v", columns, err)
		}
	}
}
