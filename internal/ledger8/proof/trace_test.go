// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const rustTraceProof = `q6tw+lnODQwx/dxwnDEest90F4cws2dZGpxzN2FAJ+5gxx0u5F7ohZJfdoS+/a7dg4gxrydKIwU7
fJ/wBUrhv1D1IAUpRMTBBh+3W7bL49t3sOd4FjIyc6DtuUPYvZGBjM4jDGa2X+49u/LGRNItmgvv
nGjjTNjdVLf8mRsYDqNS5RvVzuHA/n75U3pMN34isWVqdT7sGq3vfe1DXFK/HPnEQZKDsqIj5Cb8
IFjVaPwxPF4fQ1AefnDlIkxmsvQFrLbjN9vt52iF41QILdpk6zvAP86Rptu8RH1r6YxnctzAYTPy
6OLmJZ4Ew6s/AAe9mHnjp9yUnHeL2IKk2HR/kVtC8U5cHtujXNwrN9gLM7/F8SkyE8g6QVQD4oX9
9g0Ni0SNWrdvPCLm20RDQFCCd8DPbiDkjOSyVZ3t0sfT3XPOxBysLDdf4RCxbepoIAwxgqPtZBOm
BEA8cVxGnZAgwxDsjXQpGdzHRqqfVRpk/v0wLhQh16z+UtQpWe60hSUgjMnGPvg4XPrpYxosXvMu
5GXvgMHEdSt+cz+vfV4rBPPJd+mkFLTsr/Bn9PFYmyfEkdavaFKQ7yMbhV+zqJcM2aiM5yCnIzYj
SE+b4zZRAJaDOFhd4ZR4GAwIfUER31wolZ6MbGp/AtoCOnX4RqHy6U3c9gD5J8cj7Z71Q4KJbtPY
cP2a1/thkPPtbvYjQqIJgGEjAPRhUkH9em7gIOGZibse3XzBp1VqdKx4qvKWzGFNTYVfqGkUUOr1
vxW4gj4kkQOX+mG6n946hCFILEa2d4JVdYJUfiLwrD3AgSdbVkvZ0I1ehCMZXddZuAQc4RSCo/UI
8LgpwZME+RRTRlZ80lnDRB8jUtPaoSFD9y1cFCDNh4lgmWA9M9qu9jO0EM+FmCbaFxWptCaS64lp
V9n6CLss60bGj0cbF9lN+UxAximKMVu/W/9pFtzRc0ge0psRuCM+5ZhuWAYmb1BmN+wpRaQ5oD47
iUFHbKESsLBND1bti9KdmbPVuY4lQ+xNEaI4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AACPgrPoOXxzBLsGlBf7RdwY1yL2a1XEkJpzn7oIP+AcWPjmosMyIii6oFzI44xPh8pnpADkK7Za
VkD46Pxv1x4c8IU1VXbdbBEcZRlei41gnAzT3FU1Hh6jSxbbFdhJlBPfjDWA3RMKxZOSi5Uh5Lrs
M8uifUiXwSNZjSL7i5bSFVfZhREN2TRMBOhHEzt8ri8RVzOGYqN3iu6/B040/W83cc7a6kyrYR5Q
1CCzFBItGNlA/nv80gd0rDD0ZhuFNyJz4ya8YmlvuDmlcFgah7CeOhn/xFZ2J6UlkDjV+aerCgd/
SaXtwJIDjNh2majmIFRw6Isya8/flBzNN1Wq61BdAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAD8z1SQ4NlP10yd9P0WshALDdGxAggzzdzMce4MnA+ooCX7FrIJcrg/KRsdQsnlj8Ad4JrFJ
ing/TGuTgF20l0fbROswUhem1/y2g4t3rKQnHFBddKRLqyRZoIG1mkdWRBXizCZSU/4ggkHlps2q
rg6O54IM5QYDYp/7Bpz5A/YjMGX9q3Df2nzPn1XiUr/bw4bk+wKAsKa2MUxhMwMs4gKb5dweNvmj
rZwE1Tv5SkGD2TGLEd6TB2jiU49QCwsGXU6bLj34mDW2IOCa9/9BPhUa8f1oZ282hWiI9N3l3KZT
pRbAu8T+MpYZIbR8b/oN5CiQEXqJYZTiZ40QGAgt7CW7HwuaN7apfVKoP9lPrnQaDeZ9qo7QHM8D
LGfivyEnbJLQWg74ZZ0ozW3/wHJ2vkqrA2B8l1YP6M7/OFrxPWVSITZjFiOxKHreRG2XP6eToEGq
X/Buc8XpXVQF9MaIQlsERFm1tbKP5jf8ktGf2mdpkU5dOYVnteraOnm+uGsFKHW1LRcQQGa1Kf6a
V9PSPK7quv1GR/aeQVJ3ylrm10gZ4RcGdnEIo9T6HIpkrg3/LvQZj507f4re7VlIesG75Q6ijEaj
ft8ry7IFnXCndJE2j3fy7pmI94geAx7KiIZWFO5TqjwVp+Jw3PmIrStfBraZTO/JoxGY0+lN+p9U
6kISTRcL8LSvfOhynvzJVzFcFKlug8lEO/c6dZ/9ACWNmHBTGSpXY38oCQZYAY1M6MzACeLFpd/e
xZWrTPV+Wl0RNCe8FWQ2JrKbDnObKtb5u2+GB9l1PdDKFLgKRWX0Pohe9mv0Vfii7siPujjBK7RQ
Edq09tWgubOft6Y3TNUlrQm4UpQp+msklYHntSuko4MSg/xe5zFqDZ0T2W21BOqHJbJnXDD/jJYL
itcVr45pVmtJFybWH/3gwmalkCUl92ZAktei+qLRkwFnzQ6BIPd8D/+9iowN0r1bpRjR+7XAZtCR
4TaspAk7Zhdec4UkKqGeS8DjSBLO4ClyoeLL08pGxlXMyon7oQi5JyI85oPqDCToH4QIO4CJll5C
JXmxVhq5CYvPZO+EnSc8W2cKRtSbO7cAb3iCXFaYLajRkaiAFT0dYa5bTgMXEVLWkbcy8rI01wwH
xYhcZ1h5LzJbX8KcED/B3NrLHJe/3V8KYM5K40youtn2KlkMbMaCgTBV/yO75n02ZwCjLAyFtSm/
EVAS4x0hhZ73Kxk6SmeBIoo2wbo=`

func TestParseProofTraceRustVector(t *testing.T) {
	proof, err := base64.StdEncoding.DecodeString(rustTraceProof)
	if err != nil {
		t.Fatalf("decode proof fixture: %v", err)
	}
	if sum := sha256.Sum256(proof); hex.EncodeToString(sum[:]) !=
		"0dc7a4741c0e0bd256894c892ef9e550d1d5c7fa23ca462977d61661d0cccaa4" {
		t.Fatalf("unexpected proof fixture digest: %x", sum)
	}
	shape := mustDefaultTraceShape(t)
	vkRepresentation := scalarFromLittleEndianHex(
		t,
		"549a65018b0ed4d738776854a5cc8da677478806064281ec86baad8180790b26",
	)
	var identity bls12381.G1Affine
	trace, transcript, err := ParseProofTrace(
		shape,
		vkRepresentation,
		[]ProofInputs{{Committed: []bls12381.G1Affine{identity}, Values: [][]blsfr.Element{{}}}},
		proof,
	)
	if err != nil {
		t.Fatalf("parse proof trace: %v", err)
	}
	assertScalarEqual(t, trace.Theta, "a3e56bd8c790044732112379815afee29cd63ace92bccfa0f4a28c144ebb9c17")
	assertScalarEqual(t, trace.Beta, "9f9afa1ad32405787249b8c453139402955354da7e71ad2482ab13665ff28365")
	assertScalarEqual(t, trace.Gamma, "1fd3e70a13ba7f17fb338a83c247e13011f48d2cb8e60bad1d023c5278086859")
	assertScalarEqual(t, trace.TrashChallenge, "8be67e366219cd422c0568f633c06f187aeb7cb61747c5321d3b3b777e80a438")
	assertScalarEqual(t, trace.Y, "7f967c78bb9f54ccdbe7eb97f62b388b7819598be9abd8dfd4a21b0c1dd0a673")
	assertScalarEqual(t, trace.X, "097ec5ac825cae0fca46c750b27963f0077826b1498a783f4c6b93805db49747")
	if len(trace.AdviceCommitments) != 1 || len(trace.AdviceCommitments[0]) != 5 ||
		len(trace.Lookups[0]) != 1 || len(trace.Permutations[0]) != 3 ||
		len(trace.Vanishing.QuotientCommitments) != 4 ||
		len(trace.AdviceEvaluations[0]) != 8 || len(trace.FixedEvaluations) != 17 ||
		len(trace.PermutationValues) != 8 {
		t.Fatal("decoded proof trace has unexpected shape")
	}
	if !trace.InstanceClaimed[0][0] || trace.InstanceClaimed[0][1] {
		t.Fatalf("unexpected claimed instance evaluations: %v", trace.InstanceClaimed[0])
	}
	if transcript.Remaining() != 224 {
		t.Fatalf("opening proof has %d bytes, want 224", transcript.Remaining())
	}

	for index := range proof {
		proof[index] = 0
	}
	if _, err := transcript.ReadPoint(); err != nil {
		t.Fatalf("proof bytes were not snapshotted: %v", err)
	}
}

func TestProofShapeSnapshotsAndRejectsInvalidInput(t *testing.T) {
	phases := []uint8{0}
	shape, err := NewProofShape(ProofShapeConfig{
		Degree:             3,
		AdvicePhases:       phases,
		InstanceColumns:    1,
		InstanceQueries:    []InstanceQuery{{Column: 0}},
		QuotientPolyDegree: 2,
	})
	if err != nil {
		t.Fatalf("construct shape: %v", err)
	}
	phases[0] = 2
	if shape.advicePhases[0] != 0 {
		t.Fatal("proof shape retained caller-owned phase data")
	}

	tests := []ProofShapeConfig{
		{Degree: 2, QuotientPolyDegree: 1},
		{Degree: 3, QuotientPolyDegree: 3},
		{Degree: 3, QuotientPolyDegree: 2, AdviceQueries: -1},
		{Degree: 3, QuotientPolyDegree: 2, AdvicePhases: []uint8{0}, ChallengePhases: []uint8{1}},
		{Degree: 3, QuotientPolyDegree: 2, InstanceColumns: 1, InstanceQueries: []InstanceQuery{{Column: 1}}},
	}
	for _, config := range tests {
		if _, err := NewProofShape(config); !errors.Is(err, ErrInvalidProofTrace) {
			t.Fatalf("invalid shape error = %v", err)
		}
	}
}

func TestParseProofTraceRejectsInvalidInput(t *testing.T) {
	shape := mustDefaultTraceShape(t)
	var vkRepresentation blsfr.Element
	var identity bls12381.G1Affine
	inputs := []ProofInputs{{Committed: []bls12381.G1Affine{identity}, Values: [][]blsfr.Element{{}}}}
	if _, _, err := ParseProofTrace(ProofShape{}, vkRepresentation, inputs, nil); !errors.Is(
		err,
		ErrInvalidProofTrace,
	) {
		t.Fatalf("uninitialized shape error = %v", err)
	}
	if _, _, err := ParseProofTrace(shape, vkRepresentation, nil, nil); !errors.Is(
		err,
		ErrInvalidProofTrace,
	) {
		t.Fatalf("empty inputs error = %v", err)
	}
	badInputs := []ProofInputs{{Committed: []bls12381.G1Affine{identity}}}
	if _, _, err := ParseProofTrace(shape, vkRepresentation, badInputs, nil); !errors.Is(
		err,
		ErrInvalidProofTrace,
	) {
		t.Fatalf("mismatched inputs error = %v", err)
	}
	if _, _, err := ParseProofTrace(shape, vkRepresentation, inputs, nil); !errors.Is(
		err,
		ErrInvalidProofTrace,
	) {
		t.Fatalf("truncated proof error = %v", err)
	}
}

func mustDefaultTraceShape(t *testing.T) ProofShape {
	t.Helper()
	shape, err := NewProofShape(ProofShapeConfig{
		Degree:             5,
		AdvicePhases:       []uint8{0, 0, 0, 0, 0},
		InstanceColumns:    2,
		InstanceQueries:    []InstanceQuery{{Column: 0}, {Column: 1}},
		AdviceQueries:      8,
		FixedQueries:       17,
		PermutationColumns: 8,
		Lookups:            1,
		QuotientPolyDegree: 4,
	})
	if err != nil {
		t.Fatalf("construct proof shape: %v", err)
	}
	return shape
}

func scalarFromLittleEndianHex(t *testing.T, value string) blsfr.Element {
	t.Helper()
	encoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("decode scalar: %v", err)
	}
	reverse(encoded)
	var scalar blsfr.Element
	if err := scalar.SetBytesCanonical(encoded); err != nil {
		t.Fatalf("parse scalar: %v", err)
	}
	return scalar
}
