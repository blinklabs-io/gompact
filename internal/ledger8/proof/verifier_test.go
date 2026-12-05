// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const rustEmptyCircuitProof = `q6tw+lnODQwx/dxwnDEest90F4cws2dZGpxzN2FAJ+5gxx0u5F7ohZJfdoS+/a7dg4gxrydKIwU7fJ/wBUrhv1D1IAUpRMTB
Bh+3W7bL49t3sOd4FjIyc6DtuUPYvZGBjM4jDGa2X+49u/LGRNItmgvvnGjjTNjdVLf8mRsYDqNS5RvVzuHA/n75U3pMN34i
sWVqdT7sGq3vfe1DXFK/HPnEQZKDsqIj5Cb8IFjVaPwxPF4fQ1AefnDlIkxmsvQFrLbjN9vt52iF41QILdpk6zvAP86Rptu8
RH1r6YxnctzAYTPy6OLmJZ4Ew6s/AAe9mHnjp9yUnHeL2IKk2HR/kVtC8U5cHtujXNwrN9gLM7/F8SkyE8g6QVQD4oX99g0N
i0SNWrdvPCLm20RDQFCCd8DPbiDkjOSyVZ3t0sfT3XPOxBysLDdf4RCxbepoIAwxgqPtZBOmBEA8cVxGnZAgwxDsjXQpGdzH
RqqfVRpk/v0wLhQh16z+UtQpWe60hSUgjMnGPvg4XPrpYxosXvMu5GXvgMHEdSt+cz+vfV4rBPPJd+mkFLTsr/Bn9PFYmyfE
kdavaFKQ7yMbhV+zqJcM2aiM5yCnIzYjSE+b4zZRAJaDOFhd4ZR4GAwIfUER31wolZ6MbGp/AtoCOnX4RqHy6U3c9gD5J8cj
7Z71Q4KJbtPYcP2a1/thkPPtbvYjQqIJgGEjAPRhUkH9em7gIOGZibse3XzBp1VqdKx4qvKWzGFNTYVfqGkUUOr1vxW4gj4k
kQOX+mG6n946hCFILEa2d4JVdYJUfiLwrD3AgSdbVkvZ0I1ehCMZXddZuAQc4RSCo/UI8LgpwZME+RRTRlZ80lnDRB8jUtPa
oSFD9y1cFCDNh4lgmWA9M9qu9jO0EM+FmCbaFxWptCaS64lpV9n6CLss60bGj0cbF9lN+UxAximKMVu/W/9pFtzRc0ge0psR
uCM+5ZhuWAYmb1BmN+wpRaQ5oD47iUFHbKESsLBND1bti9KdmbPVuY4lQ+xNEaI4AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAACPgrPoOXxzBLsGlBf7RdwY1yL2a1XEkJpzn7oIP+AcWPjmosMyIii6oFzI44xPh8pnpADkK7ZaVkD46Pxv1x4c
8IU1VXbdbBEcZRlei41gnAzT3FU1Hh6jSxbbFdhJlBPfjDWA3RMKxZOSi5Uh5LrsM8uifUiXwSNZjSL7i5bSFVfZhREN2TRM
BOhHEzt8ri8RVzOGYqN3iu6/B040/W83cc7a6kyrYR5Q1CCzFBItGNlA/nv80gd0rDD0ZhuFNyJz4ya8YmlvuDmlcFgah7Ce
Ohn/xFZ2J6UlkDjV+aerCgd/SaXtwJIDjNh2majmIFRw6Isya8/flBzNN1Wq61BdAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAD8z1SQ4NlP10yd9P0WshALDdGxAggzzdzMce4MnA+ooCX7FrIJcrg/KRsdQsnlj8Ad4JrFJing/
TGuTgF20l0fbROswUhem1/y2g4t3rKQnHFBddKRLqyRZoIG1mkdWRBXizCZSU/4ggkHlps2qrg6O54IM5QYDYp/7Bpz5A/Yj
MGX9q3Df2nzPn1XiUr/bw4bk+wKAsKa2MUxhMwMs4gKb5dweNvmjrZwE1Tv5SkGD2TGLEd6TB2jiU49QCwsGXU6bLj34mDW2
IOCa9/9BPhUa8f1oZ282hWiI9N3l3KZTpRbAu8T+MpYZIbR8b/oN5CiQEXqJYZTiZ40QGAgt7CW7HwuaN7apfVKoP9lPrnQa
DeZ9qo7QHM8DLGfivyEnbJLQWg74ZZ0ozW3/wHJ2vkqrA2B8l1YP6M7/OFrxPWVSITZjFiOxKHreRG2XP6eToEGqX/Buc8Xp
XVQF9MaIQlsERFm1tbKP5jf8ktGf2mdpkU5dOYVnteraOnm+uGsFKHW1LRcQQGa1Kf6aV9PSPK7quv1GR/aeQVJ3ylrm10gZ
4RcGdnEIo9T6HIpkrg3/LvQZj507f4re7VlIesG75Q6ijEajft8ry7IFnXCndJE2j3fy7pmI94geAx7KiIZWFO5TqjwVp+Jw
3PmIrStfBraZTO/JoxGY0+lN+p9U6kISTRcL8LSvfOhynvzJVzFcFKlug8lEO/c6dZ/9ACWNmHBTGSpXY38oCQZYAY1M6MzA
CeLFpd/exZWrTPV+Wl0RNCe8FWQ2JrKbDnObKtb5u2+GB9l1PdDKFLgKRWX0Pohe9mv0Vfii7siPujjBK7RQEdq09tWgubOf
t6Y3TNUlrQm4UpQp+msklYHntSuko4MSg/xe5zFqDZ0T2W21BOqHJbJnXDD/jJYLitcVr45pVmtJFybWH/3gwmalkCUl92ZA
ktei+qLRkwFnzQ6BIPd8D/+9iowN0r1bpRjR+7XAZtCR4TaspAk7Zhdec4UkKqGeS8DjSBLO4ClyoeLL08pGxlXMyon7oQi5
JyI85oPqDCToH4QIO4CJll5CJXmxVhq5CYvPZO+EnSc8W2cKRtSbO7cAb3iCXFaYLajRkaiAFT0dYa5bTgMXEVLWkbcy8rI0
1wwHxYhcZ1h5LzJbX8KcED/B3NrLHJe/3V8KYM5K40youtn2KlkMbMaCgTBV/yO75n02ZwCjLAyFtSm/EVAS4x0hhZ73Kxk6
SmeBIoo2wbo=`

func TestVerifierRustProof(t *testing.T) {
	processedKey := rustEmptyVerifierKey(t)
	verifier, err := NewVerifier(processedKey)
	if err != nil {
		t.Fatalf("initialize verifier: %v", err)
	}
	for index := range processedKey {
		processedKey[index] = 0
	}
	representation, err := verifier.plan.VerifierKeyRepresentation()
	if err != nil {
		t.Fatalf("derive verifier-key representation: %v", err)
	}
	assertScalarEqual(
		t,
		representation,
		"549a65018b0ed4d738776854a5cc8da677478806064281ec86baad8180790b26",
	)

	proof := rustEmptyProof(t)
	valid, err := verifier.Verify(nil, proof)
	if err != nil {
		t.Fatalf("verify Rust proof: %v", err)
	}
	if !valid {
		t.Fatal("verifier rejected Rust proof")
	}
}

func TestVerifierRejectsInvalidProofAndStatement(t *testing.T) {
	verifier, err := NewVerifier(rustEmptyVerifierKey(t))
	if err != nil {
		t.Fatalf("initialize verifier: %v", err)
	}
	corrupted := rustEmptyProof(t)
	corrupted[len(corrupted)-1] ^= 1
	if valid, verifyErr := verifier.Verify(nil, corrupted); verifyErr == nil &&
		valid {
		t.Fatal("verifier accepted corrupted proof")
	}

	if valid, verifyErr := verifier.Verify(
		[]blsfr.Element{{}},
		rustEmptyProof(t),
	); valid || !errors.Is(verifyErr, ErrInvalidProofVerification) {
		t.Fatalf("valid = %t, error = %v", valid, verifyErr)
	}
	if valid, verifyErr := (Verifier{}).Verify(nil, rustEmptyProof(t)); valid ||
		!errors.Is(verifyErr, ErrInvalidProofVerification) {
		t.Fatalf("valid = %t, error = %v", valid, verifyErr)
	}
	if _, initErr := NewVerifier(nil); !errors.Is(
		initErr,
		ErrInvalidVerifierKey,
	) {
		t.Fatalf("invalid key error = %v", initErr)
	}
	mismatchedArchitecture := rustEmptyVerifierKey(t)
	mismatchedArchitecture[4] = 1
	if _, initErr := NewVerifier(mismatchedArchitecture); !errors.Is(
		initErr,
		ErrInvalidVerificationPlan,
	) {
		t.Fatalf("mismatched key error = %v", initErr)
	}
}

func TestVerifyBatchRustProofs(t *testing.T) {
	verifier, err := NewVerifier(rustEmptyVerifierKey(t))
	if err != nil {
		t.Fatalf("initialize verifier: %v", err)
	}
	proof := rustEmptyProof(t)
	valid, err := VerifyBatch([]BatchProof{
		{Verifier: verifier, Proof: proof},
		{Verifier: verifier, Proof: proof},
	})
	if err != nil {
		t.Fatalf("verify Rust proof batch: %v", err)
	}
	if !valid {
		t.Fatal("batch verifier rejected Rust proofs")
	}

	if valid, batchErr := VerifyBatch(nil); valid ||
		!errors.Is(batchErr, ErrInvalidProofBatch) {
		t.Fatalf("empty batch valid = %t, error = %v", valid, batchErr)
	}
	corrupted := rustEmptyProof(t)
	corrupted[len(corrupted)-1] ^= 1
	if valid, batchErr := VerifyBatch([]BatchProof{
		{Verifier: verifier, Proof: proof},
		{Verifier: verifier, Proof: corrupted},
	}); batchErr == nil && valid {
		t.Fatal("batch verifier accepted a corrupted proof")
	}
}

func rustEmptyVerifierKey(t *testing.T) []byte {
	t.Helper()
	infinity := "c0" + strings.Repeat("00", pointSize-1)
	encoded, err := hex.DecodeString(
		rustVerifierKeyHeader +
			strings.Repeat(infinity, 17) +
			rustVerifierKeyPermutationCommitments,
	)
	if err != nil {
		t.Fatalf("decode verifier-key fixture: %v", err)
	}
	return encoded
}

func rustEmptyProof(t *testing.T) []byte {
	t.Helper()
	proof, err := base64.StdEncoding.DecodeString(rustEmptyCircuitProof)
	if err != nil {
		t.Fatalf("decode proof fixture: %v", err)
	}
	return proof
}
