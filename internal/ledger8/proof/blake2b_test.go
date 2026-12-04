// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"bytes"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestBlake2bPersonalizedSum512Boundaries(t *testing.T) {
	for _, size := range []int{0, 127, 128, 129, 256} {
		input := bytes.Repeat([]byte{byte(size)}, size)
		got := blake2bPersonalizedSum512(input, [16]byte{})
		want := blake2b.Sum512(input)
		if got != want {
			t.Fatalf("%d-byte digest does not match BLAKE2b-512", size)
		}
	}
}
