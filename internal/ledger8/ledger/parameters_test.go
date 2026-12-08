// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

const initialLedgerParametersRustVector = "6d69646e696768743a6c65646765722d706172616d65746572735b76355d3a" +
	"068b0300008a523d003a6d3d004a8327009e362e00a24b260092c12d002e" +
	"9b230026ae6100864a2c004a6952005ee116009ebd310072bb3b00e69e3300" +
	"0e6a3300c2e32f0072ac2f006a143300d2770900000e33130000ca126f00" +
	"00368b12000416422500ae190100c2702f00fe1023006a8017003ce2691700" +
	"389eda3100aade3100da23260082630e00e6c85f01ba880e001efe2c0002" +
	"f10800ba650e000a623d003a020f001a592d00ee371300202e5103000cfa" +
	"c34000428c4000d6504e00f906e6f64e00fd066a7b8500b112ad16b2f0a" +
	"0001123629a3800823d4b00009afa460c3e6e9a000122fa993800a21a6c" +
	"0000562e440cfa3d5e000ecc1b00c6b14100e2991b003619f100592a0d0c" +
	"babdcd0000c549aa93d5004a622401f92d002aadda0000ad5142be00011e" +
	"41e700d12901163eb6b90000d55e72c1cf0066d91a01252ecd1b9ee6c700" +
	"00696126a6fe005294dd02d1136eb64800cabcb4000096533b0c62fef901" +
	"66cfe9020522c6ed43000af4ae00005a7a3c0c5e38f901e23c0400da82" +
	"2b0e1d06fadf7b2a03896519cb07010e345b0126fcc900eef345380e2d0e" +
	"00f6d748144e25970c4aa29704da2a3000ced095fb0a87df0500c6fc9909" +
	"02127a0002fd431410000284d71700000200400002127a000700d6117e0307" +
	"0010a5d4e8070010a5d4e802350c00420d030002093d0000000000000000" +
	"8000000000000000000700f2052a012d81302a0000000000000000000000" +
	"00000000000000000000000a000000000000000000000000000000010000" +
	"000000000000000000000000000100000000000000000000000000000001" +
	"0000000000000000000000000000000100000000000000100e0000000000" +
	"000000000000000000000000000000004000000000000000000000000000" +
	"0000006400000000000000d107a10f"

func TestInitialLedgerParametersRustVector(t *testing.T) {
	want, err := hex.DecodeString(initialLedgerParametersRustVector)
	if err != nil {
		t.Fatalf("decode Rust vector: %v", err)
	}
	parameters := InitialLedgerParameters()
	if got := EncodeTaggedLedgerParameters(parameters); !bytes.Equal(
		got,
		want,
	) {
		limit := min(len(got), len(want))
		for index := range limit {
			if got[index] != want[index] {
				t.Fatalf(
					"encoded parameters differ at byte %d: got %x, want %x (lengths %d and %d)",
					index,
					got[index],
					want[index],
					len(got),
					len(want),
				)
			}
		}
		t.Fatalf(
			"encoded parameter length = %d, want %d",
			len(got),
			len(want),
		)
	}
	decoded, err := DecodeTaggedLedgerParameters(want)
	if err != nil {
		t.Fatalf("decode Rust vector: %v", err)
	}
	if decoded != parameters {
		t.Fatalf("decoded parameters differ from initial parameters")
	}
}

func TestLedgerParametersRejectMalformedEncoding(t *testing.T) {
	valid, err := hex.DecodeString(initialLedgerParametersRustVector)
	if err != nil {
		t.Fatalf("decode Rust vector: %v", err)
	}
	tagLength := len("midnight:" + ledgerParametersTag + ":")
	nonCanonical := append([]byte(nil), valid...)
	copy(nonCanonical[tagLength:tagLength+4], []byte{0xfe, 0, 0, 0})
	tests := [][]byte{
		nil,
		valid[:len(valid)-1],
		append(append([]byte(nil), valid...), 0),
		append([]byte("midnight:ledger-parameters[v4]:"), valid[tagLength:]...),
		nonCanonical,
	}
	for _, test := range tests {
		if _, err := DecodeTaggedLedgerParameters(test); !errors.Is(
			err,
			ErrInvalidLedgerParameters,
		) {
			t.Fatalf("DecodeTaggedLedgerParameters(%x) error = %v", test, err)
		}
	}
}

func TestFixedPointAndDurationRepresentations(t *testing.T) {
	half, err := NewFixedPoint(1, 2)
	if err != nil {
		t.Fatalf("construct half: %v", err)
	}
	if half[7] != 0x80 || !bytes.Equal(half[:7], make([]byte, 7)) ||
		!bytes.Equal(half[8:], make([]byte, 8)) {
		t.Fatalf("half representation = %x", half)
	}
	if _, err := NewFixedPoint(1, 0); !errors.Is(
		err,
		ErrInvalidLedgerParameters,
	) {
		t.Fatalf("zero denominator error = %v", err)
	}
	negative := DurationFromSeconds(-1)
	if !bytes.Equal(negative[:], bytes.Repeat([]byte{0xff}, len(negative))) {
		t.Fatalf("negative duration representation = %x", negative)
	}
}
