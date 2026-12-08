// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestOutputInstructionUnshieldedRustVector(t *testing.T) {
	const (
		encodedHex = "2fffeeddccbbaa998877665544332211" +
			"22222222222222222222222222222222" +
			"22222222222222222222222222222222" +
			"33333333333333333333333333333333" +
			"33333333333333333333333333333333"
		hashDataHex = "6d69646e696768743a686173682d6f75747075742d" +
			"696e737472756374696f6e2d756e736869656c6465643a" +
			"11111111111111111111111111111111" +
			"11111111111111111111111111111111" + encodedHex
		intentHashHex = "d17d91284e8ffe07bceef4e8f58b4e1f" +
			"329ca6fed4bc8de5ff22b7db05bfdc31"
	)
	var nonce coin.Nonce
	for index := range nonce {
		nonce[index] = 0x33
	}
	value := OutputInstructionUnshielded{
		Amount: coin.Amount{
			Low:  0x8899aabbccddeeff,
			High: 0x0011223344556677,
		},
		TargetAddress: filledUserAddress(0x22),
		Nonce:         nonce,
	}
	encoded, err := value.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(): %v", err)
	}
	if got := hex.EncodeToString(encoded); got != encodedHex {
		t.Fatalf("encoding = %s, want %s", got, encodedHex)
	}
	decoded, err := ParseOutputInstructionUnshielded(encoded)
	if err != nil {
		t.Fatalf("ParseOutputInstructionUnshielded(): %v", err)
	}
	if decoded != value {
		t.Fatalf("decoded value = %#v, want %#v", decoded, value)
	}

	tokenType := filledUnshieldedTokenType(0x11)
	if got := hex.EncodeToString(value.HashData(tokenType)); got != hashDataHex {
		t.Fatalf("hash data = %s, want %s", got, hashDataHex)
	}
	hash := value.IntentHash(tokenType)
	if got := hex.EncodeToString(hash[:]); got != intentHashHex {
		t.Fatalf("intent hash = %s, want %s", got, intentHashHex)
	}
}

func TestOutputInstructionUnshieldedScaleAmounts(t *testing.T) {
	testCases := []struct {
		name      string
		amount    coin.Amount
		prefixHex string
	}{
		{name: "zero", prefixHex: "00"},
		{
			name:      "one byte maximum",
			amount:    coin.Amount{Low: 63},
			prefixHex: "fc",
		},
		{
			name:      "two byte minimum",
			amount:    coin.Amount{Low: 64},
			prefixHex: "0101",
		},
		{
			name:      "four byte minimum",
			amount:    coin.Amount{Low: 16384},
			prefixHex: "02000100",
		},
		{
			name:      "large",
			amount:    coin.Amount{High: 1},
			prefixHex: "17000000000000000001",
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			value := OutputInstructionUnshielded{Amount: test.amount}
			encoded, err := value.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary(): %v", err)
			}
			if got := hex.EncodeToString(encoded); !strings.HasPrefix(
				got,
				test.prefixHex,
			) {
				t.Fatalf("encoding = %s, want prefix %s", got, test.prefixHex)
			}
			decoded, err := ParseOutputInstructionUnshielded(encoded)
			if err != nil {
				t.Fatalf("ParseOutputInstructionUnshielded(): %v", err)
			}
			if decoded != value {
				t.Fatalf("decoded value = %#v, want %#v", decoded, value)
			}
		})
	}
}

func TestOutputInstructionUnshieldedRejectsMalformedEncoding(t *testing.T) {
	valid, err := (OutputInstructionUnshielded{}).MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(): %v", err)
	}
	testCases := [][]byte{
		nil,
		valid[:len(valid)-1],
		append(valid, 0),
		append([]byte{1, 0}, make([]byte, coin.IdentifierSize*2)...),
		append(
			[]byte{0x37},
			append(make([]byte, coin.AmountSize), 1)...,
		),
	}
	for _, data := range testCases {
		if _, err := ParseOutputInstructionUnshielded(data); !errors.Is(
			err,
			ErrInvalidUnshieldedOutputInstruction,
		) {
			t.Fatalf(
				"ParseOutputInstructionUnshielded(%x) error = %v",
				data,
				err,
			)
		}
	}
}
