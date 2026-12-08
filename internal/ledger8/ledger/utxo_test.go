// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

func TestUTXOWireVectors(t *testing.T) {
	const (
		valueHex = "330102030405060708090a0b0c0d0e0f10"
		ownerHex = "11111111111111111111111111111111" +
			"11111111111111111111111111111111"
		typeHex = "22222222222222222222222222222222" +
			"22222222222222222222222222222222"
		intentHex = "33333333333333333333333333333333" +
			"33333333333333333333333333333333"
		outputNoHex = "0311223344"
	)
	value := UTXO{
		Value: coin.Amount{
			Low:  0x0807060504030201,
			High: 0x100f0e0d0c0b0a09,
		},
		Owner:      filledUserAddress(0x11),
		Type:       filledUnshieldedTokenType(0x22),
		IntentHash: filledIntentHash(0x33),
		OutputNo:   0x44332211,
	}
	testBinaryRoundTrip(
		t,
		"UTXO",
		value,
		valueHex+ownerHex+typeHex+intentHex+outputNoHex,
		func(data []byte) (UTXO, error) { return ParseUTXO(data) },
		func(value UTXO) ([]byte, error) { return value.MarshalBinary() },
	)

	output := value.Output()
	testBinaryRoundTrip(
		t,
		"UTXOOutput",
		output,
		valueHex+ownerHex+typeHex,
		func(data []byte) (UTXOOutput, error) { return ParseUTXOOutput(data) },
		func(value UTXOOutput) ([]byte, error) { return value.MarshalBinary() },
	)
}

func TestUTXOSpendWireVector(t *testing.T) {
	const defaultRustVerifyingKey = "2b3bf2bf5950f32e742f0c678c235acf" +
		"b444bc0a6c7ec8c3ef0e787259bcc726"
	keyBytes, err := hex.DecodeString(defaultRustVerifyingKey)
	if err != nil {
		t.Fatalf("DecodeString(): %v", err)
	}
	key, err := ledgercrypto.ParseVerifyingKey(keyBytes)
	if err != nil {
		t.Fatalf("ParseVerifyingKey(): %v", err)
	}
	spend := UTXOSpend{
		Value: coin.Amount{
			Low:  0x0807060504030201,
			High: 0x100f0e0d0c0b0a09,
		},
		Owner:      key,
		Type:       filledUnshieldedTokenType(0x22),
		IntentHash: filledIntentHash(0x33),
		OutputNo:   0x44332211,
	}
	wantHex := "330102030405060708090a0b0c0d0e0f10" +
		defaultRustVerifyingKey +
		strings.Repeat("22", coin.IdentifierSize) +
		strings.Repeat("33", IntentHashSize) +
		"0311223344"
	testBinaryRoundTrip(
		t,
		"UTXOSpend",
		spend,
		wantHex,
		func(data []byte) (UTXOSpend, error) { return ParseUTXOSpend(data) },
		func(value UTXOSpend) ([]byte, error) { return value.MarshalBinary() },
	)

	utxo := spend.UTXO()
	if utxo.Value != spend.Value || utxo.Type != spend.Type ||
		utxo.IntentHash != spend.IntentHash || utxo.OutputNo != spend.OutputNo ||
		utxo.Owner != coin.UserAddressFromVerifyingKey(key) {
		t.Fatalf("UTXO() = %#v", utxo)
	}
}

func TestTimestampAndMetadataWireVector(t *testing.T) {
	timestamp := Timestamp(0x8877665544332211)
	encoded, err := timestamp.MarshalBinary()
	if err != nil {
		t.Fatalf("Timestamp.MarshalBinary(): %v", err)
	}
	if got := hex.EncodeToString(encoded); got != "131122334455667788" {
		t.Fatalf("timestamp encoding = %s", got)
	}
	decoded, err := ParseTimestamp(encoded)
	if err != nil {
		t.Fatalf("ParseTimestamp(): %v", err)
	}
	if decoded != timestamp || decoded.Seconds() != uint64(timestamp) {
		t.Fatalf("timestamp = %#x", decoded)
	}

	metadata := UTXOMetadata{CreationTime: timestamp}
	metadataEncoded, err := metadata.MarshalBinary()
	if err != nil {
		t.Fatalf("UTXOMetadata.MarshalBinary(): %v", err)
	}
	decodedMetadata, err := ParseUTXOMetadata(metadataEncoded)
	if err != nil {
		t.Fatalf("ParseUTXOMetadata(): %v", err)
	}
	if decodedMetadata != metadata {
		t.Fatalf("metadata = %#v, want %#v", decodedMetadata, metadata)
	}

	intentHash := filledIntentHash(0x44)
	intentEncoded, err := intentHash.MarshalBinary()
	if err != nil {
		t.Fatalf("IntentHash.MarshalBinary(): %v", err)
	}
	decodedIntent, err := ParseIntentHash(intentEncoded)
	if err != nil {
		t.Fatalf("ParseIntentHash(): %v", err)
	}
	if decodedIntent != intentHash {
		t.Fatalf("intent hash = %x, want %x", decodedIntent, intentHash)
	}
}

func TestUTXOWireTypesRejectMalformedEncodings(t *testing.T) {
	_, verifyingKey := testUnshieldedKey(t, 3)
	testCases := []struct {
		name    string
		encoded []byte
		parse   func([]byte) error
	}{
		{
			name:    "UTXO",
			encoded: mustMarshalBinary(t, UTXO{}),
			parse: func(data []byte) error {
				_, err := ParseUTXO(data)
				return err
			},
		},
		{
			name:    "output",
			encoded: mustMarshalBinary(t, UTXOOutput{}),
			parse: func(data []byte) error {
				_, err := ParseUTXOOutput(data)
				return err
			},
		},
		{
			name:    "spend",
			encoded: mustMarshalBinary(t, UTXOSpend{Owner: verifyingKey}),
			parse: func(data []byte) error {
				_, err := ParseUTXOSpend(data)
				return err
			},
		},
		{
			name:    "metadata",
			encoded: mustMarshalBinary(t, UTXOMetadata{}),
			parse: func(data []byte) error {
				_, err := ParseUTXOMetadata(data)
				return err
			},
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			malformed := [][]byte{
				test.encoded[:len(test.encoded)-1],
				append(append([]byte(nil), test.encoded...), 0),
			}
			for _, data := range malformed {
				if err := test.parse(data); !errors.Is(
					err,
					ErrInvalidUTXO,
				) {
					t.Fatalf("parse %x error = %v", data, err)
				}
			}
		})
	}

	invalidSpend := mustMarshalBinary(t, UTXOSpend{})
	if _, err := ParseUTXOSpend(invalidSpend); !errors.Is(
		err,
		ErrInvalidUTXO,
	) {
		t.Fatalf("invalid owner error = %v", err)
	}
	if _, err := ParseIntentHash(make([]byte, IntentHashSize-1)); !errors.Is(
		err,
		ErrInvalidIntentHash,
	) {
		t.Fatalf("short intent hash error = %v", err)
	}
	for _, data := range [][]byte{nil, {1, 0}, {0, 0}} {
		if _, err := ParseTimestamp(data); !errors.Is(
			err,
			ErrInvalidTimestamp,
		) {
			t.Fatalf("ParseTimestamp(%x) error = %v", data, err)
		}
	}

	nonCanonicalAmount := append(
		[]byte{1, 0},
		make([]byte, coin.IdentifierSize*2)...,
	)
	if _, err := ParseUTXOOutput(nonCanonicalAmount); !errors.Is(
		err,
		ErrInvalidUTXO,
	) {
		t.Fatalf("non-canonical amount error = %v", err)
	}
	overflowAmount := append(
		[]byte{0x37},
		append(make([]byte, coin.AmountSize), 1)...,
	)
	if _, err := ParseUTXOOutput(overflowAmount); !errors.Is(
		err,
		ErrInvalidUTXO,
	) {
		t.Fatalf("overflow amount error = %v", err)
	}
	validUTXO := mustMarshalBinary(t, UTXO{})
	nonCanonicalOutputNo := append(
		append([]byte(nil), validUTXO[:len(validUTXO)-1]...),
		1,
		0,
	)
	if _, err := ParseUTXO(nonCanonicalOutputNo); !errors.Is(
		err,
		ErrInvalidUTXO,
	) {
		t.Fatalf("non-canonical output number error = %v", err)
	}
}

type binaryMarshaler interface {
	MarshalBinary() ([]byte, error)
}

func mustMarshalBinary(t *testing.T, value binaryMarshaler) []byte {
	t.Helper()
	encoded, err := value.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(): %v", err)
	}
	return encoded
}

func testBinaryRoundTrip[T comparable](
	t *testing.T,
	name string,
	want T,
	wantHex string,
	parse func([]byte) (T, error),
	marshal func(T) ([]byte, error),
) {
	t.Helper()
	encoded, err := marshal(want)
	if err != nil {
		t.Fatalf("%s MarshalBinary(): %v", name, err)
	}
	if got := hex.EncodeToString(encoded); got != wantHex {
		t.Fatalf("%s encoding = %s, want %s", name, got, wantHex)
	}
	decoded, err := parse(encoded)
	if err != nil {
		t.Fatalf("Parse%s(): %v", name, err)
	}
	if decoded != want {
		t.Fatalf("Parse%s() = %#v, want %#v", name, decoded, want)
	}
}

func filledUserAddress(value byte) coin.UserAddress {
	var result coin.UserAddress
	for index := range result {
		result[index] = value
	}
	return result
}

func filledUnshieldedTokenType(value byte) coin.UnshieldedTokenType {
	var result coin.UnshieldedTokenType
	for index := range result {
		result[index] = value
	}
	return result
}

func filledIntentHash(value byte) IntentHash {
	var result IntentHash
	for index := range result {
		result[index] = value
	}
	return result
}
