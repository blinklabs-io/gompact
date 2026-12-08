// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestDustUpdateSystemTransactionRustVector(t *testing.T) {
	want := dustUpdateSystemTransactionRustBytes(t)
	firstOwner := DustPublicKey{3}
	secondOwner := DustPublicKey{4}
	firstNonce := DustInitialNonce{}
	secondNonce := DustInitialNonce{}
	copy(firstNonce[:], bytes.Repeat([]byte{0x11}, len(firstNonce)))
	copy(secondNonce[:], bytes.Repeat([]byte{0x22}, len(secondNonce)))
	transaction := CNightGeneratesDustUpdateSystemTransaction{
		Events: []DustUpdateEvent{
			{
				Value:  coin.AmountFromUint64(5),
				Owner:  firstOwner,
				Time:   7,
				Action: CreateDustUpdate,
				Nonce:  firstNonce,
			},
			{
				Value:  coin.AmountFromUint64(9),
				Owner:  secondOwner,
				Time:   11,
				Action: DestroyDustUpdate,
				Nonce:  secondNonce,
			},
		},
	}
	got, err := EncodeTaggedCNightGeneratesDustUpdateSystemTransaction(
		transaction,
	)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("encoded = %x, want %x", got, want)
	}
	decoded, err := DecodeTaggedCNightGeneratesDustUpdateSystemTransaction(want)
	if err != nil {
		t.Fatalf("decode Rust vector: %v", err)
	}
	if !reflect.DeepEqual(decoded, transaction) {
		t.Fatalf("decoded = %#v, want %#v", decoded, transaction)
	}
}

func TestDustUpdateSystemTransactionRejectsMalformed(t *testing.T) {
	valid := dustUpdateSystemTransactionRustBytes(t)
	prefix := len("midnight:" + systemTransactionTag + ":")
	invalidAction := append([]byte(nil), valid...)
	invalidAction[prefix+5] = 2
	nonCanonicalValue := append([]byte(nil), valid[:prefix+2]...)
	nonCanonicalValue = append(nonCanonicalValue, 0x15, 0)
	nonCanonicalValue = append(nonCanonicalValue, valid[prefix+3:]...)
	tests := [][]byte{
		nil,
		valid[:len(valid)-1],
		append(append([]byte(nil), valid...), 0),
		append([]byte("midnight:system-transaction[v5]:"), valid[prefix:]...),
		mutateSystemTransactionByte(valid, prefix, 5),
		invalidAction,
		nonCanonicalValue,
	}
	for _, test := range tests {
		if _, err := DecodeTaggedCNightGeneratesDustUpdateSystemTransaction(test); !errors.Is(
			err,
			ErrInvalidDustUpdateSystemTransaction,
		) {
			t.Fatalf("decode %x error = %v", test, err)
		}
	}
}

func dustUpdateSystemTransactionRustBytes(t *testing.T) []byte {
	t.Helper()
	prefix, err := hex.DecodeString(
		"6d69646e696768743a73797374656d2d7472616e73616374696f6e5b76365d3a" +
			"0608140c1c00",
	)
	if err != nil {
		t.Fatalf("decode Rust vector prefix: %v", err)
	}
	result := append(prefix, bytes.Repeat([]byte{0x11}, 32)...)
	second, err := hex.DecodeString("24102c01")
	if err != nil {
		t.Fatalf("decode Rust vector second event: %v", err)
	}
	result = append(result, second...)
	return append(result, bytes.Repeat([]byte{0x22}, 32)...)
}

func TestDustUpdateSystemTransactionRejectsInvalidValues(t *testing.T) {
	invalidKey := DustPublicKey{}
	for index := range invalidKey {
		invalidKey[index] = 0xff
	}
	tests := []DustUpdateEvent{
		{Owner: invalidKey, Action: CreateDustUpdate},
		{Action: DustUpdateAction(2)},
	}
	for _, event := range tests {
		_, err := EncodeTaggedCNightGeneratesDustUpdateSystemTransaction(
			CNightGeneratesDustUpdateSystemTransaction{
				Events: []DustUpdateEvent{event},
			},
		)
		if !errors.Is(err, ErrInvalidDustUpdateSystemTransaction) {
			t.Fatalf("event %#v error = %v", event, err)
		}
	}
}
