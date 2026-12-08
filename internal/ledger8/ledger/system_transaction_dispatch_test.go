// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

func TestSystemTransactionDispatch(t *testing.T) {
	testCases := []SystemTransaction{
		OverwriteParametersSystemTransaction{
			Parameters: InitialLedgerParameters(),
		},
		DistributeNightSystemTransaction{
			Kind:    RewardClaim,
			Outputs: []OutputInstructionUnshielded{},
		},
		PayBlockRewardsToTreasurySystemTransaction{},
		PayFromTreasuryShieldedSystemTransaction{
			Outputs: []OutputInstructionShielded{},
		},
		PayFromTreasuryUnshieldedSystemTransaction{
			Outputs: []OutputInstructionUnshielded{},
		},
		DistributeReserveSystemTransaction{},
		CNightGeneratesDustUpdateSystemTransaction{
			Events: []DustUpdateEvent{},
		},
	}
	for _, transaction := range testCases {
		t.Run(reflect.TypeOf(transaction).Name(), func(t *testing.T) {
			encoded, err := EncodeTaggedSystemTransaction(transaction)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			decoded, err := DecodeTaggedSystemTransaction(encoded)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !reflect.DeepEqual(decoded, transaction) {
				t.Fatalf("decoded = %#v, want %#v", decoded, transaction)
			}
			reencoded, err := EncodeTaggedSystemTransaction(decoded)
			if err != nil {
				t.Fatalf("re-encode: %v", err)
			}
			if !bytes.Equal(reencoded, encoded) {
				t.Fatalf("re-encoded = %x, want %x", reencoded, encoded)
			}
			pointer := reflect.New(reflect.TypeOf(transaction))
			pointer.Elem().Set(reflect.ValueOf(transaction))
			pointerEncoded, err := EncodeTaggedSystemTransaction(
				pointer.Interface().(SystemTransaction),
			)
			if err != nil {
				t.Fatalf("encode pointer: %v", err)
			}
			if !bytes.Equal(pointerEncoded, encoded) {
				t.Fatalf(
					"pointer encoding = %x, want %x",
					pointerEncoded,
					encoded,
				)
			}
		})
	}
}

func TestSystemTransactionDispatchRejectsUnsupportedVariants(t *testing.T) {
	for _, variant := range []byte{7} {
		encoded := serialize.Tagged(systemTransactionTag, []byte{variant})
		_, err := DecodeTaggedSystemTransaction(encoded)
		if !errors.Is(err, ErrInvalidSystemTransaction) ||
			!errors.Is(err, ErrUnsupportedSystemTransaction) {
			t.Fatalf("variant %d error = %v", variant, err)
		}
	}
}

func TestSystemTransactionDispatchRejectsMalformed(t *testing.T) {
	testCases := [][]byte{
		nil,
		[]byte("midnight:wrong:"),
		serialize.Tagged(systemTransactionTag, []byte{}),
	}
	for _, testCase := range testCases {
		_, err := DecodeTaggedSystemTransaction(testCase)
		if !errors.Is(err, ErrInvalidSystemTransaction) {
			t.Fatalf("decode %x error = %v", testCase, err)
		}
	}
	var transaction SystemTransaction
	_, err := EncodeTaggedSystemTransaction(transaction)
	if !errors.Is(err, ErrInvalidSystemTransaction) ||
		!errors.Is(err, ErrUnsupportedSystemTransaction) {
		t.Fatalf("nil encode error = %v", err)
	}
	var nilTransaction *DistributeNightSystemTransaction
	_, err = EncodeTaggedSystemTransaction(nilTransaction)
	if !errors.Is(err, ErrInvalidSystemTransaction) ||
		!errors.Is(err, ErrUnsupportedSystemTransaction) {
		t.Fatalf("typed nil encode error = %v", err)
	}
}
