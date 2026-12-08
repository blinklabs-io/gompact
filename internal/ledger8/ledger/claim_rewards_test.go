// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

const rustClaimRewardsPayload = "04001d02" +
	"0c6e6574" +
	"0501" +
	"2b3bf2bf5950f32e742f0c678c235acfb444bc0a6c7ec8c3ef0e787259bcc726" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"148959f09f2948c7d4357504ebb365cfd2e0840a83e0591398c2eb82a239ba2" +
	"867555ec09d114666d11b3e9943f69e117c123ff5d0fe485f9debb49ca4428ffb" +
	"00"

const rustClaimRewardsSigningMessage = "6d69646e696768743a7369672d636c61696d5f726577617264735f" +
	"7472616e73616374696f6e3a05012b3bf2bf5950f32e742f0c678c235acf" +
	"b444bc0a6c7ec8c3ef0e787259bcc726000000000000000000000000000000" +
	"0000000000000000000000000000000000"

func TestClaimRewardsCodecRustVector(t *testing.T) {
	want := claimRewardsRustBytes(t)
	transaction, err := DecodeTaggedClaimRewardsTransaction(want)
	if err != nil {
		t.Fatalf("DecodeTaggedClaimRewardsTransaction(): %v", err)
	}
	if transaction.NetworkID != "net" ||
		transaction.Value.Low != 65 || transaction.Value.High != 0 ||
		transaction.Kind != RewardClaim {
		t.Fatalf("decoded transaction = %+v", transaction)
	}
	encoded, err := EncodeTaggedClaimRewardsTransaction(transaction)
	if err != nil {
		t.Fatalf("EncodeTaggedClaimRewardsTransaction(): %v", err)
	}
	if !bytes.Equal(encoded, want) {
		t.Fatalf("encoded = %x, want %x", encoded, want)
	}
	wantSigningMessage := decodeClaimHex(t, rustClaimRewardsSigningMessage)
	if got := transaction.SigningMessage(); !bytes.Equal(
		got,
		wantSigningMessage,
	) {
		t.Fatalf("SigningMessage() = %x, want %x", got, wantSigningMessage)
	}
}

func TestClaimRewardsCodecCardanoBridge(t *testing.T) {
	transaction, err := DecodeTaggedClaimRewardsTransaction(
		claimRewardsRustBytes(t),
	)
	if err != nil {
		t.Fatalf("decode reward transaction: %v", err)
	}
	transaction.Kind = CardanoBridgeClaim
	encoded, err := EncodeTaggedClaimRewardsTransaction(transaction)
	if err != nil {
		t.Fatalf("encode bridge transaction: %v", err)
	}
	decoded, err := DecodeTaggedClaimRewardsTransaction(encoded)
	if err != nil {
		t.Fatalf("decode bridge transaction: %v", err)
	}
	if decoded.Kind != CardanoBridgeClaim {
		t.Fatalf("Kind = %v, want %v", decoded.Kind, CardanoBridgeClaim)
	}
}

func TestClaimRewardsCodecRejectsMalformedEncoding(t *testing.T) {
	valid := claimRewardsRustBytes(t)
	tests := map[string][]byte{
		"wrong tag":      []byte("midnight:other:"),
		"no graph nodes": serialize.Tagged(claimRewardsTag, []byte{0}),
		"leaf has child": serialize.Tagged(
			claimRewardsTag,
			[]byte{4, 4, 0, 0},
		),
		"truncated":       valid[:len(valid)-1],
		"trailing graph":  append(append([]byte(nil), valid...), 0),
		"unknown kind":    mutateClaimByte(t, valid, -1, 2),
		"invalid network": mutateClaimByte(t, valid, 5, 0xff),
		"invalid owner": zeroClaimBytes(
			t,
			valid,
			10,
			ledgercrypto.SchnorrKeySize,
		),
		"invalid signature": fillClaimBytes(
			t,
			valid,
			10+ledgercrypto.SchnorrKeySize+coin.IdentifierSize,
			ledgercrypto.SchnorrKeySize,
			0xff,
		),
	}
	for name, encoded := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeTaggedClaimRewardsTransaction(encoded)
			if !errors.Is(err, ErrInvalidClaimRewardsTransaction) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestClaimRewardsCodecRejectsInvalidValues(t *testing.T) {
	valid, err := DecodeTaggedClaimRewardsTransaction(claimRewardsRustBytes(t))
	if err != nil {
		t.Fatalf("decode valid transaction: %v", err)
	}
	tests := map[string]ClaimRewardsTransaction{
		"network": func() ClaimRewardsTransaction {
			value := valid
			value.NetworkID = string([]byte{0xff})
			return value
		}(),
		"owner": func() ClaimRewardsTransaction {
			value := valid
			value.Owner = ledgercrypto.VerifyingKey{}
			return value
		}(),
		"kind": func() ClaimRewardsTransaction {
			value := valid
			value.Kind = ClaimKind(2)
			return value
		}(),
	}
	for name, transaction := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := EncodeTaggedClaimRewardsTransaction(transaction)
			if !errors.Is(err, ErrInvalidClaimRewardsTransaction) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func claimRewardsRustBytes(t *testing.T) []byte {
	t.Helper()
	return serialize.Tagged(
		claimRewardsTag,
		decodeClaimHex(t, rustClaimRewardsPayload),
	)
}

func decodeClaimHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return decoded
}

func mutateClaimByte(
	t *testing.T,
	encoded []byte,
	payloadOffset int,
	value byte,
) []byte {
	t.Helper()
	prefix := len("midnight:" + claimRewardsTag + ":")
	result := append([]byte(nil), encoded...)
	if payloadOffset < 0 {
		result[len(result)+payloadOffset] = value
	} else {
		result[prefix+payloadOffset] = value
	}
	return result
}

func zeroClaimBytes(
	t *testing.T,
	encoded []byte,
	payloadOffset int,
	length int,
) []byte {
	t.Helper()
	prefix := len("midnight:" + claimRewardsTag + ":")
	result := append([]byte(nil), encoded...)
	clear(result[prefix+payloadOffset : prefix+payloadOffset+length])
	return result
}

func fillClaimBytes(
	t *testing.T,
	encoded []byte,
	payloadOffset int,
	length int,
	value byte,
) []byte {
	t.Helper()
	prefix := len("midnight:" + claimRewardsTag + ":")
	result := append([]byte(nil), encoded...)
	for index := range length {
		result[prefix+payloadOffset+index] = value
	}
	return result
}
