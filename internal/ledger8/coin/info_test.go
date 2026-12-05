// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

const (
	rustUserCommitment = "3926c45203ae7870c095f2bffba226d3" +
		"501f7c3522fe24a2c12576576522fd81"
	rustContractCommitment = "50e0ccb16aeb665e4eac490f09f47896" +
		"2bb4048e7b37fae1b7035ba0124a168b"
	rustUserNullifier = "75ee3bfff0f3ccdaad5f1a0437df584e" +
		"40d4aaaf08c03aeb3cfb02c13f3420db"
	rustContractNullifier = "a0bc62f918ec5b0ddd20fa891056d5d7" +
		"27da47000c1badce2ec94500d70ac8c0"
)

func referenceInfo() Info {
	var result Info
	for index := range result.Nonce {
		result.Nonce[index] = byte(index)
		result.Type[index] = 0x40 + byte(index)
	}
	result.Value = Amount{
		Low:  0x8899aabbccddeeff,
		High: 0x0011223344556677,
	}
	return result
}

func TestInfoRustVectors(t *testing.T) {
	info := referenceInfo()
	var public PublicKey
	var secret SecretKey
	var contract ContractAddress
	for index := range public {
		public[index] = 0x80 + byte(index)
		secret[index] = 0xa0 + byte(index)
		contract[index] = 0x20 + byte(index)
	}
	tests := []struct {
		name string
		got  [IdentifierSize]byte
		want string
	}{
		{
			name: "user commitment",
			got: [IdentifierSize]byte(
				info.Commitment(NewUserRecipient(public)),
			),
			want: rustUserCommitment,
		},
		{
			name: "contract commitment",
			got: [IdentifierSize]byte(
				info.Commitment(NewContractRecipient(contract)),
			),
			want: rustContractCommitment,
		},
		{
			name: "user nullifier",
			got:  [IdentifierSize]byte(info.Nullifier(NewUserSender(secret))),
			want: rustUserNullifier,
		},
		{
			name: "contract nullifier",
			got: [IdentifierSize]byte(
				info.Nullifier(NewContractSender(contract)),
			),
			want: rustContractNullifier,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := hex.EncodeToString(test.got[:]); got != test.want {
				t.Fatalf("identifier = %s, want %s", got, test.want)
			}
		})
	}
	encoded, err := info.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}
	decoded, err := ParseInfo(encoded)
	if err != nil {
		t.Fatalf("ParseInfo() error = %v", err)
	}
	if decoded != info {
		t.Fatalf("decoded = %#v, want %#v", decoded, info)
	}
}

func TestQualifiedInfoRoundTrip(t *testing.T) {
	info := referenceInfo()
	qualified := info.Qualify(0x0123456789abcdef)
	encoded, err := qualified.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}
	if len(encoded) != QualifiedInfoSize {
		t.Fatalf(
			"encoded length = %d, want %d",
			len(encoded),
			QualifiedInfoSize,
		)
	}
	decoded, err := ParseQualifiedInfo(encoded)
	if err != nil {
		t.Fatalf("ParseQualifiedInfo() error = %v", err)
	}
	if decoded != qualified {
		t.Fatalf("decoded = %#v, want %#v", decoded, qualified)
	}
	for _, data := range [][]byte{encoded[:len(encoded)-1], append(encoded, 0)} {
		if _, err := ParseQualifiedInfo(data); !errors.Is(err, ErrInvalidInfo) {
			t.Fatalf("ParseQualifiedInfo(%d bytes) error = %v", len(data), err)
		}
	}
}

func TestNewInfoEntropy(t *testing.T) {
	wantNonce := bytes.Repeat([]byte{0x42}, IdentifierSize)
	info, err := NewInfo(
		bytes.NewReader(wantNonce),
		Amount{Low: 7},
		ShieldedTokenType{1},
	)
	if err != nil {
		t.Fatalf("NewInfo() error = %v", err)
	}
	if !bytes.Equal(info.Nonce[:], wantNonce) {
		t.Fatalf("nonce = %x, want %x", info.Nonce, wantNonce)
	}
	for _, reader := range []io.Reader{nil, bytes.NewReader(nil)} {
		if _, err := NewInfo(reader, Amount{}, ShieldedTokenType{}); !errors.Is(
			err,
			ErrInvalidInfo,
		) {
			t.Fatalf("NewInfo() error = %v", err)
		}
	}
}

func TestSenderRecipient(t *testing.T) {
	secret := SecretKey{0: 1, 31: 2}
	user := NewUserSender(secret).Recipient()
	if got, ok := user.User(); !ok || got != secret.PublicKey() {
		t.Fatalf("user recipient = %x, %v", got, ok)
	}
	contract := ContractAddress{0: 3, 31: 4}
	contractRecipient := NewContractSender(contract).Recipient()
	if got, ok := contractRecipient.Contract(); !ok || got != contract {
		t.Fatalf("contract recipient = %x, %v", got, ok)
	}
}

func TestInfoEvolveFrom(t *testing.T) {
	info := referenceInfo()
	domain := []byte("coin-evolution")
	amount := Amount{Low: 17, High: 19}
	tokenType := ShieldedTokenType{0: 23, 31: 29}
	evolved, err := info.EvolveFrom(domain, amount, tokenType)
	if err != nil {
		t.Fatalf("EvolveFrom() error = %v", err)
	}
	domainField, err := ledgercrypto.FieldFromLittleEndian(domain)
	if err != nil {
		t.Fatalf("FieldFromLittleEndian() error = %v", err)
	}
	wantNonce := ledgercrypto.UpgradeTransientHash(
		ledgercrypto.PoseidonHash2(
			domainField,
			ledgercrypto.DegradePersistentHash(
				[IdentifierSize]byte(info.Nonce),
			),
		),
	)
	if evolved.Nonce != Nonce(wantNonce) ||
		evolved.Value != amount ||
		evolved.Type != tokenType {
		t.Fatalf("EvolveFrom() = %#v", evolved)
	}
	if evolved.Nonce[31] != 0 {
		t.Fatalf("evolved nonce final byte = %d, want 0", evolved.Nonce[31])
	}
	if evolved.Nonce == info.Nonce {
		t.Fatal("EvolveFrom() did not change nonce")
	}
}

func TestInfoEvolveFromRejectsInvalidDomain(t *testing.T) {
	tooLong := make([]byte, 33)
	modulus := []byte{
		0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
		0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
		0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33,
		0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x73,
	}
	for _, domain := range [][]byte{tooLong, modulus} {
		if _, err := referenceInfo().EvolveFrom(
			domain,
			Amount{},
			ShieldedTokenType{},
		); !errors.Is(err, ErrInvalidInfo) {
			t.Fatalf("EvolveFrom(%x) error = %v", domain, err)
		}
	}
}
