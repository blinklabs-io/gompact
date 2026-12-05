// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const rustCoinCiphertext = "22fbe047e9dacd6657a9dcf9580391da" +
	"28a6507c51754eae24ee4c1d55c98d0b" +
	"73ec933076e72e2c820ffd220082b218c854c5f173d7d8b8e820c0ad8f9ea8485b" +
	"7366b3743ced3230a4460ff487ad961c4f7b0002b2adc5d90a523e1d6759e0d55c" +
	"730d0bb2743b1af9fe840d8c0840789cb0371c84631b8238bb3e0f47cfd7166e03" +
	"73d8402bb3f027dea8f53d30e73addc62052ddb7ecee23cc77fc90e66f4647c33a" +
	"736b72f9d2f90fd00ac2e12cd864c6b95716912121ba6b2530a57e244baea7bb33" +
	"739c0c3b6090bfcf7f1e7b258a77d87e6a47317c9aca1932b4a114febe788d5036"

func TestCoinCiphertextRustVector(t *testing.T) {
	info := referenceCoinInfo()
	uniform := [64]byte{}
	for index := range uniform {
		uniform[index] = 1
	}
	secret := ledgercrypto.EncryptionSecretKeyFromUniform(uniform)
	ephemeral, err := hex.DecodeString(
		"573df1f3c85a522c915903b40f9f4478" +
			"3f7b78dd5b97c6af7b6ac3dbd5fe2706",
	)
	if err != nil {
		t.Fatalf("decode ephemeral scalar: %v", err)
	}
	ciphertext, err := EncryptCoin(
		bytes.NewReader(ephemeral),
		info,
		secret.PublicKey(),
	)
	if err != nil {
		t.Fatalf("EncryptCoin(): %v", err)
	}
	encoded, err := ciphertext.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(): %v", err)
	}
	if got := hex.EncodeToString(encoded); got != rustCoinCiphertext {
		t.Fatalf("ciphertext = %s, want %s", got, rustCoinCiphertext)
	}
	if got := fieldHex(ciphertext.Binding()); got !=
		"2b0b5372660a1682683a85ad5f45c44e5e03552f58452c7913b6e54588655c19" {
		t.Fatalf("ciphertext binding = %s", got)
	}
	decoded, err := ParseCoinCiphertext(encoded)
	if err != nil {
		t.Fatalf("ParseCoinCiphertext(): %v", err)
	}
	decrypted, err := decoded.Decrypt(secret)
	if err != nil || decrypted != info {
		t.Fatalf("Decrypt() = %#v, %v", decrypted, err)
	}
	roundTrip, err := decoded.MarshalBinary()
	if err != nil || !bytes.Equal(roundTrip, encoded) {
		t.Fatalf("ciphertext round trip = %x, %v", roundTrip, err)
	}
}

func TestCoinCiphertextRejectsMalformed(t *testing.T) {
	encoded, err := hex.DecodeString(rustCoinCiphertext)
	if err != nil {
		t.Fatalf("decode reference ciphertext: %v", err)
	}
	for _, malformed := range [][]byte{
		nil,
		encoded[:len(encoded)-1],
		append(append([]byte{}, encoded...), 0),
	} {
		if _, err := ParseCoinCiphertext(malformed); !errors.Is(
			err,
			ErrInvalidCoinCiphertext,
		) {
			t.Fatalf("ParseCoinCiphertext(%x) error = %v", malformed, err)
		}
	}
	identity := ledgercrypto.JubjubIdentity()
	identityCiphertext := CoinCiphertext{challenge: identity}
	if _, err := identityCiphertext.Decrypt(ledgercrypto.EncryptionSecretKey{}); !errors.Is(
		err,
		ErrInvalidCoinCiphertext,
	) {
		t.Fatalf("identity ciphertext error = %v", err)
	}
}

func referenceCoinInfo() coin.Info {
	var nonce coin.Nonce
	var tokenType coin.ShieldedTokenType
	for index := range nonce {
		nonce[index] = byte(index)
		tokenType[index] = byte(index + 32)
	}
	return coin.Info{
		Nonce: nonce,
		Type:  tokenType,
		Value: coin.Amount{
			Low:  0x99aabbccddeeff00,
			High: 0x1122334455667788,
		},
	}
}

func fieldHex(value blsfr.Element) string {
	encoded := make([]byte, blsfr.Bytes)
	copy(encoded, ledgercrypto.FieldLittleEndian(value))
	return hex.EncodeToString(encoded)
}
