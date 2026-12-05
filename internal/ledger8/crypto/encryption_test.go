// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const rustEncryptionSecret = "821a613e017efce05a2db7e75533ae42" +
	"87c7b0c7aa1c8c484d829294f79bf301"

const rustEncryptionPublic = "78c96dba2beabb2f949b7821c67f1b8b" +
	"8ce8cc2131c441ae1d47b94f2300749f"

const rustEncryptionChallenge = "22fbe047e9dacd6657a9dcf9580391da" +
	"28a6507c51754eae24ee4c1d55c98d0b"

func TestFieldEncryptionRustVector(t *testing.T) {
	uniform := [64]byte{}
	for index := range uniform {
		uniform[index] = 1
	}
	secret := EncryptionSecretKeyFromUniform(uniform)
	secretBytes := secret.Bytes()
	if got := hex.EncodeToString(secretBytes[:]); got != rustEncryptionSecret {
		t.Fatalf("secret = %s, want %s", got, rustEncryptionSecret)
	}
	public := secret.PublicKey()
	publicBytes := public.Bytes()
	if got := hex.EncodeToString(publicBytes[:]); got != rustEncryptionPublic {
		t.Fatalf("public = %s, want %s", got, rustEncryptionPublic)
	}

	ephemeral, err := hex.DecodeString(
		"573df1f3c85a522c915903b40f9f4478" +
			"3f7b78dd5b97c6af7b6ac3dbd5fe2706",
	)
	if err != nil {
		t.Fatalf("decode ephemeral scalar: %v", err)
	}
	plaintext := []blsfr.Element{
		blsfr.NewElement(3),
		blsfr.NewElement(5),
		blsfr.NewElement(7),
	}
	ciphertext, err := public.Encrypt(bytes.NewReader(ephemeral), plaintext)
	if err != nil {
		t.Fatalf("Encrypt(): %v", err)
	}
	challenge := ciphertext.Challenge().Bytes()
	if got := hex.EncodeToString(challenge[:]); got != rustEncryptionChallenge {
		t.Fatalf("challenge = %s, want %s", got, rustEncryptionChallenge)
	}
	wantElements := []string{
		"ec933076e72e2c820ffd220082b218c854c5f173d7d8b8e820c0ad8f9ea8485b",
		"4ab3743ced3230a4460ff487ad961c4f7b0002b2adc5d90a523e1d6759e0d55c",
		"120ab0713715f3f77c0482fd336b8ea1270b7250076d22a426f62cb4bbf94f03",
		"a0402bb3f027dea8f53d30e73addc62052ddb7ecee23cc77fc90e66f4647c33a",
	}
	for index, element := range ciphertext.Elements() {
		if got := fieldHexLittleEndian(element); got != wantElements[index] {
			t.Fatalf("ciphertext element %d = %s, want %s", index, got, wantElements[index])
		}
	}
	decrypted, err := secret.Decrypt(ciphertext)
	if err != nil || len(decrypted) != len(plaintext) {
		t.Fatalf("Decrypt() = %v, %v", decrypted, err)
	}
	for index := range plaintext {
		if decrypted[index] != plaintext[index] {
			t.Fatalf("plaintext element %d did not round trip", index)
		}
	}
}

func TestFieldEncryptionRejectsInvalidInputs(t *testing.T) {
	secret := EncryptionSecretKey{scalar: JubjubScalarFromUint64(17)}
	public := secret.PublicKey()
	if _, err := public.Encrypt(bytes.NewReader(nil), nil); !errors.Is(
		err,
		ErrInvalidCiphertext,
	) {
		t.Fatalf("empty entropy error = %v", err)
	}
	if _, err := (EncryptionPublicKey{}).Encrypt(
		bytes.NewReader(make([]byte, JubjubEncodingSize)),
		nil,
	); !errors.Is(err, ErrInvalidEncryptionKey) {
		t.Fatalf("identity public-key error = %v", err)
	}
	if _, err := NewFieldCiphertext(JubjubIdentity(), nil); !errors.Is(
		err,
		ErrInvalidCiphertext,
	) {
		t.Fatalf("identity challenge error = %v", err)
	}

	ephemeral := JubjubScalarFromUint64(19).Bytes()
	ciphertext, err := public.Encrypt(
		bytes.NewReader(ephemeral[:]),
		[]blsfr.Element{blsfr.NewElement(3)},
	)
	if err != nil {
		t.Fatalf("Encrypt(): %v", err)
	}
	elements := ciphertext.Elements()
	elements[0].Add(&elements[0], new(blsfr.Element).SetOne())
	tampered, err := NewFieldCiphertext(ciphertext.Challenge(), elements)
	if err != nil {
		t.Fatalf("NewFieldCiphertext(): %v", err)
	}
	if _, err := secret.Decrypt(tampered); !errors.Is(
		err,
		ErrDecryptionFailed,
	) {
		t.Fatalf("tampered ciphertext error = %v", err)
	}
	if _, err := (EncryptionSecretKey{}).Decrypt(ciphertext); !errors.Is(
		err,
		ErrDecryptionFailed,
	) {
		t.Fatalf("wrong-key ciphertext error = %v", err)
	}
}

func TestEncryptionKeyParsing(t *testing.T) {
	entropy := make([]byte, 2*JubjubEncodingSize)
	entropy[JubjubEncodingSize] = 17
	generated, err := NewEncryptionSecretKey(bytes.NewReader(entropy))
	if err != nil || generated.Bytes() != JubjubScalarFromUint64(17).Bytes() {
		t.Fatalf("NewEncryptionSecretKey() = %x, %v", generated.Bytes(), err)
	}
	if _, err := NewEncryptionSecretKey(bytes.NewReader(nil)); !errors.Is(
		err,
		ErrInvalidEncryptionKey,
	) {
		t.Fatalf("empty entropy source error = %v", err)
	}
	secretBytes, err := hex.DecodeString(rustEncryptionSecret)
	if err != nil {
		t.Fatalf("decode secret vector: %v", err)
	}
	secret, err := ParseEncryptionSecretKey(secretBytes)
	if err != nil || secret.Bytes() != [JubjubEncodingSize]byte(secretBytes) {
		t.Fatalf("ParseEncryptionSecretKey() = %x, %v", secret.Bytes(), err)
	}
	publicBytes, err := hex.DecodeString(rustEncryptionPublic)
	if err != nil {
		t.Fatalf("decode public vector: %v", err)
	}
	public, err := ParseEncryptionPublicKey(publicBytes)
	if err != nil || public.Bytes() != [JubjubEncodingSize]byte(publicBytes) {
		t.Fatalf("ParseEncryptionPublicKey() = %x, %v", public.Bytes(), err)
	}
	if _, err := ParseEncryptionSecretKey(nil); !errors.Is(
		err,
		ErrInvalidEncryptionKey,
	) {
		t.Fatalf("short secret-key error = %v", err)
	}
	if _, err := ParseEncryptionPublicKey(nil); !errors.Is(
		err,
		ErrInvalidEncryptionKey,
	) {
		t.Fatalf("short public-key error = %v", err)
	}
	if got := fmt.Sprintf("%v %#v", secret, secret); got !=
		"<encryption secret key> <encryption secret key>" {
		t.Fatalf("secret key formatting exposed data: %q", got)
	}
	secret.Clear()
	if secret.Bytes() != ([JubjubEncodingSize]byte{}) {
		t.Fatal("Clear() did not erase the secret key")
	}
	var nilKey *EncryptionSecretKey
	nilKey.Clear()
}
