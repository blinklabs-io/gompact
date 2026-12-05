// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestSchnorrRustVector(t *testing.T) {
	key := mustSigningKey(t,
		"00000000000000000000000000000000"+
			"00000000000000000000000000000003",
	)
	keyBytes := key.Bytes()
	if got := hex.EncodeToString(keyBytes[:]); got !=
		"0000000000000000000000000000000000000000000000000000000000000003" {
		t.Fatalf("signing key = %s", got)
	}
	verifyingKey, err := key.VerifyingKey()
	if err != nil {
		t.Fatalf("derive verifying key: %v", err)
	}
	const wantVerifyingKey = "f9308a019258c31049344f85f89d5229" +
		"b531c845836f99b08601f113bce036f9"
	verifyingKeyBytes := verifyingKey.Bytes()
	if got := hex.EncodeToString(verifyingKeyBytes[:]); got != wantVerifyingKey {
		t.Fatalf("verifying key = %s, want %s", got, wantVerifyingKey)
	}

	message := []byte("midnight ledger 8")
	auxiliary := bytes.Repeat([]byte{0x42}, SchnorrKeySize)
	signature, err := key.Sign(bytes.NewReader(auxiliary), message)
	if err != nil {
		t.Fatalf("sign message: %v", err)
	}
	const wantSignature = "b7d2ccf8376313c4d8d983324ce0e178" +
		"1ec2ea88671d77474b24af8417736550" +
		"2ca1e878bc9bcdfd8dcca685c1089c36" +
		"93ea9152e5e1970241f41e57d14d6b8b"
	signatureBytes := signature.Bytes()
	if got := hex.EncodeToString(signatureBytes[:]); got != wantSignature {
		t.Fatalf("signature = %s, want %s", got, wantSignature)
	}
	if !verifyingKey.Verify(message, signature) {
		t.Fatal("verifying key rejected Rust-compatible signature")
	}

	parsedKey, err := ParseVerifyingKey(mustHex(t, wantVerifyingKey))
	if err != nil {
		t.Fatalf("parse verifying key: %v", err)
	}
	parsedSignature, err := ParseSignature(mustHex(t, wantSignature))
	if err != nil {
		t.Fatalf("parse signature: %v", err)
	}
	if !parsedKey.Verify(message, parsedSignature) {
		t.Fatal("parsed values rejected Rust-compatible signature")
	}
}

func TestSigningKeyNormalizesLikeRust(t *testing.T) {
	input := mustHex(t,
		"00000000000000000000000000000000"+
			"00000000000000000000000000000006",
	)
	const want = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413b"
	parsed, err := ParseSigningKey(input)
	if err != nil {
		t.Fatalf("parse signing key: %v", err)
	}
	parsedBytes := parsed.Bytes()
	if got := hex.EncodeToString(parsedBytes[:]); got != want {
		t.Fatalf("normalized key = %s, want %s", got, want)
	}
	generated, err := GenerateSigningKey(bytes.NewReader(input))
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}
	generatedBytes := generated.Bytes()
	if got := hex.EncodeToString(generatedBytes[:]); got != want {
		t.Fatalf("generated key = %s, want %s", got, want)
	}
	keyThree := mustHex(t,
		"00000000000000000000000000000000"+
			"00000000000000000000000000000003",
	)
	retryEntropy := append(make([]byte, SchnorrKeySize), keyThree...)
	generated, err = GenerateSigningKey(bytes.NewReader(retryEntropy))
	if err != nil {
		t.Fatalf("generate signing key after rejected scalar: %v", err)
	}
	generatedBytes = generated.Bytes()
	if got := hex.EncodeToString(generatedBytes[:]); got != hex.EncodeToString(keyThree) {
		t.Fatalf("retried key = %s, want %x", got, keyThree)
	}
}

func TestSchnorrRejectsInvalidInputs(t *testing.T) {
	groupOrder := mustHex(t,
		"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
	)
	for name, encoded := range map[string][]byte{
		"empty":       nil,
		"short":       make([]byte, SchnorrKeySize-1),
		"zero":        make([]byte, SchnorrKeySize),
		"group order": groupOrder,
	} {
		t.Run("signing key "+name, func(t *testing.T) {
			if _, err := ParseSigningKey(encoded); !errors.Is(
				err,
				ErrInvalidSigningKey,
			) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	for name, encoded := range map[string][]byte{
		"empty": nil,
		"field overflow": bytes.Repeat(
			[]byte{0xff},
			SchnorrKeySize,
		),
	} {
		t.Run("verifying key "+name, func(t *testing.T) {
			if _, err := ParseVerifyingKey(encoded); !errors.Is(
				err,
				ErrInvalidVerifyingKey,
			) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	for name, encoded := range map[string][]byte{
		"empty": nil,
		"r overflow": append(
			bytes.Repeat([]byte{0xff}, SchnorrKeySize),
			make([]byte, SchnorrKeySize)...,
		),
		"s overflow": append(make([]byte, SchnorrKeySize), groupOrder...),
	} {
		t.Run("signature "+name, func(t *testing.T) {
			if _, err := ParseSignature(encoded); !errors.Is(
				err,
				ErrInvalidSignature,
			) {
				t.Fatalf("error = %v", err)
			}
		})
	}

	if _, err := GenerateSigningKey(nil); !errors.Is(
		err,
		ErrInvalidSigningKey,
	) {
		t.Fatalf("nil entropy error = %v", err)
	}
	if _, err := GenerateSigningKey(bytes.NewReader(nil)); !errors.Is(
		err,
		ErrInvalidSigningKey,
	) {
		t.Fatalf("short entropy error = %v", err)
	}
	if _, err := (SigningKey{}).VerifyingKey(); !errors.Is(
		err,
		ErrInvalidSigningKey,
	) {
		t.Fatalf("zero key error = %v", err)
	}
	if _, err := (SigningKey{}).Sign(bytes.NewReader(make([]byte, 32)), nil); !errors.Is(err, ErrInvalidSigningKey) {
		t.Fatalf("zero key signing error = %v", err)
	}
}

func TestSchnorrVerificationRejectsChanges(t *testing.T) {
	key := mustSigningKey(t,
		"00000000000000000000000000000000"+
			"00000000000000000000000000000003",
	)
	verifyingKey, err := key.VerifyingKey()
	if err != nil {
		t.Fatalf("derive verifying key: %v", err)
	}
	message := []byte("midnight ledger 8")
	signature, err := key.Sign(
		bytes.NewReader(bytes.Repeat([]byte{0x42}, SchnorrKeySize)),
		message,
	)
	if err != nil {
		t.Fatalf("sign message: %v", err)
	}
	if verifyingKey.Verify([]byte("midnight ledger 9"), signature) {
		t.Fatal("signature verified for a different message")
	}
	changed := signature.Bytes()
	changed[len(changed)-1] ^= 1
	changedSignature, err := ParseSignature(changed[:])
	if err != nil {
		t.Fatalf("parse changed signature: %v", err)
	}
	if verifyingKey.Verify(message, changedSignature) {
		t.Fatal("changed signature verified")
	}
	if (VerifyingKey{}).Verify(message, signature) {
		t.Fatal("zero verifying key accepted signature")
	}
	if _, err := key.Sign(bytes.NewReader(nil), message); !errors.Is(
		err,
		ErrInvalidSignature,
	) {
		t.Fatalf("short auxiliary randomness error = %v", err)
	}
	if _, err := key.Sign(nil, message); !errors.Is(
		err,
		ErrInvalidSignature,
	) {
		t.Fatalf("nil auxiliary randomness error = %v", err)
	}
}

func mustSigningKey(t *testing.T, encoded string) SigningKey {
	t.Helper()
	key, err := ParseSigningKey(mustHex(t, encoded))
	if err != nil {
		t.Fatalf("parse signing key: %v", err)
	}
	return key
}

func mustHex(t *testing.T, encoded string) []byte {
	t.Helper()
	result, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return result
}
