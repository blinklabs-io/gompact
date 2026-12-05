// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestInputStatementRustVector(t *testing.T) {
	var nullifier coin.Nullifier
	var address coin.ContractAddress
	for index := range nullifier {
		nullifier[index] = byte(index)
		address[index] = byte(index + 32)
	}
	input := Input{
		Nullifier: nullifier,
		ValueCommitment: ledgercrypto.PedersenBlinding(
			ledgercrypto.JubjubScalarFromUint64(3),
		),
		ContractAddress: &address,
		MerkleTreeRoot: ledgercrypto.MerkleTreeDigestFromField(
			blsfr.NewElement(9),
		),
	}
	statement, err := input.Statement(7)
	if err != nil {
		t.Fatalf("Statement(): %v", err)
	}
	if got := statementDigest(statement); got !=
		"35443191cafa01806998da57b5345f1ab2f9fbc0348062f8198e8bb39146297d" {
		t.Fatalf("statement digest = %s", got)
	}
}

func TestOutputStatementRustVector(t *testing.T) {
	var commitment coin.Commitment
	for index := range commitment {
		commitment[index] = byte(index + 64)
	}
	ciphertext := CoinCiphertext{challenge: ledgercrypto.JubjubGenerator()}
	for index := range ciphertext.elements {
		ciphertext.elements[index] = blsfr.NewElement(uint64(index + 11))
	}
	output := Output{
		CoinCommitment: commitment,
		ValueCommitment: ledgercrypto.PedersenBlinding(
			ledgercrypto.JubjubScalarFromUint64(5),
		),
		Ciphertext: &ciphertext,
	}
	statement, err := output.Statement(7)
	if err != nil {
		t.Fatalf("Statement(): %v", err)
	}
	if got := statementDigest(statement); got !=
		"bee6706f620df6b6c838b0c6ab2cfc79b8cbf8cb9d4481d7d5968a06631674b6" {
		t.Fatalf("statement digest = %s", got)
	}
}

func TestStatementOptionalFieldsKeepFixedSize(t *testing.T) {
	input, err := (Input{}).Statement(0)
	if err != nil || len(input) != InputStatementFieldCount {
		t.Fatalf("input Statement() has %d fields, %v", len(input), err)
	}
	address := coin.ContractAddress{0: 1}
	output, err := (Output{ContractAddress: &address}).Statement(0)
	if err != nil || len(output) != OutputStatementFieldCount {
		t.Fatalf("output Statement() has %d fields, %v", len(output), err)
	}
	input[0].SetOne()
	inputAgain, err := (Input{}).Statement(0)
	if err != nil || inputAgain[0].IsOne() {
		t.Fatal("Statement() retained mutable result storage")
	}
}

func statementDigest(statement []blsfr.Element) string {
	digest := sha256.New()
	for _, field := range statement {
		var encoded [blsfr.Bytes]byte
		copy(encoded[:], ledgercrypto.FieldLittleEndian(field))
		_, _ = digest.Write(encoded[:])
	}
	return hex.EncodeToString(digest.Sum(nil))
}
