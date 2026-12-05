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

func TestAuthorizedClaimStatement(t *testing.T) {
	var nonce coin.Nonce
	var tokenType coin.ShieldedTokenType
	var recipient coin.PublicKey
	for index := range nonce {
		nonce[index] = byte(index)
		tokenType[index] = byte(index + 32)
		recipient[index] = byte(index + 64)
	}
	claim := AuthorizedClaim{
		Coin: coin.Info{
			Nonce: nonce,
			Type:  tokenType,
			Value: coin.Amount{Low: 7, High: 11},
		},
		Recipient: recipient,
	}
	statement, err := claim.Statement()
	if err != nil {
		t.Fatalf("Statement(): %v", err)
	}
	if len(statement) != AuthorizedClaimStatementFieldCount {
		t.Fatalf("Statement() has %d fields", len(statement))
	}
	coinFields := claim.Coin.FieldElements()
	preimage := make([]blsfr.Element, 1, 1+len(coinFields))
	preimage = append(preimage, coinFields[:]...)
	if statement[0] != ledgercrypto.PoseidonHash(preimage...) {
		t.Fatal("Statement() has an invalid coin commitment")
	}
	wantOpcodes := map[int]uint64{
		1:  0x10,
		2:  1,
		3:  1,
		4:  1,
		5:  4,
		6:  0x11,
		7:  1,
		8:  1,
		9:  32,
		12: 0x91,
	}
	for index, want := range wantOpcodes {
		if statement[index] != blsfr.NewElement(want) {
			t.Fatalf("Statement() field %d is not %d", index, want)
		}
	}
	high, err := ledgercrypto.FieldFromLittleEndian(recipient[31:])
	if err != nil {
		t.Fatalf("recipient high field: %v", err)
	}
	low, err := ledgercrypto.FieldFromLittleEndian(recipient[:31])
	if err != nil {
		t.Fatalf("recipient low field: %v", err)
	}
	if statement[10] != high || statement[11] != low {
		t.Fatal("Statement() has an invalid recipient encoding")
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
