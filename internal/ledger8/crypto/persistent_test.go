// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"encoding/hex"
	"testing"
)

const (
	rustPersistentEncoding = "01ab3412efcdab89efcdab8967452301" +
		"ffeeddccbbaa9988776655443322110010203040"
	rustPersistentHash = "955d773941ed6450a0687252d7c8f5bf" +
		"e6407e80f4dca93fe2acb8ee062580fe"
	rustPersistentCommitment = "f470afe4b4ae0ebaa4bcadd3778a5b93" +
		"885250cc43865ab679111dd930786012"
)

func TestPersistentHashRustVector(t *testing.T) {
	value := BinaryTuple{
		BinaryBool(true),
		BinaryUint8(0xab),
		BinaryUint16(0x1234),
		BinaryUint32(0x89abcdef),
		BinaryUint64(0x0123456789abcdef),
		BinaryUint128{
			Low:  0x8899aabbccddeeff,
			High: 0x0011223344556677,
		},
		BinaryBytes{0x10, 0x20, 0x30, 0x40},
	}
	encoded := value.AppendBinary(nil)
	if got := hex.EncodeToString(encoded); got != rustPersistentEncoding {
		t.Fatalf("binary encoding = %s, want %s", got, rustPersistentEncoding)
	}
	hash := PersistentHash(encoded)
	if got := hex.EncodeToString(hash[:]); got != rustPersistentHash {
		t.Fatalf("persistent hash = %s, want %s", got, rustPersistentHash)
	}
	var opening [PersistentHashSize]byte
	for index := range opening {
		opening[index] = byte(index)
	}
	commitment := PersistentCommit(value, opening)
	if got := hex.EncodeToString(commitment[:]); got != rustPersistentCommitment {
		t.Fatalf(
			"persistent commitment = %s, want %s",
			got,
			rustPersistentCommitment,
		)
	}
}

func TestPersistentSignedEncodings(t *testing.T) {
	value := BinaryTuple{
		BinaryBool(false),
		BinaryInt8(-1),
		BinaryInt16(-2),
		BinaryInt32(-3),
		BinaryInt64(-4),
		BinaryInt128{Low: 5, High: -1},
	}
	want := "00fffefffdfffffffcffffffffffffff" +
		"0500000000000000ffffffffffffffff"
	if got := hex.EncodeToString(value.AppendBinary(nil)); got != want {
		t.Fatalf("signed encoding = %s, want %s", got, want)
	}
}

func TestPersistentHashWriter(t *testing.T) {
	var writer PersistentHashWriter
	if _, err := writer.Write([]byte("midnight:")); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	before := writer.Sum()
	if _, err := writer.Write([]byte("ledger-8")); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	after := writer.Sum()
	if before == after {
		t.Fatal("Sum() changed no state but later input did not change digest")
	}
	if after != PersistentHash([]byte("midnight:ledger-8")) {
		t.Fatal("incremental hash does not match one-shot hash")
	}
	writer.Reset()
	if got := writer.Sum(); got != PersistentHash(nil) {
		t.Fatal("Reset() did not restore the empty hash")
	}
}

func TestEmptyPersistentValues(t *testing.T) {
	if got := BinaryTuple(nil).AppendBinary([]byte{1}); hex.EncodeToString(
		got,
	) != "01" {
		t.Fatalf("empty tuple changed destination: %x", got)
	}
	if got := BinaryBytes(nil).AppendBinary([]byte{1}); hex.EncodeToString(
		got,
	) != "01" {
		t.Fatalf("empty bytes changed destination: %x", got)
	}
}
