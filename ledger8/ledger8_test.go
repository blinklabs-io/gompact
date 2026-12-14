// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger8_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/ledger8"
)

func TestDownstreamSystemTransactionAPI(t *testing.T) {
	parameters := ledger8.InitialLedgerParameters()
	encodedParameters := ledger8.EncodeTaggedLedgerParameters(parameters)
	decodedParameters, err := ledger8.DecodeTaggedLedgerParameters(
		encodedParameters,
	)
	if err != nil {
		t.Fatalf("decode parameters: %v", err)
	}
	if decodedParameters != parameters {
		t.Fatalf("decoded parameters differ")
	}

	transaction := ledger8.DistributeReserveSystemTransaction{
		Amount: ledger8.AmountFromUint64(4),
	}
	encoded, err := ledger8.EncodeTaggedSystemTransaction(transaction)
	if err != nil {
		t.Fatalf("encode transaction: %v", err)
	}
	decoded, err := ledger8.DecodeTaggedSystemTransaction(encoded)
	if err != nil {
		t.Fatalf("decode transaction: %v", err)
	}
	hash, err := ledger8.SystemTransactionHash(transaction)
	if err != nil {
		t.Fatalf("hash transaction: %v", err)
	}
	decodedHash, err := ledger8.SystemTransactionHash(decoded)
	if err != nil || decodedHash != hash {
		t.Fatalf("decoded transaction hash = %x, %v", decodedHash, err)
	}
	cost, err := ledger8.SystemTransactionCost(decoded, parameters)
	if err != nil {
		t.Fatalf("cost transaction: %v", err)
	}
	if cost.ReadTime != 170_000_000 ||
		cost.ComputeTime != 170_000_000 || cost.BytesChurned != 32 {
		t.Fatalf("transaction cost = %#v", cost)
	}
	state := ledger8.NewSystemTransactionState(
		parameters,
		ledger8.AmountFromUint64(10),
		ledger8.AmountFromUint64(20),
		ledger8.AmountFromUint64(30),
		ledger8.AmountFromUint64(40),
	)
	next, err := ledger8.ApplySystemTransaction(state, decoded, 0)
	if err != nil {
		t.Fatalf("apply transaction: %v", err)
	}
	if next.ReservePool != ledger8.AmountFromUint64(6) ||
		next.BlockRewardPool != ledger8.AmountFromUint64(24) {
		t.Fatalf("pool state = %#v", next)
	}
}

func TestDownstreamDustStateAPI(t *testing.T) {
	var nonce ledger8.DustInitialNonce
	for index := range nonce {
		nonce[index] = 0x11
	}
	state := ledger8.NewDustState()
	next, err := ledger8.ApplyDustUpdateSystemTransaction(
		state,
		ledger8.CNightGeneratesDustUpdateSystemTransaction{
			Events: []ledger8.DustUpdateEvent{{
				Value:  ledger8.AmountFromUint64(5),
				Owner:  ledger8.DustPublicKey{3},
				Time:   7,
				Action: ledger8.CreateDustUpdate,
				Nonce:  nonce,
			}},
		},
	)
	if err != nil {
		t.Fatalf("apply DUST update: %v", err)
	}
	info, ok := next.GenerationInfo(nonce)
	if next.CommitmentFirstFree() != 1 ||
		next.GenerationFirstFree() != 1 || !ok ||
		info.DestructionTime != ledger8.Timestamp(^uint64(0)) {
		t.Fatalf("DUST state = %#v, info = %#v, %v", next, info, ok)
	}
	var commitmentRoot ledger8.MerkleTreeDigest = next.CommitmentRoot()
	next, err = next.PostBlockUpdate(10, ledger8.DurationFromSeconds(20))
	if err != nil {
		t.Fatalf("post-block DUST update: %v", err)
	}
	historicalRoot, ok := next.CommitmentRootAt(11)
	if !ok || !historicalRoot.Equal(commitmentRoot) {
		t.Fatalf("historical DUST commitment root = %x, %v", historicalRoot, ok)
	}
}

func TestDownstreamReplayProtectionAPI(t *testing.T) {
	state := ledger8.NewReplayProtectionState()
	var hash ledger8.IntentHash
	hash[0] = 1
	updated, err := state.ApplyIntent(
		hash,
		105,
		100,
		ledger8.DurationFromSeconds(5),
	)
	if err != nil {
		t.Fatalf("apply replay-protection intent: %v", err)
	}
	if state.Len() != 0 || updated.Len() != 1 {
		t.Fatalf("state lengths = %d, %d, want 0, 1", state.Len(), updated.Len())
	}
	updated, err = updated.PostBlockUpdate(106)
	if err != nil {
		t.Fatalf("post-block replay-protection update: %v", err)
	}
	if updated.Len() != 0 {
		t.Fatalf("post-block state length = %d, want 0", updated.Len())
	}
}

func TestDownstreamClaimRewardsAPI(t *testing.T) {
	keyBytes := make([]byte, 32)
	keyBytes[len(keyBytes)-1] = 1
	key, err := ledger8.ParseSigningKey(keyBytes)
	if err != nil {
		t.Fatalf("parse signing key: %v", err)
	}
	owner, err := key.VerifyingKey()
	if err != nil {
		t.Fatalf("derive verifying key: %v", err)
	}
	transaction := ledger8.ClaimRewardsTransaction{
		NetworkID: "net",
		Value:     ledger8.AmountFromUint64(14_077),
		Owner:     owner,
		Nonce:     ledger8.Nonce{1},
		Kind:      ledger8.RewardClaim,
	}
	transaction.Signature, err = key.Sign(
		bytes.NewReader(bytes.Repeat([]byte{0x22}, 32)),
		transaction.SigningMessage(),
	)
	if err != nil {
		t.Fatalf("sign claim rewards transaction: %v", err)
	}
	encoded, err := ledger8.EncodeTaggedClaimRewardsLedgerTransaction(
		transaction,
	)
	if err != nil {
		t.Fatalf("encode claim rewards transaction: %v", err)
	}
	transaction, err = ledger8.DecodeTaggedClaimRewardsLedgerTransaction(
		encoded,
	)
	if err != nil {
		t.Fatalf("decode claim rewards transaction: %v", err)
	}
	hash, err := transaction.TransactionHash()
	if err != nil {
		t.Fatalf("hash claim rewards transaction: %v", err)
	}
	identifiers := transaction.Identifiers()
	if len(identifiers) != 1 ||
		identifiers[0].Kind() != ledger8.UniqueTransactionIdentifier {
		t.Fatalf("claim rewards identifiers = %#v", identifiers)
	}
	encodedIdentifier, err := identifiers[0].MarshalBinary()
	if err != nil {
		t.Fatalf("encode claim rewards identifier: %v", err)
	}
	if _, err := ledger8.ParseTransactionIdentifier(encodedIdentifier); err != nil {
		t.Fatalf("parse claim rewards identifier: %v", err)
	}
	parameters := ledger8.InitialLedgerParameters()
	cost, err := transaction.Cost(parameters, true)
	if err != nil {
		t.Fatalf("cost claim rewards transaction: %v", err)
	}
	if cost.ComputeTime != 1_244_858_286 || cost.ReadTime != 1_105_000_000 {
		t.Fatalf("claim rewards cost = %#v", cost)
	}
	fees, err := transaction.Fees(parameters, true)
	if err != nil {
		t.Fatalf("fee claim rewards transaction: %v", err)
	}
	if fees != ledger8.AmountFromUint64(140_768_582_860_001) {
		t.Fatalf("claim rewards fees = %#v", fees)
	}
	if _, err := ledger8.VerifyClaimRewardsTransaction(
		transaction,
		"other",
	); !errors.Is(err, ledger8.ErrClaimRewardsNetworkMismatch) {
		t.Fatalf("network mismatch error = %v", err)
	}
	verified, err := ledger8.VerifyClaimRewardsTransaction(transaction, "net")
	if err != nil {
		t.Fatalf("verify claim rewards transaction: %v", err)
	}
	verifiedHash, ok := verified.TransactionHash()
	if !ok || verifiedHash != hash || len(verified.Identifiers()) != 1 {
		t.Fatalf("verified claim identity = %x, %v", verifiedHash, ok)
	}
	state := ledger8.NewSystemTransactionState(
		parameters,
		ledger8.Amount{},
		ledger8.Amount{},
		ledger8.Amount{},
		ledger8.Amount{},
	)
	address := ledger8.UserAddressFromVerifyingKey(transaction.Owner)
	if err := state.RewardBalances.Set(
		address,
		ledger8.AmountFromUint64(14_077),
	); err != nil {
		t.Fatalf("set reward balance: %v", err)
	}
	utxos := ledger8.NewUTXOState()
	output, err := ledger8.ApplyClaimRewardsTransaction(
		verified,
		&state,
		&utxos,
		100,
	)
	if err != nil {
		t.Fatalf("apply claim rewards transaction: %v", err)
	}
	if output.Value != ledger8.AmountFromUint64(14_077) ||
		output.Owner != address || utxos.Len() != 1 ||
		state.RewardBalances.Len() != 0 ||
		state.ReplayProtection.Len() != 1 {
		t.Fatalf(
			"claim state = %#v, output = %#v, UTXOs = %d",
			state,
			output,
			utxos.Len(),
		)
	}
}
