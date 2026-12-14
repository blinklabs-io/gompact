// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestApplyClaimRewardsTransaction(t *testing.T) {
	for _, kind := range []ClaimKind{RewardClaim, CardanoBridgeClaim} {
		t.Run(kind.String(), func(t *testing.T) {
			verified := testVerifiedClaimRewards(t, kind, 40, byte(kind)+7)
			address := coin.UserAddressFromVerifyingKey(
				verified.transaction.Owner,
			)
			rewards := NewNightAddressBalances()
			bridge := NewNightAddressBalances()
			if err := rewards.Set(address, coin.Amount{Low: 100}); err != nil {
				t.Fatalf("set rewards: %v", err)
			}
			if err := bridge.Set(address, coin.Amount{Low: 200}); err != nil {
				t.Fatalf("set bridge: %v", err)
			}
			utxos := NewUTXOState()
			replay := NewReplayProtectionState()
			output, err := ApplyClaimRewardsTransaction(
				verified,
				&rewards,
				&bridge,
				&utxos,
				&replay,
				100,
				DurationFromSeconds(60),
				coin.Amount{Low: 40},
			)
			if err != nil {
				t.Fatalf("ApplyClaimRewardsTransaction(): %v", err)
			}
			wantRewards := coin.Amount{Low: 100}
			wantBridge := coin.Amount{Low: 200}
			if kind == RewardClaim {
				wantRewards.Low = 60
			} else {
				wantBridge.Low = 160
			}
			if got, _ := rewards.Balance(address); got != wantRewards {
				t.Fatalf("reward balance = %#v, want %#v", got, wantRewards)
			}
			if got, _ := bridge.Balance(address); got != wantBridge {
				t.Fatalf("bridge balance = %#v, want %#v", got, wantBridge)
			}
			if output.Value != (coin.Amount{Low: 40}) ||
				output.Owner != address || output.Type != coin.NightTokenType() {
				t.Fatalf("output = %#v", output)
			}
			metadata, ok := utxos.Lookup(output)
			if !ok || metadata.CreationTime != 100 {
				t.Fatalf("UTXO metadata = %#v, %v", metadata, ok)
			}
			expiration, ok := replay.Expiration(output.IntentHash)
			if !ok || expiration != 160 {
				t.Fatalf("replay expiration = %d, %v", expiration, ok)
			}
		})
	}
}

func TestApplyClaimRewardsTransactionRejectsClaimsAtomically(t *testing.T) {
	tests := []struct {
		name       string
		kind       ClaimKind
		claim      uint64
		balance    uint64
		minimum    uint64
		want       error
		seedReplay bool
	}{
		{
			name:    "insufficient reward balance",
			kind:    RewardClaim,
			claim:   20,
			balance: 10,
			want:    ErrInsufficientNightAddressBalance,
		},
		{
			name:    "reward below minimum",
			kind:    RewardClaim,
			claim:   9,
			balance: 100,
			minimum: 10,
			want:    ErrClaimRewardsTooSmall,
		},
		{
			name:    "insufficient before minimum",
			kind:    RewardClaim,
			claim:   9,
			balance: 5,
			minimum: 10,
			want:    ErrInsufficientNightAddressBalance,
		},
		{
			name:       "replayed bridge claim",
			kind:       CardanoBridgeClaim,
			claim:      20,
			balance:    100,
			want:       ErrIntentAlreadyExists,
			seedReplay: true,
		},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			verified := testVerifiedClaimRewards(
				t,
				test.kind,
				test.claim,
				byte(index)+11,
			)
			address := coin.UserAddressFromVerifyingKey(
				verified.transaction.Owner,
			)
			rewards := NewNightAddressBalances()
			bridge := NewNightAddressBalances()
			balances := &rewards
			if test.kind == CardanoBridgeClaim {
				balances = &bridge
			}
			if err := balances.Set(
				address,
				coin.Amount{Low: test.balance},
			); err != nil {
				t.Fatalf("set balance: %v", err)
			}
			utxos := NewUTXOState()
			replay := NewReplayProtectionState()
			if test.seedReplay {
				transaction := verified.transaction
				_, err := ApplyClaimedOutput(
					&utxos,
					&replay,
					OutputInstructionUnshielded{
						Amount:        transaction.Value,
						TargetAddress: address,
						Nonce:         transaction.Nonce,
					},
					coin.NightTokenType(),
					90,
					DurationFromSeconds(60),
				)
				if err != nil {
					t.Fatalf("seed replay: %v", err)
				}
			}
			utxoCount := utxos.Len()
			replayCount := replay.Len()
			_, err := ApplyClaimRewardsTransaction(
				verified,
				&rewards,
				&bridge,
				&utxos,
				&replay,
				100,
				DurationFromSeconds(60),
				coin.Amount{Low: test.minimum},
			)
			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
			got, _ := balances.Balance(address)
			if got != (coin.Amount{Low: test.balance}) ||
				utxos.Len() != utxoCount || replay.Len() != replayCount {
				t.Fatalf(
					"state changed: balance %#v, lengths %d/%d",
					got,
					utxos.Len(),
					replay.Len(),
				)
			}
		})
	}
}

func TestApplyClaimRewardsTransactionRejectsInvalidState(t *testing.T) {
	verified := testVerifiedClaimRewards(t, RewardClaim, 1, 30)
	rewards := NewNightAddressBalances()
	bridge := NewNightAddressBalances()
	utxos := NewUTXOState()
	replay := NewReplayProtectionState()

	if _, err := ApplyClaimRewardsTransaction(
		VerifiedClaimRewardsTransaction{},
		&rewards,
		&bridge,
		&utxos,
		&replay,
		0,
		DurationFromSeconds(0),
		coin.Amount{},
	); !errors.Is(err, ErrUnverifiedClaimRewardsTransaction) {
		t.Fatalf("unverified transaction error = %v", err)
	}
	if _, err := ApplyClaimRewardsTransaction(
		verified,
		nil,
		&bridge,
		&utxos,
		&replay,
		0,
		DurationFromSeconds(0),
		coin.Amount{},
	); !errors.Is(err, ErrInvalidNightAddressBalances) {
		t.Fatalf("nil rewards error = %v", err)
	}
	if _, err := ApplyClaimRewardsTransaction(
		verified,
		&rewards,
		&rewards,
		&utxos,
		&replay,
		0,
		DurationFromSeconds(0),
		coin.Amount{},
	); !errors.Is(err, ErrInvalidNightAddressBalances) {
		t.Fatalf("aliased balances error = %v", err)
	}
}

func TestApplyClaimRewardsToSystemStateDerivesMinimum(t *testing.T) {
	const claimed = 14_076
	verified := testVerifiedClaimRewards(t, RewardClaim, claimed, 31)
	address := coin.UserAddressFromVerifyingKey(verified.transaction.Owner)
	state := NewSystemTransactionState(
		InitialLedgerParameters(),
		coin.Amount{},
		coin.Amount{},
		coin.Amount{},
		coin.Amount{},
	)
	if err := state.RewardBalances.Set(
		address,
		coin.AmountFromUint64(claimed),
	); err != nil {
		t.Fatalf("set reward balance: %v", err)
	}
	utxos := NewUTXOState()
	_, err := ApplyClaimRewardsToSystemState(verified, &state, &utxos, 100)
	if !errors.Is(err, ErrClaimRewardsTooSmall) {
		t.Fatalf("error = %v, want %v", err, ErrClaimRewardsTooSmall)
	}
	if got, ok := state.RewardBalances.Balance(address); !ok || got != coin.AmountFromUint64(claimed) ||
		utxos.Len() != 0 || state.ReplayProtection.Len() != 0 {
		t.Fatalf(
			"state changed: balance %#v/%v, lengths %d/%d",
			got,
			ok,
			utxos.Len(),
			state.ReplayProtection.Len(),
		)
	}
}

func testVerifiedClaimRewards(
	t *testing.T,
	kind ClaimKind,
	value uint64,
	seed byte,
) VerifiedClaimRewardsTransaction {
	t.Helper()
	key, owner := testUnshieldedKey(t, seed)
	transaction := ClaimRewardsTransaction{
		NetworkID: "undeployed",
		Value:     coin.Amount{Low: value},
		Owner:     owner,
		Nonce:     filledNonce(seed),
		Kind:      kind,
	}
	transaction.Signature = testUnshieldedSignature(
		t,
		key,
		transaction.SigningMessage(),
		seed+1,
	)
	verified, err := VerifyClaimRewardsTransaction(transaction, "undeployed")
	if err != nil {
		t.Fatalf("VerifyClaimRewardsTransaction(): %v", err)
	}
	return verified
}
