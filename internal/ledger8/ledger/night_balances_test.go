// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestNightAddressBalancesCreditSaturates(t *testing.T) {
	address := filledUserAddress(1)
	balances := NewNightAddressBalances()
	if err := balances.Set(
		address,
		coin.Amount{Low: ^uint64(0) - 1, High: ^uint64(0)},
	); err != nil {
		t.Fatalf("Set(): %v", err)
	}
	if err := balances.Credit(address, coin.Amount{Low: 2}); err != nil {
		t.Fatalf("Credit(): %v", err)
	}
	got, ok := balances.Balance(address)
	if !ok || got != maxAmount() {
		t.Fatalf("Balance() = %#v, %v, want u128::MAX", got, ok)
	}
	if err := balances.Credit(address, coin.Amount{Low: 1}); err != nil {
		t.Fatalf("second Credit(): %v", err)
	}
	got, ok = balances.Balance(address)
	if !ok || got != maxAmount() {
		t.Fatalf("saturated Balance() = %#v, %v", got, ok)
	}
}

func TestNightAddressBalancesDebit(t *testing.T) {
	address := filledUserAddress(1)
	balances := NewNightAddressBalances()
	if err := balances.Set(address, coin.Amount{Low: 5}); err != nil {
		t.Fatalf("Set(): %v", err)
	}
	if err := balances.Debit(address, coin.Amount{Low: 3}); err != nil {
		t.Fatalf("Debit(): %v", err)
	}
	got, ok := balances.Balance(address)
	if !ok || got != (coin.Amount{Low: 2}) {
		t.Fatalf("Balance() = %#v, %v, want 2", got, ok)
	}
	if err := balances.Debit(address, coin.Amount{Low: 3}); !errors.Is(
		err,
		ErrInsufficientNightAddressBalance,
	) {
		t.Fatalf("underflow Debit() error = %v", err)
	}
	got, ok = balances.Balance(address)
	if !ok || got != (coin.Amount{Low: 2}) {
		t.Fatalf("Balance() after underflow = %#v, %v", got, ok)
	}
	if err := balances.Debit(address, coin.Amount{Low: 2}); err != nil {
		t.Fatalf("exact Debit(): %v", err)
	}
	if _, ok := balances.Balance(address); ok || balances.Len() != 0 {
		t.Fatalf("zero balance remains, length %d", balances.Len())
	}
	if err := balances.Debit(address, coin.Amount{}); err != nil {
		t.Fatalf("zero Debit(): %v", err)
	}
}

func TestNightAddressBalancesTotalSaturates(t *testing.T) {
	balances := NewNightAddressBalances()
	if err := balances.Set(filledUserAddress(1), maxAmount()); err != nil {
		t.Fatalf("Set(max): %v", err)
	}
	if err := balances.Set(
		filledUserAddress(2),
		coin.Amount{Low: 1},
	); err != nil {
		t.Fatalf("Set(one): %v", err)
	}
	total, err := balances.Total()
	if err != nil {
		t.Fatalf("Total(): %v", err)
	}
	if total != maxAmount() {
		t.Fatalf("Total() = %#v, want u128::MAX", total)
	}
}

func TestNightAddressBalancesRejectInvalidState(t *testing.T) {
	var zero NightAddressBalances
	address := filledUserAddress(1)
	if err := zero.Set(address, coin.Amount{}); !errors.Is(
		err,
		ErrInvalidNightAddressBalances,
	) {
		t.Fatalf("zero Set() error = %v", err)
	}
	if err := zero.Credit(address, coin.Amount{}); !errors.Is(
		err,
		ErrInvalidNightAddressBalances,
	) {
		t.Fatalf("zero Credit() error = %v", err)
	}
	if err := zero.Debit(address, coin.Amount{}); !errors.Is(
		err,
		ErrInvalidNightAddressBalances,
	) {
		t.Fatalf("zero Debit() error = %v", err)
	}
	if _, err := zero.Total(); !errors.Is(
		err,
		ErrInvalidNightAddressBalances,
	) {
		t.Fatalf("zero Total() error = %v", err)
	}

	var balances *NightAddressBalances
	if err := balances.Set(address, coin.Amount{}); !errors.Is(
		err,
		ErrInvalidNightAddressBalances,
	) {
		t.Fatalf("nil Set() error = %v", err)
	}
	if err := balances.Credit(address, coin.Amount{}); !errors.Is(
		err,
		ErrInvalidNightAddressBalances,
	) {
		t.Fatalf("nil Credit() error = %v", err)
	}
	if err := balances.Debit(address, coin.Amount{}); !errors.Is(
		err,
		ErrInvalidNightAddressBalances,
	) {
		t.Fatalf("nil Debit() error = %v", err)
	}
	if _, err := balances.Total(); !errors.Is(
		err,
		ErrInvalidNightAddressBalances,
	) {
		t.Fatalf("nil Total() error = %v", err)
	}
	if balances.Len() != 0 {
		t.Fatalf("nil Len() = %d, want 0", balances.Len())
	}
	if _, ok := balances.Balance(address); ok {
		t.Fatal("nil balances contain address")
	}
}
