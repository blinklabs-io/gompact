// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

var (
	ErrInvalidNightAddressBalances = errors.New(
		"invalid ledger-8 NIGHT address balances",
	)
	ErrInsufficientNightAddressBalance = errors.New(
		"insufficient ledger-8 NIGHT address balance",
	)
)

// NightAddressBalances stores NIGHT amounts by user address. It is not safe
// for concurrent use.
type NightAddressBalances struct {
	initialized bool
	values      map[coin.UserAddress]coin.Amount
}

// NewNightAddressBalances returns an empty initialized balance map.
func NewNightAddressBalances() NightAddressBalances {
	return NightAddressBalances{
		initialized: true,
		values:      make(map[coin.UserAddress]coin.Amount),
	}
}

// Len returns the number of stored address entries.
func (balances *NightAddressBalances) Len() int {
	if balances == nil {
		return 0
	}
	return len(balances.values)
}

// Balance returns the NIGHT amount stored for address.
func (balances *NightAddressBalances) Balance(
	address coin.UserAddress,
) (coin.Amount, bool) {
	if balances == nil {
		return coin.Amount{}, false
	}
	value, ok := balances.values[address]
	return value, ok
}

// Set adds or replaces an address balance. It is intended for genesis and
// persisted-state restoration; ledger transitions use Credit and Debit.
func (balances *NightAddressBalances) Set(
	address coin.UserAddress,
	amount coin.Amount,
) error {
	if balances == nil {
		return ErrInvalidNightAddressBalances
	}
	if err := balances.validate(); err != nil {
		return err
	}
	balances.values[address] = amount
	return nil
}

// Credit adds amount to address, saturating at the maximum u128 value.
func (balances *NightAddressBalances) Credit(
	address coin.UserAddress,
	amount coin.Amount,
) error {
	if balances == nil {
		return ErrInvalidNightAddressBalances
	}
	if err := balances.validate(); err != nil {
		return err
	}
	current := balances.values[address]
	next, ok := current.Add(amount)
	if !ok {
		next = maxAmount()
	}
	balances.values[address] = next
	return nil
}

// Debit subtracts amount from address and removes a zero remainder.
func (balances *NightAddressBalances) Debit(
	address coin.UserAddress,
	amount coin.Amount,
) error {
	if balances == nil {
		return ErrInvalidNightAddressBalances
	}
	if err := balances.validate(); err != nil {
		return err
	}
	current := balances.values[address]
	next, ok := current.Sub(amount)
	if !ok {
		return fmt.Errorf(
			"%w: requested %#v, available %#v",
			ErrInsufficientNightAddressBalance,
			amount,
			current,
		)
	}
	if next.IsZero() {
		delete(balances.values, address)
	} else {
		balances.values[address] = next
	}
	return nil
}

// Total returns the saturating sum of all stored NIGHT balances.
func (balances *NightAddressBalances) Total() (coin.Amount, error) {
	if balances == nil {
		return coin.Amount{}, ErrInvalidNightAddressBalances
	}
	if err := balances.validate(); err != nil {
		return coin.Amount{}, err
	}
	var total coin.Amount
	for _, amount := range balances.values {
		var ok bool
		total, ok = total.Add(amount)
		if !ok {
			return maxAmount(), nil
		}
	}
	return total, nil
}

func (balances *NightAddressBalances) validate() error {
	if balances == nil || !balances.initialized || balances.values == nil {
		return ErrInvalidNightAddressBalances
	}
	return nil
}

func maxAmount() coin.Amount {
	return coin.Amount{Low: ^uint64(0), High: ^uint64(0)}
}
