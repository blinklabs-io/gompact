// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

// Package ledger8 exposes the deployed Midnight ledger-8 wire and application
// behavior implemented by gompact.
package ledger8

import (
	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	"github.com/blinklabs-io/gompact/internal/ledger8/impact"
	"github.com/blinklabs-io/gompact/internal/ledger8/ledger"
)

const (
	IdentifierSize            = coin.IdentifierSize
	AmountSize                = coin.AmountSize
	TransactionHashSize       = ledger.TransactionHashSize
	TransactionIdentifierSize = ledger.TransactionIdentifierSize
)

const (
	RewardClaim        = ledger.RewardClaim
	CardanoBridgeClaim = ledger.CardanoBridgeClaim
	CreateDustUpdate   = ledger.CreateDustUpdate
	DestroyDustUpdate  = ledger.DestroyDustUpdate

	MergedTransactionIdentifier = ledger.MergedTransactionIdentifier
	UniqueTransactionIdentifier = ledger.UniqueTransactionIdentifier
)

type (
	Amount              = coin.Amount
	UserAddress         = coin.UserAddress
	Nonce               = coin.Nonce
	PublicKey           = coin.PublicKey
	ShieldedTokenType   = coin.ShieldedTokenType
	UnshieldedTokenType = coin.UnshieldedTokenType

	CostDuration = impact.CostDuration
	CostModel    = impact.CostModel

	FixedPoint           = ledger.FixedPoint
	Duration             = ledger.Duration
	RunningCost          = ledger.RunningCost
	SyntheticCost        = ledger.SyntheticCost
	TransactionCostModel = ledger.TransactionCostModel
	TransactionLimits    = ledger.TransactionLimits
	DustParameters       = ledger.DustParameters
	FeePrices            = ledger.FeePrices
	LedgerParameters     = ledger.LedgerParameters

	Timestamp                       = ledger.Timestamp
	ClaimKind                       = ledger.ClaimKind
	OutputInstructionUnshielded     = ledger.OutputInstructionUnshielded
	OutputInstructionShielded       = ledger.OutputInstructionShielded
	DustPublicKey                   = ledger.DustPublicKey
	DustInitialNonce                = ledger.DustInitialNonce
	DustUpdateAction                = ledger.DustUpdateAction
	DustUpdateEvent                 = ledger.DustUpdateEvent
	IntentHash                      = ledger.IntentHash
	UTXO                            = ledger.UTXO
	UTXOMetadata                    = ledger.UTXOMetadata
	UTXOState                       = ledger.UTXOState
	SigningKey                      = ledgercrypto.SigningKey
	VerifyingKey                    = ledgercrypto.VerifyingKey
	Signature                       = ledgercrypto.Signature
	MerkleTreeDigest                = ledgercrypto.MerkleTreeDigest
	ClaimRewardsTransaction         = ledger.ClaimRewardsTransaction
	VerifiedClaimRewardsTransaction = ledger.VerifiedClaimRewardsTransaction
	OutsideTimeToDismissError       = ledger.OutsideTimeToDismissError
	TransactionHash                 = ledger.TransactionHash
	TransactionIdentifierKind       = ledger.TransactionIdentifierKind
	TransactionIdentifier           = ledger.TransactionIdentifier

	SystemTransaction                          = ledger.SystemTransaction
	OverwriteParametersSystemTransaction       = ledger.OverwriteParametersSystemTransaction
	DistributeNightSystemTransaction           = ledger.DistributeNightSystemTransaction
	PayBlockRewardsToTreasurySystemTransaction = ledger.PayBlockRewardsToTreasurySystemTransaction
	PayFromTreasuryShieldedSystemTransaction   = ledger.PayFromTreasuryShieldedSystemTransaction
	PayFromTreasuryUnshieldedSystemTransaction = ledger.PayFromTreasuryUnshieldedSystemTransaction
	DistributeReserveSystemTransaction         = ledger.DistributeReserveSystemTransaction
	CNightGeneratesDustUpdateSystemTransaction = ledger.CNightGeneratesDustUpdateSystemTransaction

	NightAddressBalances   = ledger.NightAddressBalances
	ReplayProtectionState  = ledger.ReplayProtectionState
	DustGenerationInfo     = ledger.DustGenerationInfo
	DustState              = ledger.DustState
	SystemTransactionState = ledger.SystemTransactionState
)

var (
	ErrInvalidAmount     = coin.ErrInvalidAmount
	ErrInvalidIdentifier = coin.ErrInvalidIdentifier
	ErrInvalidTokenType  = coin.ErrInvalidTokenType

	ErrInvalidLedgerParameters                = ledger.ErrInvalidLedgerParameters
	ErrInvalidClaimKind                       = ledger.ErrInvalidClaimKind
	ErrInvalidSystemTransaction               = ledger.ErrInvalidSystemTransaction
	ErrUnsupportedSystemTransaction           = ledger.ErrUnsupportedSystemTransaction
	ErrInvalidSystemTransactionState          = ledger.ErrInvalidSystemTransactionState
	ErrInvalidSystemTransactionApplication    = ledger.ErrInvalidSystemTransactionApplication
	ErrTreasuryDisabled                       = ledger.ErrTreasuryDisabled
	ErrInvalidBridgeFeeBasisPoints            = ledger.ErrInvalidBridgeFeeBasisPoints
	ErrIllegalNightDistribution               = ledger.ErrIllegalNightDistribution
	ErrNightDistributionArithmetic            = ledger.ErrNightDistributionArithmetic
	ErrInsufficientBlockRewardPool            = ledger.ErrInsufficientBlockRewardPool
	ErrInsufficientReservePool                = ledger.ErrInsufficientReservePool
	ErrScalarNightPoolOverflow                = ledger.ErrScalarNightPoolOverflow
	ErrIntentAlreadyExists                    = ledger.ErrIntentAlreadyExists
	ErrIntentTTLExpired                       = ledger.ErrIntentTTLExpired
	ErrIntentTTLTooFarInFuture                = ledger.ErrIntentTTLTooFarInFuture
	ErrInvalidReplayProtectionState           = ledger.ErrInvalidReplayProtectionState
	ErrInvalidDustPublicKey                   = ledger.ErrInvalidDustPublicKey
	ErrInvalidDustUpdateAction                = ledger.ErrInvalidDustUpdateAction
	ErrInvalidDustUpdateSystemTransaction     = ledger.ErrInvalidDustUpdateSystemTransaction
	ErrInvalidDustState                       = ledger.ErrInvalidDustState
	ErrDustGenerationInfoAlreadyPresent       = ledger.ErrDustGenerationInfoAlreadyPresent
	ErrInvalidClaimRewardsTransaction         = ledger.ErrInvalidClaimRewardsTransaction
	ErrInvalidClaimRewardsTransactionEnvelope = ledger.ErrInvalidClaimRewardsTransactionEnvelope
	ErrClaimRewardsNetworkMismatch            = ledger.ErrClaimRewardsNetworkMismatch
	ErrClaimRewardsSignatureVerification      = ledger.ErrClaimRewardsSignatureVerification
	ErrUnverifiedClaimRewardsTransaction      = ledger.ErrUnverifiedClaimRewardsTransaction
	ErrClaimRewardsTooSmall                   = ledger.ErrClaimRewardsTooSmall
	ErrOutsideTimeToDismiss                   = ledger.ErrOutsideTimeToDismiss
	ErrTransactionBlockLimitExceeded          = ledger.ErrTransactionBlockLimitExceeded
	ErrInvalidTransactionCostModel            = ledger.ErrInvalidTransactionCostModel
	ErrInvalidTransactionHash                 = ledger.ErrInvalidTransactionHash
	ErrInvalidTransactionIdentifier           = ledger.ErrInvalidTransactionIdentifier
	ErrInvalidNightAddressBalances            = ledger.ErrInvalidNightAddressBalances
	ErrInsufficientNightAddressBalance        = ledger.ErrInsufficientNightAddressBalance
	ErrInvalidUTXOState                       = ledger.ErrInvalidUTXOState
	ErrInvalidSigningKey                      = ledgercrypto.ErrInvalidSigningKey
	ErrInvalidVerifyingKey                    = ledgercrypto.ErrInvalidVerifyingKey
	ErrInvalidSignature                       = ledgercrypto.ErrInvalidSignature
)

// AmountFromUint64 returns a token amount from value.
func AmountFromUint64(value uint64) Amount {
	return coin.AmountFromUint64(value)
}

// ParseAmount decodes a fixed-width little-endian unsigned 128-bit amount.
func ParseAmount(data []byte) (Amount, error) {
	return coin.ParseAmount(data)
}

// ParseUserAddress decodes a fixed-width user address.
func ParseUserAddress(data []byte) (UserAddress, error) {
	return coin.ParseUserAddress(data)
}

// ParseNonce decodes a fixed-width coin nonce.
func ParseNonce(data []byte) (Nonce, error) {
	return coin.ParseNonce(data)
}

// ParsePublicKey decodes a fixed-width shielded coin public key.
func ParsePublicKey(data []byte) (PublicKey, error) {
	return coin.ParsePublicKey(data)
}

// ParseShieldedTokenType decodes a fixed-width shielded token type.
func ParseShieldedTokenType(data []byte) (ShieldedTokenType, error) {
	return coin.ParseShieldedTokenType(data)
}

// ParseUnshieldedTokenType decodes a fixed-width unshielded token type.
func ParseUnshieldedTokenType(data []byte) (UnshieldedTokenType, error) {
	return coin.ParseUnshieldedTokenType(data)
}

// ParseSigningKey parses and normalizes a ledger-8 signing key.
func ParseSigningKey(data []byte) (SigningKey, error) {
	return ledgercrypto.ParseSigningKey(data)
}

// ParseVerifyingKey parses a ledger-8 x-only public key.
func ParseVerifyingKey(data []byte) (VerifyingKey, error) {
	return ledgercrypto.ParseVerifyingKey(data)
}

// ParseSignature parses a canonical ledger-8 Schnorr signature.
func ParseSignature(data []byte) (Signature, error) {
	return ledgercrypto.ParseSignature(data)
}

// ParseTransactionHash decodes a fixed-width ledger-8 transaction hash.
func ParseTransactionHash(data []byte) (TransactionHash, error) {
	return ledger.ParseTransactionHash(data)
}

// ParseTransactionIdentifier decodes a ledger-8 transaction identifier.
func ParseTransactionIdentifier(data []byte) (TransactionIdentifier, error) {
	return ledger.ParseTransactionIdentifier(data)
}

// NightTokenType returns the native NIGHT token identifier.
func NightTokenType() UnshieldedTokenType {
	return coin.NightTokenType()
}

// UserAddressFromVerifyingKey derives the public NIGHT address for key.
func UserAddressFromVerifyingKey(key VerifyingKey) UserAddress {
	return coin.UserAddressFromVerifyingKey(key)
}

// NewFixedPoint constructs a non-negative 64.64 fixed-point ratio.
func NewFixedPoint(numerator, denominator uint64) (FixedPoint, error) {
	return ledger.NewFixedPoint(numerator, denominator)
}

// DurationFromSeconds constructs a duration from a signed 64-bit second count.
func DurationFromSeconds(seconds int64) Duration {
	return ledger.DurationFromSeconds(seconds)
}

// InitialLedgerParameters returns the deployed ledger-8 initial parameters.
func InitialLedgerParameters() LedgerParameters {
	return ledger.InitialLedgerParameters()
}

// EncodeTaggedLedgerParameters returns the deployed tagged parameter encoding.
func EncodeTaggedLedgerParameters(parameters LedgerParameters) []byte {
	return ledger.EncodeTaggedLedgerParameters(parameters)
}

// DecodeTaggedLedgerParameters decodes canonical deployed ledger parameters.
func DecodeTaggedLedgerParameters(data []byte) (LedgerParameters, error) {
	return ledger.DecodeTaggedLedgerParameters(data)
}

// EncodeTaggedSystemTransaction returns the deployed tagged encoding of a
// supported system transaction.
func EncodeTaggedSystemTransaction(
	transaction SystemTransaction,
) ([]byte, error) {
	return ledger.EncodeTaggedSystemTransaction(transaction)
}

// DecodeTaggedSystemTransaction decodes any supported deployed ledger-8
// system transaction.
func DecodeTaggedSystemTransaction(data []byte) (SystemTransaction, error) {
	return ledger.DecodeTaggedSystemTransaction(data)
}

// SystemTransactionHash returns the canonical ledger-8 system transaction
// identity.
func SystemTransactionHash(
	transaction SystemTransaction,
) (TransactionHash, error) {
	return ledger.SystemTransactionHash(transaction)
}

// SystemTransactionCost returns the synthetic resource cost of a supported
// ledger-8 system transaction.
func SystemTransactionCost(
	transaction SystemTransaction,
	parameters LedgerParameters,
) (SyntheticCost, error) {
	return ledger.SystemTransactionCost(transaction, parameters)
}

// EncodeTaggedClaimRewardsTransaction returns the canonical tagged claim
// rewards storage encoding.
func EncodeTaggedClaimRewardsTransaction(
	transaction ClaimRewardsTransaction,
) ([]byte, error) {
	return ledger.EncodeTaggedClaimRewardsTransaction(transaction)
}

// DecodeTaggedClaimRewardsTransaction decodes a canonical tagged claim
// rewards storage value.
func DecodeTaggedClaimRewardsTransaction(
	data []byte,
) (ClaimRewardsTransaction, error) {
	return ledger.DecodeTaggedClaimRewardsTransaction(data)
}

// EncodeTaggedClaimRewardsLedgerTransaction wraps a claim rewards transaction
// in the deployed ledger-8 transaction enum encoding.
func EncodeTaggedClaimRewardsLedgerTransaction(
	transaction ClaimRewardsTransaction,
) ([]byte, error) {
	return ledger.EncodeTaggedClaimRewardsLedgerTransaction(transaction)
}

// DecodeTaggedClaimRewardsLedgerTransaction decodes a claim rewards variant
// from the deployed ledger-8 transaction enum encoding.
func DecodeTaggedClaimRewardsLedgerTransaction(
	data []byte,
) (ClaimRewardsTransaction, error) {
	return ledger.DecodeTaggedClaimRewardsLedgerTransaction(data)
}

// VerifyClaimRewardsTransaction verifies the ledger-8 stateless claim rules.
func VerifyClaimRewardsTransaction(
	transaction ClaimRewardsTransaction,
	networkID string,
) (VerifiedClaimRewardsTransaction, error) {
	return ledger.VerifyClaimRewardsTransaction(transaction, networkID)
}

// NewNightAddressBalances returns an empty initialized NIGHT balance map.
func NewNightAddressBalances() NightAddressBalances {
	return ledger.NewNightAddressBalances()
}

// NewReplayProtectionState returns empty initialized replay-protection state.
func NewReplayProtectionState() ReplayProtectionState {
	return ledger.NewReplayProtectionState()
}

// NewUTXOState returns empty initialized unshielded UTXO state.
func NewUTXOState() UTXOState {
	return ledger.NewUTXOState()
}

// NewDustState returns empty initialized ledger-8 DUST state.
func NewDustState() DustState {
	return ledger.NewDustState()
}

// ApplyDustUpdateSystemTransaction returns the atomic state transition for a
// deployed ledger-8 DUST update system transaction.
func ApplyDustUpdateSystemTransaction(
	state DustState,
	transaction CNightGeneratesDustUpdateSystemTransaction,
) (DustState, error) {
	return ledger.ApplyDustUpdateSystemTransaction(state, transaction)
}

// NewSystemTransactionState returns initialized aggregate system-transaction
// state.
func NewSystemTransactionState(
	parameters LedgerParameters,
	reservePool Amount,
	blockRewardPool Amount,
	lockedPool Amount,
	treasury Amount,
) SystemTransactionState {
	return ledger.NewSystemTransactionState(
		parameters,
		reservePool,
		blockRewardPool,
		lockedPool,
		treasury,
	)
}

// ApplySystemTransaction returns the atomic aggregate state transition for a
// supported deployed ledger-8 system transaction.
func ApplySystemTransaction(
	state SystemTransactionState,
	transaction SystemTransaction,
	blockTime Timestamp,
) (SystemTransactionState, error) {
	return ledger.ApplySystemTransaction(state, transaction, blockTime)
}

// ApplyClaimRewardsTransaction atomically applies a verified claim to the
// aggregate ledger-8 system state and unshielded UTXO state.
func ApplyClaimRewardsTransaction(
	verified VerifiedClaimRewardsTransaction,
	state *SystemTransactionState,
	utxos *UTXOState,
	blockTime Timestamp,
) (UTXO, error) {
	return ledger.ApplyClaimRewardsToSystemState(
		verified,
		state,
		utxos,
		blockTime,
	)
}
