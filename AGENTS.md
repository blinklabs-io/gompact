# Agent guide for gompact

gompact is the pure-Go Midnight ledger implementation intended for use by a
Midnight full node. The deployed Rust ledger is the compatibility reference.

## Scope

- Implement ledger 8 first because every deployed Midnight block currently
  uses ledger 8.
- Keep shared primitives independent of a ledger version, then expose explicit
  ledger-version packages where behavior differs.
- Execute Midnight's on-chain Substrate runtime as WASM in the eventual node;
  do not reimplement runtime pallets here.
- Verify proofs; do not add proof generation or a Compact compiler.
- Keep the package free of CGO.

## Compatibility rules

- Consensus encodings, hashes, state transitions, fees, events, and failures
  must match the corresponding Rust implementation byte for byte.
- Reject non-canonical encodings. Never normalize untrusted wire input during
  decoding.
- Treat accepted invalid proofs and divergent state roots as release blockers.
- Do not infer behavior from the incomplete ledger specification when the Rust
  implementation or recorded chain data says otherwise.
- New protocol behavior needs differential fixtures or exact upstream vectors.

## Development

Use Go 1.26.11 or newer. Run repository checks from a dedicated worktree.

```sh
make format
make test
make vet
make lint
make nilaway
```

Use Conventional Commits and sign commits with `git commit -s`. New Go files
use `// Copyright 2026 Blink Labs Software`.
