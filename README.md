# gompact

gompact is a pure-Go implementation of the native Midnight ledger components
needed by a full node.

The first compatibility target is Midnight ledger 8, which covers deployed
Preview, Preprod, and mainnet history. The implementation begins at the shared
wire and execution layers: `midnight:` serialization, field-aligned binary
values, Impact VM state and operations, ledger storage, and proof verification.
Ledger 9 and its ledger-8 migration follow as separate versioned behavior.

gompact does not compile Compact contracts and does not replace Midnight's
on-chain Substrate runtime. A full node executes that runtime as WASM; gompact
provides the native ledger host behavior called by the runtime. It verifies
proofs but does not generate them.

## Status

Development is in progress. No package is ready for production use.

## Development

Go 1.26.11 or newer is required.

```sh
make test
make vet
make lint
make nilaway
```

See [DEVELOPMENT.md](DEVELOPMENT.md) for the local workflow.
