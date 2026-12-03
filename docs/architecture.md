# Architecture

gompact owns native Midnight ledger behavior. The future node integration owns
Substrate networking, consensus, WASM execution, and the runtime-to-ledger host
functions.

The dependency direction is:

```text
ledger version -> transaction and state rules -> Impact VM -> values and codec
                                              -> proof verification
```

Shared code contains only behavior that is identical across ledger versions.
Version-specific packages select explicit rules rather than consulting mutable
global state. Internal packages may evolve while conformance is established;
the public ledger API will be introduced from the host-function callers' needs.

## Compatibility

The Rust Midnight ledger is the executable reference. Exact encodings, state
roots, transaction outcomes, fees, events, and proof decisions are consensus
contracts. Conformance progresses from exact upstream vectors, to differential
transaction fixtures, to block replay with state-root comparison at every
height.
