# Development

For organization-wide contribution rules, see the
[Blink Labs contributing guide](https://github.com/blinklabs-io/.github/blob/main/CONTRIBUTING.md).

## Requirements

- Go 1.26.11 or newer
- GNU Make
- golangci-lint v2

## Checks

```sh
make format
make test
make vet
make lint
make nilaway
```

Tests that claim protocol compatibility must use an exact Rust-produced vector,
a differential fixture, or recorded chain data. Unit tests alone do not prove
ledger compatibility.
