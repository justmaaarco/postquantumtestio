# Contributing to postquantumtestio

Thanks for your interest in contributing to **postquantumtestio** (the open-source CLI from [postquantumtest.io](https://postquantumtest.io))!

## Development Setup

`postquantumtestio` uses **Go 1.25+** (pure standard library, zero runtime dependencies) to leverage native `crypto/tls` support for `X25519MLKEM768` and `ConnectionState().CurveID`.

```bash
git clone https://github.com/justmaaarco/postquantumtestio.git
cd postquantumtestio
go test ./...
go build ./cmd/postquantumtestio
```

## Coding Guidelines

- Keep the core scanner **zero-dependency** (Go standard library only) so security teams can audit and ship a single static binary.
- Never silently swallow network errors—preserve classification signals (`clean_tls_alert`, `middlebox_timeout`, `middlebox_reset`, `tcp_unreachable`) so hybrid `ClientHello` intolerance stays observable.
- Add unit tests (using local `crypto/tls` listeners) for any new handshake probe, risk rule, or report format.

## Submitting Pull Requests

1. Fork the repository and create a feature branch (`git checkout -b feat/your-feature`).
2. Run `go vet ./...` and `go test -race ./...`.
3. Open a pull request describing the problem solved and any test evidence.
