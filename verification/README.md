# Independent Verification & Replication Guide

This directory provides a self-contained harness to independently verify `postquantumtestio` results against an unrelated TLS implementation (**OpenSSL 3.5+**).

## 1. Run `postquantumtestio` on the sample target list

From the repository root:

```bash
postquantumtestio scan -f verification/sample-targets.txt --vantage local-verify --json-out verification-run.json
```

(Or build from source first with `go build -o postquantumtestio ./cmd/postquantumtestio`.)

## 2. Cross-check against OpenSSL 3.5+

### macOS / Linux (`openssl` 3.5+ and `jq` required)

```bash
chmod +x verification/crosscheck-openssl.sh
./verification/crosscheck-openssl.sh verification-run.json
```

### Windows (PowerShell + `openssl` 3.5+)

```powershell
.\verification\crosscheck-openssl.ps1 -ReportPath .\verification-run.json
```

The cross-check invokes `openssl s_client -tls1_3 -groups X25519MLKEM768:X25519` for each reachable endpoint and compares whether OpenSSL and `postquantumtestio` agree on browser-default hybrid `X25519MLKEM768` negotiation (`AGREE` vs. `DISAGREE`).

## 3. Report Discrepancies

If you observe a reproducible mismatch between `postquantumtestio` and OpenSSL 3.5+ (or another independent TLS stack such as BoringSSL or Go `crypto/tls`), please open a GitHub Issue including:
- Your `postquantumtestio version` and OS/vantage location
- The target domain and `verification-run.json` entry
- The raw `openssl s_client` handshake output (with `-tlsextdebug` if applicable)

Note: Some targets behind geo-distributed CDNs (or `pq_forced` endpoints such as `vlada.gov.cz`) may behave differently depending on vantage POP or whether only `X25519MLKEM768` is offered (`-groups X25519MLKEM768` without `:X25519`).
