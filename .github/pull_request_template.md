## What does this change?

<!-- The problem it solves and how. Link the issue if there is one. -->

## How was it tested?

<!-- Tests added or updated, and any manual checks (redact private hostnames). -->

## Checklist

- [ ] `gofmt -l .` prints nothing, and `go vet ./...` passes
- [ ] `go test -race ./...` passes
- [ ] The core scanner still uses only the Go standard library
- [ ] Report output that includes data from scanned servers is escaped for its format
- [ ] `CHANGELOG.md` updated under **Unreleased** for user-visible changes
