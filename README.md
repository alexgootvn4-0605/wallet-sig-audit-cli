# wallet-sig-audit-cli

Zero-dependency Go static security analyzer (`go/ast`, `go/parser`, `go/token`) that scans Go wallet SDKs, bridge relayers, and signing libraries for high-impact cryptographic verification anti-patterns observed in production audits.

## Rules

| Rule ID | Severity | Anti-Pattern | Risk |
|---|---|---|---|
| `WSA001` | `CRITICAL` | `// TODO` / `FIXME` or stub `return nil` / `return true, nil` inside `Verify*` functions | Complete signature or proof verification bypass |
| `WSA002` | `HIGH` | Bitwise mask checks comparing `(x & mask) == 1` instead of `!= 0` (e.g. MSB-first bit `< 7`) | Silent authorization/bitmap flag bypass for all non-LSB bits |
| `WSA003` | `CRITICAL` | `Verify*` function accepting an `address` / `addr` parameter never referenced in body | Missing pubkey-to-address binding; attacker signs with their own keypair |

## Quick Start

```bash
go install github.com/alexgootvn4-0605/wallet-sig-audit-cli@v0.1.0
```

Or build from source:

```bash
git clone https://github.com/alexgootvn4-0605/wallet-sig-audit-cli.git
cd wallet-sig-audit-cli
go build -o wallet-sig-audit .
./wallet-sig-audit -path /path/to/go-wallet-sdk
```

### Flags

- `-path` (default `.`): Go file or directory tree to scan (skips `.git`, `vendor`, `node_modules`, `testdata`).
- `-format` (default `text`): Output format (`text` or `json`).
- `-include-tests` (default `false`): Include `*_test.go` files.
- `-fail-on-finding` (default `true`): Exit with code `1` when findings are detected (CI-ready).
- `-version`: Print CLI version.

### Example JSON Output

```bash
./wallet-sig-audit -path ./sdk -format json
```

## Run Tests

```bash
go test -v -count=1 ./...
```

## License

MIT
