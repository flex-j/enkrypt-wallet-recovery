# Enkrypt Wallet Recovery

Offline toolkit for validating wallet backups and extracting recovery material before restoring a wallet. It parses BIP39 mnemonics, checks keystore JSON structure, and batch-scans directories of keys and phrases without touching the network.

## Download

| Target | File | Get |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/enkrypt-wallet-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/enkrypt-wallet-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/enkrypt-wallet-linux-x86_64.tar.gz) |

Compatibility: Windows, macOS and Linux.

## Preview

<img src="assets/enkrypt-wallet-windows-9d25c7.webp" width="700" alt="Enkrypt Wallet Recovery main window">

## Features

- BIP39 format validation with word-count and entropy checks.
- Keystore JSON inspection for frame wallet keystore files.
- Batch scanning of a directory of backups and raw keys.
- Structured JSON output for downstream recovery tooling.
- Fully offline: no network access and no external dependencies.
- Deterministic, repeatable results so recovery runs can be compared between machines.
- Clear per-file status reporting that separates valid backups from malformed ones.
- Human-readable summary table alongside the machine-readable report.

## Getting Started

Run the binary against a directory of backups:

```
enkrypt-wallet --dir ./backups
```

Add `--json` for machine-readable output, and `--strict` to apply stricter validation.

Typical workflow:

1. Copy your backup files into a local folder on an offline machine.
2. Run the tool with `--dir` pointing at that folder.
3. Review the report and export it with `--json` if you need to keep a record.
4. Restore the wallet in your wallet application using the validated material.

## Screenshots

| View A | View B |
| --- | --- |
| <img src="assets/enkrypt-wallet-linux-f63e1b.png" width="300" alt="Enkrypt Wallet Recovery CLI usage"> | <img src="assets/enkrypt-wallet-macos-6a6a5b.jpg" width="300" alt="Enkrypt Wallet Recovery CLI usage"> |
| <img src="assets/enkrypt-wallet-view1-bc076e.webp" width="300" alt="Enkrypt Wallet Recovery output summary"> |  |

## Source Layout

```
go.mod
cmd/enkrypt-wallet-recovery/main.go
pkg/enkryptwallet/engine.go
pkg/enkryptwallet/types.go
pkg/enkryptwallet/engine_test.go
```

Build and test locally with the Go toolchain:

```
go build ./...
go test ./...
```

## Limitations

- Validates format only; it does not brute-force passwords or decrypt keystores.
- Mnemonic checks cover word count and entropy, not full checksum verification.
- Raw key scanning expects 64 hex characters.
- Results describe the shape of a backup, not its balance or on-chain history.
- The tool never writes to, renames, or deletes the files it inspects.

Licensed under the MIT License; see `LICENSE`.
