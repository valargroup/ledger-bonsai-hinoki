# W375 in a 2×2 Hinoki proof

The pruned Nano S Plus test app signed a synthetic digest in **7.15 s**.
The iPhone 16e proved the same signature twice, once starting cold and once
with a cached key. The M4 Max accepted both proofs.

| Measured | W366 | W375 pruned |
|---|---:|---:|
| Nano key setup | 48.35 s | 24.36 s |
| Signing including USB, excluding review | 12.57 s | 7.15 s |
| Signature bytes | 9,008 | 9,134 |
| BLAKE2-only circuit words | 81,530 | 82,638 |
| Phone cached key setup | 479 ms | 463 ms |
| Phone proving with cached key | 1.67 s | 1.69 s |
| Phone peak process memory | 667 MiB | 707 MiB |
| Mac verification, warm median | 109 ms | 107 ms |
| Sum of signing, cached setup, proving and warm verification | 14.84 s | 9.40 s |

[Comparison](results/comparison.csv) · [Mac verification samples](results/verification.csv)

One physical signature per profile. The sum excludes review, one-time Nano
setup and relay time. Each proof used one worker. The Mac replay alternated
profiles over four passes. Round zero is cold. The comparison uses the
remaining 48 samples per profile. The original rows in the CSV refer to the
separate first runs. Phone measurements used Vizor Lab 415 and 416.

## What the test covers

W375 uses 18-byte nodes, heights 11 over 9, 18 FORS trees of height 10,
six forced bits and base-2 Winternitz with digit sum 91. The pruned key
keeps 1,024 top leaves and 128 leaves per bottom tree. The two Speculos
fixtures exercise positions inside and outside that subset. Both use the
same verifier and different disposable signing keys.

The proof checks one signature for two synthetic inputs under one spending
key. The digest is 32 copies of byte 0x5a. A synthetic registration tag
stands in for authenticated enrollment. This experiment does not establish
transaction authorization, unlinkability, signing lifetime or a signing
time percentile. Use only test data and a spare device.

## Reproduce from the repository root

Use a 64-bit little-endian host with stable Rust, Python 3, Bash, a C compiler,
curl, shasum, patch, tar and zstd. Allow several GiB of disk and RAM.

```sh
python3 w375/verify.py w375/fixtures/pruned.bin
python3 w375/verify.py w375/fixtures/unpruned.bin
bash w375/host/prepare.sh runs/w375
bash w375/host/build.sh runs/w375
python3 w375/replay.py runs/w375
```

Preparation uses the pinned Orchard and Halo2 archives in
[the underlying benchmark](../integrated/prepare.sh). Each patch advances
the source from generator to prover to verifier to heap-instrumented verifier.
The build checks the circuit digest and key round trip. Replay uses a host
build of the phone prover, verifies both proofs, and includes negative
controls for the signature, proof, digest and registration tag. It needs
neither a phone nor a Ledger. The Vizor app and signing credentials are
outside this repository.

## Pruned Nano test app

With Docker, build the pinned signer and run Speculos in a separate terminal.

```sh
bash w375/device/build.sh runs/w375-nano
bash runs/w375-nano/speculos.sh
```

Run the following from the repository root. Review the fixed test digest
in Speculos on port 10984 and approve the test signature.

```sh
python3 w375/sign.py speculos runs/w375-test.bin
python3 w375/replay.py runs/w375 --record runs/w375-test.bin
```

For a spare Nano S Plus already running Bonsai 375 Test, install
`ledgercomm[hid]` in an isolated Python environment. Run
`python3 w375/sign_once.py runs/w375-usb` and replay
`runs/w375-usb/test-1.bin` with the same command. The device generates a
temporary test key and shows only the digest. Never use this app for funds.
