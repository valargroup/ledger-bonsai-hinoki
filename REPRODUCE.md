# Reproduce the benchmark

Use a 64-bit Unix machine and run commands from the repository root. The reference machine used Rust 1.98.1 on Apple Silicon. Allow substantial memory for circuit compilation and run one prover at a time. The Mac compiles the circuit key on startup, even for a single verification. The device and prover builds have separate lockfiles.

## Recalculate the tables and figures

Python 3.10+ and its standard library are enough. The first command is read-only. The second rewrites the generated table in the README, seven SVGs and the JSON summary.

```sh
python3 scripts/render.py --check
python3 scripts/render.py
```

The frozen inputs are described in [data/README.md](data/README.md). A new experiment writes to a separate path so it cannot overwrite the archive.

## Verify the two example proofs

These examples come from a disposable **host** signer. They contain only a public header and proof. The original hardware run retained SHA-256 hashes of the proofs, so its 20 historical proofs cannot be replayed here.

```sh
cargo +stable build --release --locked
host=target/release/ledger-bonsai-hinoki
"$host" bonsai-verify A < fixtures/A.proof
"$host" bonsai-verify B < fixtures/B.proof
```

Each command builds the fixed circuit key, checks the proof and prints the decode and verification time in nanoseconds on success. A rejected proof exits with status 1. The selected mode determines the circuit and transcript. Each file starts with 32 bytes of transaction digest and 32 bytes of output. All remaining bytes encode one Hinoki proof. The [verifier](src/main.rs) supplies the zero error limb itself.

To make new samples and exercise the negative checks, choose a destination directory that does not exist. These proofs are randomized.

```sh
mkdir -p runs
cargo +stable test --locked --release -- --test-threads=1
DEMO_DIR=runs/examples cargo +stable test --release --locked generate_examples -- --ignored --nocapture
"$host" bonsai-verify B < runs/examples/B.proof
```

## Run the Mac-only control

The ignored benchmark compiles the same public header and commitment code with a separate domain and no signature relation. It verifies every proof before printing a row. The first run in each mode warms up the prover. The following ten contribute to the comparison.

```sh
mkdir -p runs
cargo +stable test --release --locked commitment_only_control -- --ignored --nocapture > runs/control.log
grep '^control,' runs/control.log > runs/control.csv
```

## Build and exercise the Nano app in Speculos

Use Docker, Bash, curl and shasum. The [build](device/build.sh) fetches three public signer files at a fixed revision and checks [their hashes](device/signer.sha256). The pinned [Ledger image](device/image.txt) builds the separate app with the SDK. The [container script](device/build-in-container.sh) checks the BLAKE3 archive and adapts its build-time Windows detection to the single-component Nano target. Docker uses named Cargo cache volumes.

```sh
./device/build.sh
elf=device/target/nanosplus/release/bonsai-bench
shasum -a 256 "$elf"
cat "$elf.sha256"
./device/speculos.sh
```

The last command starts a headless emulator with its command port bound to localhost. Leave it running and in another terminal at the repository root run the following after building the host.

```sh
mkdir -p runs
python3 scripts/benchmark.py speculos runs/smoke.csv --runs 1
```

Expect a top-tree check, one memory sample, one warm-up, one timed proof and a successful standalone verification for each mode. Stop the emulator with Ctrl+C or `docker stop bonsai-review-speculos`. Speculos validates functionality. Its wall clock does not measure Nano performance.

## Optional physical run

**Use only a dedicated test Nano S Plus.** This app signs arbitrary synthetic digests without review. Never send real wallet or transaction data. It creates a random key at setup and reads no wallet seed. Installation replaces any earlier app with the same name. The measured app hash and ELF checksum are in [profile.json](data/profile.json). Check the local build and the app hash shown on the device before approving.

The physical runner used Python 3.12, ledgercomm 1.2.1, hidapi 0.15.0 and ledgerblue 0.1.58. With uv installed, create an isolated environment and close other Ledger clients. Leave the Nano on its dashboard.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv ledgercomm==1.2.1 hidapi==0.15.0 ledgerblue==0.1.58
elf=device/target/nanosplus/release/bonsai-bench
.venv/bin/python -m ledgerblue.runScript --scp --elfFile "$elf" --fileName "$elf.apdu"
```

Open **Bonsai Bench** after installation. Supply the actual firmware version and a new CSV filename. The logged ELF hash identifies the local file. It does not independently verify which binary the device runs.

```sh
mkdir -p runs
read -r firmware
.venv/bin/python scripts/benchmark.py nano runs/physical.csv --firmware "$firmware" --runs 10
```

A complete run writes 24 rows. The runner flushes each completed sample. If the USB session ends or the device locks, preserve the partial file and start a fresh run in a new file. A restart generates a different key. Use `--case A` or `--case B` for a single mode.

## Host interface

The [runner](scripts/benchmark.py) invokes `bonsai-batch A` or `bonsai-batch B` and submits fixed-width records on standard input. Each contains a one-byte negative-check flag, digest (32), claimed output (32), public key (40), blind (32 in B only) and signature (7,812). No private signing seed enters this interface. Each response starts with four unsigned big-endian 64-bit numbers giving setup, proving and verification times in nanoseconds, then proof length in bytes. The serialized proof follows. `bonsai-precheck` accepts one such request and checks the native signature and commitment only.
