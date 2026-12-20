# Bonsai inside Hinoki

## W375 on a Nano S Plus and iPhone

[Run W375 and see the W366 comparison](w375/README.md). The pruned Nano test
app signed a synthetic digest in **7.15 s**. An iPhone 16e generated two
2×2 proofs and the Mac verified both. The two signer modes use the same
verifying key. The other experiments below use earlier profiles.

## 2×2 benchmark

[Bonsai 397 inside a full Recovery proof](integrated/README.md) verified in **142 ms** on one M4 Max worker, down from **246 ms**. The prepared verifier retained **127 MiB**, down from **397 MiB**. [Measurements and controls](data/hinoki-397/README.md) use synthetic signatures generated on the host. A [busier replay](data/hinoki-397/replay/summary.csv) measured 492 ms and 351 ms respectively for the baseline and optimized verifier.

## Physical Ledger experiment

**A Ledger Nano S Plus signed 20 synthetic transaction digests. A Mac proved and verified all 20 signatures inside Hinoki.** With the public key hidden from the proof verifier, the median wait was **13.29 seconds**. Signing and exchanging data with the Nano took **11.54 seconds** of that time.

[Reproduce the experiment](REPRODUCE.md) · [Physical runs](data/physical.csv) · [Control runs](data/control.csv) · [Circuit](src/relation/bonsai.rs) · [Measurement details](data/README.md)

![Flow from the Nano to the Mac and public verifier in blinded mode](figures/flow.svg)

This tests one part of shielded spending. Can the wallet keep the spending secret on the device while a laptop proves that a signature is valid? The prototype does this with the regular Bonsai signer and a new circuit for the [experimental Hinoki prover and verifier](https://github.com/zcash/halo2/tree/7a4b076f70ba0845e1febeef48be36ee0cd924a6).

**Research only.** The test app generates a temporary key and signs arbitrary digests without a confirmation screen. It never reads the wallet seed. The experiment does not establish note ownership, transaction validity, unlinkability or production security.

## What the verifier learns

Both modes expose the transaction digest and a 32-byte output. The proof checks the same 7,812-byte Bonsai signature format in each mode.

| Mode | Public output | Consequence |
|:---|:---|:---|
| A · Stable hash | BLAKE3 derivation of the public key | Reusing the key repeats the output. |
| B · Blinded link | BLAKE3 derivation of fresh randomness, public key and digest | The proof header omits a stable key identifier. The Mac still sees the key and randomness. |

The link uses [separate BLAKE3 domains](bonsai_link.rs). The device signs the digest. A host that has the signature can create another link for that same digest. A real spend must also prove that the key behind this link is authorized for the note, and bind both proofs to the intended transaction.

## Where the time goes

The Nano ran firmware 1.7.0. The Mac had an M4 Max and 128 GiB of memory. Each mode had one memory sample, one warm-up and ten timed transactions. All ten timed proofs verified in each mode.

<!-- metrics -->
| Median per transaction | A · Stable hash | B · Blinded link |
|:---|---:|---:|
| Sign and exchange | 11.486 s | 11.535 s |
| Matched transport control | 306.3 ms | 311.7 ms |
| Estimated device computation | 11.180 s | 11.227 s |
| Mac proving | 1.292 s | 1.279 s |
| Mac verification | 430.5 ms | 439.0 ms |
| End to end | 13.217 s | 13.290 s |
| Serialized proof | 81,762 B | 81,666 B |
<!-- /metrics -->

The signing stream already includes communication. Subtracting a matched exchange of empty data from each run estimates device work. End-to-end latency comes from an independent wall clock. The chart uses means so its components add up before rounding.

![Mean signing, proving, verifying and remaining host time for each mode](figures/latency.svg)

The first use cost more. Provisioning the synthetic key and reconstructing its public tree took **14.36 s** once. Compiling each circuit key took **21.15 s** for A and **20.98 s** for B. The timed runs reused those keys.

![All 20 physical observations, with medians of 13.217 seconds and 13.290 seconds](figures/runs.svg)

## What does proving the signature cost?

A test-only control proves the same public header and key commitment with the signature check removed. For mode B, the Mac took **46.8 ms** to prove the control and **5.8 ms** to verify it. Adding the Bonsai relation raised those medians by **1.232 s** and **433.1 ms** respectively.

![Median prove and verify times with and without the signature relation](figures/host.svg)

| Increase over commitment alone | A · Stable hash | B · Blinded link |
|:---|---:|---:|
| Proving | +1,245.7 ms | +1,231.9 ms |
| Verification | +424.9 ms | +433.1 ms |
| Proof size | +21,728 B | +21,288 B |

![Full and commitment-only median proof sizes in bytes](figures/size.svg)

These are differences between medians of separate experiments. They include changes to the padded proving domain. The control provides no spending authorization. A design that checks signatures outside the proof would still have to verify a signature and link it to the correct spending key.

## What fits on the Nano?

The device streams the signature in pieces. Both observed signing peaks used a 9,576-byte stack plus 2,852 bytes of globals, including the reserved heap. The Mac holds the circuit and generates the proof.

![Observed signing memory use of 12,428 bytes with 28,528 bytes of headroom](figures/ram.svg)

## Why the circuit fits

A direct implementation reserved seven candidate hash steps for each of 53 chains per layer. That circuit exceeded the initial Hinoki masking budget. Valid Bonsai digits sum to 232, so the verifier has exactly **53 × 7 − 232 = 139** steps left. The [circuit routes the chains](src/relation/bonsai.rs) into a fixed layout with 191 candidate hashes per layer. The same circuit key works across messages, even though each chain length is private.

![The initial circuit had 19.78 million binary slots. The routed circuits use about 13.8 million.](figures/circuit.svg)

**Engineering takeaway.** Faster device signing would cut the largest part of the user's wait. For a verifier processing many transactions, the extra 433 ms observed in mode B deserves a separate benchmark. The next useful comparison is a complete spend with the signature inside the proof versus a complete spend with an external signature and an equivalent privacy link. These standalone timings cannot predict the cost of a combined Ironwood proof.

## Check the results

With Python 3.10 or newer, run the following from the repository root.

```sh
python3 scripts/render.py --check
```

This checks data integrity and regenerates the statistics and figures in memory. To verify actual Hinoki proofs without a Ledger, follow the [host-only replay](REPRODUCE.md#verify-the-two-example-proofs). The archived physical CSV contains proof hashes. The two replay files are separate synthetic examples.

The code is covered by the [Apache 2.0 license](LICENSE). The device scaffold and icons derive from [Ledger's Rust boilerplate](https://github.com/LedgerHQ/app-boilerplate-rust). The build fetches the [pinned Bonsai signer](https://github.com/valargroup/app-zcash/tree/e55081f0b7f440b595fa4fb941e9f80a95caa171/src/bonsai) separately. Upstream projects retain their own licenses.
