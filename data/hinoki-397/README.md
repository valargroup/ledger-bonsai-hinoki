# Single-threaded 2×2 measurements

The first combined run verified in **142 ms** on a shared M4 Max. The repeat measured **141 ms**. Both use the same 397-compression signature profile as the baseline. The baseline already has a specialized binary projection. It measures this repository's harness, not stock upstream Hinoki.

| Run | Verify | Prove | Projection within verify | Retained key | Warm peak | Packed data words |
|---|---:|---:|---:|---:|---:|---:|
| [Baseline](base.log) | 246 ms | 1,149 ms | 194 ms | 397 MiB | 542 MiB | 86,147 |
| [Carry shortcut only](fast-only.log) | 289 ms | 1,151 ms | 228 ms | 395 MiB | 540 MiB | 86,147 |
| [XOR reuse only](reuse-fold.log) | 164 ms | 1,031 ms | 107 ms | 151 MiB | 297 MiB | 86,147 |
| [Both](arx-base-fold.log) | 142 ms | 954 ms | 89 ms | 127 MiB | 274 MiB | 86,147 |
| [Smallest layout](arx-csa-min-fold.log) | 150 ms | 886 ms | 98 ms | 119 MiB | 263 MiB | 83,582 |

[All 13 rows](summary.csv) include [a second baseline](repeat-base.log) and [a second combined run](repeat-arx-base-fold.log). Each number above is a median over five different synthetic transaction digests after one warm-up. Verification includes decoding with a prepared key. Proving includes witness preparation and proof encoding. Fixture generation and key setup are excluded. The heap meter measures allocations released with the retained verifier and adds the largest temporary heap increase over three more verifications for the warm peak. It excludes stacks and general process overhead. CPU affinity was unrestricted.

## Reading the comparisons

- Reusing XOR expressions in both Recovery and Bonsai makes the carry shortcut applicable to 6,072,821 of 8,044,587 gates. Only 1,028,677 match without reuse. The two optimizations work best together. The median serialized proof was 81,568 bytes with both and 81,152 bytes at baseline.
- The `fold` variants reuse rotated XOR expressions in Bonsai. The `arx` variants and `reuse-fold` extend this to Recovery. The `min` variants disable Recovery word-addition budgets. The `csa` and `ripple` labels distinguish two ways to implement additions. The `inline` run makes two substitution passes, and the two `arx` size runs make four. See [the exact settings](../../integrated/run.sh).
- Every integrated run uses a 2²⁴ domain. The 2²³ target allows 65,536 words of 128 bits, with 2,048 reserved for masking. The smallest layout needs 20,094 fewer words to fit. Its median proof grew to 84,580 bytes.
- [Control 23](control23.log) and [control 24](control24.log) pad the same Recovery-only circuit to different domains. Proving took 420 and 551 ms respectively. Verification took 76 and 72 ms. Neither control includes Bonsai.

The 10,708-byte signature uses heights 14 and 8, base 2, a digit sum of 99, 16 FORS trees of height 11, six forced bits and a 20-byte node. The compact WOTS digit hash uses 58 input bytes. The test checks 339 BLAKE2s and 58 BLAKE2b compressions per signature. Synthetic inputs use 2¹¹ active top leaves. Signing time and key lifetime are outside this experiment.

[Reproduce these measurements](../../integrated/README.md)

## Fresh build under load

The [separate replay](replay/summary.csv) used Rust 1.98.1, the pinned archives and the default two variants. The [baseline](replay/base.log) and [combined](replay/arx-base-fold.log) runs reproduced the original key digests, layout counts, retained heap and proof checks. The host was busier. Verification medians were 492 and 351 ms, while proving medians were 1,665 and 2,193 ms. Proving was slower with the optimization in this replay. Treat latency as sensitive to contention and run order. The replay is excluded from the original 13 rows.

```sh
perl integrated/summarize.pl data/hinoki-397/replay base arx-base-fold | diff -u data/hinoki-397/replay/summary.csv -
```
