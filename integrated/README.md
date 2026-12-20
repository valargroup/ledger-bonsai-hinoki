# Bonsai 397 in a 2×2 Recovery proof

This experiment verifies a single hidden Bonsai signature for two inputs controlled by the same key. A host generates synthetic signatures, proves the combined statement and verifies serialized proofs. The physical Nano S Plus measurements in the root of the repository are a separate experiment.

**Experimental only.** The fixture binds a test registration tag to the spending secret and the signature public key. It assumes external registration and repeats the tag across spends. It cannot demonstrate unlinkability, secure enrollment, a signing lifetime or device performance. The experimental circuits and compiler have not been audited. The environment switches are for comparing benchmark builds only.

## Run the comparison

Use Bash, curl, shasum, tar, patch, Python 3, Perl and stable Rust on a 64-bit Unix host. Allow several GiB of memory. The preparation step downloads source archives and checks their hashes. Cargo may download dependencies on first use. Run from the repository root with fresh paths.

```sh
bash integrated/prepare.sh runs/source-397
bash integrated/run.sh runs/source-397 runs/comparison-397
```

This runs the baseline and the combined optimization, then writes the logs and summary under `runs/comparison-397`. To isolate each change, pass explicit variants with a fresh output directory.

```sh
bash integrated/run.sh runs/source-397 runs/controls-397 base fast-only reuse-fold arx-base-fold
bash integrated/run.sh runs/source-397 runs/size-397 arx-csa-min-fold arx-ripple-min-fold
bash integrated/run.sh runs/source-397 runs/padding-397 control23 control24
```

Recalculate the archived table without building anything.

```sh
perl integrated/summarize.pl data/hinoki-397 | diff -u data/hinoki-397/summary.csv -
```

## Implementation

[Orchard d9b9081](https://github.com/valargroup/orchard/commit/d9b9081e2aef89c80a8e8299e90c1cbd85c8e988) and [Halo2 0534936](https://github.com/zcash/halo2/commit/05349366226b02caa462b019ce924d10474a7646) are pinned in [prepare.sh](prepare.sh). The [baseline patch](baseline.patch) wires the combined benchmark into the existing crates. The [second patch](optimizations.patch) adds the Recovery XOR option, experimental field substitutions and the padding control. The overlay holds the added source files. It is copied over the pinned trees after patching.

- [Bonsai hash circuit](overlay/orchard/src/circuit/recovery/proof/joined/blake2.rs) retains rotated XOR expressions as derived wires. This limits how far the same expression expands in later rounds without adding committed bits. Enabling this changes the compiled key.
- [Projection](overlay/halo2/halo2_proofs/src/plonk/hinoki/batch.rs) recognizes carry gates where the linear wire also appears in both product factors. It accumulates the three contributions to that wire together. Other gates follow the original evaluation path. This execution choice alone preserves the key digest.
- [Joined proof and checks](overlay/orchard/src/circuit/recovery/proof/joined.rs) bind the digest, signature acceptance and registration tag. The test compares the optimized projection with the reference, checks valid proofs and rejects duplicate nullifiers, changed public values, an invalid forced field, and truncated or corrupted proofs.
- [Run configuration](run.sh) fixes one worker, a 2×2 circuit and the 397-compression encoding. The size experiments can inline private full-width field variables defined by equations with a nonzero constant coefficient. Public cells, narrow cells, lookup inputs and binary bindings are excluded.

See [measurement details](../data/hinoki-397/README.md) and [all samples](../data/hinoki-397/summary.csv).
