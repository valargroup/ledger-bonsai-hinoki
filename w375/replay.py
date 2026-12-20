"""Replay the two test signer modes against one compiled W375 verifier."""

import argparse
import os
from pathlib import Path
from subprocess import PIPE, STDOUT, run
from tempfile import TemporaryDirectory

from verify import HEADER, N, check, verify_and_pack

FIXTURES = Path(__file__).parent / "fixtures"


def replay(build, sample, *, expect_pruned=None):
    record = sample.read_bytes()
    packed = verify_and_pack(record, expect_pruned=expect_pruned)
    print(f"{sample.name}: canonical W375 signature verified", flush=True)
    with TemporaryDirectory(dir=build) as folder:
        work = Path(folder)
        (work / "Keys").symlink_to(build / "Keys", target_is_directory=True)
        cache = work / "host-cache"
        cache.mkdir()
        (work / "results").mkdir()
        (work / "results/ledger.pub").write_bytes(record[: 2 * N])
        witness = cache / "ledger416.bin"
        proof = cache / "proof416.bin"
        prover = build / "iosmobile-test"
        witness.write_bytes(packed)
        run([prover], cwd=work, check=True)
        expected = (build / "Keys/digest.bin").read_bytes()
        check(len(expected) == 32 and proof.read_bytes()[:32] == expected,
              "Unexpected verifying key")
        for binary in ["desk-test", "metered-test"]:
            run([build / binary, proof, "2"], cwd=work, check=True)

        # Keep the same digest and key, changing the first FORS opening only.
        proof.unlink()
        damaged = bytearray(packed)
        damaged[HEADER + N] ^= 1
        witness.write_bytes(damaged)
        result = run([prover], cwd=work, stdout=PIPE, stderr=STDOUT, text=True)
        check(result.returncode != 0 and "local test proof: 44" in result.stdout
              and not proof.exists(), "Expected the prover to reject a damaged opening")
        print("Damaged opening rejected before proof generation.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--record", type=Path, help="Use a fresh synthetic Nano record")
    args = parser.parse_args()
    os.environ.update(RAYON_NUM_THREADS="1", NOTE_COUNT="2")
    root = args.build.resolve()
    if args.record:
        replay(root, args.record)
    else:
        replay(root, FIXTURES / "pruned.bin", expect_pruned=True)
        replay(root, FIXTURES / "unpruned.bin", expect_pruned=False)
        print("Both fixture modes verified under the same W375 key.")
