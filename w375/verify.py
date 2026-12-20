"""Verify a canonical test signature and produce the private wire order for Hinoki."""
import argparse
from hashlib import blake2s, blake2b
from pathlib import Path
import struct

from sign import FIXTURE_DIGEST, N, check


FORS_COUNT = 18
FORS_HEIGHT = 10
WOTS_CHAINS = 144
DIGIT_SUM = 91
SIGNATURE_BYTES = 9_134
HEADER = 2 * N + 32


def address(layer, tree, kind, leaf=0, height=0, index=0):
    return struct.pack(">BQBIII", layer, tree, kind, leaf, height, index)


def permutation(digits, target):
    order = list(range(WOTS_CHAINS))
    shifts = []
    skipped = 0
    for digit in digits:
        shifts.append(skipped if digit == 0 else 0)
        skipped += digit
    assert skipped == target < 128
    for bit in range(7):
        distance = 1 << bit
        for src in range(distance, len(order)):
            if shifts[order[src]] & distance:
                dst = src - distance
                order[dst], order[src] = order[src], order[dst]
    assert order[:WOTS_CHAINS - target] == [i for i, digit in enumerate(digits) if not digit]
    return order


def verify_and_pack(record, *, expect_pruned=None):
    """Reconstruct the root, then return the same record with only chain order changed."""
    check(len(record) == HEADER + SIGNATURE_BYTES, "Incorrect Nano 375 record size")
    seed, root = record[:N], record[N:2*N]
    digest = record[2*N:HEADER]
    check(digest == FIXTURE_DIGEST, "Wrong transaction digest")
    signature = record[HEADER:]
    packed = bytearray(signature)
    cursor = 0

    def take(length=N):
        nonlocal cursor
        start = cursor
        cursor += length
        return signature[start:cursor]

    def node(addr, payload):
        if len(payload) <= 2*N:
            return blake2s(seed.ljust(64, b"\0") + addr + payload).digest()[:N]
        return blake2b(seed.ljust(128, b"\0") + addr + payload).digest()[:N]

    def climb(layer, tree, kind, leaf, slot, value, height):
        for level in range(1, height+1):
            sibling = take()
            pair = sibling + value if slot & 1 else value + sibling
            slot >>= 1
            value = node(address(layer, tree, kind, leaf, level, slot), pair)
        return value

    randomizer = take()
    message = randomizer + seed + root + b"\0\6ZcashT" + digest
    inner = blake2b(message, person=b"ZPQMSGv1").digest()
    outer = blake2b(randomizer + seed + inner, person=b"ZPQDGSv1").digest()
    # 180 bits of FORS selection, 20 position bits, then six forced zeros.
    prefix = int.from_bytes(outer[:26], "big") >> 2
    check(prefix & 63 == 0, "Invalid forced bits")
    tree, leaf = divmod((prefix >> 6) & ((1 << 20)-1), 512)
    # This is a fixture coverage check. Neither signer mode is a verifier input.
    if expect_pruned is not None:
        in_subset = tree < 1024 and leaf < 128
        check(in_subset == expect_pruned, "Test position does not exercise the expected subset")
    roots = bytearray()
    for i in range(FORS_COUNT):
        selected = (prefix >> (206 - FORS_HEIGHT*(i+1))) & ((1 << FORS_HEIGHT)-1)
        slot = (i << FORS_HEIGHT) + selected
        start = node(address(0, tree, 3, leaf, 0, slot), take())
        roots.extend(climb(0, tree, 3, leaf, slot, start, FORS_HEIGHT))
    value = node(address(0, tree, 4, leaf), roots)

    for layer, height in enumerate((9, 11)):
        preimage = seed + address(layer, tree, 0, leaf) + value + take(4)
        raw = blake2s(preimage, person=b"ZPQWOTv1").digest()[:N]
        digits = [(raw[i//8] >> (7 - i%8)) & 1 for i in range(WOTS_CHAINS)]
        check(sum(digits) == DIGIT_SUM, "Bad WOTS digit sum")
        first = cursor
        chains = [take() for _ in digits]
        for slot, chain in enumerate(permutation(digits, DIGIT_SUM)):
            pos = first + slot*N
            packed[pos:pos+N] = chains[chain]
        ends = bytearray()
        for i, start in enumerate(chains):
            ends.extend(start if digits[i] else node(address(layer, tree, 0, leaf, i), start))
        value = node(address(layer, tree, 1, leaf), ends)
        value = climb(layer, tree, 2, 0, leaf, value, height)
        leaf, tree = tree, 0
    check(cursor == len(signature) and value == root, "Signature does not match the root")
    return record[:HEADER] + packed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--packed", type=Path)
    args = parser.parse_args()
    packet = verify_and_pack(args.record.read_bytes())
    if args.packed:
        with args.packed.open("xb") as out:
            out.write(packet)
    print("Verified the complete 9,134-byte Nano signature for the 2x2 fixture.")
