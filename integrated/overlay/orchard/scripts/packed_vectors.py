"""Prepare the private Hinoki witness from the canonical test signature.

Expose the digits from the test generator to the local prover only. The
circuit recomputes these digits and all switches independently.
"""
import hashlib
import struct
import sys
from candidate_vectors import Candidate


def permutation(digits):
    order = list(range(160))
    shifts = []
    skipped = 0
    for digit in digits:
        shifts.append(skipped if digit == 0 else 0)
        skipped += digit
    assert skipped == 99
    for bit in range(7):
        distance = 1 << bit
        for src in range(distance, len(order)):
            if shifts[order[src]] & distance:
                dst = src - distance
                order[dst], order[src] = order[src], order[dst]
    assert order[:61] == [i for i, digit in enumerate(digits) if not digit]
    return order


class Fixtures(Candidate):
    def counter(self, *args):
        counter, digits = super().counter(*args)
        self.orders.append(permutation(digits))
        return counter, digits

    def packed(self, tx):
        self.orders = []
        sig = self.signature(tx)
        result = bytearray(sig)
        offset = 20 + self.k * (self.a + 1) * 20
        assert len(self.orders) == len(self.layers)
        for order, (_, height) in zip(self.orders, self.layers):
            offset += 4
            for slot, chain in enumerate(order):
                src = offset + chain * 20
                dst = offset + slot * 20
                result[dst:dst+20] = sig[src:src+20]
            offset += (160 + height) * 20
        assert offset == len(sig)
        return result


if __name__ == "__main__":
    name = sys.argv[1]
    fixtures = Fixtures("A" if name == "Packed" else name, sys.argv[3:] != ["unforced"])
    sys.stdout.buffer.write(fixtures.pk)
    for run in range(int(sys.argv[2])):
        tx = hashlib.blake2s(b"Hinoki test transaction" + struct.pack(">I", run)).digest()
        sys.stdout.buffer.write(tx + fixtures.packed(tx))
    # Add an invalid fixture with the same digest, key and all other checks satisfied.
    fixtures.forced_zero = False
    sys.stdout.buffer.write(tx + fixtures.packed(tx))
