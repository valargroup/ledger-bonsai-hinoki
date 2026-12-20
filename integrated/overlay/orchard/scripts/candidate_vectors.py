"""Deterministic public test fixtures for the Hinoki benchmark circuits.

Only for testing. All chain starts and omitted subtrees are synthetic. Build
each retained tree independently of its signed message. Emit a public key,
then fixed-size (transaction digest, signature) pairs on stdout.

Usage: candidate_vectors.py NAME COUNT [unforced]
With `unforced`, the randomizer search skips signatures whose forced digest
bits are zero, so every other field is valid and only that check can fail.
"""
import os
import hashlib
import struct
import sys


def address(layer, tree, kind, leaf=0, height=0, index=0):
    return struct.pack(">BQBIII", layer, tree, kind, leaf, height, index)


def fixture(label, data):
    return hashlib.blake2s(label + data).digest()[:20]


# Digit bits and digit sum, then per layer (bottom first) the retained and full
# heights, then FORS trees, FORS height and forced digest bits. The retained
# heights are small so the fixtures build quickly. The circuit only sees full
# heights.
SHAPES = {
    "A": (1, 99, ((9, 11), (10, 16)), 21, 10, 0),
    "B": (2, 151, ((9, 11), (10, 16)), 21, 10, 0),
    "S323": (1, 99, ((9, 20),), 16, 12, 5),
    "S335": (1, 99, ((9, 19),), 17, 12, 6),
    "S360": (1, 99, ((9, 17),), 19, 12, 5),
    "T397": (1, 99, ((8, 8), (11, 14)), 16, 11, 6),
}


class Candidate:
    def __init__(self, name, forced_zero=True):
        self.bits, self.target, self.layers, self.k, self.a, self.forced = SHAPES[name]
        self.forced_zero = forced_zero
        self.height = sum(full for _, full in self.layers)
        self.total = self.k * self.a + self.height + self.forced
        self.maximum = (1 << self.bits) - 1
        self.chains = range(160 // self.bits)
        self.seed = fixture(b"Hinoki test seed ", name.encode())
        self.short = hashlib.blake2s(self.seed.ljust(64, b"\0"))
        self.long = hashlib.blake2b(self.seed.ljust(128, b"\0"))
        self.top = self.tree(len(self.layers) - 1, 0)
        self.pk = self.seed + self.top[-1][0]

    def node(self, addr, data):
        state = (self.short if len(data) <= 40 else self.long).copy()
        state.update(addr + data)
        return state.digest()[:20]

    def chain(self, layer, tree, leaf, chain, end):
        value = fixture(self.seed, address(layer, tree, 5, leaf, chain))
        for step in range(end):
            value = self.node(address(layer, tree, 0, leaf, chain, step), value)
        return value

    def tree(self, layer, tree):
        retained, full = self.layers[layer]
        leaves = []
        for leaf in range(1 << retained):
            endpoints = b"".join(self.chain(layer, tree, leaf, i, self.maximum)
                                 for i in self.chains)
            leaves.append(self.node(address(layer, tree, 1, leaf), endpoints))
        levels = [leaves]
        for height in range(1, full + 1):
            nodes = levels[-1]
            if len(nodes) == 1:
                nodes.append(fixture(self.seed, address(layer, tree, 2, 0, height - 1, 1)))
            levels.append([
                self.node(address(layer, tree, 2, 0, height, i // 2), nodes[i] + nodes[i + 1])
                for i in range(0, len(nodes), 2)
            ])
        return levels

    def fors(self, tree, leaf, digest, signature):
        roots = []
        for t in range(self.k):
            base = t << self.a
            chosen = (digest >> (self.total - self.a * (t + 1))) & ((1 << self.a) - 1)
            starts = [fixture(self.seed, address(0, tree, 6, leaf, 0, base + i))
                      for i in range(1 << self.a)]
            signature.extend(starts[chosen])
            nodes = [self.node(address(0, tree, 3, leaf, 0, base + i), start)
                     for i, start in enumerate(starts)]
            for height in range(1, self.a + 1):
                signature.extend(nodes[chosen ^ 1])
                chosen >>= 1
                nodes = [
                    self.node(address(0, tree, 3, leaf, height, (base + i) >> 1),
                              nodes[i] + nodes[i + 1])
                    for i in range(0, len(nodes), 2)
                ]
                base >>= 1
            roots.extend(nodes)
        return self.node(address(0, tree, 4, leaf), b"".join(roots))

    def counter(self, layer, tree, leaf, message):
        addr = address(layer, tree, 0, leaf)
        if os.getenv("DIGIT_SHORT") == "1":
            assert addr[-8:] == bytes(8)
            addr = addr[:-8]
        prefix = self.seed + addr + message
        for i in range(1 << 32):
            counter = struct.pack(">I", i)
            raw = hashlib.blake2s(prefix + counter, person=b"ZPQWOTv1").digest()[:20]
            value = int.from_bytes(raw, "big")
            if self.bits == 1 and value.bit_count() != self.target:
                continue
            digits = [(value >> (j * self.bits)) & self.maximum for j in reversed(self.chains)]
            if sum(digits) == self.target:
                return counter, digits
        raise ValueError("no counter reached the required digit sum")

    def position(self, tx):
        for i in range(1 << 32):
            r = fixture(self.seed, tx + struct.pack(">I", i))
            inner = hashlib.blake2b(r + self.pk + b"\0\6ZcashT" + tx, person=b"ZPQMSGv1").digest()
            raw = hashlib.blake2b(r + self.seed + inner, person=b"ZPQDGSv1").digest()
            digest = int.from_bytes(raw, "big") >> (512 - self.total)
            if (digest & ((1 << self.forced) - 1) == 0) != self.forced_zero:
                continue
            index = (digest >> self.forced) & ((1 << self.height) - 1)
            tree, leaf = divmod(index, 1 << self.layers[0][1])
            # Each layer's leaf must lie in its retained subtree.
            live, upper = leaf < 1 << self.layers[0][0], tree
            for retained, full in self.layers[1:]:
                live &= upper % (1 << full) < 1 << retained
                upper >>= full
            if live:
                return bytearray(r), digest, tree, leaf
        raise ValueError("no retained position found")

    def signature(self, tx):
        signature, digest, tree, leaf = self.position(tx)
        message = self.fors(tree, leaf, digest, signature)
        last = len(self.layers) - 1
        for layer in range(last + 1):
            levels = self.top if layer == last else self.tree(layer, tree)
            counter, digits = self.counter(layer, tree, leaf, message)
            signature.extend(counter)
            for i, digit in enumerate(digits):
                signature.extend(self.chain(layer, tree, leaf, i, digit))
            for nodes in levels[:-1]:
                signature.extend(nodes[leaf ^ 1])
                leaf >>= 1
            message = levels[-1][0]
            if layer < last:
                tree, leaf = divmod(tree, 1 << self.layers[layer + 1][1])
        return signature


if __name__ == "__main__":
    candidate = Candidate(sys.argv[1], sys.argv[3:] != ["unforced"])
    sys.stdout.buffer.write(candidate.pk)
    for run in range(int(sys.argv[2])):
        tx = hashlib.blake2s(b"Hinoki test transaction" + struct.pack(">I", run)).digest()
        sys.stdout.buffer.write(tx + candidate.signature(tx))
