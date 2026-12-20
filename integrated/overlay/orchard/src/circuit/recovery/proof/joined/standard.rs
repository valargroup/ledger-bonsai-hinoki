use super::{add, from_fn, hash, initial, number, seeded, Builder, State, Wire, CONTEXT};
use alloc::{vec, vec::Vec};
const NODE: usize = 160;
type Bits = Vec<Wire>;
type Index = [Wire; 32];

fn bytes(data: &[u8]) -> Bits {
    data.iter().flat_map(|b| number::<8>(*b as u64)).collect()
}

fn extract(data: &[Wire], start: usize, count: usize) -> Index {
    from_fn(|i| {
        if i < count {
            let bit = start + count - 1 - i;
            data[bit ^ 7].clone()
        } else {
            Wire::constant(false)
        }
    })
}

fn shift(index: &Index, k: usize) -> Index {
    from_fn(|i| {
        index
            .get(i + k)
            .cloned()
            .unwrap_or_else(|| Wire::constant(false))
    })
}

struct Position {
    layer: u8,
    tree: Index,
    leaf: Index,
}
impl Position {
    fn new(layer: u8, index: &Index, height: usize) -> Self {
        Self {
            layer,
            tree: shift(index, height),
            leaf: from_fn(|i| {
                if i < height {
                    index[i].clone()
                } else {
                    Wire::constant(false)
                }
            }),
        }
    }
    fn address(&self, kind: u8, middle: usize, last: &Index) -> Bits {
        let mut v = bytes(&[self.layer, 0, 0, 0, 0]);
        let big = |x: &Index| x.chunks_exact(8).rev().flatten().cloned().collect::<Bits>();
        v.extend(big(&self.tree));
        v.extend(bytes(&[kind]));
        if kind == 2 {
            v.extend(bytes(&[0; 4]));
        } else {
            v.extend(big(&self.leaf));
        }
        v.extend(bytes(&(middle as u32).to_be_bytes()));
        v.extend(big(last));
        v
    }
}

fn conditional_swap(g: &mut Builder, slots: &mut [Bits], i: usize, distance: usize, flag: &Wire) {
    let (left, right) = slots.split_at_mut(i + distance);
    for (a, b) in left[i].iter_mut().zip(&mut right[0]) {
        let difference = g.xor(a, b).unwrap();
        let swap = g.and(flag, &difference).unwrap();
        *a = g.derive(g.xor(a, &swap).unwrap()).unwrap();
        *b = g.derive(g.xor(b, &swap).unwrap()).unwrap();
    }
}

struct Hashes {
    short: State<32>,
    long: State<64>,
}
impl Hashes {
    fn node(&self, g: &mut Builder, mut addr: Bits, data: &[Wire]) -> Bits {
        addr.extend_from_slice(data);
        let mut digest = if data.len() <= 2 * NODE {
            hash(g, self.short.clone(), 64, &addr)
        } else {
            hash(g, self.long.clone(), 128, &addr)
        };
        digest.truncate(NODE);
        digest
    }
    fn path(
        &self,
        g: &mut Builder,
        pos: &Position,
        index: &Index,
        mut node: Bits,
        path: &[Wire],
        kind: u8,
    ) -> Bits {
        for (level, other) in path.chunks_exact(NODE).enumerate() {
            let mut pair = vec![Wire::constant(false); 2 * NODE];
            for i in 0..NODE {
                let delta = g.xor(&node[i], &other[i]).unwrap();
                let swap = g.and(&index[level], &delta).unwrap();
                pair[i] = g.xor(&node[i], &swap).unwrap();
                pair[i + NODE] = g.xor(&other[i], &swap).unwrap();
            }
            let address = pos.address(kind, level + 1, &shift(index, level + 1));
            node = self.node(g, address, &pair);
        }
        node
    }
    fn fors(&self, g: &mut Builder, pos: &Position, digest: &[Wire], signature: &[Wire]) -> Bits {
        let mut roots = Vec::new();
        for (tree, proof) in signature.chunks_exact(11 * NODE).enumerate() {
            let mut index = extract(digest, 10 * tree, 10);
            index[10..].clone_from_slice(&number::<22>(tree as u64));
            let leaf = self.node(g, pos.address(3, 0, &index), &proof[..NODE]);
            roots.extend(self.path(g, pos, &index, leaf, &proof[NODE..], 3));
        }
        self.node(g, pos.address(4, 0, &number(0)), &roots)
    }

    // Keep the regular 53-chain layout identical. The test-only base-4
    // case uses the same routing network with different field widths.
    fn wots(
        &self,
        g: &mut Builder,
        pos: &Position,
        seed: &[Wire],
        message: &[Wire],
        signature: &[Wire],
        checks: &mut Bits,
    ) -> Bits {
        self.routed::<3, 6, 9, 8, 139>(g, pos, seed, message, signature, checks)
    }

    fn routed<
        const DIGIT: usize,
        const CHAIN: usize,
        const SUM: usize,
        const OFFSET: usize,
        const LEFT: usize,
    >(
        &self,
        g: &mut Builder,
        pos: &Position,
        seed: &[Wire],
        message: &[Wire],
        signature: &[Wire],
        checks: &mut Bits,
    ) -> Bits {
        let addr = pos.address(0, 0, &number(0));
        let block = [seed, &addr, message, &signature[..32]].concat();
        let digits = hash(g, initial::<32>(b"ZPQWOTv1"), 0, &block);
        let chains = (signature.len() - 32) / NODE;
        let leading = NODE - chains * DIGIT;
        assert!(leading <= 1 && chains <= 1 << CHAIN);
        assert!(chains * ((1 << DIGIT) - 1) < 1 << SUM && LEFT < 1 << OFFSET);
        if leading == 1 {
            checks.push(digits[7].clone());
        }
        let mut offset = number::<SUM>(0);
        let mut slots = Vec::new();
        for (chain, value) in signature[32..].chunks_exact(NODE).enumerate() {
            let digit = extract(&digits, leading + DIGIT * chain, DIGIT);
            let mut row = offset[..OFFSET].to_vec();
            row.push(Wire::constant(true));
            row.extend(number::<CHAIN>(chain as u64));
            row.extend_from_slice(&digit[..DIGIT]);
            row.extend_from_slice(value);
            slots.push(row);
            let remaining = from_fn(|i| {
                if i < DIGIT {
                    g.xor(&digit[i], &Wire::constant(true)).unwrap()
                } else {
                    Wire::constant(false)
                }
            });
            offset = add(g, &offset, &remaining);
        }
        for (a, b) in offset.iter().zip(number::<SUM>(LEFT as u64)) {
            checks.push(g.xor(a, &b).unwrap());
        }

        // Insert the remaining empty rows after each start, using private prefix
        // offsets. Rounded-down offsets stay nondecreasing at every bit, so
        // destinations of starts stay ordered. Moving rightmost first frees
        // the destination before it is needed. Zero rows have zero offset.
        let mut sentinel = vec![Wire::constant(false); OFFSET + 1 + CHAIN + DIGIT + NODE];
        sentinel[..OFFSET].clone_from_slice(&offset[..OFFSET]);
        slots.push(sentinel);
        slots.resize(
            chains + LEFT + 1,
            vec![Wire::constant(false); OFFSET + 1 + CHAIN + DIGIT + NODE],
        );
        let mut switches = Vec::new();
        for bit in (0..OFFSET).rev() {
            let distance = 1 << bit;
            for i in (0..slots.len() - distance).rev() {
                let move_right = slots[i][bit].clone();
                conditional_swap(g, &mut slots, i, distance, &move_right);
                switches.push((i, distance, move_right));
            }
        }

        // Each row either starts a chain or advances its predecessor. The
        // extra final row receives the last endpoint. Both branches are
        // synthesized for intermediate rows, even when a chain has length 0.
        let mut chain = number::<CHAIN>(0);
        let mut step = number::<DIGIT>(0);
        let mut node = vec![Wire::constant(false); NODE];
        let mut outputs = Vec::new();
        for (i, row) in slots.iter().enumerate() {
            outputs.push(node.clone());
            if i == slots.len() - 1 {
                break;
            }
            if i > 0 {
                let mut address = pos.address(0, 0, &number(0));
                address[17 * 8..17 * 8 + CHAIN].clone_from_slice(&chain);
                address[21 * 8..21 * 8 + DIGIT].clone_from_slice(&step);
                node = self.node(g, address, &node);
                step = add(g, &step, &number(1));
            }
            for (wire, start) in chain
                .iter_mut()
                .chain(&mut step)
                .chain(&mut node)
                .zip(&row[OFFSET + 1..])
            {
                let delta = g.xor(wire, start).unwrap();
                *wire = g
                    .assign(wire.clone(), Some([row[OFFSET].clone(), delta]))
                    .unwrap();
            }
        }
        // The state immediately before each start is the preceding
        // endpoint. Undo exactly the switches used to insert the slots.
        for (i, distance, flag) in switches.iter().rev() {
            conditional_swap(g, &mut outputs, *i, *distance, flag);
        }
        let endpoints = outputs[1..=chains].concat();
        self.node(g, pos.address(1, 0, &number(0)), &endpoints)
    }
}

fn message_digest(g: &mut Builder, tx: &[Wire], pk: &[Wire], r: &[Wire]) -> Bits {
    let seed = &pk[..NODE];
    let header = bytes(&[0, CONTEXT.len() as u8]);
    let message = [r, pk, &header, &bytes(CONTEXT), tx].concat();
    let inner = hash(g, initial::<64>(b"ZPQMSGv1\0\0\0\0\0\0\0\0"), 0, &message);
    hash(
        g,
        initial::<64>(b"ZPQDGSv1\0\0\0\0\0\0\0\0"),
        0,
        &[r, seed, &inner].concat(),
    )
}

pub(super) fn verify_signature(g: &mut Builder, tx: &[Wire], pk: &[Wire], sig: &[Wire]) -> Wire {
    let (seed, root) = pk.split_at(NODE);
    let (r, rest) = sig.split_at(NODE);
    let digest = message_digest(g, tx, pk, r);
    let mut index = extract(&digest, 180, 32);

    let hashes = Hashes {
        short: seeded(g, seed),
        long: seeded(g, seed),
    };
    let (fors, mut rest) = rest.split_at(18 * 11 * NODE);
    let mut node = hashes.fors(g, &Position::new(0, &index, 8), &digest, fors);
    let mut checks = Vec::new();
    for (layer, height) in [8, 8, 16].into_iter().enumerate() {
        let pos = Position::new(layer as u8, &index, height);
        let (wots, tail) = rest.split_at(32 + 53 * NODE);
        let (path, remaining) = tail.split_at(height * NODE);
        rest = remaining;
        let leaf = hashes.wots(g, &pos, seed, &node, wots, &mut checks);
        node = hashes.path(g, &pos, &pos.leaf, leaf, path, 2);
        index = pos.tree;
    }
    assert!(rest.is_empty());
    finish(g, checks, &node, root)
}

fn finish(g: &mut Builder, mut checks: Bits, node: &[Wire], root: &[Wire]) -> Wire {
    assert_eq!(node.len(), root.len());
    for (a, b) in node.iter().zip(root) {
        checks.push(g.xor(a, b).unwrap());
    }
    // Boolean OR, not parity. Any wrong root bit, nonzero leading bit or
    // incorrect digit sum makes the public zero limb impossible to satisfy.
    checks.into_iter().fold(Wire::constant(false), |bad, bit| {
        let delta = g.xor(&bad, &bit).unwrap();
        g.assign(delta, Some([bad, bit])).unwrap()
    })
}
