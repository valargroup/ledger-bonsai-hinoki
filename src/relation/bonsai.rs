//! A fixed circuit for the regular Ledger Bonsai signature format.
//! Byte strings use little-endian bit order within bytes. The positions and
//! WOTS+C digits extracted from digests are numbered most significant bit first.
mod blake2;
use super::*;
use crate::bonsai_link as link;
use blake2::{add, hash, initial, lit as number, seeded, State};
use zpq_blake2_160::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES};

const NODE: usize = 160;
const _: () = assert!(PUBLIC_KEY_BYTES == 40 && SIGNATURE_BYTES == 7812);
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

    fn wots(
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
        checks.push(digits[7].clone());
        // The 53 digits must sum to 232, so exactly 53 * 7 - 232 = 139
        // chain steps remain. A nine-bit accumulator fits even invalid sums.
        let mut offset = number::<9>(0);
        let mut slots = Vec::new();
        for (chain, value) in signature[32..].chunks_exact(NODE).enumerate() {
            let digit = extract(&digits, 1 + 3 * chain, 3);
            let mut row = offset[..8].to_vec();
            row.push(Wire::constant(true));
            row.extend(number::<6>(chain as u64));
            row.extend_from_slice(&digit[..3]);
            row.extend_from_slice(value);
            slots.push(row);
            let remaining = from_fn(|i| {
                if i < 3 {
                    g.xor(&digit[i], &Wire::constant(true)).unwrap()
                } else {
                    Wire::constant(false)
                }
            });
            offset = add(g, &offset, &remaining);
        }
        for (a, b) in offset.iter().zip(number::<9>(139)) {
            checks.push(g.xor(a, &b).unwrap());
        }

        // Insert 7-digit empty rows after each start, using private prefix
        // offsets. Rounded-down offsets stay nondecreasing at every bit, so
        // destinations of starts stay ordered. Moving rightmost first frees
        // the destination before it is needed. Zero rows have zero offset.
        let mut sentinel = vec![Wire::constant(false); 18 + NODE];
        sentinel[..8].clone_from_slice(&offset[..8]);
        slots.push(sentinel);
        slots.resize(53 + 139 + 1, vec![Wire::constant(false); 18 + NODE]);
        let mut switches = Vec::new();
        for bit in (0..8).rev() {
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
        let mut chain = number::<6>(0);
        let mut step = number::<3>(0);
        let mut node = vec![Wire::constant(false); NODE];
        let mut outputs = Vec::new();
        for (i, row) in slots.iter().enumerate() {
            outputs.push(node.clone());
            if i == slots.len() - 1 {
                break;
            }
            if i > 0 {
                let mut address = pos.address(0, 0, &number(0));
                address[17 * 8..17 * 8 + 6].clone_from_slice(&chain);
                address[21 * 8..21 * 8 + 3].clone_from_slice(&step);
                node = self.node(g, address, &node);
                step = add(g, &step, &number(1));
            }
            for (wire, start) in chain
                .iter_mut()
                .chain(&mut step)
                .chain(&mut node)
                .zip(&row[9..])
            {
                let delta = g.xor(wire, start).unwrap();
                *wire = g
                    .assign(wire.clone(), Some([row[8].clone(), delta]))
                    .unwrap();
            }
        }
        // The state immediately before each start is the preceding
        // endpoint. Undo exactly the switches used to insert the slots.
        for (i, distance, flag) in switches.iter().rev() {
            conditional_swap(g, &mut outputs, *i, *distance, flag);
        }
        let endpoints = outputs[1..=53].concat();
        self.node(g, pos.address(1, 0, &number(0)), &endpoints)
    }
}

fn verify_signature(g: &mut Builder, tx: &[Wire], pk: &[Wire], sig: &[Wire]) -> Wire {
    let (seed, root) = pk.split_at(NODE);
    let (r, rest) = sig.split_at(NODE);
    let header = bytes(&[0, link::CONTEXT.len() as u8]);
    let message = [r, pk, &header, &bytes(link::CONTEXT), tx].concat();
    let inner = hash(g, initial::<64>(b"ZPQMSGv1\0\0\0\0\0\0\0\0"), 0, &message);
    let digest = hash(
        g,
        initial::<64>(b"ZPQDGSv1\0\0\0\0\0\0\0\0"),
        0,
        &[r, seed, &inner].concat(),
    );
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

pub fn circuit(mode: Mode) -> BinaryCircuit {
    let mut g = Builder::new();
    let tx = input(&mut g);
    bind(&mut g, 0, &tx);
    let tx = tx.concat();
    let pk: Bits = (0..8 * PUBLIC_KEY_BYTES)
        .map(|_| g.input().unwrap())
        .collect();
    let sig: Bits = (0..8 * SIGNATURE_BYTES)
        .map(|_| g.input().unwrap())
        .collect();
    let invalid = verify_signature(&mut g, &tx, &pk, &sig);
    bind_output(g, mode, tx, pk, invalid)
}

fn bind_output(mut g: Builder, mode: Mode, tx: Bits, pk: Bits, invalid: Wire) -> BinaryCircuit {
    let (context, msg) = if mode == Mode::Private {
        let blind = input(&mut g).concat();
        (link::PRIVATE, [blind, pk, tx].concat())
    } else {
        (link::PUBLIC, pk)
    };
    let mut result = cv(context);
    for (i, block) in msg.chunks(512).enumerate() {
        let m = from_fn(|w| {
            from_fn(|j| {
                block
                    .get(w * 32 + j)
                    .cloned()
                    .unwrap_or_else(|| Wire::constant(false))
            })
        });
        let flags =
            64 | if i == 0 { 1 } else { 0 } | if (i + 1) * 512 >= msg.len() { 2 | 8 } else { 0 };
        result = compress(&mut g, result, m, (block.len() / 8) as u32, flags);
    }
    let out = result.map(|word| word.map(|bit| g.assign(bit, None).unwrap()));
    bind(&mut g, 4, &out);
    let errors: Bits = (0..64)
        .map(|i| {
            g.assign(
                if i == 0 {
                    invalid.clone()
                } else {
                    Wire::constant(false)
                },
                None,
            )
            .unwrap()
        })
        .collect();
    g.bind((0, 8), &errors).unwrap();
    g.build()
}

pub fn header(tx: &Digest, y: &Digest) -> PublicInputs<9> {
    let mut h = PublicInputs::<9>::default();
    h.0[..8].copy_from_slice(&Header::new(tx, y).0);
    h
}

pub fn key(mode: Mode) -> HinokiKey {
    let binary = circuit(mode);
    compile_bonsai(mode, binary)
}
fn compile_bonsai(mode: Mode, binary: BinaryCircuit) -> HinokiKey {
    eprintln!("Bonsai binary bits {}", binary.bit_count());
    let domain: &[u8] = match mode {
        Mode::Hash => b"Hinoki Bench Bonsai public v1",
        Mode::Private => b"Hinoki Bench Bonsai private v1",
    };
    compile_width::<9>(domain, binary, 4)
}

pub fn inputs(tx: &Digest, pk: &[u8; 40], sig: &[u8; 7812], blind: Option<&Digest>) -> Vec<bool> {
    tx.iter()
        .chain(pk)
        .chain(sig)
        .chain(blind.into_iter().flatten())
        .flat_map(|b| (0..8).map(move |i| b >> i & 1 == 1))
        .collect()
}

#[test]
fn reference_signature_matches_the_binary_verifier() {
    use zpq_blake2_160::{KeyMode, SigningKey};
    let mut secret = [0u8; 40];
    secret[..32].copy_from_slice(&crate::random());
    let key = SigningKey::from_seed(
        KeyMode::Regular,
        &mut secret,
        crate::random()[..20].try_into().unwrap(),
    );
    let pk = key.public_key();
    let tx = crate::random();
    let mut sig = key.sign(&tx, link::CONTEXT).unwrap();
    let blind = crate::random();
    let binary = circuit(Mode::Private);
    let evaluate = |sig: &[u8; 7812]| {
        let bits = binary
            .evaluate(&inputs(&tx, &pk, sig, Some(&blind)))
            .unwrap();
        let result: Digest = from_fn(|i| {
            let base = bits.len() - 320 + i * 8;
            (0..8).fold(0, |v, j| v | (u8::from(bits[base + j]) << j))
        });
        assert_eq!(result, link::output(&pk, &tx, Some(&blind)));
        bits[bits.len() - 64]
    };
    assert!(!evaluate(&sig));
    for i in [0, 20, 3980, 3984, 7811] {
        sig[i] ^= 1;
        assert!(!zpq_blake2_160::verify(&pk, &tx, link::CONTEXT, &sig));
        assert!(evaluate(&sig));
        sig[i] ^= 1;
    }

    // Bypass the native precheck. A false root with a correctly opened link
    // must not admit an accepted proof for the fixed zero error limb.
    let key = compile_bonsai(Mode::Private, binary);
    let public = header(&tx, &link::output(&pk, &tx, Some(&blind)));
    sig[7811] ^= 1;
    let witness = inputs(&tx, &pk, &sig, Some(&blind));
    if let Ok(proof) = key.prove_circuit_with_binary(&public, &[&public.0], &witness) {
        assert!(!key.verify(&[&public.0], &proof));
    }
}

// Compile only into the test binary. This measures the header and BLAKE3
// commitment alone with a distinct transcript and no authorization claim.
#[test]
#[ignore = "run explicitly to measure host proving and verification without a signature"]
fn commitment_only_control() {
    use halo2_proofs::plonk::hinoki::HinokiProof;
    use std::time::Instant;
    let mut pk = [0; 40];
    pk[..32].copy_from_slice(&crate::random());
    pk[32..].copy_from_slice(&crate::random()[..8]);
    println!("control,case,run,binary_bits,proof_bytes,prove_ns,verify_ns");
    for (mode, name) in [(Mode::Hash, "A"), (Mode::Private, "B")] {
        let mut g = Builder::new();
        let tx = input(&mut g);
        bind(&mut g, 0, &tx);
        let key_bits = (0..PUBLIC_KEY_BYTES * 8)
            .map(|_| g.input().unwrap())
            .collect();
        let circuit = bind_output(g, mode, tx.concat(), key_bits, Wire::constant(false));
        let count = circuit.bit_count();
        let domain: &[u8] = match mode {
            Mode::Hash => b"Hinoki Bench key control v1",
            Mode::Private => b"Hinoki Bench link control v1",
        };
        let key = compile_width::<9>(domain, circuit, 4);
        for run in 0..=10 {
            let tx = crate::random();
            let blind = (mode == Mode::Private).then(crate::random);
            let y = link::output(&pk, &tx, blind.as_ref());
            let public = header(&tx, &y);
            let witness: Vec<_> = tx
                .iter()
                .chain(&pk)
                .chain(blind.iter().flatten())
                .flat_map(|b| (0..8).map(move |i| b >> i & 1 != 0))
                .collect();
            let start = Instant::now();
            let proof = key
                .prove_circuit_with_binary(&public, &[&public.0], &witness)
                .unwrap();
            let prove = start.elapsed().as_nanos();
            let bytes = proof.to_bytes();
            let start = Instant::now();
            let decoded = HinokiProof::from_bytes(&key, &bytes).unwrap();
            assert!(key.verify(&[&public.0], &decoded));
            let verify = start.elapsed().as_nanos();
            println!(
                "control,{name},{run},{count},{},{prove},{verify}",
                bytes.len()
            );
        }
    }
}
