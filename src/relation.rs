//! A fixed public header (digest, output) and a private binary circuit.
use crate::{Digest, Mode};
use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{
        hinoki::{
            BinaryCircuit, BinaryCircuitBuilder as Builder, BinaryWire as Wire, HinokiKey,
            InstanceShape, InstanceValue, OpeningProfile,
        },
        Advice, Circuit, Column, ConstraintSystem, Error, Instance,
    },
};
use pasta_curves::Fp;
use std::array::from_fn;

pub mod bonsai;
pub struct PublicInputs<const N: usize>(pub [Fp; N]);
pub type Header = PublicInputs<8>;
impl<const N: usize> Default for PublicInputs<N> {
    fn default() -> Self {
        Self([Fp::from(0); N])
    }
}

impl Header {
    pub fn new(tx: &Digest, output: &Digest) -> Self {
        let limbs = |d: &Digest| -> [Fp; 4] {
            from_fn(|i| Fp::from(u64::from_le_bytes(d[i * 8..i * 8 + 8].try_into().unwrap())))
        };
        let mut h = Self::default();
        h.0[..4].copy_from_slice(&limbs(tx));
        h.0[4..].copy_from_slice(&limbs(output));
        h
    }
}

impl<const N: usize> Circuit<Fp> for PublicInputs<N> {
    type Config = (Column<Advice>, Column<Instance>);
    type FloorPlanner = SimpleFloorPlanner;
    fn without_witnesses(&self) -> Self {
        Self::default()
    }
    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let a = meta.advice_column();
        let i = meta.instance_column();
        meta.enable_equality(a);
        meta.enable_equality(i);
        (a, i)
    }
    fn synthesize(&self, (a, i): Self::Config, mut l: impl Layouter<Fp>) -> Result<(), Error> {
        let cells = l.assign_region(
            || "digest and claimed output",
            |mut region| {
                let mut cells = Vec::with_capacity(N);
                for (row, &v) in self.0.iter().enumerate() {
                    cells.push(
                        region
                            .assign_advice(|| "limb", a, row, || Value::known(v))?
                            .cell(),
                    );
                }
                Ok(cells)
            },
        )?;
        for (row, cell) in cells.into_iter().enumerate() {
            l.constrain_instance(cell, i, row)?;
        }
        Ok(())
    }
}

type Word = [Wire; 32];
type Block = [Word; 16];
fn lit(x: u32) -> Word {
    from_fn(|i| Wire::constant(x >> i & 1 == 1))
}
fn xor(a: &Word, b: &Word, r: usize) -> Word {
    from_fn(|i| {
        let j = (i + r) % 32;
        a[j].clone().xor(&b[j]).unwrap()
    })
}

// Each carry is a quadratic gate. XOR and rotation are linear over bits.
fn add(g: &mut Builder, a: &Word, b: &Word) -> Word {
    let mut carry = Wire::constant(false);
    from_fn(|i| {
        let p = g.xor(&a[i], &b[i]).unwrap();
        let sum = g.xor(&p, &carry).unwrap();
        if i < 31 {
            let t = g.xor(&a[i], &carry).unwrap();
            carry = g.assign(a[i].clone(), Some([p, t])).unwrap();
        }
        g.derive(sum).unwrap()
    })
}
fn mix(g: &mut Builder, v: &mut Block, [a, b, c, d]: [usize; 4], x: &Word, y: &Word) {
    for (m, s, t) in [(x, 16, 12), (y, 8, 7)] {
        let ab = add(g, &v[a], &v[b]);
        v[a] = add(g, &ab, m);
        v[d] = xor(&v[d], &v[a], s);
        v[c] = add(g, &v[c], &v[d]);
        v[b] = xor(&v[b], &v[c], t);
    }
}

fn cv(context: &str) -> [Word; 8] {
    let bytes = blake3::hazmat::hash_derive_key_context(context);
    from_fn(|i| {
        lit(u32::from_le_bytes(
            bytes[4 * i..4 * i + 4].try_into().unwrap(),
        ))
    })
}

fn compress(g: &mut Builder, cv: [Word; 8], m: Block, len: u32, flags: u32) -> [Word; 8] {
    compress_at(g, cv, m, 0, len, flags)
}
fn compress_at(
    g: &mut Builder,
    cv: [Word; 8],
    m: Block,
    counter: u32,
    len: u32,
    flags: u32,
) -> [Word; 8] {
    let mut v: Block = from_fn(|_| lit(0));
    v[..8].clone_from_slice(&cv);
    v[8..].clone_from_slice(
        &[
            0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, counter, 0, len, flags,
        ]
        .map(lit),
    );
    let mut order: [usize; 16] = from_fn(|i| i);
    for _ in 0..7 {
        for i in 0..4 {
            mix(
                g,
                &mut v,
                [i, i + 4, i + 8, i + 12],
                &m[order[2 * i]],
                &m[order[2 * i + 1]],
            );
        }
        for i in 0..4 {
            mix(
                g,
                &mut v,
                [i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4],
                &m[order[8 + 2 * i]],
                &m[order[9 + 2 * i]],
            );
        }
        order = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8].map(|i| order[i]);
    }
    from_fn(|i| xor(&v[i], &v[i + 8], 0))
}

fn input(g: &mut Builder) -> [Word; 8] {
    from_fn(|_| from_fn(|_| g.input().unwrap()))
}
fn bind(g: &mut Builder, row: usize, words: &[Word; 8]) {
    for (i, pair) in words.as_chunks::<2>().0.iter().enumerate() {
        g.bind((0, row + i), &pair.concat()).unwrap();
    }
}

fn compile_width<const N: usize>(
    domain: &'static [u8],
    binary: BinaryCircuit,
    recursive_k: usize,
) -> HinokiKey {
    HinokiKey::from_circuit_with_separated_binary(
        5,
        &PublicInputs::<N>::default(),
        domain,
        Some(InstanceShape::new([[InstanceValue::Unsigned(64); N]])),
        binary,
        OpeningProfile {
            ladder: "beep-mask-pallas-compact:6-8",
            row_log: Some(16),
            recursive_k,
            query_grinding: 0,
            final_log: 0,
        },
    )
    .expect("compile masked Hinoki relation")
}
