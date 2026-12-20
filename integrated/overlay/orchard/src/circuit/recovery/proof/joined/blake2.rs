//! Full-output BLAKE2s and BLAKE2b. All node truncation happens after compression.
use super::{from_fn, Builder, Wire};
use alloc::vec::Vec;
const SIGMA: [[u8; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];
const LANES: [[usize; 4]; 8] = [
    [0, 4, 8, 12],
    [1, 5, 9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15],
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7, 8, 13],
    [3, 4, 9, 14],
];
const IV_B: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];
type Word<const W: usize> = [Wire; W];
pub type State<const W: usize> = [Word<W>; 8];

pub fn lit<const W: usize>(n: u64) -> Word<W> {
    from_fn(|i| Wire::constant((n >> i) & 1 == 1))
}
fn iv<const W: usize>() -> State<W> {
    assert!(W == 32 || W == 64);
    IV_B.map(|x| lit(x >> (64 - W)))
}
pub fn initial<const W: usize>(personal: &[u8]) -> State<W> {
    assert!(personal.is_empty() || personal.len() == W / 4);
    let mut h = iv::<W>();
    let parameter = 0x01010000 | W as u64;
    for i in 0..W {
        h[0][i] = h[0][i].clone().xor(&lit::<W>(parameter)[i]).unwrap();
    }
    for (i, b) in personal.iter().enumerate() {
        for j in 0..8 {
            let k = i * 8 + j;
            if b >> j & 1 != 0 {
                let wire = &mut h[6 + k / W][k % W];
                *wire = wire.clone().xor(&Wire::constant(true)).unwrap();
            }
        }
    }
    h
}
pub fn add<const W: usize>(g: &mut Builder, a: &Word<W>, b: &Word<W>) -> Word<W> {
    let mut carry = Wire::constant(false);
    from_fn(|i| {
        // The low zero bits of a fixed address do not generate any carry.
        // Only literal constants qualify, never assigned private witness values.
        if g.folds_constants()
            && carry.constant_value() == Some(false)
            && b[i].constant_value() == Some(false)
        {
            return a[i].clone();
        }
        let p = g.xor(&a[i], &b[i]).unwrap();
        let sum = g.xor(&p, &carry).unwrap();
        if i + 1 < W {
            let other = g.xor(&a[i], &carry).unwrap();
            carry = g.assign(a[i].clone(), Some([p, other])).unwrap();
        }
        g.derive(sum).unwrap()
    })
}
fn compact_carry(g: &mut Builder, a: &Wire, b: &Wire, c: &Wire) -> Wire {
    if let (Some(x), Some(y)) = (b.constant_value(), c.constant_value()) {
        return if x == y { b.clone() } else { a.clone() };
    }
    let p = g.xor(a, b).unwrap();
    let q = g.xor(a, c).unwrap();
    match (p.constant_value(), q.constant_value()) {
        (Some(false), _) | (_, Some(false)) => a.clone(),
        (Some(true), _) => c.clone(),
        (_, Some(true)) => b.clone(),
        _ => g.assign(a.clone(), Some([p, q])).unwrap(),
    }
}
fn ripple<const W: usize>(
    g: &mut Builder,
    a: &Word<W>,
    b: &Word<W>,
    m: Option<&Word<W>>,
) -> Word<W> {
    let mut low = Wire::constant(false);
    let mut high = Wire::constant(false);
    from_fn(|i| {
        let p = g.xor(&a[i], &b[i]).unwrap();
        let (x, y) = if let Some(msg) = m {
            let old = high.clone();
            if i + 1 < W {
                high = compact_carry(g, &a[i], &b[i], &msg[i]);
            }
            (g.xor(&p, &msg[i]).unwrap(), old)
        } else {
            (a[i].clone(), b[i].clone())
        };
        let out = g.xor(&g.xor(&x, &y).unwrap(), &low).unwrap();
        if i + 1 < W {
            low = compact_carry(g, &x, &y, &low);
        }
        g.derive(out).unwrap()
    })
}

fn xor<const W: usize>(a: &Word<W>, b: &Word<W>, r: usize) -> Word<W> {
    from_fn(|i| {
        let j = (i + r) % W;
        a[j].clone().xor(&b[j]).unwrap()
    })
}
fn compress<const W: usize>(
    g: &mut Builder,
    h: &State<W>,
    bits: &[Wire],
    count: usize,
    last: bool,
) -> State<W> {
    #[cfg(test)]
    g.derived_boundary();
    g.projection_boundary();
    COUNTS.with(|v| {
        let mut n = v.get();
        n[usize::from(W == 64)] += 1;
        v.set(n);
    });
    assert!(bits.len() <= 16 * W);
    let m: [Word<W>; 16] = from_fn(|i| {
        from_fn(|j| {
            bits.get(i * W + j)
                .cloned()
                .unwrap_or_else(|| Wire::constant(false))
        })
    });
    let init = iv::<W>();
    let mut v: [Word<W>; 16] = from_fn(|i| {
        if i < 8 {
            h[i].clone()
        } else {
            init[i - 8].clone()
        }
    });
    v[12] = xor(&v[12], &lit(count as u64), 0);
    if last {
        v[14] = xor(&v[14], &lit(u64::MAX), 0);
    }
    let rotations = if W == 32 {
        [(16, 12), (8, 7)]
    } else {
        [(32, 24), (16, 63)]
    };
    let bounded = std::env::var_os("FOLD_XOR").is_some();
    let mode = std::env::var("MODE").unwrap_or_default();
    for round in 0..if W == 32 { 10 } else { 12 } {
        let order = SIGMA[round % 10];
        let mut ends = [0; 5];
        for (i, [a, b, c, d]) in LANES.into_iter().enumerate() {
            ends[i % 4] = g.derived_position();
            for (half, (s, t)) in rotations.into_iter().enumerate() {
                let index = order[2 * i + half] as usize;
                let msg = &m[index];
                let present = msg.iter().any(|x| x.constant_value() != Some(false));
                v[a] = match mode.as_str() {
                    "csa" if present && msg[0].constant_value() != Some(false) => {
                        ripple(g, &v[a], &v[b], Some(msg))
                    }
                    "word" if present => g.add_words(&[&v[a], &v[b], msg]).unwrap(),
                    "all" if present => g.add_words(&[&v[a], &v[b], msg]).unwrap(),
                    "all" => g.add_words(&[&v[a], &v[b]]).unwrap(),
                    "base" => {
                        let ab = add(g, &v[a], &v[b]);
                        if index * W < bits.len() {
                            add(g, &ab, msg)
                        } else {
                            ab
                        }
                    }
                    _ => {
                        let ab = ripple(g, &v[a], &v[b], None);
                        if present {
                            ripple(g, &ab, msg, None)
                        } else {
                            ab
                        }
                    }
                };
                v[d] = xor(&v[d], &v[a], s);
                if bounded {
                    v[d] = v[d].clone().map(|bit| g.derive(bit).unwrap());
                }
                v[c] = match mode.as_str() {
                    "base" => add(g, &v[c], &v[d]),
                    "all" => g.add_words(&[&v[c], &v[d]]).unwrap(),
                    _ => ripple(g, &v[c], &v[d], None),
                };
                v[b] = xor(&v[b], &v[c], t);
                if bounded {
                    v[b] = v[b].clone().map(|bit| g.derive(bit).unwrap());
                }
            }
            if i % 4 == 3 {
                ends[4] = g.derived_position();
                g.mark_quartet(ends);
            }
        }
    }

    let out = from_fn(|i| xor(&h[i], &xor(&v[i], &v[i + 8], 0), 0).map(|b| g.derive(b).unwrap()));
    g.projection_boundary();
    out
}
pub fn seeded<const W: usize>(g: &mut Builder, seed: &[Wire]) -> State<W> {
    compress(g, &initial(&[]), seed, 2 * W, false)
}
pub fn hash<const W: usize>(
    g: &mut Builder,
    mut h: State<W>,
    prefix: usize,
    bits: &[Wire],
) -> Vec<Wire> {
    assert!(!bits.is_empty() && bits.len() % 8 == 0);
    let blocks = bits.chunks(16 * W);
    let n = blocks.len();
    let mut count = prefix;
    for (i, block) in blocks.enumerate() {
        count += block.len() / 8;
        h = compress(g, &h, block, count, i + 1 == n);
    }
    h.into_iter().flatten().collect()
}

#[cfg(test)]
std::thread_local! {
    pub(super) static COUNTS: std::cell::Cell<[usize;2]> = const { std::cell::Cell::new([0;2]) };
}
