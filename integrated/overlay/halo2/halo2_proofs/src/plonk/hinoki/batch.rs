//! Experimental verifier/prover projection plan. No hash or witness values enter the plan.
//! Each block owns a contiguous run of slots and derived forms. Cross-block
//! reads become imports. Dependency levels order the reverse substitutions across blocks.
use super::{
    binary_field::F128 as F,
    circuit::binary_circuit::{Affine, Wire},
    BinaryCircuit,
};
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    ops::Range,
    sync::Arc,
    time::Instant,
};

thread_local! {
    pub(super) static OPTIONS: Cell<(usize,bool)> = const { Cell::new((0,false)) };
    pub(super) static ELAPSED: Cell<u64> = const { Cell::new(0) };
}

/// Select the experimental projection for subsequent calls on this thread.
/// Zero selects the unmodified algorithm. Audit compares every coefficient.
pub fn projection_benchmark(workers: usize, audit: bool) {
    assert!(workers <= 32);
    OPTIONS.set((workers, audit));
    ELAPSED.set(0);
}
/// Duration of the last projection on this thread, in nanoseconds.
pub fn projection_ns() -> u64 {
    ELAPSED.get()
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Cursor {
    bits: usize,
    gates: usize,
    derived: usize,
    products: usize,
}

impl Cursor {
    pub(super) fn at(c: &BinaryCircuit) -> Self {
        Self {
            bits: c.bits,
            gates: c.gates.len(),
            derived: c.derived.len(),
            products: c.products.len(),
        }
    }
}

// The forms of a gate occur in linear, left, right order. The high bit
// on the linear form marks a product. A constant targets local slot zero.
const PRODUCT: u32 = 1 << 31;
// Many nodes vary in their address bits. Intern short runs independently
// so a single different constant doesn't duplicate a full hash program.
const PAGE: usize = 64;
fn intern(pool: &mut HashSet<Arc<[u32]>>, code: &mut Vec<u32>) -> Arc<[u32]> {
    let page = pool.get(code.as_slice()).cloned().unwrap_or_else(|| {
        let page: Arc<[u32]> = code.as_slice().into();
        pool.insert(page.clone());
        page
    });
    code.clear();
    page
}
#[derive(Debug)]
struct Block {
    slots: Range<usize>,
    gates: Range<usize>,
    product: usize,
    derived: Range<usize>,
    imports: Vec<Import>,
    gate_pages: Vec<Arc<[u32]>>,
    derived_pages: Vec<Arc<[u32]>>,
}

#[derive(Debug, Copy, Clone)]
enum Import {
    Witness(u32),
    Derived { block: u32, offset: u32 },
}

#[derive(Debug)]
pub(super) struct Plan {
    blocks: Vec<Block>,
    levels: Vec<Vec<usize>>,
}
fn small(n: usize) -> u32 {
    u32::try_from(n).expect("benchmark shape exceeds u32")
}

impl Plan {
    pub(super) fn compile(c: &BinaryCircuit) -> Self {
        let start = Instant::now();
        let fast = std::env::var_os("FAST").is_some();
        let mut fast_count = 0usize;
        let mut blocks: Vec<Block> = Vec::new();
        let mut templates: HashSet<Arc<[u32]>> = HashSet::new();
        let mut from = Cursor::default();

        for to in c.cuts.iter().copied().chain([Cursor::at(c)]) {
            if to == from {
                continue;
            }
            let slots = from.bits..to.bits;
            let gates = from.gates..to.gates;
            let derived = from.derived..to.derived;
            let base = 1 + slots.len();
            let mut imports = Vec::new();
            let mut indices = HashMap::new();
            let mut code = Vec::new();
            let mut form = |code: &mut Vec<u32>, f: &Affine, flag| {
                let wires = c.wires(f);
                let len = small(wires.len() + usize::from(f.constant()));
                assert!(len < PRODUCT);
                code.push(len | flag);
                if f.constant() {
                    code.push(0);
                }
                for w in wires {
                    let local = match w {
                        Wire::Witness(i) if slots.contains(&(i as usize)) => {
                            small(1 + i as usize - from.bits)
                        }
                        Wire::Derived(i) if derived.contains(&(i as usize)) => {
                            small(base + i as usize - from.derived)
                        }
                        _ => *indices.entry(w).or_insert_with(|| {
                            let n = base + derived.len() + imports.len();
                            imports.push(match w {
                                Wire::Witness(i) => Import::Witness(i),
                                Wire::Derived(i) => {
                                    let j = i as usize;
                                    let owner = blocks.partition_point(|b| b.derived.end <= j);
                                    assert!(blocks[owner].derived.contains(&j));
                                    Import::Derived {
                                        block: small(owner),
                                        offset: small(j - blocks[owner].derived.start),
                                    }
                                }
                            });
                            small(n)
                        }),
                    };
                    code.push(local);
                }
            };
            let mut gate_pages = Vec::new();
            let mut derived_pages = Vec::new();
            let mut product = from.products;
            for (i, (g, factors)) in gates.clone().zip(c.gates_in(gates.clone()).1) {
                assert!(slots.contains(&(g.output as usize)));
                let start = code.len();
                assert!(1 + g.output as usize - from.bits < PRODUCT as usize);
                code.push(small(1 + g.output as usize - from.bits));
                form(
                    &mut code,
                    &g.linear,
                    if factors.is_some() { PRODUCT } else { 0 },
                );
                if let Some([a, b]) = factors {
                    assert_eq!(c.products[product] as usize, i);
                    product += 1;
                    form(&mut code, a, 0);
                    form(&mut code, b, 0);
                }
                if fast
                    && code.len() == start + 9
                    && code[start + 1] == (PRODUCT | 1)
                    && code[start + 3] == 2
                    && code[start + 6] == 2
                {
                    let out = code[start];
                    let a = code[start + 2];
                    let other = |x, y| {
                        if x == a {
                            Some(y)
                        } else if y == a {
                            Some(x)
                        } else {
                            None
                        }
                    };
                    if let (Some(b), Some(d)) = (
                        other(code[start + 4], code[start + 5]),
                        other(code[start + 7], code[start + 8]),
                    ) {
                        code.truncate(start);
                        code.extend_from_slice(&[out | PRODUCT, a, b, d]);
                        fast_count += 1;
                    }
                }
                if (i + 1 - from.gates) % PAGE == 0 || i + 1 == to.gates {
                    gate_pages.push(intern(&mut templates, &mut code));
                }
            }
            assert_eq!(product, to.products);
            for (i, f) in c.derived[derived.clone()].iter().rev().enumerate() {
                form(&mut code, f, 0);
                if (i + 1) % PAGE == 0 || i + 1 == derived.len() {
                    derived_pages.push(intern(&mut templates, &mut code));
                }
            }
            blocks.push(Block {
                slots,
                gates,
                product: from.products,
                derived,
                imports,
                gate_pages,
                derived_pages,
            });
            from = to;
        }
        // If block i uses a derived form from j, j can run only after
        // i. Imports of committed slots need no ordering and merge last.
        let mut depth = vec![0; blocks.len()];
        let mut levels: Vec<Vec<usize>> = Vec::new();
        for (i, b) in blocks.iter().enumerate().rev() {
            let d = depth[i];
            if d == levels.len() {
                levels.push(Vec::new());
            }
            levels[d].push(i);
            for imp in &b.imports {
                if let Import::Derived { block, .. } = imp {
                    let j = *block as usize;
                    assert!(j < i);
                    depth[j] = depth[j].max(d + 1);
                }
            }
        }
        for level in &mut levels {
            level.sort_by_key(|&i| std::cmp::Reverse(blocks[i].gates.len()));
        }
        let bytes = templates.iter().map(|x| x.len() * 4).sum::<usize>();
        let imports = blocks.iter().map(|b| b.imports.len()).sum::<usize>();
        eprintln!("specialized,{fast_count}");
        eprintln!("plan blocks={} unique_pages={} code_bytes={bytes} imports={imports} levels={} gates={} derived={} build_ms={:.2}",blocks.len(),templates.len(),levels.len(),c.gates.len(),c.derived.len(),start.elapsed().as_secs_f64()*1000.);
        Self { blocks, levels }
    }

    pub(super) fn run(
        &self,
        c: &BinaryCircuit,
        workers: usize,
        gate_w: impl Fn(usize) -> F + Sync,
        product_w: impl Fn(usize) -> F + Sync,
        eta: F,
    ) -> (Vec<F>, F) {
        let mut slots = vec![F::ZERO; c.bits];
        let mut target = F::ZERO;
        // Give each block exclusive access to its own slice. Imports
        // are combined only after the workers for that level have joined.
        let mut tail = slots.as_mut_slice();
        let mut outputs = Vec::new();
        for b in &self.blocks {
            let (mine, rest) = tail.split_at_mut(b.slots.len());
            outputs.push(Some(mine));
            tail = rest;
        }
        assert!(tail.is_empty());
        let mut pending = vec![Vec::<(u32, F)>::new(); self.blocks.len()];
        let mut external = Vec::new();
        for level in &self.levels {
            let count = workers.min(level.len());
            let mut jobs: Vec<Vec<_>> = (0..count).map(|_| Vec::new()).collect();
            for (k, &i) in level.iter().enumerate() {
                jobs[k % count].push((
                    &self.blocks[i],
                    outputs[i].take().unwrap(),
                    std::mem::take(&mut pending[i]),
                ));
            }
            std::thread::scope(|scope| {
                let mut handles = Vec::new();
                let mut merge = |(constant, imports): (F, Vec<(Import, F)>)| {
                    target += constant;
                    for (imp, w) in imports {
                        match imp {
                            Import::Witness(i) => external.push((i, w)),
                            Import::Derived { block, offset } => {
                                pending[block as usize].push((offset, w))
                            }
                        }
                    }
                };
                for (k, job) in jobs.into_iter().enumerate() {
                    let gw = &gate_w;
                    let pw = &product_w;
                    let work = move || {
                        let mut scratch = Vec::new();
                        let mut imports = Vec::new();
                        let mut constant = F::ZERO;
                        for (block, dest, incoming) in job {
                            let base = 1 + block.slots.len();
                            let end = base + block.derived.len();
                            scratch.clear();
                            scratch.resize(end + block.imports.len(), F::ZERO);
                            for (offset, w) in incoming {
                                scratch[base + offset as usize] += w;
                            }
                            block.evaluate(&mut scratch, gw, pw, eta);
                            dest.copy_from_slice(&scratch[1..base]);
                            constant += scratch[0];
                            imports.extend(
                                block
                                    .imports
                                    .iter()
                                    .copied()
                                    .zip(scratch[end..].iter().copied()),
                            );
                        }
                        (constant, imports)
                    };
                    if k + 1 == count {
                        merge(work());
                    } else {
                        handles.push(scope.spawn(work));
                    }
                }
                for h in handles {
                    merge(h.join().unwrap());
                }
            });
        }
        drop(outputs);
        for (i, w) in external {
            slots[i as usize] += w;
        }
        (slots, target)
    }
}

#[inline(always)]
fn scatter(code: &mut &[u32], work: &mut [F], weight: F) -> bool {
    let header = code[0];
    let (indices, rest) = code[1..].split_at((header & !PRODUCT) as usize);
    *code = rest;
    for &i in indices {
        work[i as usize] += weight;
    }
    header & PRODUCT != 0
}
impl Block {
    fn evaluate(
        &self,
        work: &mut [F],
        gate_w: &impl Fn(usize) -> F,
        product_w: &impl Fn(usize) -> F,
        eta: F,
    ) {
        let mut p = self.product;
        let mut i = self.gates.start;
        for page in &self.gate_pages {
            let mut code = &page[..];
            while !code.is_empty() {
                let g = gate_w(i);
                i += 1;
                if code[0] & PRODUCT != 0 {
                    let l = product_w(p);
                    p += 1;
                    let r = l * (eta * g);
                    let (gate, rest) = code.split_at(4);
                    work[(gate[0] & !PRODUCT) as usize] += g;
                    work[gate[1] as usize] += g + l + r;
                    work[gate[2] as usize] += l;
                    work[gate[3] as usize] += r;
                    code = rest;
                    continue;
                }
                work[code[0] as usize] += g;
                code = &code[1..];
                if scatter(&mut code, work, g) {
                    let l = product_w(p);
                    p += 1;
                    scatter(&mut code, work, l);
                    scatter(&mut code, work, l * (eta * g));
                }
            }
        }
        assert_eq!(i, self.gates.end);
        let base = 1 + self.slots.len();
        let mut j = base + self.derived.len();
        for page in &self.derived_pages {
            let mut code = &page[..];
            while !code.is_empty() {
                j -= 1;
                let w = work[j];
                scatter(&mut code, work, w);
            }
        }
        assert_eq!(j, base);
    }
}
