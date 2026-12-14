#[path = "../bonsai_link.rs"]
mod bonsai_link;
mod relation;
use bonsai_link as link;
use halo2_proofs::plonk::hinoki::{HinokiKey, HinokiProof};
use relation::bonsai;
use std::{
    io::{Read, Write},
    time::Instant,
};

type Digest = [u8; 32];

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Hash,
    Private,
}

fn reject() -> ! {
    std::process::exit(1)
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [op, case] = args.as_slice() else { usage() };
    let mode = match case.as_str() {
        "A" => Mode::Hash,
        "B" => Mode::Private,
        _ => usage(),
    };
    match op.as_str() {
        "bonsai-verify" | "bonsai-batch" | "bonsai-precheck" => process(&op[7..], mode),
        _ => usage(),
    }
}

fn usage() -> ! {
    eprintln!("Usage: ledger-bonsai-hinoki bonsai-{{verify,batch,precheck}} A|B < input");
    std::process::exit(2)
}

#[cfg(test)]
fn random() -> Digest {
    let mut d = [0; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut d)
        .unwrap();
    d
}

fn read<const N: usize>(input: &mut impl Read) -> [u8; N] {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes).unwrap_or_else(|_| reject());
    bytes
}

/// Verify a supplied benchmark statement. A wallet must independently derive
/// tx from the transaction and link output to the authorized note. The circuit
/// key fixes the mode. The verifier always supplies a zero error limb.
fn check(
    key: &HinokiKey,
    mut tx: Digest,
    mut output: Digest,
    proof: &mut [u8],
    negative: bool,
) -> u64 {
    let verify = |key: &HinokiKey, tx: &Digest, y: &Digest, bytes: &[u8]| {
        let public = bonsai::header(tx, y);
        HinokiProof::from_bytes(key, bytes).is_some_and(|p| key.verify(&[&public.0], &p))
    };
    let start = Instant::now();
    if !verify(key, &tx, &output, proof) {
        std::process::exit(1);
    }
    let checking = start.elapsed().as_nanos() as u64;
    if negative {
        tx[31] ^= 128;
        assert!(!verify(key, &tx, &output, proof));
        tx[31] ^= 128;
        output[0] ^= 1;
        assert!(!verify(key, &tx, &output, proof));
        output[0] ^= 1;
        assert!(!verify(key, &tx, &output, &proof[..proof.len() - 1]));
        let mid = proof.len() / 2;
        proof[mid] ^= 1;
        assert!(!verify(key, &tx, &output, proof));
        proof[mid] ^= 1;
    }
    checking
}

fn read_bonsai(stdin: &mut impl Read, mode: Mode, tx: &Digest, y: &Digest) -> Vec<bool> {
    let pk = read(stdin);
    let blind = (mode == Mode::Private).then(|| read(stdin));
    let sig = read::<7812>(stdin);
    if link::output(&pk, tx, blind.as_ref()) != *y
        || !zpq_blake2_160::verify(&pk, tx, link::CONTEXT, &sig)
    {
        std::process::exit(1);
    }
    bonsai::inputs(tx, &pk, &sig, blind.as_ref())
}

fn process(command: &str, mode: Mode) {
    let mut stdin = std::io::stdin().lock();
    if command == "verify" {
        let tx = read(&mut stdin);
        let y = read(&mut stdin);
        let mut proof = Vec::new();
        stdin.take(1024 * 1024 + 1).read_to_end(&mut proof).unwrap();
        if proof.is_empty() || proof.len() > 1024 * 1024 {
            std::process::exit(1);
        }
        println!("{}", check(&bonsai::key(mode), tx, y, &mut proof, false));
        return;
    }
    assert!(command == "batch" || command == "precheck");
    let mut stdout = std::io::stdout().lock();
    let mut cached = None;
    let mut flag = [0];
    while stdin.read(&mut flag).unwrap() != 0 {
        if flag[0] > 1 {
            reject()
        }
        let tx = read(&mut stdin);
        let y = read(&mut stdin);
        let witness = read_bonsai(&mut stdin, mode, &tx, &y);
        if command == "precheck" {
            if stdin.read(&mut flag).unwrap() != 0 {
                reject()
            }
            return;
        }
        let mut setup = 0u64;
        let key = cached.get_or_insert_with(|| {
            let start = Instant::now();
            let key = bonsai::key(mode);
            setup = start.elapsed().as_nanos() as u64;
            eprintln!(
                "Compiled {mode:?} key in {:.2}s",
                start.elapsed().as_secs_f64()
            );
            key
        });
        let public = bonsai::header(&tx, &y);
        let start = Instant::now();
        let proof = key
            .prove_circuit_with_binary(&public, &[&public.0], &witness)
            .expect("authorization proof");
        let proving = start.elapsed().as_nanos() as u64;
        let mut bytes = proof.to_bytes();
        // Verification sees only the circuit key, two public digests and encoded proof.
        let checking = check(key, tx, y, &mut bytes, flag[0] == 1);
        for n in [setup, proving, checking, bytes.len() as u64] {
            stdout.write_all(&n.to_be_bytes()).unwrap();
        }
        stdout.write_all(&bytes).unwrap();
        stdout.flush().unwrap();
    }
    if cached.is_none() {
        std::process::exit(1);
    }
}

/// Produce public replay samples from a disposable host key. No witness is written.
#[test]
#[ignore = "generates new randomized demo proofs in a new directory"]
fn generate_examples() {
    use zpq_blake2_160::{KeyMode, SigningKey};
    let dir = std::path::PathBuf::from(std::env::var_os("DEMO_DIR").expect("set DEMO_DIR"));
    std::fs::create_dir(&dir).unwrap();
    let mut seed = [0; 40];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    let signer = SigningKey::from_seed(
        KeyMode::Regular,
        &mut seed,
        random()[..20].try_into().unwrap(),
    );
    let pk = signer.public_key();
    for (name, mode) in [("A", Mode::Hash), ("B", Mode::Private)] {
        let tx = random();
        let sig = signer.sign(&tx, link::CONTEXT).unwrap();
        assert!(zpq_blake2_160::verify(&pk, &tx, link::CONTEXT, &sig));
        let blind = (mode == Mode::Private).then(random);
        let y = link::output(&pk, &tx, blind.as_ref());
        let header = bonsai::header(&tx, &y);
        let key = bonsai::key(mode);
        let witness = bonsai::inputs(&tx, &pk, &sig, blind.as_ref());
        let mut bytes = key
            .prove_circuit_with_binary(&header, &[&header.0], &witness)
            .unwrap()
            .to_bytes();
        check(&key, tx, y, &mut bytes, true);
        std::fs::write(
            dir.join(format!("{name}.proof")),
            [&tx[..], &y, &bytes].concat(),
        )
        .unwrap();
    }
}
