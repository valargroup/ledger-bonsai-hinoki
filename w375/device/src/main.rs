//! Test-only ephemeral key. A user approves a digest, not decoded transaction data.
#![no_std]
#![feature(optimize_attribute)]
#![no_main]
mod stack;
use ledger_device_sdk::include_gif;
use ledger_device_sdk::io::{self, init_comm, ApduHeader, Command, Reply, StatusWords};
use ledger_device_sdk::nbgl::{NbglGlyph, NbglHomeAndSettings};
use ledger_device_sdk::random::rand_bytes;
use zeroize::Zeroize;
#[rustfmt::skip]
#[path = "../target/signer/blake2.rs"]
mod blake2;
#[rustfmt::skip]
#[allow(dead_code)]
#[path = "../target/signer/scheme.rs"]
mod scheme;
use scheme::{KeySetup, Stream, MAX_PIECE_BYTES};
ledger_device_sdk::set_panic!(ledger_device_sdk::exiting_panic);

extern crate alloc;

ledger_device_sdk::define_comm!(COMM);

#[repr(u16)]
#[derive(Clone, Copy, PartialEq)]
pub enum AppSW {
    BadState = 0x6985,
    WrongP1P2 = 0x6A86,
    InsNotSupported = 0x6D00,
    CommError = 0x6F00,
    WrongApduLength = StatusWords::BadLen as u16,
    Ok = 0x9000,
}

impl From<AppSW> for Reply {
    fn from(sw: AppSW) -> Reply {
        Reply(sw as u16)
    }
}

impl From<io::CommError> for AppSW {
    fn from(_e: io::CommError) -> Self {
        AppSW::CommError
    }
}

const CHUNK: usize = 234;
const PIECES: [usize; 23] = {
    let mut sizes = [198; 23];
    sizes[0] = 18;
    sizes[19] = MAX_PIECE_BYTES;
    sizes[20] = 162;
    sizes[21] = MAX_PIECE_BYTES;
    sizes[22] = scheme::TOP_PATH_BYTES;
    sizes
};

struct Instruction(ApduHeader);
impl TryFrom<ApduHeader> for Instruction {
    type Error = AppSW;
    fn try_from(h: ApduHeader) -> Result<Self, AppSW> {
        match (h.ins, h.p1, h.p2) {
            (1 | 0x40..=0x43 | 0x45 | 0x46 | 0x47, 0, 0) | (0x44, 0..=1, 0) => Ok(Self(h)),
            _ => Err(AppSW::InsNotSupported),
        }
    }
}
#[derive(PartialEq, Eq)]
enum Phase {
    Idle,
    Setup,
    Ready,
    Approved([u8; 32]),
    Path,
    PathTail,
    Streaming,
    Done,
}
struct Session {
    setup: Option<KeySetup>,
    stream: Option<Stream>,
    phase: Phase,
    piece: [u8; MAX_PIECE_BYTES],
    index: usize,
    offset: usize,
}

impl Session {
    fn reset(&mut self) {
        self.stream = None;
        self.piece.zeroize();
        self.setup = None;
        self.phase = Phase::Setup;
        stack::paint();
        let mut seed = [0; 36];
        let mut public = [0; 18];
        rand_bytes(&mut seed);
        rand_bytes(&mut public);
        assert!(seed != [0; 36] && public != [0; 18]);
        self.setup = Some(KeySetup::new(&seed, &public));
        seed.zeroize();
    }
    fn start(&mut self, tx: &[u8; 32]) -> Result<u16, AppSW> {
        let key = self
            .setup
            .as_ref()
            .and_then(KeySetup::key)
            .ok_or(AppSW::BadState)?;
        let stream = key.start(b"ZcashT", tx).ok_or(AppSW::BadState)?;
        let index = stream.top_index();
        self.stream = Some(stream);
        self.phase = Phase::Path;
        self.offset = 0;
        self.index = 0;
        Ok(index)
    }
    fn path(&mut self, part: &[u8], more: bool) -> Result<(), AppSW> {
        if (more && self.phase != Phase::Path) || (!more && self.phase != Phase::PathTail) {
            return Err(AppSW::BadState);
        }
        if part.len() != if more { 180 } else { 18 } {
            return Err(AppSW::WrongApduLength);
        }
        {
            let key = self
                .setup
                .as_ref()
                .and_then(KeySetup::key)
                .ok_or(AppSW::BadState)?;
            if !self
                .stream
                .as_mut()
                .ok_or(AppSW::BadState)?
                .accept_top_path(key, part, more)
            {
                self.stream = None;
                self.phase = Phase::Ready;
                return Err(AppSW::BadState);
            }
        }
        self.phase = if more {
            Phase::PathTail
        } else {
            Phase::Streaming
        };
        Ok(())
    }
    fn next(&mut self, r: &mut io::CommandResponse<'_>) -> Result<(), AppSW> {
        if self.phase != Phase::Streaming {
            return Err(AppSW::BadState);
        }
        let len = PIECES[self.index];
        if self.offset == 0 {
            let key = self
                .setup
                .as_ref()
                .and_then(KeySetup::key)
                .ok_or(AppSW::BadState)?;
            if self
                .stream
                .as_mut()
                .ok_or(AppSW::BadState)?
                .next_piece(key, &mut self.piece)
                != Some(len)
            {
                return Err(AppSW::BadState);
            }
        }
        let end = len.min(self.offset + CHUNK);
        r.append(&self.piece[self.offset..end])?;
        self.offset = end;
        if end == len {
            self.piece.zeroize();
            self.offset = 0;
            self.index += 1;
            if self.index == PIECES.len() {
                self.stream = None;
                self.phase = Phase::Done;
            }
        }
        Ok(())
    }
}
fn home() -> NbglHomeAndSettings {
    const GLYPH: NbglGlyph =
        NbglGlyph::from_include(include_gif!("glyphs/home_nano_nbgl.png", NBGL));
    NbglHomeAndSettings::new().glyph(&GLYPH).infos(
        "Bonsai 375 Test",
        env!("CARGO_PKG_VERSION"),
        "Valar Group",
    )
}
#[unsafe(no_mangle)]
extern "C" fn sample_main(_arg0: u32) {
    let comm = init_comm(&COMM);
    comm.set_expected_cla(0xe0);
    let mut home = home();
    home.show_and_return();
    let mut session = Session {
        phase: Phase::Idle,
        setup: None,
        stream: None,
        piece: [0; MAX_PIECE_BYTES],
        index: 0,
        offset: 0,
    };
    loop {
        let command = comm.next_command();
        if matches!(
            command.decode::<Instruction>(),
            Ok(Instruction(ApduHeader { ins: 0x43, .. }))
        ) {
            let Ok(tx): Result<[u8; 32], _> = command.get_data().try_into() else {
                let _ = command.reply(&[], AppSW::WrongApduLength);
                continue;
            };
            if !matches!(session.phase, Phase::Ready | Phase::Done) {
                let _ = command.reply(&[], AppSW::BadState);
                continue;
            }
            let channel = command.into_comm();
            let mut digits = [0u8; 64];
            const HEX: &[u8] = b"0123456789abcdef";
            for (pair, b) in digits.chunks_exact_mut(2).zip(tx) {
                pair[0] = HEX[(b >> 4) as usize];
                pair[1] = HEX[(b & 15) as usize];
            }
            use ledger_device_sdk::nbgl::{Field, NbglReview};
            let fields = [Field {
                name: "Digest",
                value: core::str::from_utf8(&digits).unwrap(),
            }];
            const ICON: NbglGlyph =
                NbglGlyph::from_include(include_gif!("glyphs/home_nano_nbgl.png", NBGL));
            let yes = NbglReview::new()
                .titles("Review 2x2 test", "Digest only", "Sign test digest")
                .glyph(&ICON)
                .show(channel, &fields);
            home.show_and_return();
            if !yes {
                let _ = channel.send(&[], AppSW::BadState);
                continue;
            }
            // Signal approval before doing any signing work, so USB timing excludes review.
            session.phase = Phase::Approved(tx);
            let _ = channel.send(&[], AppSW::Ok);
            continue;
        }
        let result = command
            .decode::<Instruction>()
            .and_then(|Instruction(h)| handle(command, h, &mut session).map_err(Reply::from));
        match result {
            Ok(reply) => {
                let _ = reply.send(AppSW::Ok);
            }
            Err(sw) => {
                let _ = comm.send(&[], sw);
            }
        }
    }
}
fn handle<'a>(
    cmd: Command<'a>,
    h: ApduHeader,
    s: &mut Session,
) -> Result<io::CommandResponse<'a>, AppSW> {
    if h.ins == 0x44 {
        s.path(cmd.get_data(), h.p1 == 1)?;
        return Ok(cmd.into_response());
    }
    if !cmd.get_data().is_empty() {
        return Err(AppSW::WrongApduLength);
    }
    let mut r = cmd.into_response();
    match h.ins {
        1 => {
            r.append(b"H375B")?;
            for n in [
                stack::stack_bytes(),
                stack::bss_bytes(),
                ledger_secure_sdk_sys::HEAP_SIZE as usize,
                CHUNK,
                PIECES.iter().sum(),
            ] {
                r.append(&(n as u32).to_be_bytes())?;
            }
        }
        0x40 => s.reset(),
        0x41 if s.phase == Phase::Setup => {
            let setup = s.setup.as_mut().ok_or(AppSW::BadState)?;
            let mut out = [0; CHUNK];
            let n = setup.next_leaves(&mut out);
            r.append(&out[..n])?;
            if setup.is_complete() {
                s.phase = Phase::Ready;
            }
        }
        0x42 if s.phase == Phase::Ready => {
            let key = s
                .setup
                .as_ref()
                .and_then(KeySetup::key)
                .ok_or(AppSW::BadState)?;
            r.append(&key.public_key())?;
            r.append(&key.upper_siblings())?;
            r.append(&(stack::peak_used() as u32).to_be_bytes())?;
        }
        0x47 => {
            let Phase::Approved(tx) = s.phase else {
                return Err(AppSW::BadState);
            };
            // Consume the exact reviewed digest once. The host supplies no new data here.
            s.phase = Phase::Ready;
            stack::paint();
            r.append(&s.start(&tx)?.to_be_bytes())?;
        }
        0x45 => s.next(&mut r)?,
        0x46 if s.phase == Phase::Done => {
            r.append(&(stack::peak_used() as u32).to_be_bytes())?;
        }
        _ => return Err(AppSW::BadState),
    }
    Ok(r)
}
