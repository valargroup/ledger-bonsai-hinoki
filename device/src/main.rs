//! Synthetic benchmark only. No wallet seed access. Authorizes arbitrary test digests without confirmation.
#![no_std]
#![feature(optimize_attribute)]
#![no_main]
mod stack;
use ledger_device_sdk::include_gif;
use ledger_device_sdk::io::{self, init_comm, ApduHeader, Command, Reply, StatusWords};
use ledger_device_sdk::nbgl::{NbglGlyph, NbglHomeAndSettings};
use ledger_device_sdk::random::rand_bytes;
use zeroize::Zeroize;
#[path = "../../bonsai_link.rs"]
mod link;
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

const CHUNK: usize = 240;
const PIECES: [usize; 25] = [
    20, 220, 220, 220, 220, 220, 220, 220, 220, 220, 220, 220, 220, 220, 220, 220, 220, 220, 220,
    1064, 160, 1064, 160, 1064, 320,
];

struct Instruction(ApduHeader);
impl TryFrom<ApduHeader> for Instruction {
    type Error = AppSW;
    fn try_from(h: ApduHeader) -> Result<Self, AppSW> {
        match (h.ins, h.p1, h.p2) {
            (1 | 0x40..=0x42 | 0x45 | 0x46, 0, 0)
            | (0x43, 0..=1, 0 | 1 | 0x40)
            | (0x44, 0..=1, 0) => Ok(Self(h)),
            _ => Err(AppSW::InsNotSupported),
        }
    }
}
#[derive(PartialEq, Eq)]
enum Phase {
    Idle,
    Setup,
    Ready,
    Path,
    PathTail,
    Streaming,
    Done,
}
struct Session {
    setup: Option<KeySetup>,
    stream: Option<Stream>,
    phase: Phase,
    control: bool,
    measured: bool,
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
        let mut seed = [0; 40];
        let mut public = [0; 20];
        rand_bytes(&mut seed);
        rand_bytes(&mut public);
        assert!(seed != [0; 40] && public != [0; 20]);
        self.setup = Some(KeySetup::new(&seed, &public));
        seed.zeroize();
    }
    fn start(
        &mut self,
        tx: [u8; 32],
        private: bool,
        flag: u8,
        r: &mut io::CommandResponse<'_>,
    ) -> Result<(), AppSW> {
        if !matches!(self.phase, Phase::Ready | Phase::Done) {
            return Err(AppSW::BadState);
        }
        self.measured = flag == 0x40;
        self.control = flag == 1;
        if self.measured {
            stack::paint();
        }
        let key = self
            .setup
            .as_ref()
            .and_then(KeySetup::key)
            .ok_or(AppSW::BadState)?;
        self.index = 0;
        self.offset = 0;
        self.phase = Phase::Path;
        if self.control {
            r.append(&[0; 34])?;
            if private {
                r.append(&[0; 32])?;
            }
        } else {
            let stream = key.start(link::CONTEXT, &tx).ok_or(AppSW::BadState)?;
            r.append(&stream.top_index().to_be_bytes())?;
            let mut blind = [0; 32];
            if private {
                rand_bytes(&mut blind);
            }
            r.append(&link::output(
                &key.public_key(),
                &tx,
                private.then_some(&blind),
            ))?;
            if private {
                r.append(&blind)?;
            }
            self.stream = Some(stream);
        }
        Ok(())
    }
    fn path(&mut self, part: &[u8], more: bool) -> Result<(), AppSW> {
        if (more && self.phase != Phase::Path) || (!more && self.phase != Phase::PathTail) {
            return Err(AppSW::BadState);
        }
        if part.len() != 160 {
            return Err(AppSW::WrongApduLength);
        }
        if !self.control {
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
        if self.offset == 0 && !self.control {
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
        "Bonsai Bench",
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
        measured: false,
        control: false,
        piece: [0; MAX_PIECE_BYTES],
        index: 0,
        offset: 0,
    };
    loop {
        let command = comm.next_command();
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
    if h.ins == 0x43 {
        let tx = cmd
            .get_data()
            .try_into()
            .map_err(|_| AppSW::WrongApduLength)?;
        let mut r = cmd.into_response();
        s.start(tx, h.p1 == 1, h.p2, &mut r)?;
        return Ok(r);
    }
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
            r.append(b"HBON1")?;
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
        0x45 => s.next(&mut r)?,
        0x46 if s.phase == Phase::Done && s.measured => {
            r.append(&(stack::peak_used() as u32).to_be_bytes())?;
        }
        _ => return Err(AppSW::BadState),
    }
    Ok(r)
}
