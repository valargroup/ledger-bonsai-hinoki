//! RAM layout and stack high-water measurement.
//!
//! The app's RAM holds its globals (`.bss`, which includes the heap) followed by the
//! stack, which grows down from the end of RAM towards `_stack`. To measure the deepest
//! point a run reaches, [`paint`] fills the unused stack with a pattern beforehand and
//! [`peak_used`] finds the lowest word the run overwrote. Painting takes time, so timed
//! runs skip it.

const PATTERN: u32 = 0xA5A5_5A5A;
/// Bytes below the current stack pointer left unpainted, for the painter's own frame.
const MARGIN: usize = 64;

extern "C" {
    static _bss: u8;
    static _ebss: u8;
    static _stack: u8;
    static _estack: u8;
}

fn bottom() -> usize {
    (&raw const _stack as usize + 3) & !3
}

fn top() -> usize {
    &raw const _estack as usize
}

/// Size of the stack region in bytes.
pub fn stack_bytes() -> usize {
    top() - bottom()
}

/// Size of the globals in bytes, heap included.
pub fn bss_bytes() -> usize {
    &raw const _ebss as usize - &raw const _bss as usize
}

#[inline(always)]
fn stack_pointer() -> usize {
    let sp: usize;
    unsafe { core::arch::asm!("mov {}, sp", out(reg) sp) };
    sp
}

/// Fills the stack below the caller's frame with the pattern.
#[inline(never)]
pub fn paint() {
    let end = (stack_pointer() - MARGIN) & !3;
    let mut word = bottom();
    while word < end {
        unsafe { core::ptr::write_volatile(word as *mut u32, PATTERN) };
        word += 4;
    }
}

/// Bytes between the top of the stack and the lowest word overwritten since [`paint`].
/// Equal to [`stack_bytes`] when the run used the whole stack, which may mean it
/// overflowed into the globals.
pub fn peak_used() -> usize {
    let mut word = bottom();
    while word < top() && unsafe { core::ptr::read_volatile(word as *const u32) } == PATTERN {
        word += 4;
    }
    top() - word
}
