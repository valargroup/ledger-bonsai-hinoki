use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

static LIVE: AtomicUsize = AtomicUsize::new(0);

pub fn live() -> usize {
    LIVE.load(Relaxed)
}

struct Meter;
#[global_allocator]
static ALLOC: Meter = Meter;

// Forward every allocation unchanged to System. Count requested payload
// bytes only. The benchmark reads the counter around each synchronous drop.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = System.alloc(layout);
        if !p.is_null() {
            increase(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = System.alloc_zeroed(layout);
        if !p.is_null() {
            increase(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        System.dealloc(p, layout);
        LIVE.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let q = System.realloc(p, layout, size);
        if !q.is_null() {
            if size >= layout.size() {
                increase(size - layout.size());
            } else {
                LIVE.fetch_sub(layout.size() - size, Relaxed);
            }
        }
        q
    }
}

static MAX_LIVE: AtomicUsize = AtomicUsize::new(0);
fn increase(n: usize) {
    let after = LIVE.fetch_add(n, Relaxed) + n;
    if MAX_LIVE.load(Relaxed) != 0 {
        MAX_LIVE.fetch_max(after, Relaxed);
    }
}

/// Track requested bytes above a warmed baseline, excluding the other key,
/// test input buffers and proof corpus already present at entry.
pub fn transient_bytes(f: impl FnOnce()) -> usize {
    let before = live();
    MAX_LIVE.store(before, Relaxed);
    f();
    MAX_LIVE.swap(0, Relaxed) - before
}
