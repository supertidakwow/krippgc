// Test binaries only. One observer per binary, used sequentially by one test.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

struct Observer;
#[global_allocator]
static ALLOCATOR: Observer = Observer;
static ADDRESS: AtomicUsize = AtomicUsize::new(0);
static BEFORE: AtomicUsize = AtomicUsize::new(0);
static LENGTH: AtomicUsize = AtomicUsize::new(0);
static REMAINING: AtomicUsize = AtomicUsize::new(usize::MAX);

// SAFETY: all allocations and releases use System with the original layout.
// No allocations, formatting, locks or assertions inside allocator callbacks.
unsafe impl GlobalAlloc for Observer {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ADDRESS
            .compare_exchange(ptr as usize, 0, SeqCst, SeqCst)
            .is_ok()
            && layout.size() == LENGTH.load(SeqCst)
        {
            let mut count = 0;
            for i in 0..layout.size() {
                // SAFETY: watch registers only fully initialized byte vectors.
                // Use the allocator's live pointer, never a saved or freed pointer.
                count += usize::from(unsafe { ptr.add(i).read_volatile() } != 0);
            }
            REMAINING.store(count, SeqCst);
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// # Safety
/// Must be the entire allocation of a live Vec<u8> that remains initialized
/// until deallocation. Do not register another buffer until check returns.
pub unsafe fn watch(bytes: &[u8]) {
    assert!(!bytes.is_empty() && bytes.iter().all(|&b| b == 0xa5));
    unsafe { watch_prefix(bytes, bytes.len()) };
}

/// # Safety
/// The slice must start at the base of an initialized byte vector of exactly
/// allocation_size bytes. All bytes must stay initialized through deallocation.
/// Only one registration is allowed until check returns.
pub unsafe fn watch_prefix(bytes: &[u8], allocation_size: usize) {
    assert!(!bytes.is_empty() && bytes.len() <= allocation_size);
    assert_eq!(ADDRESS.load(SeqCst), 0);
    BEFORE.store(bytes.iter().filter(|&&b| b != 0).count(), SeqCst);
    LENGTH.store(allocation_size, SeqCst);
    REMAINING.store(usize::MAX, SeqCst);
    ADDRESS.store(bytes.as_ptr() as usize, SeqCst);
}

pub fn check(label: &str, expected: usize) {
    let after = REMAINING.swap(usize::MAX, SeqCst);
    assert_ne!(after, usize::MAX, "{label}: alokasi tidak teramati");
    println!(
        "{label} | byte nonnol pada data awal → saat melepas {} byte: {} → {after}",
        LENGTH.load(SeqCst),
        BEFORE.load(SeqCst)
    );
    assert_eq!(after, expected, "{label}");
}
