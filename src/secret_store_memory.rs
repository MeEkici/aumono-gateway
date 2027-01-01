//! Locking memory, best effort: the table of the locked pages, the lock for the lifetime of the
//! process, and the guard for a shorter one. Child module of `secret_store`.

use std::collections::BTreeMap;

// Keeps plaintext out of the swap. If the kernel refuses, that is no error: this is an extra
// hardening, and nothing relies on it.
//
// The kernel does not count: a `munlock` releases every page that holds a part of its range, also
// if someone else still needs that page. So the process keeps a table ([`PAGE_LOCKS`]): for each
// page the number of guards, and the ranges that are locked for the lifetime of the process. Only a
// page that nobody holds any more is released.

/// Who holds which pages.
struct PageLocks {
    /// The ranges (start, length) that are locked for the lifetime of the process.
    lifetime: Vec<(usize, usize)>,
    /// The start of a page and the number of guards that hold it.
    guards: BTreeMap<usize, usize>,
}

impl PageLocks {
    /// Whether a range locked for the lifetime touches the page at `page_start`.
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "start + len: the end of a living range, below the address space"
    )]
    fn held_for_lifetime(&self, page_start: usize, page: usize) -> bool {
        self.lifetime.iter().any(|&(start, len)| {
            start < page_start.saturating_add(page) && page_start < start + len
        })
    }

    /// Takes one guard off the page at `page_start`; `true` if another guard still holds it.
    fn release_guard(&mut self, page_start: usize) -> bool {
        match self.guards.get_mut(&page_start) {
            Some(count) if *count > 1 => {
                *count = count.saturating_sub(1);
                true
            }
            _ => {
                self.guards.remove(&page_start);
                false
            }
        }
    }
}

/// The table of the process. `mlock` and `munlock` run under its mutex too, so kernel and table
/// never differ. This mutex is the innermost one: whoever holds it takes no other lock.
static PAGE_LOCKS: std::sync::Mutex<PageLocks> = std::sync::Mutex::new(PageLocks {
    lifetime: Vec::new(),
    guards: BTreeMap::new(),
});

/// The page size of the system; `None` if `sysconf` gives no power of two.
#[cfg(unix)]
fn page_size() -> Option<usize> {
    #[expect(unsafe_code, reason = "std has no way to read the page size (sysconf)")]
    // SAFETY: sysconf reads a configuration value; no pointer, no state.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size)
        .ok()
        .filter(|size| size.is_power_of_two())
}

/// The starts of the pages that hold a part of `buf`; none for an empty `buf`.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "start + buf.len(): the end of a living buffer; page is a power of two (page_size), so start % page <= start, and step_by(page) has page >= 1"
)]
fn pages_of(buf: &[u8], page: usize) -> std::iter::StepBy<std::ops::Range<usize>> {
    let start = buf.as_ptr().addr();
    let end = start + buf.len();
    let first = if buf.is_empty() {
        end
    } else {
        start - start % page
    };
    (first..end).step_by(page)
}

/// Locks `buf` for the lifetime of the process (I-45 (b)): no guard releases its pages, and there
/// is no counterpart. The start of the daemon locks the key of the secret store, the signing key of
/// the kill switch and the key of the chain this way, at their fixed addresses. `true` if the
/// kernel has locked it.
pub(crate) fn mlock_for_lifetime(buf: &[u8]) -> bool {
    let mut locks = PAGE_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    let locked = mlock_best_effort(buf);
    if locked && !buf.is_empty() {
        locks.lifetime.push((buf.as_ptr().addr(), buf.len()));
    }
    locked
}

/// Locks `buf` for a guard and counts each of its pages. Without the page size it does not lock: if
/// nothing were counted, the end of the guard would release pages that others need.
fn lock_counted(buf: &[u8]) -> bool {
    let Some(page) = page_size() else {
        return false;
    };
    let mut locks = PAGE_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    let locked = mlock_best_effort(buf);
    if locked {
        for page_start in pages_of(buf, page) {
            let count = locks.guards.entry(page_start).or_insert(0);
            *count = count.saturating_add(1);
        }
    }
    locked
}

/// Gives the pages of a guard back; a page is released only if neither another guard nor a lock for
/// the lifetime holds it.
#[expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "from <= to <= buf.len(): the page contains a part of buf (pages_of), and start + buf.len() is the end of a living buffer"
)]
fn unlock_counted(buf: &[u8]) {
    let Some(page) = page_size() else {
        return;
    };
    let mut locks = PAGE_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    let start = buf.as_ptr().addr();
    for page_start in pages_of(buf, page) {
        if locks.release_guard(page_start) || locks.held_for_lifetime(page_start, page) {
            continue;
        }
        let from = page_start.max(start) - start;
        let to = page_start.saturating_add(page).min(start + buf.len()) - start;
        munlock_best_effort(&buf[from..to]);
    }
}

/// Fixture access: the ranges that are locked for the lifetime.
#[cfg(test)]
pub(crate) fn lifetime_locks_for_test() -> Vec<(usize, usize)> {
    PAGE_LOCKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .lifetime
        .clone()
}

/// Fixture access: the pages that a guard holds.
#[cfg(test)]
pub(super) fn guarded_pages_for_test() -> Vec<usize> {
    PAGE_LOCKS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .guards
        .keys()
        .copied()
        .collect()
}

/// Attempt to lock the pages of `buf` to prevent swap. Returns true if successful, false otherwise
/// (e.g. unprivileged, container). The slice says in its type that the range is valid, so no caller
/// can hand in one that is foreign or freed. Called only under the mutex of the table
/// ([`PAGE_LOCKS`]).
#[cfg(unix)]
#[expect(unsafe_code, reason = "std has no way to call mlock(2)")]
fn mlock_best_effort(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    // SAFETY: `buf` is a valid slice, and address and length come from it; mlock(2) changes only
    // the page tables, never the content; its result (0 or -1) is returned as a bool.
    unsafe { libc::mlock(buf.as_ptr() as *const libc::c_void, buf.len()) == 0 }
}

/// Unlock the pages of `buf` that were locked with `mlock_best_effort`.
/// Called only under the mutex of the table ([`PAGE_LOCKS`]), for pages that nobody holds any more.
#[cfg(unix)]
#[expect(unsafe_code, reason = "std has no way to call munlock(2)")]
fn munlock_best_effort(buf: &[u8]) {
    if buf.is_empty() {
        return;
    }
    // SAFETY: as in `mlock_best_effort`: a valid slice, and only the page tables change; the result
    // is ignored on purpose (best effort).
    unsafe {
        libc::munlock(buf.as_ptr() as *const libc::c_void, buf.len());
    }
}

// V1 runs only on Linux (`compile_error!` in `lib.rs`). The `cfg(unix)` at these fns stays, since
// `libc::mlock` exists only on Unix.

/// Whether mlock is AVAILABLE, for `gateway status`: locks a small buffer and releases it at once.
/// This does NOT say that a running daemon has locked its key of the secret store; the start
/// measures that itself (`cli_boot.rs::boot_i2_credentials`).
pub fn probe_mlock() -> bool {
    let test_buf = [0u8; 64];
    let ok = lock_counted(&test_buf);
    if ok {
        unlock_counted(&test_buf);
    }
    ok
}

/// RAII guard that mlocks a byte slice and munlocks on drop. Best-effort: if mlock fails, `locked`
/// is false but no error propagates. Its lifetime ties the guard to the buffer, so it cannot
/// outlive it. Its drop releases only pages that nobody else holds (table [`PAGE_LOCKS`]).
pub(super) struct MlockGuard<'a> {
    data: &'a [u8],
    locked: bool,
}

impl<'a> MlockGuard<'a> {
    /// Create a new mlock guard for the given byte slice.
    pub(super) fn new(data: &'a [u8]) -> Self {
        let locked = lock_counted(data);
        Self { data, locked }
    }

    /// Whether mlock succeeded (test-visible for the counter-proofs).
    #[cfg(test)]
    pub(super) fn is_locked(&self) -> bool {
        self.locked
    }
}

impl Drop for MlockGuard<'_> {
    fn drop(&mut self) {
        if self.locked {
            unlock_counted(self.data);
        }
    }
}
