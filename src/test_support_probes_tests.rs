//! Probes for what a piece of work leaves in the heap (`leak_probe`) and on the stack
//! (`stack_probe`), and the cells about them.
//! Included via `#[path]` in `test_support.rs` (`mod probes`), which hands them on.

pub(crate) use leak_probe::{
    FreedBlockCheck, LargestAllocation, LeakProbe, LeakWatch, ZeroedFalls,
};

/// The leak probe in the allocator of the test build (`lib.rs`).
mod leak_probe {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Passes everything on to `System` and zeroes every new block and every new part, so that
    /// every byte of the heap may be read.
    /// - Armed by `LeakWatch`, it reads every block of the own thread before it is given back and
    ///   counts the ones with the mark; a block that grows then moves, and the old one is read.
    /// - Armed by `FreedBlockCheck`, it counts the bytes that are not zero in a freed block of one
    ///   size.
    /// - Armed by `ZeroedFalls`, it counts in every thread the blocks of one length that come back
    ///   zeroed.
    /// - Armed by `LargestAllocation`, it keeps the size of the largest block that the own thread
    ///   allocates or grows.
    ///
    /// ⛔ Fixture trap: except for `ZeroedFalls` it sees only blocks of the own thread, and never
    /// copies outside of the heap (stack, registers) or in the kernel. What the cell itself holds
    /// with the mark may only be dropped after `LeakWatch::finish`.
    pub(crate) struct LeakProbe;

    thread_local! {
        static PROBE_MARK: Cell<Option<&'static [u8]>> = const { Cell::new(None) };
        static PROBE_HITS: Cell<usize> = const { Cell::new(0) };
        static CHECKED_SIZE: Cell<usize> = const { Cell::new(0) };
        static NONZERO_BYTES: Cell<Option<usize>> = const { Cell::new(None) };
        static LARGEST_ALLOCATION: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// The length of the blocks that [`ZeroedFalls`] counts in every thread if they come back
    /// zeroed; 0 is off (no block has the length 0).
    static ZEROED_SIZE: AtomicUsize = AtomicUsize::new(0);
    /// How many blocks of the length `ZEROED_SIZE` came back zeroed.
    static ZEROED_FALLS: AtomicUsize = AtomicUsize::new(0);

    /// Counts the bytes of the block that are not zero, if it has the chosen size.
    ///
    /// # Safety
    /// `ptr` points to a valid block of `size` bytes, each of them written.
    unsafe fn check_freed_block(ptr: *const u8, size: usize) {
        if CHECKED_SIZE.try_with(Cell::get) != Ok(size) {
            return;
        }
        // SAFETY: the caller guarantees that the block is valid and every byte is written.
        let block = unsafe { std::slice::from_raw_parts(ptr, size) };
        let nonzero = block.iter().filter(|&&byte| byte != 0).count();
        NONZERO_BYTES.with(|found| found.set(Some(nonzero)));
    }

    /// Counts the block if the probe is armed and the block has the mark.
    ///
    /// # Safety
    /// `ptr` points to a valid block of `size` bytes, each of them written.
    unsafe fn probe_block(ptr: *const u8, size: usize) {
        let Ok(Some(mark)) = PROBE_MARK.try_with(Cell::get) else {
            return;
        };
        // SAFETY: the caller guarantees that the block is valid and every byte is written.
        let block = unsafe { std::slice::from_raw_parts(ptr, size) };
        if block.windows(mark.len()).any(|window| window == mark) {
            // `with` panics only after the destructor of the value has run; a `Cell` without `Drop`
            // has none.
            PROBE_HITS.with(|hits| hits.set(hits.get() + 1));
        }
    }

    /// Counts the block if it has the length that [`ZeroedFalls`] chose and every byte is zero.
    ///
    /// # Safety
    /// `ptr` points to a valid block of `size` bytes, each of them written.
    unsafe fn count_zeroed_fall(ptr: *const u8, size: usize) {
        if ZEROED_SIZE.load(Ordering::SeqCst) != size {
            return;
        }
        // SAFETY: the caller guarantees that the block is valid and every byte is written.
        let block = unsafe { std::slice::from_raw_parts(ptr, size) };
        if block.iter().all(|&byte| byte == 0) {
            ZEROED_FALLS.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Keeps `size` if the watch is armed and the block is larger than every one before.
    fn note_allocation(size: usize) {
        let Ok(Some(largest)) = LARGEST_ALLOCATION.try_with(Cell::get) else {
            return;
        };
        if size > largest {
            // `with` panics only after the destructor of the value has run; a `Cell` without `Drop`
            // has none.
            LARGEST_ALLOCATION.with(|slot| slot.set(Some(size)));
        }
    }

    // SAFETY: every block goes to `System` with its layout; new blocks and new parts are zeroed; a
    // block is read only before it is given back.
    unsafe impl GlobalAlloc for LeakProbe {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            note_allocation(layout.size());
            // SAFETY: the contract of `GlobalAlloc::alloc`, passed on.
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            note_allocation(layout.size());
            // SAFETY: the contract of `GlobalAlloc::alloc_zeroed`, passed on.
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: the block is valid until it is given back, and every byte is written; the
            // layout is the one it was allocated with.
            unsafe {
                probe_block(ptr, layout.size());
                check_freed_block(ptr, layout.size());
                count_zeroed_fall(ptr, layout.size());
                System.dealloc(ptr, layout);
            }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            note_allocation(new_size);
            if !matches!(PROBE_MARK.try_with(Cell::get), Ok(Some(_))) {
                // SAFETY: the contract of `GlobalAlloc::realloc`, passed on; the new part is behind
                // the old bytes in the new block.
                unsafe {
                    let grown = System.realloc(ptr, layout, new_size);
                    if !grown.is_null() && new_size > layout.size() {
                        grown
                            .add(layout.size())
                            .write_bytes(0, new_size - layout.size());
                    }
                    return grown;
                }
            }
            // SAFETY: by the contract of `realloc`, `new_size` rounded up to `layout.align()` does
            // not overflow; the old block is valid until it is given back and does not overlap the
            // new one.
            unsafe {
                let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
                let moved = System.alloc_zeroed(new_layout);
                if moved.is_null() {
                    return moved;
                }
                ptr.copy_to_nonoverlapping(moved, layout.size().min(new_size));
                probe_block(ptr, layout.size());
                System.dealloc(ptr, layout);
                moved
            }
        }
    }

    /// The probe, armed until `finish`; if the watch is dropped before, it is off. Every watch sets
    /// the counter to zero at its end, so the next one would show a block counted while the probe
    /// is off.
    pub(crate) struct LeakWatch(());

    impl LeakWatch {
        /// Armed for `mark`; the counter is zero since the end of the last watch.
        pub(crate) fn start(mark: &'static [u8]) -> Self {
            assert!(
                mark.iter().any(|&byte| byte != 0),
                "fixture: the mark carries a byte other than zero"
            );
            PROBE_MARK.with(|slot| slot.set(Some(mark)));
            Self(())
        }

        /// The probe is off; returns the number of blocks with the mark and sets the counter to
        /// zero.
        pub(crate) fn finish(self) -> usize {
            PROBE_MARK.with(|slot| slot.set(None));
            PROBE_HITS.with(|hits| hits.replace(0))
        }
    }

    impl Drop for LeakWatch {
        fn drop(&mut self) {
            PROBE_MARK.with(|slot| slot.set(None));
            PROBE_HITS.with(|hits| hits.set(0));
        }
    }

    /// Counts in the own thread the bytes that are not zero in the block of the chosen size that
    /// was given back last.
    pub(crate) struct FreedBlockCheck(());

    impl FreedBlockCheck {
        pub(crate) fn start(size: usize) -> Self {
            CHECKED_SIZE.with(|checked| checked.set(size));
            NONZERO_BYTES.with(|found| found.set(None));
            Self(())
        }

        /// `None`: no block of this size was given back.
        pub(crate) fn finish(self) -> Option<usize> {
            CHECKED_SIZE.with(|checked| checked.set(0));
            NONZERO_BYTES.with(Cell::take)
        }
    }

    impl Drop for FreedBlockCheck {
        fn drop(&mut self) {
            CHECKED_SIZE.with(|checked| checked.set(0));
        }
    }

    /// The size of the largest block that the own thread allocates or grows with a realloc, armed
    /// until `finish`; if the watch is dropped before, it is off.
    /// ⛔ Fixture trap: what another thread allocates does not count.
    pub(crate) struct LargestAllocation(());

    impl LargestAllocation {
        pub(crate) fn start() -> Self {
            LARGEST_ALLOCATION.with(|slot| slot.set(Some(0)));
            Self(())
        }

        /// The size in bytes; the watch is off.
        pub(crate) fn finish(self) -> usize {
            LARGEST_ALLOCATION.with(Cell::take).unwrap_or(0)
        }
    }

    impl Drop for LargestAllocation {
        fn drop(&mut self) {
            LARGEST_ALLOCATION.with(|slot| slot.set(None));
        }
    }

    /// Counts in every thread the blocks of the length `size` that come back zeroed; armed until it
    /// is dropped.
    /// ⛔ Fixture trap: it counts for the whole process, so the cell chooses a length that no other
    /// block of its run has (under nextest there is one process per cell). A block nobody wrote to
    /// comes back zeroed too, since the probe zeroes every new one. A block that a realloc gives
    /// back without an armed `LeakWatch` is not seen.
    pub(crate) struct ZeroedFalls(());

    impl ZeroedFalls {
        pub(crate) fn start(size: usize) -> Self {
            assert!(size > 0, "fixture: a block has a length above zero");
            ZEROED_FALLS.store(0, Ordering::SeqCst);
            ZEROED_SIZE.store(size, Ordering::SeqCst);
            Self(())
        }

        /// The number up to now.
        pub(crate) fn count(&self) -> usize {
            ZEROED_FALLS.load(Ordering::SeqCst)
        }
    }

    impl Drop for ZeroedFalls {
        fn drop(&mut self) {
            ZEROED_SIZE.store(0, Ordering::SeqCst);
            ZEROED_FALLS.store(0, Ordering::SeqCst);
        }
    }
}

mod leak_probe_tests {
    use super::LeakWatch;

    const MARK: &[u8] = b"LEAK-PROBE-MARK-7f3a";

    /// A block with the mark.
    /// ⛔ Fixture trap: the language does not promise that a block is allocated (`GlobalAlloc`).
    /// `inline(never)` and `black_box` do what they can, and every cell that expects zero also
    /// counts the same block as one; if it goes away, the cell fails and is not green about
    /// nothing.
    #[inline(never)]
    fn marked_block() -> Vec<u8> {
        std::hint::black_box(MARK.to_vec())
    }

    /// How many blocks with the mark `action` drops without zeroing them.
    fn hits_of(action: impl FnOnce()) -> usize {
        let watch = LeakWatch::start(MARK);
        action();
        watch.finish()
    }

    /// A block with the mark that is dropped without being zeroed counts.
    #[test]
    fn the_probe_counts_a_block_that_falls_with_the_mark() {
        assert_eq!(hits_of(|| drop(marked_block())), 1);
    }

    /// A block that is zeroed before it is dropped does not count; without that the same one does.
    #[test]
    fn the_probe_does_not_count_a_block_zeroized_before_it_falls() {
        assert_eq!(hits_of(|| drop(zeroize::Zeroizing::new(marked_block()))), 0);
        assert_eq!(hits_of(|| drop(marked_block())), 1);
    }

    /// If a block with the mark grows, the old one counts; the new one is zeroed here before its
    /// drop.
    #[test]
    fn the_probe_counts_the_old_block_when_a_marked_buffer_grows() {
        let mut grown = Vec::with_capacity(MARK.len());
        grown.extend_from_slice(MARK);
        let watch = LeakWatch::start(MARK);
        grown.reserve_exact(MARK.len());
        drop(zeroize::Zeroizing::new(grown));
        assert_eq!(watch.finish(), 1);
    }

    /// While it is off the probe counts nothing: a block dropped between two watches is in neither;
    /// in a watch the same one counts.
    #[test]
    fn the_probe_counts_nothing_outside_a_watch() {
        assert_eq!(hits_of(|| {}), 0);
        drop(marked_block());
        assert_eq!(hits_of(|| {}), 0);
        assert_eq!(hits_of(|| drop(marked_block())), 1);
    }

    /// LIMIT: a block dropped in another thread does not count; in the own one it does.
    #[test]
    fn the_probe_sees_only_its_own_thread() {
        let other = hits_of(|| {
            std::thread::spawn(|| drop(marked_block()))
                .join()
                .expect("fixture: the thread ends");
        });
        assert_eq!(other, 0);
        assert_eq!(hits_of(|| drop(marked_block())), 1);
    }

    /// The check counts the bytes that are not zero in the block of its size.
    #[test]
    fn the_freed_block_check_counts_the_bytes_that_stayed() {
        let check = super::FreedBlockCheck::start(4096);
        let mut block = vec![0u8; 4096];
        block[7] = 1;
        block[4095] = 2;
        drop(std::hint::black_box(block));
        assert_eq!(check.finish(), Some(2));
    }

    /// A zeroed block counts zero; if none of the size is dropped, the check says so.
    #[test]
    fn the_freed_block_check_tells_zeroed_from_absent() {
        let check = super::FreedBlockCheck::start(4096);
        drop(zeroize::Zeroizing::new(std::hint::black_box(vec![
            9u8;
            4096
        ])));
        assert_eq!(check.finish(), Some(0));
        let check = super::FreedBlockCheck::start(4096);
        drop(std::hint::black_box(vec![9u8; 2048]));
        assert_eq!(check.finish(), None);
    }

    /// The watch keeps the size of an allocated block.
    #[test]
    fn the_largest_allocation_is_the_size_of_a_reserved_block() {
        let watch = super::LargestAllocation::start();
        let block: Vec<u8> = std::hint::black_box(Vec::with_capacity(300_000));
        let largest = watch.finish();
        drop(block);
        assert_eq!(largest, 300_000);
    }

    /// A block that grows with a realloc counts with its new size.
    #[test]
    fn the_largest_allocation_follows_a_block_that_grows() {
        let mut block: Vec<u8> = std::hint::black_box(Vec::with_capacity(16));
        let watch = super::LargestAllocation::start();
        block.reserve_exact(200_000);
        let largest = watch.finish();
        drop(std::hint::black_box(block));
        assert_eq!(largest, 200_000);
    }

    /// LIMIT: a block that another thread allocates does not count; in the own one it does.
    #[test]
    fn the_largest_allocation_sees_only_its_own_thread() {
        let watch = super::LargestAllocation::start();
        std::thread::spawn(|| drop(std::hint::black_box(Vec::<u8>::with_capacity(1_000_000))))
            .join()
            .expect("fixture: the thread ends");
        let other = watch.finish();
        assert!(other < 1_000_000, "{other}");
        let watch = super::LargestAllocation::start();
        drop(std::hint::black_box(Vec::<u8>::with_capacity(1_000_000)));
        assert_eq!(watch.finish(), 1_000_000);
    }
}

pub(crate) use stack_probe::{largest_hole_of, stack_left_by, StackLeft};

/// The probe for what a piece of work leaves on the stack.
mod stack_probe {
    use std::os::unix::fs::FileExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// The span that is read below the caller of the work.
    const SPAN: usize = 1 << 20;
    /// More is painted than is read, so the span is all paint.
    const PAINTED: usize = SPAN + (1 << 14);
    /// The stack of the thread that does the work.
    const THREAD_STACK: usize = 4 << 20;
    const PAINT: u8 = 0xA5;
    const SECOND_PAINT: u8 = 0x5A;
    /// The gap between the frame of the thread and the first frame of the work.
    const GAP: usize = 4096;
    /// The most that `run` holds in its frame besides the gap.
    const RUN_FRAME: usize = 512;

    /// The span as read, the lowest byte first, and its paint.
    pub(crate) struct StackLeft(Vec<u8>, u8);

    impl StackLeft {
        /// How deep the work has written the stack, in bytes.
        pub(crate) fn depth(&self) -> usize {
            let untouched = self.0.iter().take_while(|&&byte| byte == self.1).count();
            (SPAN - untouched).saturating_sub(GAP)
        }

        /// Whether the span has `mark` in it.
        pub(crate) fn holds(&self, mark: &[u8]) -> bool {
            self.0.windows(mark.len()).any(|window| window == mark)
        }
    }

    /// The longest run of bytes in the written part that `work` never wrote, under two paints: a
    /// hole in which old content survives. There are two paints, since a written byte can be the
    /// same as one of them but never as both. The frame of `run` does not count.
    pub(crate) fn largest_hole_of(work: impl Fn() + Sync) -> usize {
        let first = stack_left_under(PAINT, &work);
        let second = stack_left_under(SECOND_PAINT, &work);
        first.0[..SPAN - GAP - RUN_FRAME]
            .iter()
            .zip(&second.0)
            .map(|(&one, &other)| one == PAINT && other == SECOND_PAINT)
            .skip_while(|&unwritten| unwritten)
            .fold((0usize, 0usize), |(longest, run), unwritten| {
                let run = if unwritten { run + 1 } else { 0 };
                (longest.max(run), run)
            })
            .0
    }

    #[inline(never)]
    fn paint(value: u8) {
        let canvas = [value; PAINTED];
        zeroize::optimization_barrier(&canvas);
    }

    /// What the thread still puts on the stack after the work hits only this gap above its first
    /// frame.
    #[inline(never)]
    fn run(work: impl FnOnce()) {
        let gap = [0u8; GAP];
        zeroize::optimization_barrier(&gap);
        work();
        zeroize::optimization_barrier(&gap);
    }

    /// An address just below the frame of the caller.
    #[inline(never)]
    fn just_below_the_caller() -> usize {
        let here = 0u8;
        std::hint::black_box(&here) as *const u8 as usize
    }

    /// Runs `work` in a thread of its own; the calling one then reads through `/proc/self/mem` what
    /// was left below its frame.
    /// ⛔ Fixture trap: the probe does not see registers; what `work` itself holds as a value
    /// counts.
    pub(crate) fn stack_left_by(work: impl FnOnce() + Send) -> StackLeft {
        stack_left_under(PAINT, work)
    }

    fn stack_left_under(painted: u8, work: impl FnOnce() + Send) -> StackLeft {
        let top = AtomicUsize::new(0);
        let seen = AtomicBool::new(false);
        let (top_of_work, seen_by_reader) = (&top, &seen);
        std::thread::scope(|scope| {
            let worker = std::thread::Builder::new()
                .stack_size(THREAD_STACK)
                .spawn_scoped(scope, move || {
                    paint(painted);
                    run(work);
                    top_of_work.store(just_below_the_caller(), Ordering::SeqCst);
                    while !seen_by_reader.load(Ordering::SeqCst) {
                        std::hint::spin_loop();
                    }
                })
                .expect("fixture: the thread of the work starts");
            let top = loop {
                match top.load(Ordering::SeqCst) {
                    0 => {
                        assert!(!worker.is_finished(), "fixture: the work panicked");
                        std::hint::spin_loop();
                    }
                    address => break address,
                }
            };
            let mut bytes = vec![0u8; SPAN];
            let read = std::fs::File::open("/proc/self/mem")
                .and_then(|memory| memory.read_exact_at(&mut bytes, (top - SPAN) as u64));
            seen.store(true, Ordering::SeqCst);
            read.expect("fixture: the stack of the work is readable");
            StackLeft(bytes, painted)
        })
    }
}

mod stack_probe_tests {
    use super::stack_left_by;

    const MARK: [u8; 16] = *b"STACK-PROBE-MARK";

    /// Puts the mark into its frame and returns without erasing it.
    #[inline(never)]
    fn leaves_the_mark() {
        let copy = std::hint::black_box(MARK);
        zeroize::optimization_barrier(&copy);
    }

    /// The probe finds a mark that a piece of work leaves on the stack.
    #[test]
    fn the_probe_finds_a_mark_left_on_the_stack() {
        assert!(stack_left_by(leaves_the_mark).holds(&MARK));
    }

    /// If the work overwrites the stack afterwards, the probe finds nothing.
    #[test]
    fn the_probe_finds_no_mark_the_work_cleared() {
        let left = stack_left_by(|| {
            leaves_the_mark();
            zeroize::zeroize_stack::<4096>();
        });
        assert!(!left.holds(&MARK));
    }

    /// The depth is the one of the deepest write.
    #[test]
    fn the_probe_measures_the_depth_of_a_work() {
        #[inline(never)]
        fn writes_8_kib() {
            let frame = [7u8; 8192];
            zeroize::optimization_barrier(&frame);
        }
        let depth = stack_left_by(writes_8_kib).depth();
        assert!((8192..8192 + 4096).contains(&depth), "depth {depth}");
    }

    /// If a piece of work does not write the middle of its frame, the probe finds a hole there.
    #[test]
    fn the_probe_finds_the_hole_a_work_leaves() {
        #[inline(never)]
        fn writes_around_a_hole() {
            let mut frame = std::mem::MaybeUninit::<[u8; 8192]>::uninit();
            let start = frame.as_mut_ptr().cast::<u8>();
            for offset in (0..64).chain(8128..8192) {
                // SAFETY: `offset` is inside of the frame.
                unsafe { start.add(offset).write_volatile(1) };
            }
            zeroize::optimization_barrier(&frame);
        }
        let hole = super::largest_hole_of(writes_around_a_hole);
        assert!(hole >= 2048, "hole {hole}");
    }
}
