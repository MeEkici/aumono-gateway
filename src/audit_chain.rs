//! The chain with a key ([`KeyedChain`]) and the audit lock: taking it, the held mode of a chain
//! ([`HeldChain`], [`LockedChain`]), the lock before loading ([`AuditLock`]), and what checks
//! without it ([`ChainReader`], [`ChainSnapshot`]). Child module of `audit`.

use super::rotation::{
    collect_sorted_archives, open_audit_file, scan_audit_file_streaming, scan_opened, verify_links,
    ArchiveSet, CrossVerifyReport, OpenedAudit, RotateError,
};
use super::*;

/// Proof that the audit lock is held (advisory flock on [`audit_lock_path`]): built in
/// [`AuditStore::acquire_audit_lock`] and [`AuditStore::acquire_audit_lock_blocking`]; its field
/// exists only after a successful `flock`, and the lock falls with it. Private in `audit`: outside,
/// only [`HeldChain`] (at an existing chain) or [`AuditLock`] (before loading; every chain under it
/// comes from it) holds it — both put every chain under the lock into held mode. That mode refers
/// weakly to `audit_path`, so it expires with this proof.
pub(super) struct AuditFlock {
    _file: held_lock::HeldLock,
    audit_path: std::sync::Arc<std::path::Path>,
}

impl AuditStore {
    /// Opens the lock file [`audit_lock_path`] (`persist.rs::open_lock_file`), for both ways to
    /// take the lock.
    fn open_audit_lock(path: &std::path::Path) -> Result<std::fs::File, LockError> {
        crate::persist::open_lock_file(&audit_lock_path(path))
            .map_err(|e| LockError(format!("cannot open audit.json.lock: {e}")))
    }

    /// Takes the lock of the audit file `path` without waiting: if someone else holds it,
    /// [`TryLockError::Busy`] at once; if taking it fails, [`TryLockError::Failed`]. The proof
    /// ([`AuditFlock`]) goes only to [`AuditLock`] and, through [`Self::lock_unless_held`], to
    /// [`HeldChain`] or to a save or a rotation at the cap outside of held mode; the lock falls
    /// with it.
    pub(super) fn acquire_audit_lock(path: &std::path::Path) -> Result<AuditFlock, TryLockError> {
        let file = Self::open_audit_lock(path).map_err(TryLockError::Failed)?;
        let held = held_lock::HeldLock::try_take(file).map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => TryLockError::Busy,
            std::fs::TryLockError::Error(e) => {
                TryLockError::Failed(LockError(format!("audit lock failed: {e}")))
            }
        })?;
        Ok(AuditFlock {
            _file: held,
            audit_path: std::sync::Arc::from(path),
        })
    }

    /// Like [`Self::acquire_audit_lock`], but waits until the lock is free: the daemon waits until
    /// commands of the CLI, such as `gateway kill-switch` or `gateway secret`, are done.
    pub(super) fn acquire_audit_lock_blocking(
        path: &std::path::Path,
    ) -> Result<AuditFlock, LockError> {
        let file = Self::open_audit_lock(path)?;
        let held = held_lock::HeldLock::take_blocking(file)
            .map_err(|e| LockError(format!("audit lock (blocking) failed: {e}")))?;
        Ok(AuditFlock {
            _file: held,
            audit_path: std::sync::Arc::from(path),
        })
    }
}

/// The lock file of the chain `audit_path`: "audit.json" → "audit.json.lock" — the one source for
/// opening it and for `gateway reset`.
pub(crate) fn audit_lock_path(audit_path: &std::path::Path) -> std::path::PathBuf {
    audit_path.with_extension("json.lock")
}

// ── The chain with a key ─────────────────────────────────────────────

pub(super) use keyed::CtxSeal;
pub(crate) use keyed::KeyedChain;

/// A module of its own for the chain with a key and for the seal of its rotation context: both are
/// built only here — the chain in `new` and `load_without_tail_anchor_after`, the seal in
/// `set_rotation_ctx`, in the test build by the fixtures too. The rest of `audit` reads and writes
/// the fields of the chain.
mod keyed {
    use std::path::{Path, PathBuf};

    use super::{AuditError, AuditKey, AuditRotationCtx, AuditStore, NamedLine, Writer};

    /// The audit chain with its key. It exists only with the key — empty ([`Self::new`]) or from
    /// the file, checked with the key and the tail anchor ([`Self::load`]; without the anchor
    /// [`Self::load_without_tail_anchor`]) — and only grows by records whose HMAC the key makes.
    /// The readers of the anchors (kill switch, policy, secret store, crash detection), the
    /// rotation and the verification take this type: a buffer, or a chain loaded without a key,
    /// does not fit there.
    ///
    /// ⛔ No `DerefMut` and no `&mut AuditStore` to the outside: through such a reference the inner
    /// store could be replaced by a buffer or a chain loaded without a key, and the type would
    /// prove nothing any more. `Deref` opens the store for reading; writing goes through the
    /// methods of the chain.
    ///
    /// The chain holds the key without `Option` next to the inner store, which has it for the
    /// HMACs of the records — the same allocation ([`AuditKey`]), never a copy.
    pub(crate) struct KeyedChain {
        pub(in crate::audit) store: AuditStore,
        pub(in crate::audit) key: AuditKey,
        /// The command to which this chain belongs; `None` for the chain of the gateway.
        pub(in crate::audit) writer: Option<Writer>,
        _sealed: (),
    }

    /// The seal of the rotation context: only this module gives it out.
    pub(in crate::audit) struct CtxSeal(());

    impl KeyedChain {
        /// An empty chain with a key, for `init` and for the reset of a damaged chain at the
        /// start.
        pub(crate) fn new(key: &[u8; 32]) -> Self {
            let key = AuditKey::new(key);
            Self {
                store: AuditStore::keyed(key.clone()),
                key,
                writer: None,
                _sealed: (),
            }
        }

        /// Loads the chain from `path` and checks every record with the key; a missing file gives
        /// an empty chain (like [`AuditStore::load_from_file`]). This fn does NOT check the tail
        /// anchor: it is for the start, which checks it AFTER a possible reset
        /// (`cli_boot.rs::boot_i4_audit`), and for `gateway audit reanchor`, `verify` and
        /// `fingerprint`, which judge the anchor themselves. Every other way MUST take
        /// [`Self::load`].
        pub(crate) fn load_without_tail_anchor(
            path: &Path,
            key: &[u8; 32],
        ) -> Result<Self, AuditError> {
            Self::load_without_tail_anchor_after(path, key, None)
        }

        /// Like [`Self::load_without_tail_anchor`], for the second loading by one command: a
        /// discarded line equal to `earlier`, which the first loading named, is not named
        /// again.
        pub(super) fn load_without_tail_anchor_after(
            path: &Path,
            key: &[u8; 32],
            earlier: Option<NamedLine>,
        ) -> Result<Self, AuditError> {
            let key = AuditKey::new(key);
            Ok(Self {
                store: AuditStore::load_reporting(
                    path,
                    Some(key.clone()),
                    &crate::report::Sink::Direct,
                    earlier,
                )?,
                key,
                writer: None,
                _sealed: (),
            })
        }

        /// I-41: sets the rotation context, for the start of the daemon
        /// (`cli_boot.rs::boot_i4_audit`). A CLI process must not call this: it would rotate the
        /// live file of the daemon. The context shares the key of this chain.
        pub(crate) fn set_rotation_ctx(&mut self, audit_path: PathBuf, archive_dir: PathBuf) {
            self.store.rotation_ctx = Some(AuditRotationCtx {
                audit_path,
                archive_dir,
                hmac_key: self.key.clone(),
                _sealed: CtxSeal(()),
            });
        }

        /// Fixture access: the chain from `store` with its key. Fixture trap: a store without a
        /// key aborts here instead of building a chain without one, which the program never
        /// has.
        #[cfg(test)]
        pub(in crate::audit) fn from_store_for_test(store: AuditStore) -> Self {
            let key = store
                .hmac_key
                .clone()
                .expect("fixture: the store carries its key");
            Self {
                store,
                key,
                writer: None,
                _sealed: (),
            }
        }
    }

    impl AuditRotationCtx {
        /// Fixture access: a rotation context with the key of `store`, like
        /// [`KeyedChain::set_rotation_ctx`]. Fixture trap: a store without a key aborts here
        /// instead of causing a rotation with a foreign key, which the program never has.
        #[cfg(test)]
        pub(in crate::audit) fn for_test(
            store: &AuditStore,
            audit_path: PathBuf,
            archive_dir: PathBuf,
        ) -> Self {
            let hmac_key = store
                .hmac_key
                .clone()
                .expect("fixture: a store with a rotation context carries its key");
            Self {
                audit_path,
                archive_dir,
                hmac_key,
                _sealed: CtxSeal(()),
            }
        }
    }
}

impl KeyedChain {
    /// Loads the chain from `path` and checks every record with the key, then the tail anchor (E7,
    /// `cli_util.rs::verify_tail_anchor`): a chain cut off at the end, emptied or without its
    /// anchor is [`AuditError::TailAnchor`]. The chain BEFORE the anchor: a changed record shows as
    /// an error of the chain with its seq, not as an error of the anchor. Private in `audit`, to
    /// the outside through [`AuditLock::load`]: only the holder of the lock loads with the tail
    /// anchor. `earlier` as for [`Self::load_without_tail_anchor_after`].
    fn load(
        path: &std::path::Path,
        key: &[u8; 32],
        earlier: Option<NamedLine>,
    ) -> Result<Self, AuditError> {
        let chain = Self::load_without_tail_anchor_after(path, key, earlier)?;
        crate::cli_util::verify_tail_anchor(path, &chain, key).map_err(AuditError::TailAnchor)?;
        Ok(chain)
    }

    /// The discarded line this chain named last, for the second loading by the same command
    /// ([`AuditLock::load_after`]).
    pub(crate) fn named_line(&self) -> Option<NamedLine> {
        self.store.named
    }

    /// Locks the bytes of the key in memory for the lifetime of the process
    /// (`secret_store_memory.rs::mlock_for_lifetime`, I-45 (b)), for RT1 of the daemon
    /// (`cli_boot_run.rs::boot_rt1_runtime`). Store, chain and rotation context share the
    /// allocation, its address is fixed; the bytes do not leave `audit`. True if the kernel locks.
    pub(crate) fn lock_key_for_lifetime(&self) -> bool {
        crate::secret_store::mlock_for_lifetime(self.key.bytes())
    }

    /// Fixture access: address and length of the key bytes for each holder — chain, store,
    /// rotation context — for the cells that check locking and sharing at the running daemon. A
    /// holder that is missing is missing in the list.
    #[cfg(test)]
    pub(crate) fn key_holders_for_test(&self) -> Vec<(usize, usize)> {
        let range = |key: &AuditKey| (key.bytes().as_ptr().addr(), key.bytes().len());
        std::iter::once(&self.key)
            .chain(self.store.hmac_key.as_ref())
            .chain(self.store.rotation_ctx.as_ref().map(|ctx| &ctx.hmac_key))
            .map(range)
            .collect()
    }

    /// `AuditStore::append`. In the chain of a command ([`Self::of_this_command`]) the record names
    /// the command, at the front of its detail, or behind the number with which that has to begin
    /// (`audit_anchor.rs::begins_with_a_number`).
    pub(crate) fn append(&mut self, event: &AuditEvent<'_>) -> Result<(), AuditError> {
        let detail = self.detail_with_its_writer(event);
        self.store.append(&AuditEvent {
            detail: &detail,
            ..*event
        })
    }

    /// The detail of `event` as a record of this chain has it ([`Self::append`]).
    fn detail_with_its_writer<'e>(&self, event: &AuditEvent<'e>) -> std::borrow::Cow<'e, str> {
        match &self.writer {
            None => event.detail.into(),
            Some(writer) if begins_with_a_number(event.event_kind) => {
                writer.behind(event.detail).into()
            }
            Some(writer) => writer.in_front_of(event.detail).into(),
        }
    }

    /// This chain as the one of the command that runs as this process: each record that it appends
    /// names the command and what has started it.
    ///
    /// ⛔ Not for the chain of the gateway: its records come from requests, and those name who asks
    /// (`caller.rs::Caller`). Every chain that a command loads under the lock is one of a command by
    /// itself ([`AuditLock::load_after`], [`AuditLock::load_without_tail_anchor_after`]).
    pub(crate) fn of_this_command(mut self) -> Self {
        self.writer = Some(Writer::of_this_process());
        self
    }

    /// Appends the events of the buffer of a request with their timestamps, each one beyond the
    /// normal cap too ([`CapClass::Buffered`]): they say what has already happened. After that the
    /// cap applies (`AuditStore::enforce_cap`): the chain rotates with the buffer in it, or
    /// `RuntimeCapReached`, and the caller stops. Consumes the buffer: appending it a second time
    /// would double its records. If a record fails, those before it stand in the chain. Each record
    /// names its command as in [`Self::append`].
    pub(crate) fn append_buffer(&mut self, buffer: RequestBuffer) -> Result<(), AuditError> {
        for event in buffer.events() {
            let new = AuditEvent::from(event);
            let detail = self.detail_with_its_writer(&new);
            self.store.push_record(
                &EventText::from(&AuditEvent {
                    detail: &detail,
                    ..new
                }),
                event.ts.clone(),
                std::process::id(),
                CapEnforcement::Enforce(CapClass::Buffered),
            )?;
        }
        self.store.enforce_cap()
    }

    /// `AuditStore::save_to_file`.
    pub(crate) fn save_to_file(&mut self, path: &std::path::Path) -> Result<(), SaveError> {
        self.store.save_to_file(path)
    }

    /// `AuditStore::note_discarded_line`; after it the caller saves without a merge
    /// ([`Self::save_to_file`]).
    pub(crate) fn note_discarded_line(&mut self) -> Result<(), AuditError> {
        self.store.note_discarded_line()
    }

    /// `AuditStore::merge_and_save`.
    pub(crate) fn merge_and_save(&mut self, path: &std::path::Path) -> Result<(), SaveError> {
        self.store.merge_and_save(path)
    }

    /// `AuditStore::merge_and_save_without_lock` — only for ways whose lock failed (such as
    /// `proxy_booking.rs::persist_audit`); whoever can hold the lock takes
    /// [`Self::merge_and_save`].
    pub(crate) fn merge_and_save_without_lock(
        &mut self,
        path: &std::path::Path,
    ) -> Result<(), SaveError> {
        self.store.merge_and_save_without_lock(path)
    }

    /// Takes the audit lock for `path` and waits until it is free. The value returned holds it and
    /// puts this chain into held mode for `path`: while it lives, saving and the rotation at the
    /// cap do not take the lock again, and the chain can be reached only through it. If the chain
    /// is already in held mode for `path`, the lock is not taken a second time. When the value
    /// falls, also while a panic unwinds, the previous mode applies again, and then the lock falls.
    pub(crate) fn lock_blocking(
        &mut self,
        path: &std::path::Path,
    ) -> Result<HeldChain<'_>, LockError> {
        let flock = self
            .store
            .lock_unless_held(path, AuditStore::acquire_audit_lock_blocking)?;
        Ok(self.held(flock))
    }

    /// Like [`Self::lock_blocking`], without waiting: if someone else holds the lock,
    /// [`TryLockError::Busy`].
    pub(crate) fn try_lock(
        &mut self,
        path: &std::path::Path,
    ) -> Result<HeldChain<'_>, TryLockError> {
        let flock = self
            .store
            .lock_unless_held(path, AuditStore::acquire_audit_lock)?;
        Ok(self.held(flock))
    }

    /// Held mode with the lock just taken; `None`: the chain holds it already, and its mode
    /// stays.
    fn held(&mut self, flock: Option<AuditFlock>) -> HeldChain<'_> {
        let previous = match &flock {
            Some(taken) => self
                .store
                .flock_held
                .replace(std::sync::Arc::downgrade(&taken.audit_path)),
            None => self.store.flock_held.clone(),
        };
        HeldChain {
            chain: self,
            previous,
            _flock: flock,
        }
    }

    /// `AuditStore::discard_unsaved_from`.
    pub(crate) fn discard_unsaved_from(&mut self, mark: ChainMark) {
        self.store.discard_unsaved_from(mark);
    }

    /// `AuditStore::set_cap_regime`.
    pub(crate) fn set_cap_regime(&mut self, regime: AuditCapRegime) {
        self.store.set_cap_regime(regime);
    }

    /// Sends the notices of the chain to the output of the running daemon — to be set only after
    /// the last point at which the start can abort (end of RT1,
    /// `cli_boot_run.rs::boot_rt1_runtime`); before that the start writes directly.
    pub(crate) fn set_output(&mut self, output: crate::report::Sink) {
        self.store.output = output;
    }

    /// `AuditStore::last_secret_store_counter`.
    pub(crate) fn last_secret_store_counter(&self) -> Result<Option<u64>, AuditError> {
        self.store.last_secret_store_counter()
    }

    /// The anchor of the secret store for a check that writes afterwards
    /// (`SECRET_STORE_SPEC` §5.6): the highest counter from this chain and, if
    /// `AuditStore::merge_required` asks for it (the size differs from the last saving or loading
    /// of this chain, or the file is missing or cannot be measured), from the chain in `path`,
    /// checked with the key of this chain and without writing.
    /// The file is read under the audit lock: only under the lock of its writers is it consistent.
    /// If this chain holds the lock in held mode, it is not taken a second time; otherwise the fn
    /// waits for it and releases it before it returns, so never while the store derives a key.
    /// The file can only raise the anchor: a file that is cut off or missing does not lower it. A
    /// discarded line this chain has already named is not named again; another one is, and the
    /// chain then carries it.
    pub(crate) fn last_secret_store_counter_with_disk(
        &mut self,
        path: &std::path::Path,
    ) -> Result<Option<u64>, AuditError> {
        let own = self.store.last_secret_store_counter()?;
        if !self.store.merge_required(path) {
            return Ok(own);
        }
        let _flock = self
            .store
            .lock_unless_held(path, AuditStore::acquire_audit_lock_blocking)
            .map_err(|e| AuditError::IoError(e.0))?;
        let disk = AuditStore::load_reporting(
            path,
            Some(self.key.clone()),
            &self.store.output,
            self.store.named,
        )?;
        self.store.named = disk.named;
        Ok(own.max(disk.last_secret_store_counter()?))
    }

    /// `AuditStore::unfinished_run`.
    pub(crate) fn unfinished_run(&self) -> Result<Option<u64>, AuditError> {
        self.store.unfinished_run()
    }

    /// Fixture access: like `AuditStore::set_total_bytes_for_test`, at the chain of the
    /// daemon.
    #[cfg(test)]
    pub(crate) fn set_total_bytes_for_test(&mut self, total: u64) {
        self.store.set_total_bytes_for_test(total);
    }

    /// Fixture access: like `AuditStore::set_rotation_wedged_for_test`, at the chain of the
    /// daemon.
    #[cfg(test)]
    pub(crate) fn set_rotation_wedged_for_test(&mut self) {
        self.store.set_rotation_wedged_for_test();
    }

    /// Fixture access: the first record of the empty chain gets the number `seq`, as in a live
    /// file that begins with the pivot of a rotation (I-39) — for cells at the end of the range of
    /// numbers.
    #[cfg(test)]
    pub(crate) fn start_at_seq_for_test(&mut self, seq: u64) {
        assert!(self.store.records.is_empty(), "fixture: the chain is empty");
        self.store.initial_seq = seq;
    }

    /// Fixture access: appends a record of any kind on the way of foreign records (without the
    /// verdict of the cap) — also under a name that is only read and that nothing in the program
    /// writes.
    #[cfg(test)]
    pub(crate) fn append_text_for_test(
        &mut self,
        event_kind: &str,
        detail: &str,
    ) -> Result<(), AuditError> {
        let text = EventText {
            event_kind,
            policy_hash: "",
            subject_id: "system",
            action: "",
            decision: "",
            reason_code: "",
            detail,
            resource_ref: "",
            provider: "",
            provider_model_id: "",
            token_in: 0,
            token_out: 0,
            token_total: 0,
            tls_info: None,
        };
        self.store
            .append_external_record(&text, now_rfc3339(), std::process::id())
    }
}

impl std::ops::Deref for KeyedChain {
    type Target = AuditStore;

    fn deref(&self) -> &AuditStore {
        &self.store
    }
}

/// A chain in held mode ([`KeyedChain::lock_blocking`], [`KeyedChain::try_lock`]): borrows the
/// chain and holds the lock taken for it (`None`: the chain held it already). When it falls, the
/// previous mode applies again, and then the lock falls.
pub(crate) struct HeldChain<'a> {
    chain: &'a mut KeyedChain,
    previous: Option<std::sync::Weak<std::path::Path>>,
    _flock: Option<AuditFlock>,
}

impl std::ops::Deref for HeldChain<'_> {
    type Target = KeyedChain;

    fn deref(&self) -> &KeyedChain {
        self.chain
    }
}

impl std::ops::DerefMut for HeldChain<'_> {
    fn deref_mut(&mut self) -> &mut KeyedChain {
        self.chain
    }
}

impl Drop for HeldChain<'_> {
    fn drop(&mut self) {
        self.chain.store.flock_held = self.previous.take();
    }
}

// ── Checking without the lock ────────────────────────────────────────

/// Reads the files of the chain with its key without holding the chain: it shares the key
/// ([`AuditKey`]) and writes to the same output.
pub(crate) struct ChainReader {
    key: AuditKey,
    output: crate::report::Sink,
}

impl KeyedChain {
    pub(crate) fn reader(&self) -> ChainReader {
        ChainReader {
            key: self.key.clone(),
            output: self.store.output.clone(),
        }
    }
}

/// An archive in the list of `GET /admin/audit/archives`: the name, with the timestamp and the
/// first number taken from it, the size of the file (`None`: metadata not readable), and the
/// content as the scan found it, or why the scan failed.
pub(crate) struct ListedArchive {
    pub(crate) name: String,
    pub(crate) timestamp: String,
    pub(crate) first_seq: u64,
    pub(crate) size_bytes: Option<u64>,
    pub(crate) content: Result<ArchiveContent, RotateError>,
}

/// What the scan found in an archive: how many records and the number of the last (`None` = empty).
pub(crate) struct ArchiveContent {
    pub(crate) records: usize,
    pub(crate) last_seq: Option<u64>,
}

impl ChainReader {
    /// The archives in the folder `archive_dir` for `GET /admin/audit/archives`, in the order of
    /// `audit_rotation.rs::collect_sorted_archives`, each with the verdict of the scan. An archive
    /// that does not verify has the reason instead of the values from its content; only
    /// [`ChainSnapshot::verify`] checks the seams between the archives. Consistent without the
    /// lock: an archive appears only when the finished file is renamed, and it does not change
    /// after that.
    pub(crate) fn list_archives(
        &self,
        archive_dir: &std::path::Path,
    ) -> Result<Vec<ListedArchive>, RotateError> {
        Ok(collect_sorted_archives(archive_dir)?
            .into_iter()
            .map(|archive| ListedArchive {
                size_bytes: std::fs::metadata(&archive.path).ok().map(|m| m.len()),
                content: scan_audit_file_streaming(&archive.path, self.key.bytes(), &self.output)
                    .map(|scan| ArchiveContent {
                        records: scan.records_count,
                        last_seq: scan.last.map(|(seq, _)| seq),
                    }),
                name: archive.name,
                timestamp: archive.timestamp,
                first_seq: archive.first_seq,
            })
            .collect())
    }
}

/// The state of the chain on disk that [`HeldChain::snapshot`] takes under the audit lock: the open
/// live file up to its length and, if asked for, the archives. [`Self::verify`] reads it afterwards
/// without the lock; what is appended or rotated in the meantime does not belong to it.
pub(crate) struct ChainSnapshot {
    reader: ChainReader,
    audit_path: std::path::PathBuf,
    live: OpenedAudit,
    archives: Option<ArchiveSet>,
}

impl HeldChain<'_> {
    /// Takes the state of the live file `audit_path`, with `archive_dir` also that of the archives
    /// in this folder. DUTY of the caller: the chain is saved (`merge_and_save` under the same
    /// lock).
    pub(crate) fn snapshot(
        &self,
        audit_path: &std::path::Path,
        archive_dir: Option<&std::path::Path>,
    ) -> Result<ChainSnapshot, RotateError> {
        Ok(ChainSnapshot {
            reader: self.reader(),
            audit_path: audit_path.to_path_buf(),
            live: open_audit_file(audit_path)?,
            archives: archive_dir.map(ArchiveSet::of).transpose()?,
        })
    }
}

/// The verdict on a state that verifies (`POST /admin/audit/verify`).
pub(crate) enum Verified {
    /// The live file alone: how many records and the number of the last (`None` = empty).
    Live {
        records: usize,
        last_seq: Option<u64>,
    },
    /// The whole chain across the archives.
    WithArchives(CrossVerifyReport),
}

impl ChainSnapshot {
    /// Checks chain and HMAC on DISK, record by record: the fast way of saving never reads old
    /// lines, so tampering that keeps the size of the file shows here at once, and otherwise only
    /// at the next save that merges.
    pub(crate) fn verify(self) -> Result<Verified, RotateError> {
        let ChainReader { key, output } = &self.reader;
        match &self.archives {
            None => scan_opened(self.live, key.bytes(), output).map(|scan| Verified::Live {
                records: scan.records_count,
                last_seq: scan.last.map(|(seq, _)| seq),
            }),
            Some(archives) => verify_links(
                archives,
                &self.audit_path,
                || Ok(self.live),
                key.bytes(),
                output,
            )
            .map(Verified::WithArchives),
        }
    }
}

/// How long a command tries to get the audit lock ([`AuditLock::acquire_soon`]).
pub(super) const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The pause between two tries. It is short, since a gateway under load leaves the lock free only
/// for a moment between two saves.
pub(super) const LOCK_PAUSE: std::time::Duration = std::time::Duration::from_millis(1);

/// Calls `take` until it does not say [`TryLockError::Busy`] any more or [`LOCK_WAIT`] has passed
/// since the first call; between two calls it pauses for [`LOCK_PAUSE`]. A lock that cannot be
/// taken for another reason ends it at once. Pure: the clock `now` and `pause` are handed in.
pub(super) fn soon<T>(
    mut take: impl FnMut() -> Result<T, TryLockError>,
    now: impl Fn() -> std::time::Instant,
    pause: impl Fn(std::time::Duration),
) -> Result<T, TryLockError> {
    let start = now();
    loop {
        match take() {
            Err(TryLockError::Busy) if now().duration_since(start) < LOCK_WAIT => pause(LOCK_PAUSE),
            outcome => return outcome,
        }
    }
}

/// The audit lock without a chain: for the steps on the files before loading (recovery of a
/// rotation, scan) and for loading itself. Every chain under it comes from it ([`Self::load`],
/// [`Self::load_without_tail_anchor`], [`Self::hold`]) and so is in held mode; the lock falls with
/// this value.
///
/// ⛔ LIMIT: the type does not see a second chain of the same file in the same process — loaded
/// freely ([`KeyedChain::load_without_tail_anchor`]) or built anew ([`KeyedChain::new`]): saving it
/// would take the lock again and wait for itself. Both ways run only where the process does not
/// hold the lock (`gateway audit verify`, `gateway audit fingerprint`, `gateway init`), or under it
/// with [`Self::hold`] at once (start, reset). No tool guards that: before a change there, search
/// for the places of both names.
pub(crate) struct AuditLock {
    flock: AuditFlock,
}

impl AuditLock {
    /// Takes the lock of the audit file `path` and waits until it is free.
    pub(crate) fn acquire_blocking(path: &std::path::Path) -> Result<Self, LockError> {
        AuditStore::acquire_audit_lock_blocking(path).map(|flock| Self { flock })
    }

    /// Takes the lock of the audit file `path` without waiting: if someone else holds it,
    /// [`TryLockError::Busy`].
    pub(crate) fn try_acquire(path: &std::path::Path) -> Result<Self, TryLockError> {
        AuditStore::acquire_audit_lock(path).map(|flock| Self { flock })
    }

    /// Takes the lock of the audit file `path` for a command with an operator in front of it: if
    /// someone else holds it, it tries for [`LOCK_WAIT`] to get it ([`soon`]), and only then it is
    /// [`TryLockError::Busy`]. A running gateway holds the lock at every save, so under load a
    /// single try nearly always meets it; whoever holds it for good does not hold up the command.
    pub(crate) fn acquire_soon(path: &std::path::Path) -> Result<Self, TryLockError> {
        soon(
            || Self::try_acquire(path),
            std::time::Instant::now,
            std::thread::sleep,
        )
    }

    /// The audit file of this lock.
    pub(crate) fn path(&self) -> &std::path::Path {
        &self.flock.audit_path
    }

    /// Loads the chain of the locked file for the ways that write or guard against a rollback — in
    /// held mode, ALWAYS with the key (INVARIANTS I-11) and with the tail anchor (E7,
    /// [`KeyedChain::load`]): a chain built without the key fails at the check of the HMAC in
    /// `verify_chain`, one cut off at the end, emptied or without its anchor fails at E7 — nothing
    /// is written on top of such a chain. The caller derives the key from the root file — from the
    /// proof `cli_util::RootedHome` or, when the passphrase or the recovery key changes, from the
    /// version read anew under `gateway.lock` (`key_root.rs::OpenedRootFile`); a home without a
    /// readable root file does not get here.
    ///
    /// NOT for: the start (`cli_boot_chain.rs::load_or_reset_audit` archives by the class of the
    /// error, E7 follows in `cli_boot.rs::boot_i4_audit`), `gateway audit reanchor`
    /// ([`Self::load_without_tail_anchor`]), `gateway audit verify` and `fingerprint` (they judge
    /// the anchor themselves), and what only displays (`cmd_status`). In `cli_kill_switch`,
    /// `cli_secret`, `cli_provider` and `cli_init` nothing loads past this fn: the readers of the
    /// anchors demand the type, and `load_without_tail_anchor` does not stand there.
    /// ⛔ No tool guards the latter: before a change there, search for the places of the
    /// name.
    pub(crate) fn load(&mut self, key: &[u8; 32]) -> Result<LockedChain<'_>, AuditError> {
        self.load_after(key, None)
    }

    /// Like [`Self::load`], for the second loading by one command: a discarded line equal to
    /// `earlier`, which the first loading named ([`KeyedChain::named_line`]), is not named
    /// again.
    pub(crate) fn load_after(
        &mut self,
        key: &[u8; 32],
        earlier: Option<NamedLine>,
    ) -> Result<LockedChain<'_>, AuditError> {
        let chain = KeyedChain::load(self.path(), key, earlier)?;
        Ok(self.hold(chain.of_this_command()))
    }

    /// Like [`Self::load`], without the tail anchor
    /// ([`KeyedChain::load_without_tail_anchor`]).
    pub(crate) fn load_without_tail_anchor(
        &mut self,
        key: &[u8; 32],
    ) -> Result<LockedChain<'_>, AuditError> {
        self.load_without_tail_anchor_after(key, None)
    }

    /// Like [`Self::load_after`], without the tail anchor.
    pub(crate) fn load_without_tail_anchor_after(
        &mut self,
        key: &[u8; 32],
        earlier: Option<NamedLine>,
    ) -> Result<LockedChain<'_>, AuditError> {
        let chain = KeyedChain::load_without_tail_anchor_after(self.path(), key, earlier)?;
        Ok(self.hold(chain.of_this_command()))
    }

    /// Puts `chain` into held mode for the locked file; the mode applies while the lock lives.
    pub(crate) fn hold(&mut self, mut chain: KeyedChain) -> LockedChain<'_> {
        chain.store.flock_held = Some(std::sync::Arc::downgrade(&self.flock.audit_path));
        LockedChain {
            chain,
            _lock: std::marker::PhantomData,
        }
    }
}

/// A chain in held mode under an [`AuditLock`]: holds the chain and borrows the lock, which cannot
/// fall before it; the type proves that the chain is under the lock. [`Self::into_chain`] gives out
/// the chain without this proof.
pub(crate) struct LockedChain<'l> {
    chain: KeyedChain,
    _lock: std::marker::PhantomData<&'l mut AuditLock>,
}

impl LockedChain<'_> {
    /// The chain without the proof of the lock: its held mode applies while the lock lives, so a
    /// save until then does not wait for the lock of its own process; after that every merging save
    /// takes the lock itself.
    pub(crate) fn into_chain(self) -> KeyedChain {
        self.chain
    }
}

impl std::ops::Deref for LockedChain<'_> {
    type Target = KeyedChain;

    fn deref(&self) -> &KeyedChain {
        &self.chain
    }
}

impl std::ops::DerefMut for LockedChain<'_> {
    fn deref_mut(&mut self) -> &mut KeyedChain {
        &mut self.chain
    }
}

/// A module of its own for the held lock, so that its field is private in the rest of `audit` too:
/// it is built only in `try_take` and `take_blocking`, each after a successful `flock`.
mod held_lock {
    use std::fs::{File, TryLockError};

    /// A file on which this process holds the lock (advisory flock); the lock falls with the
    /// value.
    pub(super) struct HeldLock {
        _file: File,
    }

    impl HeldLock {
        /// Locks `file` without waiting; if someone else holds the lock, `Err`.
        pub(super) fn try_take(file: File) -> Result<Self, TryLockError> {
            file.try_lock()?;
            Ok(Self { _file: file })
        }

        /// Locks `file` and waits until the lock is free.
        pub(super) fn take_blocking(file: File) -> std::io::Result<Self> {
            file.lock()?;
            Ok(Self { _file: file })
        }
    }
}
