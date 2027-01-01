//! Who is at the other end of a connection, for the audit log: the number of the connection, the
//! account, the process, its name, and the names of its parents. Also who writes a record without a
//! connection: a command of the gateway ([`Writer`]).
//!
//! ⛔ This is information and no gate. Nothing here admits or refuses a connection, and whatever the
//! kernel does not show is `unknown`. A program can choose the name that the kernel shows for it
//! (prctl(2)), so a name is a hint and no proof.
//!
//! Only numbers and names get into the log, never a path, an argument or the environment of a
//! process, since those can have secrets. To find the process of a socket, the targets of the open
//! descriptors are compared; nothing of them is kept.

use std::io::Read;
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use name::ProgramName;

/// Where the kernel shows the processes (proc(5)).
const PROC: &str = "/proc";

/// The most bytes that [`Caller::fields`] gives. With them the longest `detail` of a tunnel (a host
/// of 253 characters and an IPv6 address) stays within the limit of a field of a record
/// (`sanitize.rs::sanitize_audit_field`), so nothing of it is cut there.
const MAX_FIELDS: usize = 192;

/// The most bytes that [`Writer::in_pivot`] gives. The pivot of a rotation has its anchors in the
/// same `detail`, and every part of it has to stay whole: a part that is cut off could not be read
/// any more, and neither could the pivot.
pub(crate) const MAX_PIVOT_FIELDS: usize = 136;

/// The most parents that are read. The limit [`MAX_FIELDS`] is reached before, even by names of one
/// character, so a chain that is not whole always ends with [`MORE`].
const MAX_PARENTS: usize = 96;

/// The end of a chain of parents that is not whole.
const MORE: &str = ",...";

/// The most bytes of `/proc/<pid>/stat` that are read; the line is far shorter.
const MAX_STAT: u64 = 4096;

/// What stands in a record for everything that could not be read.
const UNKNOWN: &str = "unknown";

/// Counts the connections since the start of the gateway, so that the records of the beginning and
/// of the end of one can name the same number.
#[derive(Default)]
pub(crate) struct Connections(AtomicU64);

impl Connections {
    /// The number of the next connection; the first one is 1.
    pub(crate) fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    }

    /// Fixture access: how many connections have a number.
    #[cfg(test)]
    pub(crate) fn given(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// The open socket of the other side in the tables of the kernel (`door.rs::peer_socket`).
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) struct PeerSocket {
    /// The account that opened it.
    pub(crate) uid: u32,
    /// The number under which a process holds it. It is never 0: with that the kernel lists a socket
    /// that no process holds any more.
    pub(crate) inode: NonZeroU64,
}

/// The other end of a connection.
pub(crate) struct Caller {
    connection: u64,
    who: Who,
}

/// A command of the gateway as the writer of its own records. There is no connection and no record
/// of an unlocking that names the program, so each of them does.
pub(crate) struct Writer(Who);

/// An account and, as far as the kernel shows it, its process.
struct Who {
    uid: Option<u32>,
    process: Option<Process>,
}

/// A process with its name and the names of its parents, the nearest one first.
#[cfg_attr(test, derive(Debug, PartialEq))]
struct Process {
    pid: u32,
    program: ProgramName,
    parents: Vec<ProgramName>,
}

impl Caller {
    /// The other end of the connection `connection` at the door, by its socket in the tables of the
    /// kernel.
    pub(crate) fn at_the_door(connection: u64, socket: Option<PeerSocket>) -> Self {
        let proc = Path::new(PROC);
        Self {
            connection,
            who: Who {
                uid: socket.map(|socket| socket.uid),
                process: socket
                    .and_then(|socket| holder(proc, socket.inode.get()))
                    .and_then(|pid| process(proc, pid)),
            },
        }
    }

    /// The other end of the connection `connection` at the Unix socket, by the account `uid` and the
    /// process `pid` that the kernel names for it (`listener.rs::peer_uid` and `peer_pid`).
    pub(crate) fn at_the_socket(connection: u64, uid: u32, pid: Option<u32>) -> Self {
        Self {
            connection,
            who: Who {
                uid: Some(uid),
                process: pid.and_then(|pid| process(Path::new(PROC), pid)),
            },
        }
    }

    /// The fields of a record that name this end: `conn`, `uid`, `pid`, `program` and `parents`, in
    /// the form `a:1;b:2`. They are printable ASCII and at most [`MAX_FIELDS`] bytes.
    pub(crate) fn fields(&self) -> String {
        let connection = format!("conn:{};", self.connection);
        let room = MAX_FIELDS.saturating_sub(connection.len());
        connection + &self.who.fields(':', room)
    }

    /// The detail of a record that has the sentence `sentence` and then names this end.
    ///
    /// ⛔ Only for a sentence that is always the same. For every other text there is
    /// [`Self::in_front_of`].
    pub(crate) fn behind(&self, sentence: &'static str) -> String {
        format!("{sentence};{}", self.fields())
    }

    /// The detail of a record that names this end and then has `text`, which can depend on the
    /// request: so nothing in it can pass for these fields.
    pub(crate) fn in_front_of(&self, text: &str) -> String {
        format!("{};{text}", self.fields())
    }
}

impl Writer {
    /// The command that runs as this process.
    pub(crate) fn of_this_process() -> Self {
        Self(Who {
            uid: Some(crate::cli_util::process_uid()),
            process: process(Path::new(PROC), std::process::id()),
        })
    }

    /// The detail of a record that names this command and then has `text`, if there is one.
    pub(crate) fn in_front_of(&self, text: &str) -> String {
        let fields = self.0.fields(':', MAX_FIELDS);
        if text.is_empty() {
            fields
        } else {
            format!("{fields};{text}")
        }
    }

    /// The detail of a record that has to begin with `number`, since its reader takes that from
    /// there, and then names this command (`audit_anchor.rs::number_behind`).
    pub(crate) fn behind(&self, number: &str) -> String {
        format!("{number};{}", self.0.fields(':', MAX_FIELDS))
    }

    /// The fields that name this command in the form `a=1;b=2` of the parts of a pivot, whose reader
    /// takes no other (`audit_rotation.rs::parse_pivot_anchors`); at most [`MAX_PIVOT_FIELDS`]
    /// bytes.
    pub(crate) fn in_pivot(&self) -> String {
        self.0.fields('=', MAX_PIVOT_FIELDS)
    }
}

impl Who {
    /// The fields `uid`, `pid`, `program` and `parents`, each with `mark` behind its name, in at most
    /// `max` bytes: the parents take what the others leave.
    fn fields(&self, mark: char, max: usize) -> String {
        let uid = known(self.uid);
        let (pid, program) = match &self.process {
            Some(process) => (process.pid.to_string(), process.program.as_str()),
            None => (UNKNOWN.to_owned(), UNKNOWN),
        };
        let mut fields =
            format!("uid{mark}{uid};pid{mark}{pid};program{mark}{program};parents{mark}");
        let room = max.saturating_sub(fields.len());
        match &self.process {
            Some(process) => fields.push_str(&chain(&process.parents, room)),
            None => fields.push_str(UNKNOWN),
        }
        fields
    }
}

/// The number, or [`UNKNOWN`].
fn known(number: Option<u32>) -> String {
    number.map_or_else(|| UNKNOWN.to_owned(), |number| number.to_string())
}

/// The names `parents`, separated by commas, in at most `room` bytes: whole names, as long as
/// [`MORE`] still fits behind them, and [`MORE`] at the end if there are others. Without a parent it
/// is `none`.
fn chain(parents: &[ProgramName], room: usize) -> String {
    if parents.is_empty() {
        return "none".to_owned();
    }
    let mut chain = String::new();
    for parent in parents {
        let comma = if chain.is_empty() { "" } else { "," };
        let with_parent = [chain.len(), comma.len(), parent.as_str().len(), MORE.len()];
        // The sum cannot overflow: the chain has at most `room` bytes and a name a few.
        if with_parent.iter().sum::<usize>() > room {
            chain.push_str(MORE);
            break;
        }
        chain.push_str(comma);
        chain.push_str(parent.as_str());
    }
    chain
}

// -- The processes --

/// The process that has opened the socket with the number `inode`, by the open descriptors under
/// `proc`; only those of the own account can be read, and none of a program that forbids it.
///
/// A process hands its sockets on when it forks. So several can hold this one, and the one whose
/// parent does not hold it has opened it.
fn holder(proc: &Path, inode: u64) -> Option<u32> {
    let socket = format!("socket:[{inode}]");
    let holders: Vec<u32> = std::fs::read_dir(proc)
        .ok()?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .filter(|pid| holds(proc, *pid, &socket))
        .collect();
    let opened = |pid: &u32| stat(proc, *pid).is_some_and(|own| !holders.contains(&own.parent));
    holders.iter().copied().filter(opened).min()
}

/// Whether the process `pid` has a descriptor whose target is `socket`.
fn holds(proc: &Path, pid: u32, socket: &str) -> bool {
    let Ok(descriptors) = std::fs::read_dir(proc.join(pid.to_string()).join("fd")) else {
        return false;
    };
    descriptors
        .filter_map(Result::ok)
        .any(|entry| std::fs::read_link(entry.path()).is_ok_and(|to| to.as_os_str() == socket))
}

/// The process `pid` with its parents, up to the first process of the system.
///
/// The chain ends early at a parent that has started after its child: then the number belongs to
/// another process by now, and its name would be wrong.
fn process(proc: &Path, pid: u32) -> Option<Process> {
    let own = stat(proc, pid)?;
    let parent_of = |child: &Stat| {
        let parent = stat(proc, child.parent)?;
        (parent.started <= child.started).then_some(parent)
    };
    let parents = std::iter::successors(parent_of(&own), parent_of)
        .take(MAX_PARENTS)
        .map(|parent| parent.name)
        .collect();
    Some(Process {
        pid,
        program: own.name,
        parents,
    })
}

/// What `/proc/<pid>/stat` says about a process.
#[cfg_attr(test, derive(Debug, PartialEq))]
struct Stat {
    name: ProgramName,
    parent: u32,
    /// When it started, in ticks since the system did.
    started: u64,
}

/// The line `stat` of the process `pid`; none if there is no such process.
fn stat(proc: &Path, pid: u32) -> Option<Stat> {
    let mut line = Vec::new();
    std::fs::File::open(proc.join(pid.to_string()).join("stat"))
        .ok()?
        .take(MAX_STAT)
        .read_to_end(&mut line)
        .ok()?;
    parse_stat(&line)
}

/// Reads the line `pid (name) state parent … started …` (proc(5), fields 2, 4 and 22).
///
/// The name can have every byte, brackets and spaces too, so it goes from the first `(` to the last
/// `)`; the fields after that are numbers.
fn parse_stat(line: &[u8]) -> Option<Stat> {
    let after_pid = line.splitn(2, |byte| *byte == b'(').nth(1)?;
    let mut from_the_end = after_pid.rsplitn(2, |byte| *byte == b')');
    let numbers = std::str::from_utf8(from_the_end.next()?).ok()?;
    let name = from_the_end.next()?;
    let mut fields = numbers.split_ascii_whitespace();
    let parent = fields.nth(1)?.parse().ok()?;
    let started = fields.nth(17)?.parse().ok()?;
    Some(Stat {
        name: ProgramName::of(name),
        parent,
        started,
    })
}

/// A module of its own for the name, so its field is private in the rest of `caller` too: only `of`
/// builds it, and no name without the filter gets into a record.
mod name {
    /// The most bytes of a name; the kernel shows 15 for a program.
    const MAX_NAME: usize = 15;

    /// The name of a program as the kernel shows it, in a form that cannot pass for another field:
    /// printable ASCII without `;`, `:` and `,`. Every other byte is `_`, and so is an empty name.
    #[cfg_attr(test, derive(Debug, PartialEq))]
    pub(super) struct ProgramName(String);

    impl ProgramName {
        /// The name `raw`, filtered and at most [`MAX_NAME`] bytes long.
        pub(super) fn of(raw: &[u8]) -> Self {
            let name: String = raw
                .iter()
                .take(MAX_NAME)
                .map(|&byte| match byte {
                    b';' | b':' | b',' => '_',
                    0x20..=0x7E => char::from(byte),
                    _ => '_',
                })
                .collect();
            Self(if name.is_empty() {
                "_".to_owned()
            } else {
                name
            })
        }

        pub(super) fn as_str(&self) -> &str {
            &self.0
        }
    }
}

#[cfg(test)]
#[path = "caller_tests.rs"]
mod tests;
