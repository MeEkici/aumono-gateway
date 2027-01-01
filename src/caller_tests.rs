//! Who is at the other end: the name, the line of the kernel, the holder of a socket, the parents,
//! and the fields of a record. Included via `#[path]` in `caller.rs` (`mod tests`; `super::` is
//! `caller`).
//!
//! The processes of most cells are made up: files in the form of proc(5) in a folder of the cell,
//! so each one is exactly as the cell needs it. The last cells ask the real kernel.

use super::*;

/// A folder in the form of `/proc`, with made-up processes.
struct Processes(tempfile::TempDir);

impl Processes {
    fn new() -> Self {
        Self(crate::test_support::tempdir().expect("fixture: tempdir"))
    }

    fn root(&self) -> &Path {
        self.0.path()
    }

    /// The process `pid` with the name `name`, started at `started` by `parent`; it has the
    /// descriptors `targets`.
    ///
    /// ⛔ Fixture trap: the numbers between the parent and the start all differ from both, so a cell
    /// sees it if another field is read.
    fn add(&self, pid: u32, name: &[u8], (parent, started): (u32, u64), targets: &[&str]) {
        let dir = self.root().join(pid.to_string());
        std::fs::create_dir_all(dir.join("fd")).expect("fixture: a process");
        let mut line = format!("{pid} (").into_bytes();
        line.extend_from_slice(name);
        let numbers = "901 902 903 904 905 906 907 908 909 910 911 912 913 914 915 916 917";
        line.extend_from_slice(format!(") S {parent} {numbers} {started} 918 919\n").as_bytes());
        std::fs::write(dir.join("stat"), line).expect("fixture: the line of the process");
        for (number, target) in targets.iter().enumerate() {
            std::os::unix::fs::symlink(target, dir.join("fd").join(number.to_string()))
                .expect("fixture: a descriptor");
        }
    }
}

/// The names of `names`, as [`ProgramName::of`] builds them.
fn names(names: &[&str]) -> Vec<ProgramName> {
    names
        .iter()
        .map(|name| ProgramName::of(name.as_bytes()))
        .collect()
}

/// A caller with a process.
fn caller(connection: u64, uid: u32, pid: u32, program: &str, parents: &[&str]) -> Caller {
    Caller {
        connection,
        who: Who {
            uid: Some(uid),
            process: Some(Process {
                pid,
                program: ProgramName::of(program.as_bytes()),
                parents: names(parents),
            }),
        },
    }
}

/// No byte of a name can pass for a separator or reach a terminal: `;`, `:`, `,`, every control
/// character and every byte beyond ASCII becomes `_`, and nothing else does. The name has at most 15
/// bytes, and an empty one is `_`.
#[test]
fn a_name_keeps_printable_ascii_without_the_separators() {
    for byte in 0..=u8::MAX {
        let printable = (b' '..=b'~').contains(&byte);
        let kept = printable && !b";:,".contains(&byte);
        let expected = if kept { char::from(byte) } else { '_' };
        assert_eq!(
            ProgramName::of(&[b'a', byte, b'z']).as_str(),
            format!("a{expected}z"),
            "byte {byte:#04x}"
        );
    }
    assert_eq!(ProgramName::of(b"").as_str(), "_");
    assert_eq!(
        ProgramName::of(b"123456789012345").as_str(),
        "123456789012345"
    );
    assert_eq!(
        ProgramName::of(b"1234567890123456").as_str(),
        "123456789012345"
    );
}

/// The line of the kernel gives the name, the parent (field 4) and the start (field 22). The name
/// goes to the last bracket, so one with brackets, spaces and a line end cannot move the fields.
#[test]
fn a_line_of_the_kernel_gives_name_parent_and_start() {
    let numbers = "901 902 903 904 905 906 907 908 909 910 911 912 913 914 915 916 917";
    for (name, shown) in [
        ("claude", "claude"),
        ("a) S 1 (b", "a) S 1 (b"),
        ("tmux: server", "tmux_ server"),
        ("x\ny", "x_y"),
        ("", "_"),
    ] {
        let line = format!("77 ({name}) S 41 {numbers} 5000 918 919\n");
        assert_eq!(
            parse_stat(line.as_bytes()),
            Some(Stat {
                name: ProgramName::of(shown.as_bytes()),
                parent: 41,
                started: 5000,
            }),
            "{name:?}"
        );
    }
}

/// A line out of form names no process: empty, without a bracket on either side, cut before the
/// parent or before the start, or with a parent or a start that is no number of its size.
#[test]
fn a_line_out_of_form_names_no_process() {
    let numbers = "901 902 903 904 905 906 907 908 909 910 911 912 913 914 915 916 917";
    for line in [
        String::new(),
        format!("77 claude) S 41 {numbers} 5000 1"),
        format!("77 (claude S 41 {numbers} 5000 1"),
        "77 (claude)".to_string(),
        "77 (claude) S".to_string(),
        format!("77 (claude) S 41 {numbers}"),
        format!("77 (claude) S x {numbers} 5000 1"),
        format!("77 (claude) S 4294967296 {numbers} 5000 1"),
        format!("77 (claude) S -1 {numbers} 5000 1"),
        format!("77 (claude) S 41 {numbers} x 1"),
    ] {
        assert_eq!(parse_stat(line.as_bytes()), None, "{line:?}");
    }
    assert_eq!(parse_stat(b"77 (claude) S \xff 1"), None);
}

/// The process of a socket is the one with a descriptor for exactly this socket. A number that only
/// begins or ends like it, a pipe with the same number and a file of that name are others.
#[test]
fn the_holder_of_a_socket_has_a_descriptor_for_it() {
    let all = Processes::new();
    all.add(10, b"longer", (1, 5), &["socket:[4711]", "socket:[471]"]);
    all.add(11, b"pipe", (1, 5), &["pipe:[47]", "/tmp/socket:[47]"]);
    all.add(12, b"none", (1, 5), &[]);
    all.add(13, b"holder", (1, 5), &["/dev/null", "socket:[47]"]);
    assert_eq!(holder(all.root(), 47), Some(13));
    assert_eq!(holder(all.root(), 4711), Some(10));
    assert_eq!(holder(all.root(), 48), None);
}

/// If several processes hold a socket, the one that opened it counts: its parent does not hold it.
/// That is so whether the child has the smaller or the larger number, and over two generations. Of
/// two that are not related the smaller number counts, so the answer is always the same.
#[test]
fn of_several_holders_the_one_that_opened_the_socket_counts() {
    const SOCKET: &[&str] = &["socket:[47]"];
    let forked = Processes::new();
    forked.add(1, b"systemd", (0, 1), &[]);
    forked.add(30, b"opener", (1, 5), SOCKET);
    forked.add(20, b"child", (30, 6), SOCKET);
    forked.add(40, b"grandchild", (20, 7), SOCKET);
    assert_eq!(holder(forked.root(), 47), Some(30));

    let unrelated = Processes::new();
    unrelated.add(1, b"systemd", (0, 1), &[]);
    unrelated.add(9, b"later", (1, 9), SOCKET);
    unrelated.add(8, b"earlier", (1, 8), SOCKET);
    assert_eq!(holder(unrelated.root(), 47), Some(8));
}

/// What is no process is passed over: another entry of `/proc`, a process without descriptors to
/// read, and one that is gone when its line is read.
#[test]
fn what_is_no_process_holds_no_socket() {
    let all = Processes::new();
    all.add(13, b"holder", (1, 5), &["socket:[47]"]);
    std::fs::create_dir_all(all.root().join("sys/fd")).expect("fixture: another entry");
    std::os::unix::fs::symlink("socket:[47]", all.root().join("sys/fd/0"))
        .expect("fixture: its descriptor");
    std::fs::create_dir(all.root().join("14")).expect("fixture: a process without descriptors");
    assert_eq!(holder(all.root(), 47), Some(13));

    std::fs::remove_file(all.root().join("13/stat")).expect("fixture: the process ends");
    assert_eq!(holder(all.root(), 47), None);
    assert_eq!(holder(&all.root().join("missing"), 47), None);
}

/// A process is named with its parents, the nearest one first, up to the first process.
#[test]
fn a_process_is_named_with_its_parents() {
    let all = Processes::new();
    all.add(1, b"systemd", (0, 1), &[]);
    all.add(100, b"bash", (1, 10), &[]);
    all.add(200, b"claude", (100, 20), &[]);
    all.add(300, b"git", (200, 30), &[]);
    assert_eq!(
        process(all.root(), 300),
        Some(Process {
            pid: 300,
            program: ProgramName::of(b"git"),
            parents: names(&["claude", "bash", "systemd"]),
        })
    );
    assert_eq!(
        process(all.root(), 1).map(|first| first.parents),
        Some(vec![])
    );
    assert_eq!(process(all.root(), 400), None);
}

/// A parent that has started after its child is another process with a number used again: the chain
/// ends before it. One that started in the same tick is the parent.
#[test]
fn a_parent_that_started_later_ends_the_chain() {
    let parents = |parent_started: u64| {
        let all = Processes::new();
        all.add(1, b"systemd", (0, 1), &[]);
        all.add(100, b"parent", (1, parent_started), &[]);
        all.add(200, b"child", (100, 20), &[]);
        process(all.root(), 200).map(|child| child.parents)
    };
    assert_eq!(parents(19), Some(names(&["parent", "systemd"])));
    assert_eq!(parents(20), Some(names(&["parent", "systemd"])));
    assert_eq!(parents(21), Some(vec![]));
}

/// A process that is its own ancestor, which the kernel never shows, ends the search all the same.
#[test]
fn a_circle_of_parents_ends() {
    let all = Processes::new();
    all.add(100, b"a", (200, 5), &[]);
    all.add(200, b"b", (100, 5), &[]);
    let parents = process(all.root(), 100).map(|own| own.parents.len());
    assert_eq!(parents, Some(MAX_PARENTS));
}

/// The fields name the connection, the account, the process, the program and its parents; whatever
/// is not known is `unknown`, and a process without a parent has `none`.
#[test]
fn the_fields_name_the_other_end() {
    assert_eq!(
        caller(17, 1000, 23346, "git", &["bash", "claude"]).fields(),
        "conn:17;uid:1000;pid:23346;program:git;parents:bash,claude"
    );
    assert_eq!(
        caller(1, 0, 1, "init", &[]).fields(),
        "conn:1;uid:0;pid:1;program:init;parents:none"
    );
    let unknown_process = Caller::at_the_socket(2, 1000, None);
    assert_eq!(
        unknown_process.fields(),
        "conn:2;uid:1000;pid:unknown;program:unknown;parents:unknown"
    );
    assert_eq!(
        Caller::at_the_door(3, None).fields(),
        "conn:3;uid:unknown;pid:unknown;program:unknown;parents:unknown"
    );
}

/// A program cannot forge a field or a parent with its name: the fields stay five, with the values
/// that the kernel gave.
#[test]
fn a_name_cannot_forge_a_field() {
    let fields = caller(4, 1000, 99, "a;program:git", &["x,claude", "y;pid:1"]).fields();
    assert_eq!(
        fields,
        "conn:4;uid:1000;pid:99;program:a_program_git;parents:x_claude,y_pid_1"
    );
}

/// The fields have at most 192 bytes: the chain of parents ends at a whole name with `,...` as soon
/// as the next one does not fit in front of it. With the longest values the first parents still
/// stand.
#[test]
fn a_long_chain_ends_at_a_whole_name() {
    const NAME: &str = "abcdefghijklmno";
    let longest = caller(u64::MAX, u32::MAX, u32::MAX, NAME, &[NAME; 20]).fields();
    assert!(longest.len() <= 192, "{} bytes: {longest}", longest.len());
    assert!(
        longest.ends_with(&format!("parents:{},...", [NAME; 6].join(","))),
        "{longest}"
    );

    // `conn:1;uid:0;pid:1;program:a;parents:` has 37 bytes, so the chain gets 155: 76 names of one
    // character with their commas have 151, and `,...` behind them fills it up.
    let shortest = |count: usize| caller(1, 0, 1, "a", &vec!["b"; count]).fields();
    let whole = format!(
        "conn:1;uid:0;pid:1;program:a;parents:{}",
        ["b"; 76].join(",")
    );
    assert_eq!(shortest(76), whole);
    assert_eq!(shortest(77), format!("{whole},..."));
    assert_eq!(shortest(MAX_PARENTS), format!("{whole},..."));
    assert_eq!(shortest(77).len(), 192);
}

/// With the longest fields the detail of a tunnel to the longest host over the longest IPv6 address
/// stays whole in a record.
#[test]
fn the_longest_detail_of_a_tunnel_is_not_cut() {
    const NAME: &str = "abcdefghijklmno";
    let who = caller(u64::MAX, u32::MAX, u32::MAX, NAME, &[NAME; 20]).fields();
    let host = "h".repeat(253);
    let ip = std::net::Ipv6Addr::from([0xffff_u16; 8]);
    let detail = format!("host:{host};port:65535;ip:{ip};{who}");
    assert_eq!(crate::sanitize::sanitize_audit_field(&detail), detail);
}

/// The first connection is 1, and each one has a number of its own.
#[test]
fn every_connection_has_its_own_number() {
    let connections = Connections::default();
    assert_eq!(
        [connections.next(), connections.next(), connections.next()],
        [1, 2, 3]
    );
}

// -- The real kernel --

/// The real kernel names the process that holds a socket: a bash that connects to the cell, with the
/// PID that bash itself says and with the cell as its parent.
///
/// The inode comes from the bash too (`readlink` of its own descriptor), so nothing here is taken
/// from the code under test.
#[test]
fn the_kernel_names_the_process_of_a_real_socket() {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("fixture: bind");
    let port = listener.local_addr().expect("fixture: address").port();
    let script =
        r#"exec 3<>"/dev/tcp/127.0.0.1/$1"; echo "$$ $(readlink /proc/$$/fd/3)"; read -r _"#;
    let mut bash = std::process::Command::new("bash")
        .args(["-c", script, "bash", &port.to_string()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("fixture: bash");
    let mut said = String::new();
    BufReader::new(bash.stdout.take().expect("fixture: stdout"))
        .read_line(&mut said)
        .expect("fixture: the line of bash");
    let (pid, socket) = said.trim().split_once(' ').expect("fixture: two values");
    let pid: u32 = pid.parse().expect("fixture: a PID");
    let inode: NonZeroU64 = socket
        .strip_prefix("socket:[")
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|inode| inode.parse().ok())
        .expect("fixture: a socket");

    let found = holder(Path::new(PROC), inode.get());
    let named = Caller::at_the_door(1, Some(PeerSocket { uid: 7, inode })).fields();

    let mut stdin = bash.stdin.take().expect("fixture: stdin");
    stdin.write_all(b"\n").expect("fixture: end bash");
    drop(stdin);
    crate::test_support::output_of(bash, "bash");
    assert_eq!(found, Some(pid));
    let own = std::fs::read("/proc/self/comm").expect("fixture: the own name");
    let own = ProgramName::of(own.strip_suffix(b"\n").expect("fixture: a line"));
    let expected = format!(
        "conn:1;uid:7;pid:{pid};program:bash;parents:{}",
        own.as_str()
    );
    assert!(named.starts_with(&expected), "{named}");
}

/// Looking for the process of a socket leaves no descriptor open.
///
/// ⛔ Fixture trap: under nextest each cell runs in its own process, so no other thread opens a file
/// meanwhile. Reading the directory holds a descriptor itself, before and after.
#[test]
fn looking_for_a_process_leaves_no_descriptor_open() {
    let open = || {
        std::fs::read_dir("/proc/self/fd")
            .expect("fixture: list the descriptors")
            .count()
    };
    let (_client, server) = std::os::unix::net::UnixStream::pair().expect("fixture: a pair");
    let before = open();
    for _ in 0..50 {
        assert_eq!(holder(Path::new(PROC), u64::MAX), None);
        assert!(process(Path::new(PROC), std::process::id()).is_some());
    }
    assert_eq!(open(), before);
    drop(server);
}

/// A command names itself with the same fields as the other end of a connection has, without a number
/// of one: in front of a text, alone if there is no text, and behind a number. In a pivot they have
/// the form of its parts and less room, and there the longest ones still fit in whole.
#[test]
fn a_command_names_itself_in_the_form_of_each_record() {
    let writer =
        |pid, program: &str, parents: &[&str]| Writer(caller(1, 1000, pid, program, parents).who);
    let short = writer(7, "gateway", &["bash", "claude"]);
    let fields = "uid:1000;pid:7;program:gateway;parents:bash,claude";
    assert_eq!(short.in_front_of("a=1"), format!("{fields};a=1"));
    assert_eq!(short.in_front_of(""), fields);
    assert_eq!(short.behind("ks_seq=5"), format!("ks_seq=5;{fields}"));
    assert_eq!(
        short.in_pivot(),
        "uid=1000;pid=7;program=gateway;parents=bash,claude"
    );
    let alone = writer(7, "gateway", &[]);
    assert_eq!(
        alone.in_pivot(),
        "uid=1000;pid=7;program=gateway;parents=none"
    );
    let hidden = Writer(Who {
        uid: Some(1000),
        process: None,
    });
    assert_eq!(
        hidden.in_pivot(),
        "uid=1000;pid=unknown;program=unknown;parents=unknown"
    );

    let name = "a=;:,=b=c=d=e=f";
    let longest = Writer(Who {
        uid: Some(u32::MAX),
        process: writer(u32::MAX, name, &[name; 40]).0.process,
    });
    let pivot = longest.in_pivot();
    assert!(pivot.len() <= MAX_PIVOT_FIELDS, "{pivot}");
    assert!(pivot.ends_with(",..."), "{pivot}");
    assert!(pivot.split(';').all(|part| part.contains('=')), "{pivot}");
    assert_eq!(pivot.split(';').count(), 4, "{pivot}");
    let front = longest.in_front_of("");
    assert!(front.len() <= MAX_FIELDS, "{front}");
    assert!(
        front.starts_with("uid:4294967295;pid:4294967295;program:"),
        "{front}"
    );
}

/// The command that this process is: its own account, number and name, and the nearest parent, by
/// what the kernel says elsewhere.
#[test]
fn the_command_of_this_process_is_this_process() {
    let own = |file: &str| std::fs::read_to_string(file).expect("fixture: the own process");
    let name = own("/proc/self/comm").trim_end().to_string();
    let parent = std::os::unix::process::parent_id();
    let parent = own(&format!("/proc/{parent}/comm")).trim_end().to_string();
    let text = Writer::of_this_process().in_front_of("");
    let expected = format!(
        "uid:{};pid:{};program:{name};parents:{parent}",
        crate::cli_util::process_uid(),
        std::process::id()
    );
    assert!(text.starts_with(&expected), "{text} / {expected}");
}
