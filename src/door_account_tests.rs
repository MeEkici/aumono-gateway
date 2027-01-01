//! The account of the other side: the tables of the kernel, the verdict on them, and the door that
//! acts on it before it reads the head.
//! Included via `#[path]` in `door_tests.rs` (`mod account`). ⛔ PATH TRAP: `super::` is
//! `door::tests` here, NOT `door`.

use super::*;
use std::net::SocketAddrV4;
use std::sync::atomic::Ordering;

/// The other side in the cells without a connection; in the tables its port is `B4CF`.
const PEER: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 46287));

/// The door in the cells without a connection; in the tables its port is `46A0`.
const DOOR: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18080));

/// The account of the gateway in the cells without a connection.
const UID: u32 = 1000;

/// The form for little or big endian, as this machine needs it.
///
/// ⛔ Fixture trap: the kernel writes each word of the IP as the number that its four bytes in
/// memory make: `127.0.0.1` reads `0100007F` on a little-endian machine and `7F000001` on a
/// big-endian one.
fn by_endian(little: &'static str, big: &'static str) -> &'static str {
    if cfg!(target_endian = "little") {
        little
    } else {
        big
    }
}

/// `127.0.0.1` at the port `port` (in hex), in the form of the table for IPv4.
fn v4(port: &str) -> String {
    format!("{}:{port}", by_endian("0100007F", "7F000001"))
}

/// `::ffff:127.0.0.1` at the port `port` (in hex), in the form of the table for IPv6.
fn mapped(port: &str) -> String {
    let ip = by_endian(
        "0000000000000000FFFF00000100007F",
        "00000000000000000000FFFF7F000001",
    );
    format!("{ip}:{port}")
}

/// A line of the tables in the form of the kernel: number, local and remote address, state, queues,
/// timer, retransmits, account, timeout, inode and the rest.
fn kernel_line(local: &str, remote: &str, uid: &str) -> String {
    format!(
        "   7: {local} {remote} 01 00000000:00000000 00:00000000 00000000 {uid:>5}        0 4510777 1 0000000000000000 20 4 30 10 -1"
    )
}

/// The header line of the table for IPv4, as the kernel writes it.
const TCP_HEADER: &str =
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

/// The header line of the table for IPv6, as the kernel writes it.
const TCP6_HEADER: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

/// An address of the tables has the IP in the byte order of the machine and the port in hex; IPv6
/// does so in four words. `::ffff:a.b.c.d` becomes IPv4, every other IPv6 address stays IPv6.
#[test]
fn a_kernel_address_reads_ip_and_port_in_the_byte_order_of_the_machine() {
    let read = |ip: &str, port: &str| kernel_addr(&format!("{ip}:{port}"));
    assert_eq!(kernel_addr(&v4("B4CF")), Some(PEER));
    assert_eq!(kernel_addr(&v4("46A0")), Some(DOOR));
    assert_eq!(
        read(by_endian("010200C0", "C0000201"), "0050"),
        Some(SocketAddr::from(([192, 0, 2, 1], 80)))
    );
    assert_eq!(
        read("00000000", "0000"),
        Some(SocketAddr::from(([0, 0, 0, 0], 0)))
    );
    assert_eq!(
        read("FFFFFFFF", "FFFF"),
        Some(SocketAddr::from(([255, 255, 255, 255], 65535)))
    );
    assert_eq!(kernel_addr(&mapped("B4CF")), Some(PEER));
    assert_eq!(
        read(
            by_endian(
                "B80D0120000000000000000001000000",
                "20010DB8000000000000000000000001"
            ),
            "01BB"
        ),
        Some(SocketAddr::from(([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1], 443)))
    );
    assert_eq!(
        read(
            by_endian(
                "00000000000000000000000001000000",
                "00000000000000000000000000000001"
            ),
            "B4CF"
        ),
        Some(SocketAddr::from((Ipv6Addr::LOCALHOST, 46287)))
    );
}

/// An address out of form is none:
/// - without a colon, an IP or a port; a port beyond 16 bits
/// - an IP of 7, 9, 31 or 33 characters
/// - a character that is no hex digit, a `+` before the port or a word of the IP included, and one
///   of two bytes that splits a word in the form of IPv6
#[test]
fn a_kernel_address_out_of_form_is_none() {
    let umlaut = char::from(0xE4_u8);
    let split_word = format!("{}{umlaut}{}:B4CF", "0".repeat(7), "0".repeat(23));
    let in_v4 = format!("000{umlaut}000:B4CF");
    for (field, ip_bytes) in [(&split_word, 32), (&in_v4, 8)] {
        assert_eq!(
            field.split_once(':').map(|(ip, _)| ip.len()),
            Some(ip_bytes),
            "fixture: {field:?}"
        );
    }
    for field in [
        "",
        "0100007F",
        "0100007F:",
        ":B4CF",
        "0100007F:1B4CF",
        "0100007F:B4CG",
        "0100007F:+4CF",
        "0100007:B4CF",
        "0100007F0:B4CF",
        "0100007G:B4CF",
        "+100007F:B4CF",
        "0000000000000000FFFF00000100007:B4CF",
        "0000000000000000FFFF00000100007F0:B4CF",
        "0000000000000000FFFF0000010000XF:B4CF",
        "+000000000000000FFFF00000100007F:B4CF",
        split_word.as_str(),
        in_v4.as_str(),
    ] {
        assert_eq!(kernel_addr(field), None, "{field:?}");
    }
}

/// The line of the open socket of the other side names its account: that of the gateway, another one,
/// `0` (root), 65534 (an account without a mapping in the namespace) and `u32::MAX`. So does the
/// table for IPv6 at `::ffff:127.0.0.1`.
#[test]
fn the_line_of_the_peer_socket_names_its_account() {
    let says = |local: &str, remote: &str, uid: &str| {
        line_says(&kernel_line(local, remote, uid), PEER, DOOR, UID)
    };
    assert_eq!(says(&v4("B4CF"), &v4("46A0"), "1000"), Says::Own);
    assert_eq!(says(&v4("B4CF"), &v4("46A0"), "1001"), Says::Foreign);
    assert_eq!(says(&v4("B4CF"), &v4("46A0"), "0"), Says::Foreign);
    assert_eq!(says(&v4("B4CF"), &v4("46A0"), "65534"), Says::Foreign);
    assert_eq!(says(&v4("B4CF"), &v4("46A0"), "4294967295"), Says::Foreign);
    assert_eq!(says(&mapped("B4CF"), &mapped("46A0"), "1000"), Says::Own);
    assert_eq!(
        says(&mapped("B4CF"), &mapped("46A0"), "1001"),
        Says::Foreign
    );
    assert_eq!(
        line_says(
            &kernel_line(&v4("B4CF"), &v4("46A0"), "4294967295"),
            PEER,
            DOOR,
            u32::MAX
        ),
        Says::Own
    );
}

/// Only the line with the other side as local and the door as remote counts. The other direction is
/// the socket of the door; another IP, another port of either and `::1` belong to other
/// connections. Each line here has another account, which would count if the line did.
///
/// The account of another connection is not read.
#[test]
fn a_line_of_another_connection_says_nothing() {
    let says =
        |local: &str, remote: &str| line_says(&kernel_line(local, remote, "1001"), PEER, DOOR, UID);
    let other_ip = format!("{}:B4CF", by_endian("0200007F", "7F000002"));
    let ipv6_loopback = |port: &str| {
        let ip = by_endian(
            "00000000000000000000000001000000",
            "00000000000000000000000000000001",
        );
        format!("{ip}:{port}")
    };
    assert_eq!(says(&v4("46A0"), &v4("B4CF")), Says::Nothing);
    assert_eq!(says(&mapped("46A0"), &mapped("B4CF")), Says::Nothing);
    assert_eq!(says(&other_ip, &v4("46A0")), Says::Nothing);
    assert_eq!(says(&v4("B4D0"), &v4("46A0")), Says::Nothing);
    assert_eq!(says(&v4("B4CF"), &v4("46A1")), Says::Nothing);
    assert_eq!(
        says(&ipv6_loopback("B4CF"), &ipv6_loopback("46A0")),
        Says::Nothing
    );
    assert_eq!(
        line_says(&kernel_line(&v4("B4D0"), &v4("46A0"), "x"), PEER, DOOR, UID),
        Says::Nothing
    );
}

/// These lines are unreadable:
/// - one with an address out of form, local or remote, an empty one, one without one or both
///   addresses
/// - the line of this connection without an account, or with one that is no number, has a sign or
///   goes beyond 32 bits
/// - the line of this connection with an inode that is no number, has a sign or goes beyond 64 bits
#[test]
fn a_line_without_readable_addresses_or_account_is_unknown() {
    let says = |line: &str| line_says(line, PEER, DOOR, UID);
    let matching = |uid: &str| kernel_line(&v4("B4CF"), &v4("46A0"), uid);
    assert_eq!(
        says(&kernel_line("0100007:B4CF", &v4("46A0"), "1000")),
        Says::Unknown
    );
    assert_eq!(
        says(&kernel_line(&v4("B4CF"), "0100007:46A0", "1000")),
        Says::Unknown
    );
    assert_eq!(says(""), Says::Unknown);
    assert_eq!(says("   7:"), Says::Unknown);
    assert_eq!(says(&format!("   7: {}", v4("B4CF"))), Says::Unknown);
    let without_account = format!(
        "   7: {} {} 01 00000000:00000000 00:00000000 00000000",
        v4("B4CF"),
        v4("46A0")
    );
    assert_eq!(says(&without_account), Says::Unknown);
    assert_eq!(says(&matching("x")), Says::Unknown);
    assert_eq!(says(&matching("-1")), Says::Unknown);
    assert_eq!(says(&matching("+1000")), Says::Unknown);
    assert_eq!(says(&matching("4294967296")), Says::Unknown);
    let with_inode = |inode: &str| matching("1000").replacen(" 4510777 ", &format!(" {inode} "), 1);
    assert_eq!(says(&with_inode("18446744073709551615")), Says::Own);
    for inode in ["x", "-1", "+4510777", "18446744073709551616"] {
        assert_eq!(says(&with_inode(inode)), Says::Unknown, "{inode}");
    }
}

/// The lines of a table as a read returns them.
fn read_lines(lines: &[&str]) -> std::vec::IntoIter<std::io::Result<String>> {
    lines
        .iter()
        .map(|line| Ok((*line).to_string()))
        .collect::<Vec<_>>()
        .into_iter()
}

/// A table says what its lines after the header say: the first that is foreign or unreadable
/// counts, otherwise the account of the gateway if a line named it. Without a line of this
/// connection it says nothing.
#[test]
fn a_table_says_what_its_lines_say_after_the_header() {
    let own = kernel_line(&v4("B4CF"), &v4("46A0"), "1000");
    let foreign = kernel_line(&v4("B4CF"), &v4("46A0"), "1001");
    let other = kernel_line(&v4("B4D0"), &v4("46A0"), "1001");
    let broken = kernel_line("0100007:B4CF", &v4("46A0"), "1000");
    let table = |lines: &[&str]| table_says(read_lines(lines), PEER, DOOR, UID);
    assert_eq!(table(&[TCP_HEADER]), Says::Nothing);
    assert_eq!(table(&[TCP_HEADER, &other]), Says::Nothing);
    assert_eq!(table(&[TCP_HEADER, &other, &own]), Says::Own);
    assert_eq!(table(&[TCP6_HEADER, &own]), Says::Own);
    assert_eq!(table(&[TCP_HEADER, &own, &own]), Says::Own);
    assert_eq!(table(&[TCP_HEADER, &own, &foreign]), Says::Foreign);
    assert_eq!(table(&[TCP_HEADER, &foreign, &own]), Says::Foreign);
    assert_eq!(table(&[TCP_HEADER, &own, &broken]), Says::Unknown);
    assert_eq!(table(&[TCP_HEADER, &broken, &foreign]), Says::Unknown);
}

/// A table without one of the two header lines of the kernel in front is unreadable: an empty one,
/// an empty first line, the line of a socket first, or a header with one field more or less,
/// another name or the account in another place. So is one with an error at reading, at first or
/// later.
///
/// Under each of the two real header lines the same line names the account.
#[test]
fn a_table_without_its_header_or_with_a_read_error_is_unknown() {
    let own = kernel_line(&v4("B4CF"), &v4("46A0"), "1000");
    let table =
        |lines: Vec<std::io::Result<String>>| table_says(lines.into_iter(), PEER, DOOR, UID);
    let fail = || -> std::io::Result<String> { Err(std::io::Error::other("fixture: read error")) };
    let line = |text: &str| -> std::io::Result<String> { Ok(text.to_string()) };
    let with_header = |header: &str| table(vec![line(header), line(&own)]);
    assert_eq!(with_header(TCP_HEADER), Says::Own);
    assert_eq!(with_header(TCP6_HEADER), Says::Own);
    let one_more = format!("{TCP_HEADER} extra");
    let one_less = TCP_HEADER
        .strip_suffix(" inode")
        .expect("fixture: the header ends with inode");
    let renamed = TCP_HEADER.replacen("  sl  ", "  slx  ", 1);
    let moved = TCP_HEADER.replacen("retrnsmt   uid", "uid   retrnsmt", 1);
    for header in [
        "",
        "  sl",
        one_more.as_str(),
        one_less,
        renamed.as_str(),
        moved.as_str(),
    ] {
        assert_ne!(header, TCP_HEADER, "fixture: {header:?}");
        assert_eq!(with_header(header), Says::Unknown, "{header:?}");
    }
    assert_eq!(table(vec![]), Says::Unknown);
    assert_eq!(table(vec![line(&own)]), Says::Unknown);
    assert_eq!(table(vec![fail(), line(&own)]), Says::Unknown);
    assert_eq!(
        table(vec![line(TCP_HEADER), line(&own), fail()]),
        Says::Unknown
    );
}

/// The first that is foreign or unreadable counts, and nothing is read after it. Otherwise it is
/// the account of the gateway if one named it, or nothing.
#[test]
fn the_first_foreign_or_unreadable_saying_ends_the_fold() {
    let fold = |says: Vec<Says>| fold_says(says.into_iter());
    assert_eq!(fold(vec![]), Says::Nothing);
    assert_eq!(fold(vec![Says::Nothing, Says::Nothing]), Says::Nothing);
    assert_eq!(fold(vec![Says::Own]), Says::Own);
    assert_eq!(fold(vec![Says::Own, Says::Nothing]), Says::Own);
    assert_eq!(fold(vec![Says::Nothing, Says::Own]), Says::Own);
    assert_eq!(fold(vec![Says::Own, Says::Foreign]), Says::Foreign);
    assert_eq!(fold(vec![Says::Foreign, Says::Own]), Says::Foreign);
    assert_eq!(fold(vec![Says::Own, Says::Unknown]), Says::Unknown);
    assert_eq!(fold(vec![Says::Unknown, Says::Foreign]), Says::Unknown);
    assert_eq!(fold(vec![Says::Foreign, Says::Unknown]), Says::Foreign);
    let past_the_stop =
        std::iter::once(Says::Foreign).chain(std::iter::from_fn(|| -> Option<Says> {
            panic!("read past the stop")
        }));
    assert_eq!(fold_says(past_the_stop), Says::Foreign);
}

/// Writes a table as the file `name` in `dir`, each line with its line end, and returns the path as
/// text.
fn table_file(dir: &tempfile::TempDir, name: &str, lines: &[&str]) -> String {
    let path = dir.path().join(name);
    let mut text = String::new();
    for line in lines {
        text.push_str(line);
        text.push('\n');
    }
    std::fs::write(&path, text).expect("fixture: write the table");
    path.to_str().expect("fixture: a UTF-8 path").to_string()
}

/// A missing table has no line; one that cannot be opened or read makes the account unreadable. The
/// verdict is over both tables: the first that is foreign or unreadable counts, otherwise the
/// account of the gateway if a line named it. Without a line of this connection the account is
/// unreadable.
///
/// ⛔ Fixture trap: only root opens a file without the right to read it, so the cell checks first
/// that the open fails. A directory opens, and reading it fails.
#[test]
fn the_kernel_tables_judge_together_and_a_missing_one_has_no_line() {
    use std::os::unix::fs::PermissionsExt;
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let own = kernel_line(&v4("B4CF"), &v4("46A0"), "1000");
    let foreign = kernel_line(&mapped("B4CF"), &mapped("46A0"), "1001");
    let own_table = table_file(&dir, "tcp", &[TCP_HEADER, &own]);
    let foreign_table = table_file(&dir, "tcp6", &[TCP6_HEADER, &foreign]);
    let header_only = table_file(&dir, "tcp-header-only", &[TCP_HEADER]);
    let locked = table_file(&dir, "tcp-locked", &[TCP_HEADER, &own]);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
        .expect("fixture: lock the table");
    std::fs::File::open(&locked).expect_err("fixture: the locked table does not open");
    let missing = dir.path().join("missing");
    let missing = missing.to_str().expect("fixture: a UTF-8 path");
    let directory = dir.path().to_str().expect("fixture: a UTF-8 path");
    let verdict = |tables: &[&str]| kernel_verdict(tables, PEER, DOOR, UID);
    assert_eq!(verdict(&[&own_table, missing]), AccountVerdict::Admitted);
    assert_eq!(verdict(&[missing, &own_table]), AccountVerdict::Admitted);
    assert_eq!(verdict(&[missing, missing]), AccountVerdict::Unknown);
    assert_eq!(verdict(&[&header_only, missing]), AccountVerdict::Unknown);
    assert_eq!(verdict(&[]), AccountVerdict::Unknown);
    assert_eq!(
        verdict(&[&own_table, &foreign_table]),
        AccountVerdict::Foreign
    );
    assert_eq!(
        verdict(&[&foreign_table, directory]),
        AccountVerdict::Foreign
    );
    assert_eq!(
        verdict(&[directory, &foreign_table]),
        AccountVerdict::Unknown
    );
    assert_eq!(verdict(&[&locked]), AccountVerdict::Unknown);
    assert_eq!(verdict(&[&own_table, &locked]), AccountVerdict::Unknown);
}

/// The tables name the socket of the other side for the audit log, with its account, also another
/// one, and its inode: in the table for IPv4 and in the one for IPv6, behind other lines, and if the
/// first table is missing.
///
/// There is none without such a line, in the other direction, under a header that is not the one of
/// the kernel, and with an account or an inode that is no number.
#[test]
fn the_tables_name_the_socket_of_the_other_side() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let line = |local: &str, remote: &str, uid: &str| kernel_line(local, remote, uid);
    let peer_line = line(&v4("B4CF"), &v4("46A0"), "1000");
    let foreign = line(&mapped("B4CF"), &mapped("46A0"), "1001");
    let other = line(&v4("B4D0"), &v4("46A0"), "5");
    let back = line(&v4("46A0"), &v4("B4CF"), "1000");
    let no_account = line(&v4("B4CF"), &v4("46A0"), "x");
    let no_inode = peer_line.replacen(" 4510777 ", " x ", 1);
    assert_ne!(no_inode, peer_line, "fixture: the inode is replaced");
    let table = |name: &str, lines: &[&str]| table_file(&dir, name, lines);
    let v4_table = table("tcp", &[TCP_HEADER, &back, &other, &peer_line]);
    let v6_table = table("tcp6", &[TCP6_HEADER, &foreign]);
    let missing = dir.path().join("missing");
    let missing = missing.to_str().expect("fixture: a UTF-8 path");
    let found = |tables: &[&str]| peer_socket(tables, PEER, DOOR);
    let inode = std::num::NonZeroU64::new(4_510_777).expect("fixture: not 0");
    let socket = |uid: u32| Some(PeerSocket { uid, inode });
    assert_eq!(found(&[&v4_table, &v6_table]), socket(1000));
    assert_eq!(found(&[missing, &v4_table]), socket(1000));
    assert_eq!(found(&[&v6_table]), socket(1001));
    for (name, lines) in [
        ("empty", &[][..]),
        ("header", &[TCP_HEADER]),
        ("others", &[TCP_HEADER, &back, &other]),
        ("no-header", &[&peer_line, &peer_line]),
        ("no-account", &[TCP_HEADER, &no_account]),
        ("no-inode", &[TCP_HEADER, &no_inode]),
    ] {
        assert_eq!(found(&[&table(name, lines)]), None, "{name}");
    }
    assert_eq!(found(&[missing]), None);
    assert_eq!(found(&[]), None);
}

/// The line of a socket that its program has closed names no account, neither for the verdict nor for
/// the audit log. The kernel lists such a socket on with the inode 0, mostly with the account 0 as
/// well, which would be root; it counts as unreadable also for a gateway that runs as root.
#[test]
fn the_line_of_a_closed_socket_names_no_account() {
    for account in ["0", "1000"] {
        let open = kernel_line(&v4("B4CF"), &v4("46A0"), account);
        let closed = open.replacen(" 4510777 ", " 0 ", 1);
        assert_ne!(closed, open, "fixture: the inode is replaced");
        for own in [0, UID] {
            let says = line_says(&closed, PEER, DOOR, own);
            assert_eq!(says, Says::Unknown, "account {account}, own {own}");
        }
        assert_eq!(line_socket(&closed, PEER, DOOR), None, "account {account}");
    }
}

/// With the real tables of the kernel a socket has the account of this process as long as it is open
/// and none once it is closed, although the kernel still lists it.
///
/// ⛔ Fixture trap: the door keeps its side open, so the line of the closed socket stays.
#[test]
fn a_socket_closed_in_the_kernel_tables_has_no_account() {
    let own = crate::cli_util::process_uid();
    let door = DoorListener::bound_for_test();
    let at = SocketAddr::V4(door.addr());
    let client = door_client(at);
    let (_server, _port, peer) = accept_at(&door);
    let logged = || peer_socket(&KERNEL_TABLES, peer, at).map(|socket| socket.uid);
    let verdict = |uid: u32| kernel_verdict(&KERNEL_TABLES, peer, at, uid);
    assert_eq!(logged(), Some(own));
    assert_eq!(verdict(own), AccountVerdict::Admitted);
    drop(client);
    let listed = KERNEL_TABLES.iter().any(|path| {
        let table = std::fs::read_to_string(path).unwrap_or_default();
        table.lines().any(|line| {
            let mut ends = line.split_whitespace().skip(1).map(kernel_addr);
            ends.next() == Some(Some(peer)) && ends.next() == Some(Some(at))
        })
    });
    assert!(listed, "fixture: the kernel still lists the closed socket");
    assert_eq!(logged(), None);
    assert_eq!(verdict(own), AccountVerdict::Unknown);
    assert_eq!(verdict(0), AccountVerdict::Unknown);
}

/// A client that has sent its head and closed before the door looks for it is booked as unknown and
/// never as root.
///
/// ⛔ Fixture trap: the verdict is handed in, and the handler starts after the client has closed. In
/// the program the client would have to close between the two looks at the tables.
#[test]
fn a_client_gone_after_its_head_is_booked_without_an_account() {
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let door = DoorListener::bound_for_test();
    let check = check_at(door.port().get(), TWO_BLOCK_MESSAGE);
    let state = door_state(door_active(closed_port(), Some(&check), 0), &dir);
    let mut client = door_client(SocketAddr::V4(door.addr()));
    let request = connect_head("gone.invalid:443", Some(TWO_BLOCK_MESSAGE));
    client.write_all(&request).expect("fixture: send the head");
    let (server, port, peer) = accept_at(&door);
    drop(client);
    let account = AccountVerdict::Admitted;
    serve_door_connection(server, port, peer, account, CONNECTION_TIMEOUT, &state);
    let audit = state.audit.lock().expect("audit lock");
    let details: Vec<&str> = (audit.records().iter())
        .filter(|record| record.event_kind == "TUNNEL_OPEN")
        .map(|record| record.detail.as_str())
        .collect();
    let unknown = "step:decide;conn:1;uid:unknown;pid:unknown;program:unknown;parents:unknown";
    assert_eq!(details, [unknown]);
}

/// The rule follows the mode of the socket: in the simple mode only the account the start hands in,
/// in the hardened one every account, which reads no table.
#[test]
fn the_rule_follows_the_mode_and_any_account_reads_no_table() {
    assert_eq!(
        DoorAccounts::of(SocketHardening::Simple, 4242),
        DoorAccounts::Only(4242)
    );
    assert_eq!(
        DoorAccounts::of(SocketHardening::Hardened { gid: 4242 }, 4242),
        DoorAccounts::Any
    );
    let dir = crate::test_support::tempdir().expect("fixture: tempdir");
    let unreadable = [dir.path().to_str().expect("fixture: a UTF-8 path")];
    assert_eq!(
        DoorAccounts::Only(UID).verdict(PEER, DOOR, &unreadable),
        AccountVerdict::Unknown,
        "fixture: the table cannot be read"
    );
    assert_eq!(
        DoorAccounts::Any.verdict(PEER, DOOR, &unreadable),
        AccountVerdict::Admitted
    );
}

/// The verdict on the account comes before the head: another account gets `403` with
/// `ForeignAccount`, an unreadable one `500` with `PeerIdentityError`, without the client sending a
/// byte. Then the door closes, and it asks for no credential, books no record and writes no audit
/// file.
///
/// ⛔ Fixture trap: the client sends nothing, as unread bytes would make the kernel send RST at the
/// close. The deadline of the handler (30 s) is above the read timeout of the client (10 s): if the
/// handler waited for a head, the cell would fail.
#[test]
fn the_door_judges_the_account_before_the_head() {
    for (account, status, kind, code, detail) in [
        (
            AccountVerdict::Foreign,
            403,
            "denied",
            "ForeignAccount",
            "the door admits only the account of the gateway",
        ),
        (
            AccountVerdict::Unknown,
            500,
            "error",
            "PeerIdentityError",
            "peer identity unavailable",
        ),
    ] {
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let state = door_state(
            door_active(closed_port(), Some(TWO_BLOCKS_AT_18080), 0),
            &dir,
        );
        let (mut client, done) = judged_door_connection(&state, CONNECTION_TIMEOUT, account);
        let resp = http_read_response(&mut client).expect("door answer");
        assert_eq!(resp.status, status, "{resp:?}");
        assert_eq!(resp.header("proxy-authenticate"), None, "{code}");
        let v = resp.json();
        assert_eq!(v["status"], kind, "{code}");
        assert_eq!(v["reason_code"], code);
        assert_eq!(v["detail"], detail, "{code}");
        assert_closed(&mut client);
        wait_for(&done, Duration::from_secs(5));
        assert_no_record(&state);
    }
}

/// With the real tables of the kernel the door admits a connection of this process, over IPv4 and
/// over an IPv6 socket at `::ffff:127.0.0.1`, which the door sees as IPv4. It rejects the same one
/// with `403` if the rule names another account; the rule of the hardened mode admits it.
///
/// Admitted means here that there is no answer: the handler reads the head, finds the end of the
/// client and ends in silence.
///
/// ⛔ Fixture trap: the client closes its write side before the verdict. So there is never an unread
/// byte at the door (no RST), and the handler waits for no head.
#[test]
fn with_the_kernel_tables_the_door_admits_its_own_account_over_ipv4_and_ipv6() {
    let own = crate::cli_util::process_uid();
    let other = own.wrapping_add(1);
    for (ipv6, accounts, answer) in [
        (false, DoorAccounts::Only(own), None),
        (false, DoorAccounts::Only(other), Some(403)),
        (false, DoorAccounts::Any, None),
        (true, DoorAccounts::Only(own), None),
        (true, DoorAccounts::Only(other), Some(403)),
        (true, DoorAccounts::Any, None),
    ] {
        let case = format!("ipv6 {ipv6}, {accounts:?}");
        let dir = crate::test_support::tempdir().expect("fixture: tempdir");
        let state = door_state(
            door_active(closed_port(), Some(TWO_BLOCKS_AT_18080), 0),
            &dir,
        );
        let active = Arc::new(AtomicU64::new(0));
        let door = DoorListener::bound_for_test();
        let target = if ipv6 {
            SocketAddr::new(
                IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
                door.port().get(),
            )
        } else {
            SocketAddr::V4(door.addr())
        };
        let mut client = door_client(target);
        let client_addr = client.local_addr().expect("fixture: client address");
        assert_eq!(client_addr.is_ipv6(), ipv6, "fixture: {case}");
        client
            .shutdown(Shutdown::Write)
            .expect("fixture: close the write side");
        let (server, port, peer) = accept_at(&door);
        assert_eq!(
            peer,
            SocketAddr::from((Ipv4Addr::LOCALHOST, client_addr.port())),
            "fixture: the door sees the client as IPv4: {case}"
        );
        admit(server, port, peer, &state, &active, accounts, |work| {
            work();
            Ok(())
        });
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).expect("read to EOF");
        match answer {
            None => assert!(
                reply.is_empty(),
                "{case}: {:?}",
                String::from_utf8_lossy(&reply)
            ),
            Some(status) => {
                let resp = http_read_response(&mut reply.as_slice()).expect("door answer");
                assert_eq!(resp.status, status, "{case}: {resp:?}");
                assert_eq!(resp.json()["reason_code"], "ForeignAccount", "{case}");
            }
        }
        assert_eq!(active.load(Ordering::SeqCst), 0, "{case}");
        assert_no_record(&state);
    }
}

/// The verdict over the real tables leaves no descriptor open: after 200 of them the process holds
/// as many as before.
///
/// ⛔ Fixture trap: under nextest each cell runs in its own process, so no other thread opens a file
/// meanwhile. Reading the directory holds a descriptor itself, before and after.
#[test]
fn judging_over_the_kernel_tables_leaves_no_descriptor_open() {
    let open = || {
        std::fs::read_dir("/proc/self/fd")
            .expect("fixture: list the descriptors")
            .count()
    };
    let before = open();
    for _ in 0..200 {
        kernel_verdict(&KERNEL_TABLES, PEER, DOOR, UID);
    }
    assert_eq!(open(), before);
}
