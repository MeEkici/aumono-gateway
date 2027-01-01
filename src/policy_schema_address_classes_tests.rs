//! The classes of IP addresses: the load refuses an address that is not public, as a pin and as a
//! host, and `is_public_routable` follows the IANA registries, with the edges of each block.
//! Included via `#[path]` in `policy_schema_tests.rs` (`mod address_classes`). ⛔ PATH TRAP:
//! `super::` is `policy_schema::tests` here, NOT `policy_schema`.

use super::*;

fn assert_pin_rejected_as_non_public(pin: &str) {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!([pin]);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    let shown = pin.parse::<std::net::IpAddr>().expect("fixture: an IP");
    assert_eq!(
        err,
        bad_entry("ip_pins[0]", &not_public(&shown.to_string(), "IP"))
    );
}

fn assert_pin_accepted(pin: &str) {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!([pin]);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "{pin} must be accepted as public"
    );
}

// Layer 1 (the load): IPv4 classes that are refused.
#[test]
fn allowlist_loopback_v4_rejected() {
    assert_pin_rejected_as_non_public("127.0.0.1");
}
#[test]
fn allowlist_private_v4_10_rejected() {
    assert_pin_rejected_as_non_public("10.0.0.1");
}
#[test]
fn allowlist_private_v4_172_rejected() {
    assert_pin_rejected_as_non_public("172.16.0.1");
}
#[test]
fn allowlist_private_v4_192_rejected() {
    assert_pin_rejected_as_non_public("192.168.0.1");
}
#[test]
fn allowlist_cgn_v4_rejected() {
    assert_pin_rejected_as_non_public("100.64.1.1");
}
#[test]
fn allowlist_link_local_v4_rejected() {
    assert_pin_rejected_as_non_public("169.254.0.1");
}
#[test]
fn allowlist_broadcast_v4_rejected() {
    assert_pin_rejected_as_non_public("255.255.255.255");
}
#[test]
fn allowlist_multicast_v4_rejected() {
    assert_pin_rejected_as_non_public("224.0.0.1");
}
#[test]
fn allowlist_documentation_v4_rejected() {
    assert_pin_rejected_as_non_public("192.0.2.1");
}
#[test]
fn allowlist_documentation_v4_testnet2_rejected() {
    // RFC 5737: TEST-NET-2, 198.51.100.0/24.
    assert_pin_rejected_as_non_public("198.51.100.1");
}
#[test]
fn allowlist_documentation_v4_testnet3_rejected() {
    // RFC 5737: TEST-NET-3, 203.0.113.0/24.
    assert_pin_rejected_as_non_public("203.0.113.1");
}
#[test]
fn allowlist_unspecified_v4_rejected() {
    assert_pin_rejected_as_non_public("0.0.0.0");
}
#[test]
fn allowlist_this_network_v4_rejected() {
    assert_pin_rejected_as_non_public("0.0.0.1");
}

// Layer 1 (the load): IPv6 classes that are refused, also IPv4-mapped and IPv4-compatible.
#[test]
fn allowlist_loopback_v6_rejected() {
    // I-24: ::1 is loopback, so it is refused without allow_non_public_ips.
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["::1"]);
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, bad_entry("ip_pins[0]", &not_public("::1", "IP")));
}
#[test]
fn allowlist_unique_local_v6_rejected() {
    assert_pin_rejected_as_non_public("fd00::1");
}
#[test]
fn allowlist_link_local_v6_rejected() {
    assert_pin_rejected_as_non_public("fe80::1");
}
#[test]
fn allowlist_documentation_v6_rejected() {
    assert_pin_rejected_as_non_public("2001:db8::1");
}
#[test]
fn allowlist_multicast_v6_rejected() {
    assert_pin_rejected_as_non_public("ff02::1");
}
#[test]
fn allowlist_unspecified_v6_rejected() {
    assert_pin_rejected_as_non_public("::");
}
#[test]
fn allowlist_v4_mapped_loopback_rejected() {
    assert_pin_rejected_as_non_public("::ffff:127.0.0.1");
}
#[test]
fn allowlist_v4_mapped_private_rejected() {
    assert_pin_rejected_as_non_public("::ffff:10.0.0.1");
}
#[test]
fn allowlist_v4_mapped_multicast_rejected() {
    assert_pin_rejected_as_non_public("::ffff:224.0.0.1");
}
#[test]
fn allowlist_v4_mapped_this_network_rejected() {
    assert_pin_rejected_as_non_public("::ffff:0.0.0.2");
}
#[test]
fn allowlist_v4_compatible_loopback_rejected() {
    assert_pin_rejected_as_non_public("::127.0.0.1");
}
#[test]
fn allowlist_v4_compatible_this_network_rejected() {
    assert_pin_rejected_as_non_public("::0.0.0.2");
}

// Layer 1 (the load): other special blocks that are refused.
#[test]
fn allowlist_benchmark_v4_rejected() {
    assert_pin_rejected_as_non_public("198.18.0.1");
}
#[test]
fn allowlist_ietf_protocol_v4_rejected() {
    assert_pin_rejected_as_non_public("192.0.0.1");
}
#[test]
fn allowlist_6to4_relay_v4_rejected() {
    assert_pin_rejected_as_non_public("192.88.99.1");
}
#[test]
fn allowlist_reserved_future_v4_rejected() {
    assert_pin_rejected_as_non_public("240.0.0.1");
}
#[test]
fn allowlist_nat64_v6_rejected() {
    assert_pin_rejected_as_non_public("64:ff9b::1");
}
#[test]
fn allowlist_discard_v6_rejected() {
    assert_pin_rejected_as_non_public("100::1");
}
#[test]
fn allowlist_6to4_v6_rejected() {
    assert_pin_rejected_as_non_public("2002::1");
}
#[test]
fn allowlist_teredo_v6_rejected() {
    assert_pin_rejected_as_non_public("2001::1");
}
#[test]
fn allowlist_orchid_v2_v6_rejected() {
    assert_pin_rejected_as_non_public("2001:20::1");
}
#[test]
fn allowlist_benchmark_v6_rejected() {
    assert_pin_rejected_as_non_public("2001:2::1");
}
#[test]
fn allowlist_v4_mapped_cgn_rejected() {
    // An IPv4-mapped address counts as the IPv4 address that it reaches, here CGN.
    assert_pin_rejected_as_non_public("::ffff:100.64.1.1");
}
#[test]
fn allowlist_v4_compatible_cgn_rejected() {
    assert_pin_rejected_as_non_public("::100.64.1.1");
}
#[test]
fn allowlist_v4_compatible_public_rejected() {
    // No IPv4-compatible address is public, also not with a public IPv4 address in it.
    assert_pin_rejected_as_non_public("::8.8.8.8");
}
/// The load refuses every IPv6 pin outside of `2000::/3`, and in it the documentation block
/// `3fff::/20`.
#[test]
fn allowlist_ipv6_outside_the_public_space_rejected() {
    for pin in [
        "fec0::1",
        "5f00::1",
        "64:ff9b:1::a00:1",
        "100:0:0:1::1",
        "4000::1",
        "3fff::1",
    ] {
        assert_pin_rejected_as_non_public(pin);
    }
}

// Layer 1 (the load): public addresses that are accepted.
#[test]
fn allowlist_public_ipv4_pin_accepted() {
    assert_pin_accepted("8.8.8.8");
}
#[test]
fn allowlist_public_ipv6_pin_accepted() {
    assert_pin_accepted("2001:4860:4860::8888");
}
#[test]
fn allowlist_v4_mapped_public_accepted() {
    assert_pin_accepted("::ffff:8.8.8.8");
}

// A host that is an IP address.
#[test]
fn allowlist_host_private_literal_rejected() {
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["host"] = serde_json::json!("127.0.0.1");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, bad_entry("host", &not_public("127.0.0.1", "host")));
}

#[test]
fn allowlist_host_public_literal_accepted() {
    // The same policy with two hosts: 127.0.0.1 is refused, 8.8.8.8 is accepted.
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();

    v["network"]["allowlist"][0]["host"] = serde_json::json!("127.0.0.1");
    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, bad_entry("host", &not_public("127.0.0.1", "host")));

    v["network"]["allowlist"][0]["host"] = serde_json::json!("8.8.8.8");
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "host=8.8.8.8 (public IP literal) must be accepted"
    );
}

// With allow_non_public_ips addresses that are not public are accepted.
#[test]
fn allowlist_non_public_with_flag_accepted() {
    // The same policy with the pin 127.0.0.1: refused without the switch, accepted with it.
    let mut v: serde_json::Value = serde_json::from_str(POLICY_EGRESS_ANTHROPIC).unwrap();
    v["network"]["allowlist"][0]["ip_pins"] = serde_json::json!(["127.0.0.1"]);

    let err = Policy::parse(&v.to_string()).unwrap_err();
    assert_eq!(err, bad_entry("ip_pins[0]", &not_public("127.0.0.1", "IP")));

    v["network"]["allow_non_public_ips"] = serde_json::json!(true);
    assert!(
        Policy::parse(&v.to_string()).is_ok(),
        "allow_non_public_ips=true must permit 127.0.0.1"
    );
}

// is_public_routable for each class (POLICY_SPEC §4.9).
#[test]
fn is_public_routable_loopback_v4_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "127.0.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_cgn_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "100.64.1.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_this_network_v4_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "0.0.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_private_v4_10_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "10.0.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_private_v4_172_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "172.16.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_private_v4_192_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "192.168.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_link_local_v4_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "169.254.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_broadcast_v4_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "255.255.255.255".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_multicast_v4_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "224.0.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_documentation_v4_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "192.0.2.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_unspecified_v4_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "0.0.0.0".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_public_v4_true() {
    assert!(crate::policy_schema::is_public_routable(
        "8.8.8.8".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_loopback_v6_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_unique_local_v6_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "fd00::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_link_local_v6_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "fe80::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_documentation_v6_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "2001:db8::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_multicast_v6_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "ff02::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_unspecified_v6_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "::".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_mapped_loopback_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "::ffff:127.0.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_mapped_private_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "::ffff:10.0.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_mapped_multicast_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "::ffff:224.0.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_mapped_this_network_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "::ffff:0.0.0.2".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_mapped_public_true() {
    assert!(crate::policy_schema::is_public_routable(
        "::ffff:8.8.8.8".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_compatible_loopback_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "::127.0.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_compatible_this_network_false() {
    assert!(!crate::policy_schema::is_public_routable(
        "::0.0.0.2".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_compatible_public_false() {
    // No IPv4-compatible address is public, also not with a public IPv4 address in it.
    assert!(!crate::policy_schema::is_public_routable(
        "::8.8.8.8".parse().unwrap()
    ));
}

// Other special blocks.
#[test]
fn is_public_routable_benchmark_v4_false() {
    // RFC 2544: benchmarks, 198.18.0.0/15.
    assert!(!crate::policy_schema::is_public_routable(
        "198.18.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_ietf_protocol_v4_false() {
    // RFC 6890: IETF protocol assignments, 192.0.0.0/24.
    assert!(!crate::policy_schema::is_public_routable(
        "192.0.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_6to4_relay_v4_false() {
    // RFC 7526: 6to4 relay anycast, 192.88.99.0/24 (deprecated).
    assert!(!crate::policy_schema::is_public_routable(
        "192.88.99.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_reserved_future_v4_false() {
    // RFC 1112: reserved for future use, 240.0.0.0/4.
    assert!(!crate::policy_schema::is_public_routable(
        "240.0.0.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_nat64_v6_false() {
    // RFC 6052: NAT64, 64:ff9b::/96.
    assert!(!crate::policy_schema::is_public_routable(
        "64:ff9b::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_discard_v6_false() {
    // RFC 6666: discard-only, 100::/64.
    assert!(!crate::policy_schema::is_public_routable(
        "100::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_6to4_v6_false() {
    // RFC 7526: 6to4, 2002::/16 (deprecated).
    assert!(!crate::policy_schema::is_public_routable(
        "2002::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_teredo_v6_false() {
    // RFC 4380: Teredo, 2001::/32, a part of 2001::/23.
    assert!(!crate::policy_schema::is_public_routable(
        "2001::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_orchid_v2_v6_false() {
    // RFC 7343: ORCHIDv2, 2001:20::/28, a part of 2001::/23.
    assert!(!crate::policy_schema::is_public_routable(
        "2001:20::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_benchmark_v6_false() {
    // RFC 5180: benchmarks, 2001:2::/48, a part of 2001::/23.
    assert!(!crate::policy_schema::is_public_routable(
        "2001:2::1".parse().unwrap()
    ));
}

// CGN inside an IPv6 address.
#[test]
fn is_public_routable_mapped_cgn_false() {
    // An IPv4-mapped address counts as the IPv4 address that it reaches, here CGN.
    assert!(!crate::policy_schema::is_public_routable(
        "::ffff:100.64.1.1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_compatible_cgn_false() {
    // No IPv4-compatible address is public.
    assert!(!crate::policy_schema::is_public_routable(
        "::100.64.1.1".parse().unwrap()
    ));
}

// The edges of the blocks: the address before, at the edge and after.
#[test]
fn is_public_routable_benchmark_v4_boundary_just_before_true() {
    // 198.17.255.255 is just before 198.18.0.0/15.
    assert!(crate::policy_schema::is_public_routable(
        "198.17.255.255".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_benchmark_v4_boundary_just_after_true() {
    // 198.20.0.0 is just after 198.18.0.0/15.
    assert!(crate::policy_schema::is_public_routable(
        "198.20.0.0".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_ietf_v4_boundary_just_after_true() {
    // 192.0.1.0 is just after 192.0.0.0/24.
    assert!(crate::policy_schema::is_public_routable(
        "192.0.1.0".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_ietf_2001_23_boundary_just_after_true() {
    // 2001:200::1 is just after 2001::/23.
    assert!(crate::policy_schema::is_public_routable(
        "2001:200::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_cgn_boundary_just_before_true() {
    // 100.63.255.255 is just before CGN (100.64.0.0/10).
    assert!(crate::policy_schema::is_public_routable(
        "100.63.255.255".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_cgn_boundary_start_false() {
    // 100.64.0.0 is the first address of CGN.
    assert!(!crate::policy_schema::is_public_routable(
        "100.64.0.0".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_cgn_boundary_end_false() {
    // 100.127.255.255 is the last address of CGN.
    assert!(!crate::policy_schema::is_public_routable(
        "100.127.255.255".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_cgn_boundary_just_after_true() {
    // 100.128.0.0 is just after CGN.
    assert!(crate::policy_schema::is_public_routable(
        "100.128.0.0".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_this_network_boundary_end_false() {
    // 0.255.255.255 is the last address of 0.0.0.0/8 (RFC 1122, "this network").
    assert!(!crate::policy_schema::is_public_routable(
        "0.255.255.255".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_this_network_boundary_just_after_true() {
    // 1.0.0.0 is just after 0.0.0.0/8.
    assert!(crate::policy_schema::is_public_routable(
        "1.0.0.0".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_unique_local_v6_boundary_fc00_false() {
    // fc00::1 is at the beginning of fc00::/7 (unique local).
    assert!(!crate::policy_schema::is_public_routable(
        "fc00::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_link_local_v6_boundary_end_false() {
    // febf::1 is at the end of fe80::/10 (link-local).
    assert!(!crate::policy_schema::is_public_routable(
        "febf::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_site_local_v6_false() {
    // fec0::1 is site-local, outside of 2000::/3.
    assert!(!crate::policy_schema::is_public_routable(
        "fec0::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_documentation_v6_boundary_just_before_true() {
    // 2001:db7:ffff:ffff::1 is just before the documentation block 2001:db8::/32.
    assert!(crate::policy_schema::is_public_routable(
        "2001:db7:ffff:ffff::1".parse().unwrap()
    ));
}
#[test]
fn is_public_routable_documentation_v6_boundary_just_after_true() {
    // 2001:db9::1 is just after the documentation block 2001:db8::/32.
    assert!(crate::policy_schema::is_public_routable(
        "2001:db9::1".parse().unwrap()
    ));
}

/// The first and the last address of a block in CIDR form.
///
/// Fixture trap: if the address before the `/` is not the first of the block, the cell aborts, so a
/// typing error in a table shows.
fn block_bounds(cidr: &str) -> [std::net::IpAddr; 2] {
    use std::net::IpAddr;
    let (address, length) = cidr.split_once('/').expect("fixture: CIDR form");
    let address: IpAddr = address.parse().expect("fixture: an address");
    let length: u32 = length.parse().expect("fixture: a prefix length");
    let bounds = match address {
        IpAddr::V4(v4) => {
            let host_bits = 32_u32.checked_sub(length).expect("fixture: /0 to /32");
            let mask = u32::MAX.checked_shl(host_bits).unwrap_or(0);
            let base = u32::from(v4);
            [base & mask, base | !mask].map(|bits| IpAddr::V4(bits.into()))
        }
        IpAddr::V6(v6) => {
            let host_bits = 128_u32.checked_sub(length).expect("fixture: /0 to /128");
            let mask = u128::MAX.checked_shl(host_bits).unwrap_or(0);
            let base = u128::from(v6);
            [base & mask, base | !mask].map(|bits| IpAddr::V6(bits.into()))
        }
    };
    assert_eq!(
        bounds[0], address,
        "fixture: {cidr} names its first address"
    );
    bounds
}

// The blocks of the IANA registries of special-purpose IPv4 and IPv6 addresses; the first and the
// last address of each are checked. `false` where the registry does not set "Globally Reachable" to
// True. `true` only where it does and the policy does not block it: `192.0.0.0/24` and `2001::/23`
// stay blocked as a whole, and so does everything outside of `2000::/3`.
const IANA_SPECIAL_PURPOSE_BLOCKS: [(&str, bool); 51] = [
    ("0.0.0.0/8", false),
    ("0.0.0.0/32", false),
    ("10.0.0.0/8", false),
    ("100.64.0.0/10", false),
    ("127.0.0.0/8", false),
    ("169.254.0.0/16", false),
    ("172.16.0.0/12", false),
    ("192.0.0.0/24", false),
    ("192.0.0.0/29", false),
    ("192.0.0.8/32", false),
    ("192.0.0.9/32", false),
    ("192.0.0.10/32", false),
    ("192.0.0.170/32", false),
    ("192.0.0.171/32", false),
    ("192.0.2.0/24", false),
    ("192.31.196.0/24", true),
    ("192.52.193.0/24", true),
    ("192.88.99.0/24", false),
    ("192.88.99.2/32", false),
    ("192.168.0.0/16", false),
    ("192.175.48.0/24", true),
    ("198.18.0.0/15", false),
    ("198.51.100.0/24", false),
    ("203.0.113.0/24", false),
    ("240.0.0.0/4", false),
    ("255.255.255.255/32", false),
    ("::1/128", false),
    ("::/128", false),
    ("::ffff:0:0/96", false),
    ("64:ff9b::/96", false),
    ("64:ff9b:1::/48", false),
    ("100::/64", false),
    ("100:0:0:1::/64", false),
    ("2001::/23", false),
    ("2001::/32", false),
    ("2001:1::1/128", false),
    ("2001:1::2/128", false),
    ("2001:1::3/128", false),
    ("2001:2::/48", false),
    ("2001:3::/32", false),
    ("2001:4:112::/48", false),
    ("2001:10::/28", false),
    ("2001:20::/28", false),
    ("2001:30::/28", false),
    ("2001:db8::/32", false),
    ("2002::/16", false),
    ("2620:4f:8000::/48", true),
    ("3fff::/20", false),
    ("5f00::/16", false),
    ("fc00::/7", false),
    ("fe80::/10", false),
];

#[test]
fn is_public_routable_follows_the_iana_special_purpose_registries() {
    let mismatches: Vec<String> = IANA_SPECIAL_PURPOSE_BLOCKS
        .iter()
        .flat_map(|&(cidr, public)| block_bounds(cidr).map(|ip| (cidr, ip, public)))
        .filter(|&(_, ip, public)| crate::policy_schema::is_public_routable(ip) != public)
        .map(|(cidr, ip, public)| format!("{cidr}: {ip} expected {public}"))
        .collect();
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}

// The edges of the public IPv6 space: `2000::/3` and the blocks in it that are blocked, each with
// the address before and after. An IPv4-mapped address counts as the IPv4 address that it reaches.
// An IPv4-compatible one and everything outside of `2000::/3` is not public, also not with a public
// IPv4 address in it.
const PUBLIC_IPV6_SPACE_EDGES: [(&str, bool); 33] = [
    ("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
    ("2000::", true),
    ("3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
    ("4000::", false),
    ("2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
    ("2001::", false),
    ("2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", false),
    ("2001:200::", true),
    ("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", true),
    ("2001:db8::", false),
    ("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", false),
    ("2001:db9::", true),
    ("2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
    ("2002::", false),
    ("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
    ("2003::", true),
    ("3fff::", false),
    ("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", false),
    ("3fff:1000::", true),
    ("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
    ("::ffff:8.8.8.8", true),
    ("::ffff:10.0.0.1", false),
    ("::fffe:808:808", false),
    ("::1:ffff:808:808", false),
    ("::8.8.8.8", false),
    ("::127.0.0.1", false),
    ("fec0::", false),
    ("feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
    ("ff00::", false),
    ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
    ("64:ff9b::808:808", false),
    ("2002:808:808::", false),
    ("2001:0:808:808::", false),
];

#[test]
fn is_public_routable_at_the_edges_of_the_public_ipv6_space() {
    let mismatches: Vec<String> = PUBLIC_IPV6_SPACE_EDGES
        .iter()
        .filter(|&&(address, public)| {
            let ip: std::net::IpAddr = address.parse().expect("fixture: an address");
            crate::policy_schema::is_public_routable(ip) != public
        })
        .map(|(address, public)| format!("{address} expected {public}"))
        .collect();
    assert!(mismatches.is_empty(), "{mismatches:#?}");
}
