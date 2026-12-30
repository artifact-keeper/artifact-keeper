//! Outbound-address decisions: which IP addresses the server refuses to
//! connect to on behalf of a URL somebody configured (webhooks, upstreams,
//! peers, scanners), and CIDR membership for the operator's allowlist.
//!
//! [`classify_ipv4`] and [`classify_ipv6`] sort an address into one of three
//! classes. The backend supplies the one thing that is not a property of the
//! address: whether the operator has opted a private address back in.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Cloud-provider metadata addresses outside RFC 1918 and link-local. The
/// Alibaba address is inside the carrier-grade NAT range; it stays refused
/// even when an operator allowlists a range containing it.
pub const CLOUD_METADATA_IPV4: [[u8; 4]; 2] = [
    [192, 0, 0, 192],     // Oracle Cloud Infrastructure
    [100, 100, 100, 200], // Alibaba Cloud
];

/// IPv6 cloud-metadata endpoints, refused in every context: AWS EC2 IMDS,
/// `fd00:ec2::254`. The IPv4 equivalents are [`CLOUD_METADATA_IPV4`] and
/// [`is_hard_blocked_ipv4`].
///
/// It needs a rule of its own because it sits inside the unique-local range
/// `fc00::/7`, which the backend's `TrustedInternal` context permits (the IPv6
/// equivalent of RFC 1918, where internal services legitimately live). The
/// rule keeps an operator-configured endpoint, such as the scanner adapter
/// (#2389) or a per-repository egress proxy (#2469), off the metadata service
/// over IPv6 as over IPv4.
pub const CLOUD_METADATA_IPV6: [[u16; 8]; 1] = [[0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]];

/// What an outbound connection to an address is subject to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outbound {
    /// Never connected to: loopback, link-local, unspecified, broadcast and
    /// cloud metadata. No setting relaxes it.
    Refused,
    /// A private address (RFC 1918, carrier-grade NAT, IPv6 unique-local,
    /// local-use NAT64): refused unless the operator has opted it in. Carries
    /// the address the allowlist is asked about, which for an IPv4 address
    /// written inside an IPv6 one is the IPv4 address.
    Private(IpAddr),
    /// No rule here refuses it.
    Open,
}

impl Outbound {
    /// Whether the connection is refused. `private_allowed` is asked only
    /// for a [`Outbound::Private`] address.
    pub fn is_blocked(self, private_allowed: impl FnOnce(IpAddr) -> bool) -> bool {
        match self {
            Outbound::Refused => true,
            Outbound::Private(ip) => !private_allowed(ip),
            Outbound::Open => false,
        }
    }
}

/// True when `v4` is in the carrier-grade NAT range `100.64.0.0/10`
/// (RFC 6598).
pub fn is_cgnat_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 100 && (octets[1] & 0xc0) == 0x40
}

/// Addresses refused whatever the allowlist says: loopback, link-local,
/// unspecified, broadcast and cloud metadata.
pub fn is_hard_blocked_ipv4(v4: Ipv4Addr) -> bool {
    if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() {
        return true;
    }
    let octets = v4.octets();
    let mut i = 0;
    while i < CLOUD_METADATA_IPV4.len() {
        if CLOUD_METADATA_IPV4[i] == octets {
            return true;
        }
        i += 1;
    }
    false
}

/// Classify an IPv4 address. The hard refusals come first, so no allowlist
/// entry reaches a metadata address or loopback.
pub fn classify_ipv4(v4: Ipv4Addr) -> Outbound {
    if is_hard_blocked_ipv4(v4) {
        return Outbound::Refused;
    }
    if v4.is_private() || is_cgnat_ipv4(v4) {
        return Outbound::Private(IpAddr::V4(v4));
    }
    Outbound::Open
}

/// True for an IPv6 cloud-metadata address.
pub fn is_hard_blocked_ipv6(v6: Ipv6Addr) -> bool {
    let segments = v6.segments();
    let mut i = 0;
    while i < CLOUD_METADATA_IPV6.len() {
        if CLOUD_METADATA_IPV6[i] == segments {
            return true;
        }
        i += 1;
    }
    false
}

/// Classify an IPv6 address.
///
/// The address's own properties come first, so `::1` is loopback before the
/// IPv4-compatible reading sees it as `0.0.0.1`. An IPv4 address written
/// inside an IPv6 one (NAT64 well-known prefix `64:ff9b::/96`, IPv4-mapped
/// `::ffff:a.b.c.d`, IPv4-compatible `::a.b.c.d`) gets the IPv4 answer, so
/// the IPv4 rules cannot be sidestepped by the spelling.
pub fn classify_ipv6(v6: Ipv6Addr) -> Outbound {
    if v6.is_loopback() || v6.is_unspecified() {
        return Outbound::Refused;
    }
    if is_hard_blocked_ipv6(v6) {
        return Outbound::Refused;
    }
    let segs = v6.segments();
    // Link-local, fe80::/10.
    if segs[0] & 0xffc0 == 0xfe80 {
        return Outbound::Refused;
    }
    // Unique-local, fc00::/7: the IPv6 equivalent of RFC 1918.
    if segs[0] & 0xfe00 == 0xfc00 {
        return Outbound::Private(IpAddr::V6(v6));
    }
    // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052): the last 32 bits are
    // an IPv4 address a gateway translates to.
    if segs[0] == 0x64
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let v4 = Ipv4Addr::from(((segs[6] as u32) << 16) | segs[7] as u32);
        return classify_ipv4(v4);
    }
    // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215): site-chosen
    // translations, treated as private.
    if segs[0] == 0x64 && segs[1] == 0xff9b && segs[2] == 1 {
        return Outbound::Private(IpAddr::V6(v6));
    }
    if let Some(v4) = v6.to_ipv4_mapped() {
        return classify_ipv4(v4);
    }
    if let Some(v4) = v6.to_ipv4() {
        return classify_ipv4(v4);
    }
    Outbound::Open
}

/// Whether `ip` is inside `net/prefix`. A prefix longer than the address
/// (over 32) matches nothing.
pub fn ipv4_in_prefix(net: Ipv4Addr, ip: Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 32 {
        return false;
    }
    let mask: u32 = u32::MAX << (32 - prefix as u32);
    (u32::from(net) & mask) == (u32::from(ip) & mask)
}

/// Whether `ip` is inside `net/prefix`. A prefix over 128 matches nothing.
pub fn ipv6_in_prefix(net: Ipv6Addr, ip: Ipv6Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 128 {
        return false;
    }
    let mask: u128 = u128::MAX << (128 - prefix as u32);
    (u128::from(net) & mask) == (u128::from(ip) & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spot_checks() {
        assert_eq!(
            classify_ipv4(Ipv4Addr::new(127, 0, 0, 1)),
            Outbound::Refused
        );
        assert_eq!(
            classify_ipv4(Ipv4Addr::new(169, 254, 169, 254)),
            Outbound::Refused
        );
        assert_eq!(
            classify_ipv4(Ipv4Addr::new(100, 100, 100, 200)),
            Outbound::Refused
        );
        assert!(matches!(
            classify_ipv4(Ipv4Addr::new(10, 1, 2, 3)),
            Outbound::Private(_)
        ));
        assert_eq!(classify_ipv4(Ipv4Addr::new(8, 8, 8, 8)), Outbound::Open);
        assert_eq!(
            classify_ipv6("::ffff:127.0.0.1".parse().unwrap()),
            Outbound::Refused
        );
        assert_eq!(
            classify_ipv6("64:ff9b::a9fe:a9fe".parse().unwrap()),
            Outbound::Refused
        );
        assert_eq!(
            classify_ipv6("fd00:ec2::254".parse().unwrap()),
            Outbound::Refused
        );
        assert_eq!(
            classify_ipv6("2606:4700::1111".parse().unwrap()),
            Outbound::Open
        );
        assert!(ipv4_in_prefix(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(10, 255, 0, 1),
            8
        ));
        assert!(!ipv4_in_prefix(
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(11, 0, 0, 1),
            8
        ));
    }
}

/// The unwind bound of 17 on the classification harnesses covers the
/// longest loop they reach: comparing an address's 16 bytes against a
/// metadata address.
#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_v4() -> Ipv4Addr {
        Ipv4Addr::from(kani::any::<u32>())
    }

    fn any_v6() -> Ipv6Addr {
        Ipv6Addr::from(kani::any::<u128>())
    }

    /// The hard refusals as numeric ranges, written without the standard
    /// library's predicates.
    fn spec_refused_v4(a: u32) -> bool {
        a >> 24 == 127                      // 127.0.0.0/8 loopback
            || a >> 16 == 0xa9fe            // 169.254.0.0/16 link-local, metadata
            || a == 0                       // 0.0.0.0
            || a == u32::MAX                // 255.255.255.255
            || a == 0xc000_00c0             // 192.0.0.192
            || a == 0x6464_64c8 // 100.100.100.200
    }

    /// The private ranges as numeric ranges.
    fn spec_private_v4(a: u32) -> bool {
        a >> 24 == 10                       // 10.0.0.0/8
            || a >> 20 == 0xac1             // 172.16.0.0/12
            || a >> 16 == 0xc0a8            // 192.168.0.0/16
            || a >> 22 == 0x191 // 100.64.0.0/10
    }

    /// Every IPv4 address lands in the class the ranges say, over all 2^32.
    #[kani::proof]
    #[kani::unwind(17)]
    fn ipv4_classes_are_the_documented_ranges() {
        let raw: u32 = kani::any();
        let v4 = Ipv4Addr::from(raw);
        let class = classify_ipv4(v4);
        if spec_refused_v4(raw) {
            assert_eq!(class, Outbound::Refused);
        } else if spec_private_v4(raw) {
            assert_eq!(class, Outbound::Private(IpAddr::V4(v4)));
        } else {
            assert_eq!(class, Outbound::Open);
        }
        kani::cover!(raw == 0x6464_64c8, "metadata inside carrier-grade NAT");
        kani::cover!(spec_private_v4(raw) && !spec_refused_v4(raw));
        kani::cover!(class == Outbound::Open);
    }

    /// No allowlist answer opens a hard-refused address, and an address is
    /// connected to without asking only when it is open.
    #[kani::proof]
    #[kani::unwind(17)]
    fn the_allowlist_never_opens_a_refused_address() {
        let raw: u32 = kani::any();
        let class = classify_ipv4(Ipv4Addr::from(raw));
        let allowed: bool = kani::any();
        let blocked = class.is_blocked(|_| allowed);
        if spec_refused_v4(raw) {
            assert!(blocked);
        }
        if spec_private_v4(raw) && !allowed {
            assert!(blocked);
        }
        if !blocked {
            assert!(class == Outbound::Open || allowed);
        }
        kani::cover!(spec_refused_v4(raw) && allowed);
        kani::cover!(!blocked && allowed && spec_private_v4(raw));
    }

    /// An IPv4 address written inside an IPv6 one gets the IPv4 answer:
    /// IPv4-mapped, the NAT64 well-known prefix and IPv4-compatible, for
    /// every IPv4 address.
    #[kani::proof]
    #[kani::unwind(17)]
    fn ipv4_inside_ipv6_gets_the_ipv4_answer() {
        let raw: u32 = kani::any();
        let v4 = Ipv4Addr::from(raw);
        let expected = classify_ipv4(v4);
        let hi = (raw >> 16) as u16;
        let lo = raw as u16;

        let mapped = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, hi, lo);
        assert_eq!(classify_ipv6(mapped), expected);

        let nat64 = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, hi, lo);
        assert_eq!(classify_ipv6(nat64), expected);

        // IPv4-compatible `::a.b.c.d`. `::` and `::1` are IPv6's own
        // unspecified and loopback addresses and are refused as such.
        let compatible = Ipv6Addr::new(0, 0, 0, 0, 0, 0, hi, lo);
        if raw > 1 {
            assert_eq!(classify_ipv6(compatible), expected);
        } else {
            assert_eq!(classify_ipv6(compatible), Outbound::Refused);
        }
        kani::cover!(expected == Outbound::Refused && raw > 1);
        kani::cover!(expected == Outbound::Open);
        kani::cover!(raw == 1);
    }

    /// IPv6's own refusals: loopback, unspecified, link-local `fe80::/10`
    /// and the metadata address are refused; unique-local `fc00::/7` and the
    /// local-use NAT64 prefix need the allowlist, and are asked about the
    /// IPv6 address itself.
    #[kani::proof]
    #[kani::unwind(17)]
    fn ipv6_own_ranges() {
        let v6 = any_v6();
        let raw = u128::from(v6);
        let class = classify_ipv6(v6);
        if raw == 0 || raw == 1 {
            assert_eq!(class, Outbound::Refused);
        }
        if raw >> 118 == 0x3fa {
            // fe80::/10
            assert_eq!(class, Outbound::Refused);
        }
        if raw == 0xfd00_0ec2_0000_0000_0000_0000_0000_0254 {
            assert_eq!(class, Outbound::Refused);
        } else if raw >> 121 == 0x7e {
            // fc00::/7
            assert_eq!(class, Outbound::Private(IpAddr::V6(v6)));
        }
        if raw >> 80 == 0x0064_ff9b_0001 {
            // 64:ff9b:1::/48
            assert_eq!(class, Outbound::Private(IpAddr::V6(v6)));
        }
        kani::cover!(raw >> 118 == 0x3fa);
        kani::cover!(raw >> 121 == 0x7e && class != Outbound::Refused);
        kani::cover!(class == Outbound::Open);
    }

    /// Nothing is refused or held back by accident: an IPv6 address outside
    /// every range named above, carrying no IPv4 address, is open.
    #[kani::proof]
    #[kani::unwind(17)]
    fn ipv6_outside_the_named_ranges_is_open() {
        let v6 = any_v6();
        let raw = u128::from(v6);
        // The hypothesis: none of the ranges the rules name.
        kani::assume(raw >> 32 != 0); // not ::/96 (unspecified, loopback, IPv4-compatible)
        kani::assume(raw >> 32 != 0xffff); // not IPv4-mapped
        kani::assume(raw >> 118 != 0x3fa); // not link-local
        kani::assume(raw >> 121 != 0x7e); // not unique-local (the metadata address is inside)
        kani::assume(raw >> 32 != 0x0064_ff9b_0000_0000_0000_0000); // not NAT64 well-known
        kani::assume(raw >> 80 != 0x0064_ff9b_0001); // not NAT64 local-use
        assert_eq!(classify_ipv6(v6), Outbound::Open);
        kani::cover!(raw >> 112 == 0x2606, "a global unicast address");
    }

    /// CIDR membership is: the top `prefix` bits agree. For every network,
    /// address and prefix, with no panic for any prefix byte.
    #[kani::proof]
    #[kani::unwind(1)]
    fn ipv4_prefix_membership_is_exact() {
        let net: u32 = kani::any();
        let ip: u32 = kani::any();
        let prefix: u8 = kani::any();
        let got = ipv4_in_prefix(Ipv4Addr::from(net), Ipv4Addr::from(ip), prefix);
        let expected = if prefix == 0 {
            true
        } else if prefix > 32 {
            false
        } else {
            // Shift both down so only the top `prefix` bits remain.
            ((net ^ ip) as u64) >> (32 - prefix as u64) == 0
        };
        assert_eq!(got, expected);
        if prefix == 32 {
            assert_eq!(got, net == ip);
        }
        if net == ip && prefix <= 32 {
            assert!(got);
        }
        kani::cover!(got && prefix == 12 && net != ip);
        kani::cover!(!got && prefix == 1);
        kani::cover!(prefix == 255);
    }

    /// The same for IPv6.
    #[kani::proof]
    #[kani::unwind(1)]
    fn ipv6_prefix_membership_is_exact() {
        let net: u128 = kani::any();
        let ip: u128 = kani::any();
        let prefix: u8 = kani::any();
        let got = ipv6_in_prefix(Ipv6Addr::from(net), Ipv6Addr::from(ip), prefix);
        let diff = net ^ ip;
        let expected = if prefix == 0 {
            true
        } else if prefix > 128 {
            false
        } else if prefix == 128 {
            diff == 0
        } else {
            diff >> (128 - prefix as u32) == 0
        };
        assert_eq!(got, expected);
        kani::cover!(got && prefix == 64 && net != ip);
        kani::cover!(!got && prefix == 127);
        kani::cover!(prefix == 129);
    }

    /// A wider prefix contains everything a narrower one does.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_shorter_prefix_contains_a_longer_one() {
        let net = any_v4();
        let ip = any_v4();
        let long: u8 = kani::any();
        let short: u8 = kani::any();
        // The hypothesis: both are real prefix lengths, `short` the wider.
        kani::assume(short <= long && long <= 32);
        if ipv4_in_prefix(net, ip, long) {
            assert!(ipv4_in_prefix(net, ip, short));
        }
        kani::cover!(ipv4_in_prefix(net, ip, short) && !ipv4_in_prefix(net, ip, long));
    }
}
