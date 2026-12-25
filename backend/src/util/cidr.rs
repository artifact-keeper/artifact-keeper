//! CIDR ranges, for the settings and middleware that match client addresses.

use std::net::IpAddr;

/// A parsed CIDR range used for IP-based rate-limit exemption (#969).
///
/// Stored as `(network, prefix_len)` so the membership check is a constant-
/// time bitmask compare, no allocations. Supports both IPv4 and IPv6.
#[derive(Debug, Clone, Copy)]
pub struct CidrRange {
    network: IpAddr,
    pub(crate) prefix_len: u8,
}

impl CidrRange {
    /// Parse a CIDR string of the form `"10.0.0.0/8"` or `"fc00::/7"`.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr_str, prefix_str) = s
            .split_once('/')
            .ok_or_else(|| format!("missing '/' in CIDR: {}", s))?;
        let network: IpAddr = addr_str
            .parse()
            .map_err(|e| format!("invalid IP '{}': {}", addr_str, e))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .map_err(|e| format!("invalid prefix length '{}': {}", prefix_str, e))?;
        let max_prefix = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max_prefix {
            return Err(format!(
                "prefix length {} exceeds maximum {} for {}",
                prefix_len, max_prefix, addr_str
            ));
        }
        Ok(Self {
            network,
            prefix_len,
        })
    }

    /// Whether `ip` falls within this CIDR range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let net_bits = u32::from(net);
                let ip_bits = u32::from(ip);
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    u32::MAX
                        .checked_shl(32 - self.prefix_len as u32)
                        .unwrap_or(0)
                };
                (net_bits & mask) == (ip_bits & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let net_bits = u128::from(net);
                let ip_bits = u128::from(ip);
                let mask = if self.prefix_len == 0 {
                    0
                } else {
                    u128::MAX
                        .checked_shl(128 - self.prefix_len as u32)
                        .unwrap_or(0)
                };
                (net_bits & mask) == (ip_bits & mask)
            }
            // Mixed family: a v4 CIDR never contains a v6 address (and
            // vice versa). Operators wanting to cover both must list both.
            _ => false,
        }
    }
}
