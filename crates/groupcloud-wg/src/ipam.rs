use std::collections::HashSet;
use std::net::Ipv4Addr;

use groupcloud_types::NodeRole;

use crate::WgError;

/// Represents an IPv4 `/16` `WireGuard` subnet (e.g. `10.200.0.0/16` or `10.201.0.0/16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet16 {
    pub octet1: u8,
    pub octet2: u8,
}

impl Subnet16 {
    /// Parses a canonical `<a.b.0.0/16>` CIDR string.
    pub fn parse(cidr: &str) -> Result<Self, WgError> {
        parse_ipv4_slash16(cidr)
    }

    /// Returns the CIDR string (e.g. `10.200.0.0/16`).
    pub fn cidr(&self) -> String {
        format!("{}.{}.0.0/16", self.octet1, self.octet2)
    }

    /// Returns true if `ip` belongs to this `/16` subnet.
    pub const fn contains(&self, ip: Ipv4Addr) -> bool {
        let [a, b, _, _] = ip.octets();
        a == self.octet1 && b == self.octet2
    }

    /// Allocates the next free IPv4 address for a cluster node.
    ///
    /// - Control planes allocate in `a.b.0.1..=a.b.0.254` (predictable CP addresses).
    /// - Workers allocate in `a.b.1.1..=a.b.254.254`.
    pub fn allocate_node_ip(
        &self,
        role: NodeRole,
        used: &HashSet<Ipv4Addr>,
    ) -> Result<Ipv4Addr, WgError> {
        match role {
            NodeRole::ControlPlane => {
                for host in 1u8..=254u8 {
                    let candidate = Ipv4Addr::new(self.octet1, self.octet2, 0, host);
                    if !used.contains(&candidate) {
                        return Ok(candidate);
                    }
                }
            }
            NodeRole::Worker => {
                for third in 1u8..=254u8 {
                    for fourth in 1u8..=254u8 {
                        let candidate = Ipv4Addr::new(self.octet1, self.octet2, third, fourth);
                        if !used.contains(&candidate) {
                            return Ok(candidate);
                        }
                    }
                }
            }
        }
        Err(WgError::SubnetExhausted(self.cidr()))
    }

    /// Allocates the next free IPv4 address for an optional member `WireGuard` device
    /// in `a.b.0.1..=a.b.254.254`.
    pub fn allocate_member_ip(&self, used: &HashSet<Ipv4Addr>) -> Result<Ipv4Addr, WgError> {
        for third in 0u8..=254u8 {
            for fourth in 1u8..=254u8 {
                let candidate = Ipv4Addr::new(self.octet1, self.octet2, third, fourth);
                if !used.contains(&candidate) {
                    return Ok(candidate);
                }
            }
        }
        Err(WgError::SubnetExhausted(self.cidr()))
    }
}

/// Parses an IPv4 `/16` CIDR string (e.g. `10.200.0.0/16`).
pub fn parse_ipv4_slash16(cidr: &str) -> Result<Subnet16, WgError> {
    let trimmed = cidr.trim();
    let Some((ip_part, prefix_part)) = trimmed.split_once('/') else {
        return Err(WgError::InvalidSubnet(cidr.to_string()));
    };
    if prefix_part != "16" {
        return Err(WgError::InvalidSubnet(cidr.to_string()));
    }
    let ip: Ipv4Addr = ip_part
        .parse()
        .map_err(|_| WgError::InvalidSubnet(cidr.to_string()))?;
    let [a, b, c, d] = ip.octets();
    if c != 0 || d != 0 {
        return Err(WgError::InvalidSubnet(cidr.to_string()));
    }
    Ok(Subnet16 {
        octet1: a,
        octet2: b,
    })
}
