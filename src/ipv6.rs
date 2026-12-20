use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

pub const PREFIX: Ipv6Addr = Ipv6Addr::new(0xfd31, 0x6573, 0x646e, 1, 0, 0, 0, 0);

pub fn node_address(v4: Ipv4Addr) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(PREFIX) | u128::from(u32::from(v4)))
}

pub(crate) fn exit_destination(ip: IpAddr, prefix: netsim_core::Ipv4Cidr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !prefix.contains(v4)
                && !crate::private_endpoint::is_service_ip(v4)
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
                && v4.octets()[0] != 0
        }
        IpAddr::V6(v6) => {
            !Cidr6 {
                addr: PREFIX,
                prefix: 64,
            }
            .contains(v6)
                && v6.to_ipv4().is_none()
                && !v6.is_loopback()
                && !v6.is_unicast_link_local()
                && !v6.is_multicast()
                && !v6.is_unspecified()
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct Cidr6 {
    pub addr: Ipv6Addr,
    pub prefix: u8,
}

impl Cidr6 {
    fn mask(self) -> u128 {
        u128::MAX
            .checked_shl(128 - u32::from(self.prefix.min(128)))
            .unwrap_or(0)
    }

    pub fn contains(self, ip: Ipv6Addr) -> bool {
        u128::from(self.addr) & self.mask() == u128::from(ip) & self.mask()
    }
}

impl FromStr for Cidr6 {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        let (addr, prefix) = s.split_once('/').unwrap_or((s, "128"));
        let prefix = prefix.parse()?;
        anyhow::ensure!(prefix <= 128, "IPv6 プレフィックスが範囲外です");
        let mut cidr = Self {
            addr: addr.parse()?,
            prefix,
        };
        cidr.addr = Ipv6Addr::from(u128::from(cidr.addr) & cidr.mask());
        Ok(cidr)
    }
}
