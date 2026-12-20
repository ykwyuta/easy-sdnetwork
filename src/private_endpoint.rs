//! Service addresses reserved inside the default overlay prefix.

use netsim_core::Ipv4Cidr;
use std::net::Ipv4Addr;

pub(crate) fn is_service_ip(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    (a, b, c) == (100, 127, 255) && d != 0 && d != 255
}

/// A wider subnet route must not claim individual service addresses.
pub(crate) fn route_matches(route: &Ipv4Cidr, ip: Ipv4Addr) -> bool {
    (!is_service_ip(ip) || route.prefix == 32) && route.contains(ip)
}
