// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::address::{Cidr, IpVersion};
use crate::model::Route;

use super::{parse_ip, strip_zone};

/// Parses `netstat -rn -f inet` or `netstat -rn -f inet6` routing tables.
///
/// `default` becomes a `/0` destination. Abbreviated IPv4 destinations such as
/// `127`, `169.254` or `192.168.0` are padded with zero octets and use the
/// implicit classful prefix length (`/8`, `/16`, `/24`) unless the line carries
/// an explicit `/prefix`. Interface-scope suffixes (`%en0`, `%utun0`) are
/// stripped from destinations and gateways. `link#N` and MAC gateways are
/// reported as `None`.
pub fn parse_routes(text: &str, family: IpVersion) -> Vec<Route> {
    let mut routes = Vec::new();
    for line in text.lines() {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if tokens.len() < 4 {
            continue;
        }
        let Some(destination) = parse_destination(tokens[0], family) else {
            continue;
        };
        let gateway = parse_ip(tokens[1])
            .filter(|address| IpVersion::of(*address) == family && !address.is_unspecified());
        let interface = tokens[3];
        let route = Route {
            family,
            destination,
            gateway,
            interface: interface.to_string(),
            metric: None,
            scope: None,
        };
        if !routes.contains(&route) {
            routes.push(route);
        }
    }
    routes
}

fn parse_destination(token: &str, family: IpVersion) -> Option<Cidr> {
    if token == "default" {
        let address = match family {
            IpVersion::V4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpVersion::V6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        return Cidr::new(address, 0).ok();
    }
    let (host, explicit_prefix) = match token.split_once('/') {
        Some((host, prefix)) => (host, Some(prefix.parse::<u8>().ok()?)),
        None => (token, None),
    };
    let host = strip_zone(host);
    match family {
        IpVersion::V4 => {
            let parts = host.split('.').collect::<Vec<_>>();
            if parts.is_empty() || parts.len() > 4 {
                return None;
            }
            let mut octets = [0u8; 4];
            for (index, part) in parts.iter().enumerate() {
                if part.is_empty() {
                    return None;
                }
                octets[index] = part.parse::<u8>().ok()?;
            }
            let prefix = explicit_prefix.unwrap_or((parts.len() * 8) as u8);
            Cidr::new(IpAddr::V4(Ipv4Addr::from(octets)), prefix).ok()
        }
        IpVersion::V6 => {
            let address = host.parse::<Ipv6Addr>().ok()?;
            let prefix = explicit_prefix.unwrap_or(128);
            Cidr::new(IpAddr::V6(address), prefix).ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IPV4: &str = "Routing tables\n\
\n\
Internet:\n\
Destination        Gateway            Flags               Netif Expire\n\
default            192.168.0.1        UGScg                 en0       \n\
127                127.0.0.1          UCS                   lo0       \n\
127.0.0.1          127.0.0.1          UH                    lo0       \n\
169.254            link#11            UCS                   en0      !\n\
192.168.0          link#11            UCS                   en0      !\n\
192.168.0.1/32     link#11            UCS                   en0      !\n\
192.168.0.1        18:b0:a4:e4:9f:58  UHLWIir               en0   1189\n\
224.0.0/4          link#11            UmCS                  en0      !\n\
";

    const IPV6: &str = "Routing tables\n\
\n\
Internet6:\n\
Destination                             Gateway                                 Flags               Netif Expire\n\
default                                 fe80::%utun0                            UGcIg               utun0       \n\
default                                 fe80::%utun1                            UGcIg               utun1       \n\
::1                                     ::1                                     UHL                   lo0       \n\
fe80::%lo0/64                           fe80::1%lo0                             UcI                   lo0       \n\
fe80::1%lo0                             link#1                                  UHLI                  lo0       \n\
fe80::1c94:cd14:7107:8b79%en0           be:8f:4f:8a:4d:c7                       UHLWIi                en0       \n\
ff00::/8                                ::1                                     UmCI                  lo0       \n\
ff00::/8                                link#11                                 UmCI                  en0       \n";

    #[test]
    fn parses_ipv4_routes_with_abbreviations_and_l2_gateways() {
        let routes = parse_routes(IPV4, IpVersion::V4);
        assert_eq!(routes.len(), 7);

        let default = routes
            .iter()
            .find(|route| route.is_default())
            .expect("default");
        assert_eq!(default.gateway, Some("192.168.0.1".parse().unwrap()));
        assert_eq!(default.interface, "en0");
        assert_eq!(default.metric, None);

        let loopback_net = routes
            .iter()
            .find(|route| route.destination.to_string() == "127.0.0.0/8")
            .expect("127/8");
        assert_eq!(loopback_net.gateway, Some("127.0.0.1".parse().unwrap()));

        let link_net = routes
            .iter()
            .find(|route| route.destination.to_string() == "192.168.0.0/24")
            .expect("192.168.0/24");
        assert_eq!(link_net.gateway, None);

        let host_route = routes
            .iter()
            .find(|route| route.destination.to_string() == "192.168.0.1/32")
            .expect("host");
        assert_eq!(host_route.gateway, None);
        assert_eq!(host_route.interface, "en0");
    }

    #[test]
    fn parses_ipv6_routes_skipping_zones_and_l2_gateways() {
        let routes = parse_routes(IPV6, IpVersion::V6);
        assert_eq!(routes.len(), 8);

        let defaults = routes
            .iter()
            .filter(|route| route.family == IpVersion::V6 && route.is_default())
            .collect::<Vec<_>>();
        assert_eq!(defaults.len(), 2);
        assert_eq!(defaults[0].gateway, Some("fe80::".parse().unwrap()));
        assert_eq!(defaults[0].interface, "utun0");

        let link_local = routes
            .iter()
            .find(|route| route.destination.to_string() == "fe80::/64")
            .expect("fe80::/64");
        assert_eq!(link_local.gateway, Some("fe80::1".parse().unwrap()));
        assert_eq!(link_local.interface, "lo0");

        let multicast = routes
            .iter()
            .find(|route| route.destination.to_string() == "ff00::/8" && route.interface == "en0")
            .expect("multicast");
        assert_eq!(multicast.gateway, None);

        let neighbor_route = routes
            .iter()
            .find(|route| route.destination.to_string() == "fe80::1c94:cd14:7107:8b79/128")
            .expect("neighbor host route");
        assert_eq!(neighbor_route.gateway, None);
        assert_eq!(neighbor_route.interface, "en0");
    }
}
