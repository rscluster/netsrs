// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::address::Cidr;
use crate::error::Result;
use crate::model::Route;

use super::json::Json;
use super::{parse_document, parse_family, parse_ip, text_field};

/// Parses the JSON emitted by `Get-NetRoute` for the active store.
pub fn parse_routes(text: &str) -> Result<Vec<Route>> {
    let root = parse_document(text)?;
    let mut routes = Vec::new();
    for item in root.items() {
        let Some(family) = item
            .get("family")
            .and_then(Json::as_str)
            .and_then(parse_family)
        else {
            continue;
        };
        let Some(destination) = item
            .get("destination")
            .and_then(Json::as_str)
            .and_then(|value| Cidr::parse(value).ok())
        else {
            continue;
        };
        if destination.family() != family {
            continue;
        }
        let gateway = item
            .get("nexthop")
            .and_then(Json::as_str)
            .and_then(parse_ip)
            .filter(|address| !address.is_unspecified());
        let interface = text_field(item, "alias").unwrap_or_default();
        if interface.is_empty() {
            continue;
        }
        let route_metric = item.get("metric").and_then(Json::as_u32);
        let interface_metric = item.get("ifmetric").and_then(Json::as_u32);
        let metric = match (route_metric, interface_metric) {
            (Some(left), Some(right)) => Some(left.saturating_add(right)),
            (Some(value), None) | (None, Some(value)) => Some(value),
            (None, None) => None,
        };
        let route = Route {
            family,
            destination,
            gateway,
            interface,
            metric,
            scope: None,
        };
        if !routes.contains(&route) {
            routes.push(route);
        }
    }
    routes.sort_by(|left, right| {
        left.family
            .as_str()
            .cmp(right.family.as_str())
            .then_with(|| {
                left.destination
                    .to_string()
                    .cmp(&right.destination.to_string())
            })
            .then_with(|| left.metric.cmp(&right.metric))
            .then_with(|| left.interface.cmp(&right.interface))
    });
    Ok(routes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::IpVersion;

    const SAMPLE: &str = r#"[
        {"family":"IPv4","destination":"0.0.0.0/0","nexthop":"192.168.122.1","alias":"Ethernet","metric":0,"ifmetric":25,"protocol":"NetMgmt","state":"Alive","index":10},
        {"family":"IPv4","destination":"192.168.122.0/24","nexthop":"0.0.0.0","alias":"Ethernet","metric":256,"ifmetric":25,"protocol":"Local","state":"Alive","index":10},
        {"family":"IPv6","destination":"fe80::/64","nexthop":"::","alias":"Ethernet","metric":256,"ifmetric":25,"protocol":"NetMgmt","state":"Alive","index":10},
        {"family":"IPv6","destination":"::1/128","nexthop":"::1","alias":"Loopback Pseudo-Interface 1","metric":256,"ifmetric":75,"protocol":"Local","state":"Alive","index":1},
        {"family":"IPv4","destination":"not-a-cidr","nexthop":"0.0.0.0","alias":"Ethernet","metric":1,"ifmetric":1}
    ]"#;

    #[test]
    fn parses_routes_and_combines_metrics() {
        let routes = parse_routes(SAMPLE).expect("parse");
        assert_eq!(routes.len(), 4);
        let default = routes
            .iter()
            .find(|route| route.family == IpVersion::V4 && route.is_default())
            .expect("default");
        assert_eq!(default.gateway, Some("192.168.122.1".parse().unwrap()));
        assert_eq!(default.interface, "Ethernet");
        assert_eq!(default.metric, Some(25));
        assert_eq!(default.scope, None);

        let on_link = routes
            .iter()
            .find(|route| route.destination.to_string() == "192.168.122.0/24")
            .expect("on-link");
        assert_eq!(on_link.gateway, None);

        let loopback = routes
            .iter()
            .find(|route| route.destination.to_string() == "::1/128")
            .expect("loopback");
        assert_eq!(loopback.gateway, Some("::1".parse().unwrap()));
        assert_eq!(loopback.metric, Some(331));
    }

    #[test]
    fn accepts_numeric_families_and_single_objects() {
        let routes = parse_routes(
            r#"{"family":"2","destination":"10.0.0.0/8","nexthop":"10.0.0.1","alias":"Ethernet","metric":5}"#,
        )
        .expect("parse");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].family, IpVersion::V4);
        assert_eq!(routes[0].metric, Some(5));
        let empty = parse_routes("[]").expect("parse");
        assert!(empty.is_empty());
    }
}
