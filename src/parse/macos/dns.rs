// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use std::net::IpAddr;

use crate::model::DnsConfig;

/// Parses `scutil --dns` output into the shared resolver configuration.
///
/// Every resolver block contributes its `nameserver[n]` addresses. `search
/// domain[n]` values are always collected as search domains. A block `domain`
/// and `options` are collected only for blocks that define nameservers and are
/// not multicast-DNS (`options : mdns`) blocks; blocks without nameservers and
/// the repeated scoped-query section are deduplicated.
pub fn parse_scutil_dns(text: &str) -> DnsConfig {
    let mut config = DnsConfig::default();
    let mut block = Block::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("DNS configuration") {
            continue;
        }
        if line.starts_with("resolver #") {
            block.flush(&mut config);
            block = Block {
                active: true,
                ..Block::default()
            };
            continue;
        }
        if !block.active {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if key.starts_with("nameserver") {
            if let Ok(address) = value.parse::<IpAddr>()
                && !block.nameservers.contains(&address)
            {
                block.nameservers.push(address);
            }
        } else if key.starts_with("search domain") || key == "search" {
            for domain in value.split_whitespace() {
                push_unique_ci(&mut block.search, domain);
            }
        } else if key == "domain" {
            for domain in value.split_whitespace() {
                push_unique_ci(&mut block.domains, domain);
            }
        } else if key == "options" {
            for option in value.split_whitespace() {
                if option.eq_ignore_ascii_case("mdns") {
                    block.mdns = true;
                }
                push_unique(&mut block.options, option);
            }
        }
    }
    block.flush(&mut config);
    config
}

#[derive(Debug, Default)]
struct Block {
    active: bool,
    nameservers: Vec<IpAddr>,
    search: Vec<String>,
    domains: Vec<String>,
    options: Vec<String>,
    mdns: bool,
}

impl Block {
    fn flush(&mut self, config: &mut DnsConfig) {
        let has_nameservers = !self.nameservers.is_empty();
        for address in &self.nameservers {
            if !config.resolvers.contains(address) {
                config.resolvers.push(*address);
            }
        }
        for domain in &self.search {
            push_unique_ci(&mut config.search, domain);
        }
        if has_nameservers && !self.mdns {
            for domain in &self.domains {
                push_unique_ci(&mut config.search, domain);
            }
            for option in &self.options {
                if !option.eq_ignore_ascii_case("mdns") {
                    push_unique(&mut config.options, option);
                }
            }
        }
        *self = Block::default();
    }
}

fn push_unique(values: &mut Vec<String>, raw: &str) {
    let value = raw.trim();
    if value.is_empty() || values.iter().any(|existing| existing == value) {
        return;
    }
    values.push(value.to_string());
}

fn push_unique_ci(values: &mut Vec<String>, raw: &str) {
    let value = raw.trim().trim_matches('.');
    if value.is_empty()
        || values
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(value))
    {
        return;
    }
    values.push(value.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "DNS configuration\n\
\n\
resolver #1\n\
  nameserver[0] : 192.168.0.1\n\
  nameserver[1] : 2001:4860:4860::8888\n\
  search domain[0] : lan.example.com\n\
  options  : rotate\n\
  if_index : 11 (en0)\n\
  flags    : Request A records\n\
  reach    : 0x00020002 (Reachable,Directly Reachable Address)\n\
\n\
resolver #2\n\
  domain   : local\n\
  options  : mdns\n\
  timeout  : 5\n\
  flags    : Request A records\n\
  reach    : 0x00000000 (Not Reachable)\n\
  order    : 300000\n\
\n\
DNS configuration (for scoped queries)\n\
\n\
resolver #1\n\
  nameserver[0] : 192.168.0.1\n\
  if_index : 11 (en0)\n\
  flags    : Scoped, Request A records\n\
  reach    : 0x00020002 (Reachable,Directly Reachable Address)\n";

    #[test]
    fn parses_resolvers_search_domains_and_options() {
        let config = parse_scutil_dns(SAMPLE);
        assert_eq!(config.resolvers.len(), 2);
        assert_eq!(
            config.resolvers[0],
            "192.168.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            config.resolvers[1],
            "2001:4860:4860::8888".parse::<IpAddr>().unwrap()
        );
        assert_eq!(config.search, vec!["lan.example.com".to_string()]);
        assert_eq!(config.options, vec!["rotate".to_string()]);
        assert!(!config.options.iter().any(|option| option == "mdns"));
    }

    #[test]
    fn collects_domains_from_split_dns_resolvers() {
        let config = parse_scutil_dns(
            "resolver #1\n\
  nameserver[0] : 10.0.0.53\n\
  domain   : corp.example.com\n\
  options  : rotate timeout:5\n\
\n\
resolver #2\n\
  nameserver[0] : 10.0.0.54\n\
  domain   : Corp.Example.Com.\n",
        );
        assert_eq!(config.resolvers.len(), 2);
        assert_eq!(config.search, vec!["corp.example.com".to_string()]);
        assert_eq!(
            config.options,
            vec!["rotate".to_string(), "timeout:5".to_string()]
        );
    }

    #[test]
    fn tolerates_empty_or_unrelated_text() {
        let config = parse_scutil_dns("DNS configuration\n");
        assert!(config.resolvers.is_empty());
        assert!(config.search.is_empty());
        assert!(config.options.is_empty());
    }
}
