// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::address::Cidr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceKind {
    Loopback,
    Ethernet,
    Wireless,
    Bridge,
    Tun,
    Veth,
    Docker,
    Unknown(String),
}

impl InterfaceKind {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Loopback => "loopback",
            Self::Ethernet => "ethernet",
            Self::Wireless => "wireless",
            Self::Bridge => "bridge",
            Self::Tun => "tun",
            Self::Veth => "veth",
            Self::Docker => "docker",
            Self::Unknown(value) => value,
        }
    }
}

impl Default for InterfaceKind {
    fn default() -> Self {
        Self::Unknown("unknown".to_string())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub index: Option<u32>,
    pub kind: InterfaceKind,
    pub state: String,
    pub mac: Option<String>,
    pub mtu: Option<u64>,
    pub addresses: Vec<Cidr>,
    pub flags: Vec<String>,
    pub speed_mbps: Option<u64>,
}

impl Interface {
    pub fn is_up(&self) -> bool {
        if !self.state.is_empty() && !self.state.eq_ignore_ascii_case("unknown") {
            self.state.eq_ignore_ascii_case("up")
        } else {
            self.flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case("UP"))
        }
    }

    pub fn is_loopback(&self) -> bool {
        self.kind == InterfaceKind::Loopback
            || self
                .flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case("LOOPBACK"))
    }

    pub fn is_promiscuous(&self) -> bool {
        self.flags
            .iter()
            .any(|flag| flag.eq_ignore_ascii_case("PROMISC"))
    }
}
