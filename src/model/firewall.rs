// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FirewallBackend {
    #[default]
    Unknown,
    Nftables,
    Iptables,
    Ufw,
    Firewalld,
    WindowsFirewall,
    MacosFirewall,
}

impl FirewallBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Nftables => "nftables",
            Self::Iptables => "iptables",
            Self::Ufw => "ufw",
            Self::Firewalld => "firewalld",
            Self::WindowsFirewall => "windows-firewall",
            Self::MacosFirewall => "macos-firewall",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallPolicy {
    pub table: String,
    pub chain: String,
    pub verdict: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallRule {
    pub table: String,
    pub chain: String,
    pub action: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallStatus {
    pub backend: FirewallBackend,
    pub readable: bool,
    pub rule_count: usize,
    pub policies: Vec<FirewallPolicy>,
    pub rules: Vec<FirewallRule>,
    pub note: Option<String>,
}
