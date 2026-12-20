// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

#[derive(Debug, Clone, Default, PartialEq)]
pub struct WirelessLink {
    pub interface: String,
    pub status: String,
    pub link_quality: Option<f64>,
    pub signal_level_dbm: Option<f64>,
    pub noise_level_dbm: Option<f64>,
    pub discarded_packets: Option<u64>,
    pub missed_beacons: Option<u64>,
    pub ssid: Option<String>,
    pub channel: Option<u32>,
    pub tx_power_dbm: Option<f64>,
}
