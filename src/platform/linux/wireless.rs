// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::WirelessLink;
use crate::parse::iproute::iw::parse_iw_dev;
use crate::parse::procfs::wireless::parse_proc_net_wireless;

use super::command;
use super::fsutil::read_text;

pub(crate) fn wireless() -> Result<Vec<WirelessLink>> {
    let mut links = read_text("/proc/net/wireless")
        .map(|text| parse_proc_net_wireless(&text))
        .unwrap_or_default();
    if let Ok(text) = command::run("iw", &["dev"], 1500, 64 * 1024) {
        for extra in parse_iw_dev(&text) {
            if let Some(link) = links
                .iter_mut()
                .find(|link| link.interface == extra.interface)
            {
                if link.ssid.is_none() {
                    link.ssid = extra.ssid;
                }
                if link.channel.is_none() {
                    link.channel = extra.channel;
                }
                if link.tx_power_dbm.is_none() {
                    link.tx_power_dbm = extra.tx_power_dbm;
                }
            } else {
                links.push(extra);
            }
        }
    }
    Ok(links)
}
