// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::TrafficCounter;
use crate::parse::macos::traffic::parse_netstat_ib;

use super::command;

pub(crate) fn traffic() -> Result<Vec<TrafficCounter>> {
    let text = command::run(command::NETSTAT, &["-inb"], 3000, 512 * 1024)?;
    Ok(parse_netstat_ib(&text))
}
