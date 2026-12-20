// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::TrafficCounter;
use crate::parse::procfs::traffic::parse_proc_net_dev;

use super::fsutil::read_text;

pub(crate) fn traffic() -> Result<Vec<TrafficCounter>> {
    Ok(parse_proc_net_dev(&read_text("/proc/net/dev")?))
}
