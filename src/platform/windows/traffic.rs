// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::TrafficCounter;

use super::ffi;

pub(crate) fn traffic() -> Result<Vec<TrafficCounter>> {
    ffi::traffic::collect_traffic()
}
