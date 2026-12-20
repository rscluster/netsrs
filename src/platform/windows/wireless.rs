// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::WirelessLink;

use super::ffi;

pub(crate) fn wireless() -> Result<Vec<WirelessLink>> {
    ffi::wireless::collect_wireless()
}
