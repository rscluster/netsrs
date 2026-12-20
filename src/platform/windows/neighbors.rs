// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::Neighbor;

use super::ffi;

pub(crate) fn neighbors() -> Result<Vec<Neighbor>> {
    ffi::routing::collect_neighbors()
}
