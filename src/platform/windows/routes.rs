// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::Route;

use super::ffi;

pub(crate) fn routes() -> Result<Vec<Route>> {
    ffi::routing::collect_routes()
}
