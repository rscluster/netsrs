// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::Interface;

use super::ffi;

pub(crate) fn interfaces() -> Result<Vec<Interface>> {
    ffi::adapters::collect_interfaces()
}
