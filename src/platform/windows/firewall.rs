// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::FirewallStatus;

use super::ffi;

pub(crate) fn firewall(include_rules: bool) -> Result<FirewallStatus> {
    ffi::firewall::collect_firewall(include_rules)
}
