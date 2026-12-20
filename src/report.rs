// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::model::Snapshot;

pub const REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub schema_version: u32,
    pub snapshot: Snapshot,
}

pub fn build_report(snapshot: Snapshot) -> Report {
    Report {
        schema_version: REPORT_SCHEMA_VERSION,
        snapshot,
    }
}
