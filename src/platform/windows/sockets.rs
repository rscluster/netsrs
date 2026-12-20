// Copyright (C) 2026 x@xscriptor.com
// SPDX-License-Identifier: GPL-3.0-only

use crate::error::Result;
use crate::model::SocketEntry;

use super::ffi;

pub(crate) fn sockets(include_processes: bool) -> Result<Vec<SocketEntry>> {
    ffi::sockets::collect_sockets(include_processes)
}
