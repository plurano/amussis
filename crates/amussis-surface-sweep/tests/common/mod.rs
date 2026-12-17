// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Fixture failures include both filesystem and sweep errors.
pub(crate) type Fallible = Result<(), Box<dyn std::error::Error>>;

/// Distinguishes fixtures that parallel test threads create in the same
/// nanosecond.
static FIXTURES: AtomicUsize = AtomicUsize::new(0);

/// Runs a fixture and removes it even when the operation returns an error.
pub(crate) fn fixture<T>(
    run: impl FnOnce(&Path) -> Result<T, Box<dyn std::error::Error>>,
) -> Result<T, Box<dyn std::error::Error>> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let serial = FIXTURES.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "amussis-sources-{}-{stamp}-{serial}",
        std::process::id()
    ));
    std::fs::create_dir(&root)?;
    let result = run(&root);
    std::fs::remove_dir_all(&root)?;
    result
}
