// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//! The sweep must cover its own public interface.

use std::path::Path;

use amussis_surface_sweep::{Surface, SweepError};

/// Fails when a public name of this crate has no reference in its integration tests.
#[test]
fn every_public_item_is_named_by_an_integration_test() -> Result<(), SweepError> {
    let surface = Surface::read(Path::new(env!("CARGO_MANIFEST_DIR")), "public_surface.rs")?;
    assert_eq!(
        surface.names(),
        [
            "BoundExceeded",
            "NoSource",
            "Surface",
            "SweepError",
            "Unreadable",
            "Unsupported",
            "names",
            "read",
            "unreferenced"
        ]
    );
    let missing = surface.unreferenced();
    assert!(missing.is_empty(), "untested public names: {missing:?}");
    Ok(())
}
