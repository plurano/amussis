// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//! Every public name must appear in another integration test.

use std::path::Path;

use amussis_surface_sweep::{Surface, SweepError};

const MINIMUM_SURFACE: usize = 200;

/// Fails when a public name of this crate has no reference in its integration tests.
#[test]
fn every_public_item_is_named_by_an_integration_test() -> Result<(), SweepError> {
    let surface = Surface::read(Path::new(env!("CARGO_MANIFEST_DIR")), "public_surface.rs")?;
    let names = surface.names();
    assert!(
        names.len() >= MINIMUM_SURFACE,
        "only {} names found, expected at least {MINIMUM_SURFACE}",
        names.len()
    );
    let missing = surface.unreferenced();
    assert!(
        missing.is_empty(),
        "public items with no integration-test reference: {missing:?}"
    );
    for expected in [
        "DecisionEngine",
        "adjudicate",
        "MAX_LEDGER_RECORDS",
        "RequireApproval",
        "append_record",
        "ALGORITHM",
        "Sha256Ledger",
    ] {
        assert!(
            names.iter().any(|name| name == expected),
            "the scanner missed the public item {expected}"
        );
    }
    for private in [
        "commit",
        "verify_link",
        "draft_for",
        "is_live",
        "write_killswitch",
    ] {
        assert!(
            !names.iter().any(|name| name == private),
            "the scanner collected the private helper {private}"
        );
    }
    Ok(())
}
