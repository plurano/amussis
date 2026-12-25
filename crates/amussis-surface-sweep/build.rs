// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//! Exposes Cargo's `OUT_DIR` under `target/` so the `walk` unit tests have a
//! build-scoped scratch directory alongside `CARGO_TARGET_TMPDIR`.

/// Leaves the build unchanged; Cargo sets `OUT_DIR` whenever `build.rs` exists.
fn main() {}
