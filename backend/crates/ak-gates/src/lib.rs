//! Pure security decision functions, checked with Kani (#6830, #6863).
//!
//! Each function here answers one security question from plain values: may
//! this artifact download, may this hold land. The backend's services gather
//! the inputs (database rows, the clock) and act on the answer; the answer
//! itself is computed here, so the proofs in each module's `proofs` submodule
//! are about the code that ships, not about a hand-written copy of it.
//!
//! Run the proofs with `cargo kani -p ak-gates`. The harness rules
//! (`scripts/ci/check-kani-harnesses.py` enforces them):
//!
//! - every harness carries `#[kani::unwind(..)]`, so a loop nobody expected
//!   fails fast instead of running for minutes;
//! - every harness has at least one `kani::cover!`, so a proof that holds
//!   only because no input reaches the assertion is reported;
//! - every `kani::assume` has a comment saying why the restriction is sound.
//!
//! A match over an enum names every variant: a `_` arm would give a variant
//! added later whatever answer the arm gives (#6819, #6824).
#![cfg_attr(
    not(test),
    deny(
        clippy::wildcard_enum_match_arm,
        clippy::match_wildcard_for_single_variants
    )
)]

pub mod access;
pub mod age_gate;
pub mod bounds;
pub mod net;
pub mod policy;
pub mod quarantine;
pub mod scan;
pub mod scope;
