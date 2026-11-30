//! Raise the open-file soft limit to the hard limit at startup (#4182).
//!
//! Every connection, every streamed storage read and every pooled database
//! connection holds a file descriptor. Docker 25+ and containerd 2 start a
//! container with `RLIMIT_NOFILE` soft 1024, hard 524288, and a Rust binary
//! keeps whatever soft limit it inherits (the Go runtime, by contrast, raises
//! it on start). With 1024 a fleet of parallel conda installers ran the
//! backend out of descriptors: `accept` failed with EMFILE and package
//! downloads answered 500 because the stored file could not be opened.
//!
//! The hard limit is the ceiling the operator (or the runtime) set; the soft
//! limit below it is only a default. So the process lifts its soft limit to
//! the hard one, capped at [`SOFT_LIMIT_CAP`] for a hard limit of
//! `RLIM_INFINITY`, and reports the result in `ak_process_open_files_limit`.

/// Gauge: the open-file soft limit the process runs with after startup.
pub const OPEN_FILES_LIMIT_METRIC: &str = "ak_process_open_files_limit";

/// The soft limit set when the hard limit is unlimited.
pub const SOFT_LIMIT_CAP: u64 = 1 << 20;

/// What [`raise_open_files_limit`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdLimit {
    /// The soft limit was raised from `from` to `to`.
    Raised { from: u64, to: u64 },
    /// The soft limit already was the target.
    Unchanged { soft: u64 },
    /// The limit could not be read or set (`errno`). The process keeps its
    /// inherited limit.
    Failed { soft: Option<u64>, errno: i32 },
    /// Not supported on this platform.
    Unsupported,
}

impl FdLimit {
    /// The soft limit the process runs with afterwards, when known.
    pub fn effective(&self) -> Option<u64> {
        match *self {
            FdLimit::Raised { to, .. } => Some(to),
            FdLimit::Unchanged { soft } => Some(soft),
            FdLimit::Failed { soft, .. } => soft,
            FdLimit::Unsupported => None,
        }
    }
}

/// The soft limit to ask for, given the current `(soft, hard)` pair.
/// `None` for the hard limit means `RLIM_INFINITY`. Never lowers the soft
/// limit.
pub fn target_soft_limit(soft: u64, hard: Option<u64>) -> u64 {
    let ceiling = hard.unwrap_or(SOFT_LIMIT_CAP.max(soft));
    soft.max(ceiling)
}

/// Raise this process's `RLIMIT_NOFILE` soft limit to its hard limit, log the
/// outcome and set [`OPEN_FILES_LIMIT_METRIC`]. Call once at startup, before
/// the listeners open.
pub fn raise_open_files_limit() -> FdLimit {
    let outcome = raise();
    match outcome {
        FdLimit::Raised { from, to } => {
            tracing::info!(
                from,
                to,
                "raised the open-file soft limit to the hard limit"
            )
        }
        FdLimit::Unchanged { soft } => tracing::info!(soft, "open-file soft limit"),
        FdLimit::Failed { soft, errno } => tracing::warn!(
            soft,
            errno,
            "could not raise the open-file soft limit; connections beyond it fail with EMFILE"
        ),
        FdLimit::Unsupported => {}
    }
    if let Some(limit) = outcome.effective() {
        metrics::gauge!(OPEN_FILES_LIMIT_METRIC).set(limit as f64);
    }
    outcome
}

// `rlim_t` is `u64` on 64-bit Linux but not on every Linux target.
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
fn raise() -> FdLimit {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes into a stack-owned, initialised struct.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return FdLimit::Failed {
            soft: None,
            errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        };
    }
    let soft = lim.rlim_cur as u64;
    let hard = (lim.rlim_max != libc::RLIM_INFINITY).then_some(lim.rlim_max as u64);
    let target = target_soft_limit(soft, hard);
    if target == soft {
        return FdLimit::Unchanged { soft };
    }
    let new = libc::rlimit {
        rlim_cur: target as libc::rlim_t,
        rlim_max: lim.rlim_max,
    };
    // SAFETY: setrlimit reads a stack-owned, initialised struct; raising the
    // soft limit up to the unchanged hard limit needs no privilege.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &new) } != 0 {
        return FdLimit::Failed {
            soft: Some(soft),
            errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(0),
        };
    }
    FdLimit::Raised {
        from: soft,
        to: target,
    }
}

#[cfg(not(target_os = "linux"))]
fn raise() -> FdLimit {
    FdLimit::Unsupported
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_is_the_hard_limit() {
        assert_eq!(target_soft_limit(1024, Some(524_288)), 524_288);
        assert_eq!(target_soft_limit(65_536, Some(65_536)), 65_536);
    }

    #[test]
    fn unlimited_hard_limit_is_capped() {
        assert_eq!(target_soft_limit(1024, None), SOFT_LIMIT_CAP);
    }

    #[test]
    fn never_lowers_the_soft_limit() {
        assert_eq!(target_soft_limit(4_000_000, None), 4_000_000);
        assert_eq!(target_soft_limit(2048, Some(1024)), 2048);
    }

    #[test]
    fn effective_limit_of_each_outcome() {
        assert_eq!(FdLimit::Raised { from: 1, to: 9 }.effective(), Some(9));
        assert_eq!(FdLimit::Unchanged { soft: 7 }.effective(), Some(7));
        assert_eq!(
            FdLimit::Failed {
                soft: Some(3),
                errno: 1
            }
            .effective(),
            Some(3)
        );
        assert_eq!(FdLimit::Unsupported.effective(), None);
    }

    /// The process this test runs in ends with its soft limit at the target.
    /// Under cargo-nextest every test has its own process, so raising it here
    /// touches no other test.
    #[cfg(target_os = "linux")]
    #[test]
    #[allow(clippy::unnecessary_cast)]
    fn raises_this_process_to_the_target() {
        if std::env::var_os("NEXTEST_RUN_ID").is_none() {
            eprintln!("skipping RLIMIT_NOFILE test outside cargo-nextest");
            return;
        }
        let outcome = raise();
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: as in `raise`.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) }, 0);
        let hard = (lim.rlim_max != libc::RLIM_INFINITY).then_some(lim.rlim_max as u64);
        assert_eq!(
            lim.rlim_cur as u64,
            target_soft_limit(lim.rlim_cur as u64, hard)
        );
        assert_eq!(outcome.effective(), Some(lim.rlim_cur as u64));
    }
}
