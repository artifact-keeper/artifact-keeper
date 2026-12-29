//! Client-facing errors of the RPM repository layout, including those raised
//! by the database triggers that guard it.

use crate::error::AppError;

pub const UNSUPPORTED: &str = "Repodata depth requires a local RPM repository without curation, publications, or virtual membership";

pub const POPULATED: &str = "Cannot change repodata_depth while the repository contains artifacts (including deleted artifacts)";

pub const INVALID_PATH: &str = "Artifact path must be canonical, outside reserved repodata/@N paths, and have at least repodata_depth parent directories";

pub const UNSUPPORTED_STORAGE: &str = "Depth-enabled RPM repositories require content-addressed storage; re-upload this artifact using its complete relative path";

/// Only fixed, non-sensitive trigger messages are exposed. Most existing
/// mutation paths stringify SQLx errors; retain their standard error envelope.
pub fn database_error(message: &str) -> Option<AppError> {
    if message.contains("AK_RPM_DEPTH_PATH") {
        Some(AppError::Validation(INVALID_PATH.into()))
    } else if message.contains("AK_RPM_DEPTH_RANGE") {
        Some(AppError::Validation(
            "repodata_depth must be an integer between 0 and 1023".into(),
        ))
    } else if message.contains("AK_RPM_DEPTH_POPULATED") {
        Some(AppError::Conflict(POPULATED.into()))
    } else if message.contains("AK_RPM_DEPTH_BUSY") {
        Some(AppError::Conflict(
            "Repository layout is being changed; retry the operation".into(),
        ))
    } else if message.contains("AK_RPM_DEPTH_UNSUPPORTED") {
        Some(AppError::UnprocessableEntity(UNSUPPORTED.into()))
    } else if message.contains("AK_RPM_DEPTH_STORAGE") {
        Some(AppError::UnprocessableEntity(UNSUPPORTED_STORAGE.into()))
    } else {
        None
    }
}
