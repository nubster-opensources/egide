//! Errors raised while reading the documentation sources.

use thiserror::Error;

/// Failure to read one of the documentation sources of truth.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum DocsError {
    /// `docs/status.toml` is malformed or breaks a status rule.
    #[error("invalid status file: {0}")]
    InvalidStatusFile(String),
    /// The anchor line or the table following it was not found.
    #[error("table not found: {0}")]
    TableNotFound(String),
    /// A version could not be located in the given document.
    #[error("version not found: {0}")]
    VersionNotFound(String),
}
