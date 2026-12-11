//! Documentation consistency checks.
//!
//! The repository documentation has a single source of truth for each fact it
//! repeats: `docs/status.toml` for the capability table, the root `Cargo.toml`
//! for the version, the files on disk for relative links. This crate holds the
//! pure rules that compare a document against its source. The integration test
//! in `tests/repository.rs` runs them against the real repository files.

pub mod capability_table;
pub mod design_banner;
pub mod error;
pub mod markdown_table;
pub mod relative_link;
pub mod release_version;
pub mod status;
