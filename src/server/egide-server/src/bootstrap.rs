//! Startup preparation of the bootstrap credential.
//!
//! An uninitialized instance needs a bootstrap token before it accepts
//! `sys/init`. The token is either supplied by the operator (file) or
//! generated and written to the data directory with owner-only permissions.

use std::io::Write;
use std::path::Path;

use anyhow::Context;
use egide_auth::{generate_bootstrap_token, BootstrapCredential, BootstrapOrigin, Zeroizing};

/// Name of the generated token file inside the data directory.
pub const BOOTSTRAP_TOKEN_FILE_NAME: &str = "bootstrap-token";

const TEMPORARY_SUFFIX: &str = ".tmp";

/// Prepares the bootstrap credential for this startup.
///
/// * Initialized instance: removes any leftover generated token file
///   (best-effort: a failed removal is logged and never blocks startup) and
///   returns `None`; `provided_path` is never read.
/// * Uninitialized with `provided_path`: loads and validates that file; it is
///   never modified or deleted.
/// * Uninitialized without `provided_path`: generates a fresh token and writes
///   it atomically to `<data_dir>/bootstrap-token` (mode 0600 on Unix).
///
/// # Errors
///
/// Fails when the provided file is unreadable or malformed (the message never
/// contains the file content), or when the generated file cannot be written.
pub fn prepare_bootstrap_credential(
    data_dir: &Path,
    provided_path: Option<&Path>,
    is_initialized: bool,
) -> anyhow::Result<Option<BootstrapCredential>> {
    let final_path = data_dir.join(BOOTSTRAP_TOKEN_FILE_NAME);
    let temporary_path = data_dir.join(format!("{BOOTSTRAP_TOKEN_FILE_NAME}{TEMPORARY_SUFFIX}"));

    if is_initialized {
        for (path, should_warn) in [(&final_path, true), (&temporary_path, false)] {
            if remove_leftover(path, should_warn).is_err() {
                tracing::warn!(
                    "Could not remove leftover bootstrap file {}; continuing startup",
                    path.display()
                );
            }
        }
        return Ok(None);
    }

    if let Some(path) = provided_path {
        if resolves_to(path, &final_path) || resolves_to(path, &temporary_path) {
            anyhow::bail!(
                "bootstrap token file {} must not be the generated token file inside the data directory",
                path.display()
            );
        }
        let content = std::fs::read_to_string(path)
            .map(Zeroizing::new)
            .with_context(|| format!("cannot read bootstrap token file {}", path.display()))?;
        let credential = BootstrapCredential::from_token(&content, BootstrapOrigin::Provided)
            .map_err(|e| anyhow::anyhow!("invalid bootstrap token file {}: {e}", path.display()))?;
        return Ok(Some(credential));
    }

    let token = generate_bootstrap_token().context("cannot generate bootstrap token")?;
    remove_leftover(&temporary_path, false)?;
    write_token_file(&temporary_path, token.as_bytes())?;
    std::fs::rename(&temporary_path, &final_path).with_context(|| {
        format!(
            "cannot move bootstrap token file into place at {}",
            final_path.display()
        )
    })?;
    tracing::info!(
        "Bootstrap token written to {}; read it to initialize Egide",
        final_path.display()
    );

    let credential =
        BootstrapCredential::from_token(&token, BootstrapOrigin::Generated { path: final_path })
            .map_err(|e| anyhow::anyhow!("generated bootstrap token is invalid: {e}"))?;
    Ok(Some(credential))
}

/// Returns `true` when `candidate` designates the same file as `reserved`.
///
/// Paths are compared after canonicalization when both exist, and as plain
/// joined paths otherwise.
fn resolves_to(candidate: &Path, reserved: &Path) -> bool {
    if candidate == reserved {
        return true;
    }
    match (candidate.canonicalize(), reserved.canonicalize()) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn remove_leftover(path: &Path, should_warn: bool) -> anyhow::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            if should_warn {
                tracing::warn!("Removed leftover bootstrap token file {}", path.display());
            }
            Ok(())
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("cannot remove {}", path.display())),
    }
}

fn write_token_file(path: &Path, content: &[u8]) -> anyhow::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(content)
        .with_context(|| format!("cannot write {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("cannot sync {}", path.display()))?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use egide_auth::PresentedBootstrapToken;
    use tempfile::TempDir;

    fn token_path(dir: &TempDir) -> std::path::PathBuf {
        dir.path().join(BOOTSTRAP_TOKEN_FILE_NAME)
    }

    #[test]
    fn generates_file_when_uninitialized_without_provided() {
        let dir = TempDir::new().expect("tempdir");
        let credential = prepare_bootstrap_credential(dir.path(), None, false)
            .expect("prepare")
            .expect("credential");
        let content = std::fs::read_to_string(token_path(&dir)).expect("read");
        assert!(BootstrapCredential::from_token(content.trim(), BootstrapOrigin::Provided).is_ok());
        assert!(credential.matches(&PresentedBootstrapToken::new(content.trim())));
    }

    #[cfg(unix)]
    #[test]
    fn generated_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().expect("tempdir");
        prepare_bootstrap_credential(dir.path(), None, false).expect("prepare");
        let mode = std::fs::metadata(token_path(&dir))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn regenerates_on_each_call() {
        let dir = TempDir::new().expect("tempdir");
        prepare_bootstrap_credential(dir.path(), None, false).expect("first");
        let first = std::fs::read_to_string(token_path(&dir)).expect("read");
        let second_credential = prepare_bootstrap_credential(dir.path(), None, false)
            .expect("second")
            .expect("credential");
        let second = std::fs::read_to_string(token_path(&dir)).expect("read");
        assert_ne!(first, second);
        assert!(!second_credential.matches(&PresentedBootstrapToken::new(first.trim())));
    }

    #[test]
    fn stale_tmp_file_is_replaced() {
        let dir = TempDir::new().expect("tempdir");
        let tmp = dir.path().join("bootstrap-token.tmp");
        std::fs::write(&tmp, "stale").expect("write");
        prepare_bootstrap_credential(dir.path(), None, false).expect("prepare");
        assert!(!tmp.exists());
        assert!(token_path(&dir).exists());
    }

    #[test]
    fn provided_file_is_used_and_not_modified() {
        let dir = TempDir::new().expect("tempdir");
        let provided = dir.path().join("operator-token");
        let token = format!("egb_{}", "ab".repeat(32));
        std::fs::write(&provided, format!("{token}\n")).expect("write");
        let credential = prepare_bootstrap_credential(dir.path(), Some(&provided), false)
            .expect("prepare")
            .expect("credential");
        assert!(!token_path(&dir).exists());
        assert_eq!(
            std::fs::read_to_string(&provided).expect("read"),
            format!("{token}\n")
        );
        assert!(credential.matches(&PresentedBootstrapToken::new(&token)));
    }

    #[test]
    fn provided_path_cannot_be_the_generated_file() {
        let dir = TempDir::new().expect("tempdir");
        let token = format!("egb_{}", "ab".repeat(32));
        for name in ["bootstrap-token", "bootstrap-token.tmp"] {
            let reserved = dir.path().join(name);
            std::fs::write(&reserved, &token).expect("write");
            let err = prepare_bootstrap_credential(dir.path(), Some(&reserved), false)
                .expect_err("must fail");
            let message = format!("{err:#}");
            assert!(message.contains(name));
            assert!(!message.contains(&token));
            assert!(reserved.exists(), "the provided file must not be touched");
            std::fs::remove_file(&reserved).expect("cleanup");
        }
        let missing = dir.path().join("bootstrap-token");
        assert!(prepare_bootstrap_credential(dir.path(), Some(&missing), false).is_err());
    }

    #[test]
    fn invalid_provided_file_fails_without_leaking() {
        let dir = TempDir::new().expect("tempdir");
        let provided = dir.path().join("operator-token");
        std::fs::write(&provided, "egb_secretvalue").expect("write");
        let err = prepare_bootstrap_credential(dir.path(), Some(&provided), false)
            .expect_err("must fail");
        assert!(!format!("{err:#}").contains("secretvalue"));
    }

    #[test]
    fn initialized_instance_ignores_provided_file() {
        let dir = TempDir::new().expect("tempdir");
        let missing = dir.path().join("does-not-exist");
        let result =
            prepare_bootstrap_credential(dir.path(), Some(&missing), true).expect("prepare");
        assert!(result.is_none());
    }

    #[test]
    fn initialized_instance_starts_even_if_leftover_cannot_be_removed() {
        let dir = TempDir::new().expect("tempdir");
        std::fs::create_dir(token_path(&dir)).expect("mkdir final");
        std::fs::create_dir(dir.path().join("bootstrap-token.tmp")).expect("mkdir tmp");
        let outcome = prepare_bootstrap_credential(dir.path(), None, true);
        assert!(outcome.expect("startup must not fail").is_none());
    }

    #[test]
    fn initialized_instance_removes_leftover_file() {
        let dir = TempDir::new().expect("tempdir");
        std::fs::write(token_path(&dir), "leftover").expect("write");
        std::fs::write(dir.path().join("bootstrap-token.tmp"), "leftover").expect("write");
        let result = prepare_bootstrap_credential(dir.path(), None, true).expect("prepare");
        assert!(result.is_none());
        assert!(!token_path(&dir).exists());
        assert!(!dir.path().join("bootstrap-token.tmp").exists());
    }
}
