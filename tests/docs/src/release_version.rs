//! The three places a release version is announced.

use crate::error::DocsError;

/// Reads `[workspace.package] version` from the root `Cargo.toml`.
pub fn workspace_version(cargo_toml: &str) -> Result<String, DocsError> {
    todo!("{cargo_toml}")
}

/// Reads the version from the README sentence ``The workspace is at `X` ``.
pub fn readme_version(readme: &str) -> Result<String, DocsError> {
    todo!("{readme}")
}

/// Reads the first released heading `## [X] - YYYY-MM-DD` of the changelog,
/// skipping `## [Unreleased]`.
pub fn latest_released_version(changelog: &str) -> Result<String, DocsError> {
    todo!("{changelog}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_workspace_version() {
        let manifest = "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"0.3.1\"\n";
        assert_eq!(workspace_version(manifest).unwrap(), "0.3.1");
    }

    #[test]
    fn fails_without_a_workspace_version() {
        assert!(matches!(
            workspace_version("[package]\nname = \"x\"\n"),
            Err(DocsError::VersionNotFound(_))
        ));
    }

    #[test]
    fn reads_the_readme_version() {
        let readme = "Alpha. The workspace is at `0.1.0`, which has issues. Next `0.2.0`.";
        assert_eq!(readme_version(readme).unwrap(), "0.1.0");
    }

    #[test]
    fn fails_without_a_readme_sentence() {
        assert!(matches!(
            readme_version("No version here."),
            Err(DocsError::VersionNotFound(_))
        ));
    }

    #[test]
    fn skips_unreleased_in_the_changelog() {
        let changelog = "# Changelog\n\n## [Unreleased]\n\n### Added\n\n## [0.2.0] - 2026-08-01\n\n## [0.1.0] - 2026-07-08\n";
        assert_eq!(latest_released_version(changelog).unwrap(), "0.2.0");
    }

    #[test]
    fn fails_without_a_released_section() {
        assert!(matches!(
            latest_released_version("## [Unreleased]\n"),
            Err(DocsError::VersionNotFound(_))
        ));
    }
}
