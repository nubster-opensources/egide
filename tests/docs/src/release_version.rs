//! The three places a release version is announced.

use crate::error::DocsError;

/// Reads `[workspace.package] version` from the root `Cargo.toml`.
pub fn workspace_version(cargo_toml: &str) -> Result<String, DocsError> {
    let manifest: toml::Table = cargo_toml
        .parse()
        .map_err(|error| DocsError::VersionNotFound(format!("Cargo.toml: {error}")))?;
    manifest
        .get("workspace")
        .and_then(|workspace| workspace.get("package"))
        .and_then(|package| package.get("version"))
        .and_then(toml::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| DocsError::VersionNotFound("[workspace.package] version".to_owned()))
}

/// Reads the version from the README sentence ``The workspace is at `X` ``.
pub fn readme_version(readme: &str) -> Result<String, DocsError> {
    const SENTENCE: &str = "The workspace is at `";
    readme
        .split_once(SENTENCE)
        .and_then(|(_, rest)| rest.split_once('`'))
        .map(|(version, _)| version.to_owned())
        .ok_or_else(|| {
            DocsError::VersionNotFound("README sentence `The workspace is at`".to_owned())
        })
}

/// Reads the first released heading `## [X] - YYYY-MM-DD` of the changelog,
/// skipping `## [Unreleased]`.
pub fn latest_released_version(changelog: &str) -> Result<String, DocsError> {
    changelog
        .lines()
        .find_map(released_heading_version)
        .ok_or_else(|| DocsError::VersionNotFound("CHANGELOG released section".to_owned()))
}

fn released_heading_version(line: &str) -> Option<String> {
    let (version, date) = line.strip_prefix("## [")?.split_once("] - ")?;
    let is_date =
        date.trim().len() == 10 && date.trim().chars().all(|c| c.is_ascii_digit() || c == '-');
    (is_date && version.starts_with(|c: char| c.is_ascii_digit())).then(|| version.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_workspace_version() {
        let manifest = "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"0.3.1\"\n";
        assert_eq!(workspace_version(manifest).expect("valid fixture"), "0.3.1");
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
        assert_eq!(readme_version(readme).expect("valid fixture"), "0.1.0");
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
        assert_eq!(
            latest_released_version(changelog).expect("valid fixture"),
            "0.2.0"
        );
    }

    #[test]
    fn fails_without_a_released_section() {
        assert!(matches!(
            latest_released_version("## [Unreleased]\n"),
            Err(DocsError::VersionNotFound(_))
        ));
    }
}
