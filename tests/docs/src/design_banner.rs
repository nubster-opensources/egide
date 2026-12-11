//! The banner every design page must carry.

use std::path::PathBuf;

/// Text that marks a page as a proposal rather than shipped behavior.
pub const BANNER: &str = "**Design proposal, not implemented.**";

/// Returns the paths of the given `(path, content)` pages whose content does
/// not contain [`BANNER`]. Deciding which pages are design pages (and which
/// index page is exempt) is the caller's job.
#[must_use]
pub fn pages_missing_banner(design_pages: &[(PathBuf, String)]) -> Vec<PathBuf> {
    design_pages
        .iter()
        .filter(|(_, content)| !content.contains(BANNER))
        .map(|(path, _)| path.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_pages_with_the_banner() {
        let pages = [(
            PathBuf::from("docs/design/a.md"),
            format!("# A\n\n> {BANNER} It may change.\n"),
        )];
        assert_eq!(pages_missing_banner(&pages), Vec::<PathBuf>::new());
    }

    #[test]
    fn reports_pages_without_the_banner() {
        let pages = [
            (PathBuf::from("docs/design/a.md"), format!("{BANNER}\n")),
            (PathBuf::from("docs/design/b.md"), "# B\n".to_owned()),
        ];
        assert_eq!(
            pages_missing_banner(&pages),
            [PathBuf::from("docs/design/b.md")]
        );
    }
}
