//! Detection of broken relative links between Markdown files.

use std::path::{Path, PathBuf};

/// A relative link whose target file does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenLink {
    /// The Markdown file containing the link.
    pub file: PathBuf,
    /// The link target as written.
    pub target: String,
}

/// Checks every inline `](target.md)` link of the given files. Links to
/// `http://`, `https://` and `mailto:` are ignored, as are links inside fenced
/// code blocks and targets that do not end in `.md` once the anchor is removed.
/// Targets are resolved relative to the linking file, or to `root` when they
/// start with `/`.
#[must_use]
pub fn broken_relative_links(root: &Path, markdown_files: &[PathBuf]) -> Vec<BrokenLink> {
    todo!("{root:?} {markdown_files:?}")
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("egide-docs-tests-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("docs")).unwrap();
        directory
    }

    #[test]
    fn accepts_existing_targets_and_ignores_external_links() {
        let root = scratch("valid");
        fs::write(root.join("docs/guide.md"), "# Guide\n").unwrap();
        let page = root.join("README.md");
        fs::write(
            &page,
            "[a](docs/guide.md) [b](docs/guide.md#top) [c](https://x.org/y.md) \
             [d](mailto:a@b.c) [e](LICENSE) [f](#local)\n",
        )
        .unwrap();
        assert!(broken_relative_links(&root, &[page]).is_empty());
    }

    #[test]
    fn resolves_relative_to_the_linking_file() {
        let root = scratch("relative");
        fs::write(root.join("README.md"), "# Root\n").unwrap();
        let page = root.join("docs/page.md");
        fs::write(&page, "[up](../README.md)\n").unwrap();
        assert!(broken_relative_links(&root, &[page]).is_empty());
    }

    #[test]
    fn reports_a_missing_target() {
        let root = scratch("broken");
        let page = root.join("README.md");
        fs::write(&page, "[x](nope.md) and [y](docs/gone.md#part)\n").unwrap();
        let broken = broken_relative_links(&root, &[page.clone()]);
        assert_eq!(
            broken,
            [
                BrokenLink {
                    file: page.clone(),
                    target: "nope.md".to_owned()
                },
                BrokenLink {
                    file: page,
                    target: "docs/gone.md#part".to_owned()
                },
            ]
        );
    }

    #[test]
    fn ignores_links_inside_fenced_code_blocks() {
        let root = scratch("fenced");
        let page = root.join("README.md");
        fs::write(&page, "```md\n[x](nope.md)\n```\n").unwrap();
        assert!(broken_relative_links(&root, &[page]).is_empty());
    }
}
