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
    let mut broken = Vec::new();
    for file in markdown_files {
        let Ok(content) = std::fs::read_to_string(file) else {
            continue;
        };
        let directory = file.parent().unwrap_or(root);
        for target in link_targets(&content) {
            let path_part = target.split('#').next().unwrap_or_default();
            if !has_markdown_extension(path_part) || is_external(path_part) {
                continue;
            }
            let resolved = match path_part.strip_prefix('/') {
                Some(from_root) => root.join(from_root),
                None => directory.join(path_part),
            };
            if !resolved.is_file() {
                broken.push(BrokenLink {
                    file: file.clone(),
                    target,
                });
            }
        }
    }
    broken
}

fn has_markdown_extension(target: &str) -> bool {
    Path::new(target)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("md"))
}

fn is_external(target: &str) -> bool {
    ["http://", "https://", "mailto:"]
        .iter()
        .any(|scheme| target.starts_with(scheme))
}

/// Inline link targets outside fenced code blocks, in document order.
fn link_targets(markdown: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let mut is_fenced = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") || line.trim_start().starts_with("~~~") {
            is_fenced = !is_fenced;
            continue;
        }
        if is_fenced {
            continue;
        }
        let mut rest = line;
        while let Some((_, after)) = rest.split_once("](") {
            let end = after.find(')').unwrap_or(after.len());
            let target = after[..end].split_whitespace().next().unwrap_or_default();
            targets.push(target.trim_matches(['<', '>']).to_owned());
            rest = &after[end..];
        }
    }
    targets
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("egide-docs-tests-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("docs")).expect("valid fixture");
        directory
    }

    #[test]
    fn accepts_existing_targets_and_ignores_external_links() {
        let root = scratch("valid");
        fs::write(root.join("docs/guide.md"), "# Guide\n").expect("valid fixture");
        let page = root.join("README.md");
        fs::write(
            &page,
            "[a](docs/guide.md) [b](docs/guide.md#top) [c](https://x.org/y.md) \
             [d](mailto:a@b.c) [e](LICENSE) [f](#local)\n",
        )
        .expect("valid fixture");
        assert_eq!(broken_relative_links(&root, &[page]), Vec::new());
    }

    #[test]
    fn resolves_relative_to_the_linking_file() {
        let root = scratch("relative");
        fs::write(root.join("README.md"), "# Root\n").expect("valid fixture");
        let page = root.join("docs/page.md");
        fs::write(&page, "[up](../README.md)\n").expect("valid fixture");
        assert_eq!(broken_relative_links(&root, &[page]), Vec::new());
    }

    #[test]
    fn reports_a_missing_target() {
        let root = scratch("broken");
        let page = root.join("README.md");
        fs::write(&page, "[x](nope.md) and [y](docs/gone.md#part)\n").expect("valid fixture");
        let broken = broken_relative_links(&root, std::slice::from_ref(&page));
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
        fs::write(&page, "```md\n[x](nope.md)\n```\n").expect("valid fixture");
        assert_eq!(broken_relative_links(&root, &[page]), Vec::new());
    }
}
