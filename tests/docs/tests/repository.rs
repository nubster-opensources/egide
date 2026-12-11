//! Runs the documentation rules against the real repository files.

use std::fs;
use std::path::{Path, PathBuf};

use egide_docs_tests::capability_table::capability_divergences;
use egide_docs_tests::design_banner::{pages_missing_banner, BANNER};
use egide_docs_tests::markdown_table::table_after;
use egide_docs_tests::relative_link::broken_relative_links;
use egide_docs_tests::release_version::{
    latest_released_version, readme_version, workspace_version,
};
use egide_docs_tests::status::StatusFile;

const IGNORED_DIRECTORIES: [&str; 6] = [
    "target",
    ".git",
    ".worktrees",
    ".claude",
    ".superpowers",
    ".remember",
];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(relative: &str) -> String {
    let path = repository_root().join(relative);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

fn markdown_files(directory: &Path, found: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("cannot list {}: {error}", directory.display()))
        .map(|entry| entry.expect("directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        if path.is_dir() {
            if !IGNORED_DIRECTORIES.contains(&name.as_str()) {
                markdown_files(&path, found);
            }
        } else if path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("md"))
        {
            found.push(path);
        }
    }
}

fn assert_no_problems(rule: &str, problems: &[String]) {
    assert!(
        problems.is_empty(),
        "{rule}: {} problem(s)\n{}",
        problems.len(),
        problems.join("\n")
    );
}

#[test]
fn readme_capability_table_matches_status_file() {
    let status = StatusFile::parse(&read("docs/status.toml")).expect("docs/status.toml");
    let rows = table_after(&read("README.md"), "Alpha. The workspace is at")
        .expect("README capability table");
    let problems: Vec<String> = capability_divergences(&status.capabilities, &rows)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_no_problems(
        "README capability table differs from docs/status.toml",
        &problems,
    );
}

#[test]
fn version_is_the_same_everywhere() {
    let workspace = workspace_version(&read("Cargo.toml"));
    let readme = readme_version(&read("README.md"));
    let changelog = latest_released_version(&read("CHANGELOG.md"));
    let mut problems = Vec::new();
    for (source, result) in [
        ("Cargo.toml", &workspace),
        ("README.md", &readme),
        ("CHANGELOG.md", &changelog),
    ] {
        if let Err(error) = result {
            problems.push(format!("{source}: {error}"));
        }
    }
    if let (Ok(workspace), Ok(readme), Ok(changelog)) = (&workspace, &readme, &changelog) {
        if workspace != readme || workspace != changelog {
            problems.push(format!(
                "Cargo.toml says {workspace}, README.md says {readme}, CHANGELOG.md says {changelog}"
            ));
        }
    }
    assert_no_problems("version differs between files", &problems);
}

#[test]
fn relative_markdown_links_resolve() {
    let root = repository_root();
    let mut files = Vec::new();
    markdown_files(&root, &mut files);
    let problems: Vec<String> = broken_relative_links(&root, &files)
        .iter()
        .map(|broken| {
            let file = broken.file.strip_prefix(&root).unwrap_or(&broken.file);
            format!("{}: broken link to {}", file.display(), broken.target)
        })
        .collect();
    assert_no_problems("broken relative Markdown links", &problems);
}

#[test]
fn design_pages_carry_the_banner() {
    let design_directory = repository_root().join("docs/design");
    if !design_directory.is_dir() {
        return;
    }
    let mut files = Vec::new();
    markdown_files(&design_directory, &mut files);
    let pages: Vec<(PathBuf, String)> = files
        .into_iter()
        .filter(|path| path != &design_directory.join("README.md"))
        .map(|path| {
            let content = fs::read_to_string(&path).expect("design page");
            (path, content)
        })
        .collect();
    let problems: Vec<String> = pages_missing_banner(&pages)
        .iter()
        .map(|path| format!("{}: missing the banner {BANNER}", path.display()))
        .collect();
    assert_no_problems("design pages without banner", &problems);
}
