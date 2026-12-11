//! Extraction of a Markdown table located after an anchor line.

use crate::error::DocsError;

/// Returns the body rows of the first table after the line starting with
/// `anchor`, as trimmed cells. The header and separator rows are skipped.
pub fn table_after(markdown: &str, anchor: &str) -> Result<Vec<Vec<String>>, DocsError> {
    let mut lines = markdown.lines().map(str::trim);
    if !lines.any(|line| line.starts_with(anchor)) {
        return Err(DocsError::TableNotFound(format!("anchor `{anchor}`")));
    }
    let table: Vec<&str> = lines
        .skip_while(|line| line.is_empty())
        .take_while(|line| line.starts_with('|'))
        .collect();
    if table.len() < 2 {
        return Err(DocsError::TableNotFound(format!(
            "no table after anchor `{anchor}`"
        )));
    }
    Ok(table.into_iter().skip(2).map(split_cells).collect())
}

fn split_cells(line: &str) -> Vec<String> {
    let inner = line.strip_prefix('|').unwrap_or(line);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    inner
        .split('|')
        .map(|cell| cell.trim().to_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOCUMENT: &str = "# Title\n\nAlpha. The workspace is at `0.1.0`.\n\n\
        | Capability | Status |\n| --- | --- |\n| One | alpha (0.1.0) |\n\
        | Two words | planned 0.2.0 |\n\nAfter the table.\n| Not | Part |\n";

    #[test]
    fn returns_body_rows_as_trimmed_cells() {
        let rows = table_after(DOCUMENT, "Alpha. The workspace is at").expect("valid fixture");
        assert_eq!(
            rows,
            [["One", "alpha (0.1.0)"], ["Two words", "planned 0.2.0"]]
        );
    }

    #[test]
    fn fails_when_the_anchor_is_missing() {
        let result = table_after(DOCUMENT, "Beta.");
        assert!(matches!(result, Err(DocsError::TableNotFound(_))));
    }

    #[test]
    fn fails_when_no_table_follows_the_anchor() {
        let result = table_after("Anchor line\n\nJust prose.\n", "Anchor");
        assert!(matches!(result, Err(DocsError::TableNotFound(_))));
    }
}
