//! Comparison between the status file and the README capability table.

use std::fmt;

use crate::status::Capability;

/// One difference between the status file and the README table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Divergence {
    /// A capability of the status file has no row in the README.
    Missing(String),
    /// A README row names a capability absent from the status file.
    Unexpected(String),
    /// The status cell differs, or the rows are in a different order. For an
    /// order difference, `expected` and `found` are the capability names
    /// expected and found at the first differing position.
    WrongStatus {
        /// Capability name, or a description of the position for order issues.
        name: String,
        /// What the status file requires.
        expected: String,
        /// What the README contains.
        found: String,
    },
}

impl fmt::Display for Divergence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing(name) => write!(
                formatter,
                "`{name}` is in docs/status.toml but has no README row"
            ),
            Self::Unexpected(name) => write!(
                formatter,
                "`{name}` is a README row but is not in docs/status.toml"
            ),
            Self::WrongStatus {
                name,
                expected,
                found,
            } => write!(
                formatter,
                "`{name}`: docs/status.toml expects `{expected}`, README has `{found}`"
            ),
        }
    }
}

/// Compares the expected capabilities with the README rows (name, status).
#[must_use]
pub fn capability_divergences(expected: &[Capability], rows: &[Vec<String>]) -> Vec<Divergence> {
    let found: Vec<(&str, &str)> = rows
        .iter()
        .map(|row| {
            let cell = |index: usize| row.get(index).map_or("", String::as_str);
            (cell(0), cell(1))
        })
        .collect();
    let mut divergences = Vec::new();

    for capability in expected {
        match found.iter().find(|(name, _)| *name == capability.name) {
            None => divergences.push(Divergence::Missing(capability.name.clone())),
            Some((_, cell)) if *cell != capability.status_cell() => {
                divergences.push(Divergence::WrongStatus {
                    name: capability.name.clone(),
                    expected: capability.status_cell(),
                    found: (*cell).to_owned(),
                });
            },
            Some(_) => {},
        }
    }
    for (name, _) in &found {
        if !expected.iter().any(|capability| capability.name == *name) {
            divergences.push(Divergence::Unexpected((*name).to_owned()));
        }
    }

    // Order is only compared over the rows both sides know, so that a missing
    // or unexpected row is not also reported as an order problem.
    let expected_order = expected
        .iter()
        .map(|capability| capability.name.as_str())
        .filter(|name| found.iter().any(|(row_name, _)| row_name == name));
    let found_order = found
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| expected.iter().any(|capability| capability.name == *name));
    if let Some((position, (wanted, actual))) = expected_order
        .zip(found_order)
        .enumerate()
        .find(|(_, (wanted, actual))| wanted != actual)
    {
        divergences.push(Divergence::WrongStatus {
            name: format!("row order at position {}", position + 1),
            expected: wanted.to_owned(),
            found: actual.to_owned(),
        });
    }
    divergences
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::Status;

    fn capability(name: &str, status: Status, version: Option<&str>) -> Capability {
        Capability {
            name: name.to_owned(),
            status,
            version: version.map(str::to_owned),
        }
    }

    fn row(name: &str, status: &str) -> Vec<String> {
        vec![name.to_owned(), status.to_owned()]
    }

    fn expected() -> Vec<Capability> {
        vec![
            capability("One", Status::Alpha, Some("0.1.0")),
            capability("Two", Status::Planned, Some("0.4.0")),
        ]
    }

    #[test]
    fn matching_table_has_no_divergence() {
        let rows = [row("One", "alpha (0.1.0)"), row("Two", "planned 0.4.0")];
        assert_eq!(capability_divergences(&expected(), &rows), Vec::new());
    }

    #[test]
    fn reports_a_wrong_status() {
        let rows = [row("One", "alpha (0.1.0)"), row("Two", "planned 0.5.0")];
        assert_eq!(
            capability_divergences(&expected(), &rows),
            [Divergence::WrongStatus {
                name: "Two".to_owned(),
                expected: "planned 0.4.0".to_owned(),
                found: "planned 0.5.0".to_owned(),
            }]
        );
    }

    #[test]
    fn reports_missing_and_unexpected_rows() {
        let rows = [row("One", "alpha (0.1.0)"), row("Three", "planned 0.4.0")];
        let found = capability_divergences(&expected(), &rows);
        assert!(found.contains(&Divergence::Missing("Two".to_owned())));
        assert!(found.contains(&Divergence::Unexpected("Three".to_owned())));
    }

    #[test]
    fn reports_a_different_order() {
        let rows = [row("Two", "planned 0.4.0"), row("One", "alpha (0.1.0)")];
        let found = capability_divergences(&expected(), &rows);
        assert_eq!(found.len(), 1);
        assert!(matches!(found[0], Divergence::WrongStatus { .. }));
    }

    #[test]
    fn messages_name_the_capability() {
        let message = Divergence::WrongStatus {
            name: "Two".to_owned(),
            expected: "planned 0.4.0".to_owned(),
            found: "planned 0.5.0".to_owned(),
        }
        .to_string();
        assert!(
            message.contains("Two") && message.contains("0.5.0"),
            "{message}"
        );
        assert!(Divergence::Missing("X".to_owned())
            .to_string()
            .contains('X'));
        assert!(Divergence::Unexpected("Y".to_owned())
            .to_string()
            .contains('Y'));
    }
}
