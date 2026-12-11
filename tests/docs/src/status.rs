//! The capability status file (`docs/status.toml`).

use serde::Deserialize;

use crate::error::DocsError;

/// Lifecycle status of a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Shipped in the given version, with known limitations.
    Alpha,
    /// Partly implemented, optionally with a target version.
    Partial,
    /// Scheduled for the given version.
    Planned,
    /// Not scheduled.
    Unscheduled,
}

/// One row of the capability table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    /// Name as shown in the first column of the README table.
    pub name: String,
    /// Lifecycle status.
    pub status: Status,
    /// Version the status refers to, when it has one.
    pub version: Option<String>,
}

/// The parsed `docs/status.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusFile {
    /// Capabilities in README order.
    pub capabilities: Vec<Capability>,
}

#[derive(Deserialize)]
struct RawFile {
    #[serde(default)]
    capability: Vec<RawCapability>,
}

#[derive(Deserialize)]
struct RawCapability {
    name: String,
    status: String,
    version: Option<String>,
}

impl RawCapability {
    fn into_capability(self) -> Result<Capability, DocsError> {
        let status = match self.status.as_str() {
            "alpha" => Status::Alpha,
            "partial" => Status::Partial,
            "planned" => Status::Planned,
            "unscheduled" => Status::Unscheduled,
            other => {
                return Err(DocsError::InvalidStatusFile(format!(
                    "unknown status `{other}` for {}",
                    self.name
                )))
            },
        };
        let needs_version = matches!(status, Status::Alpha | Status::Planned);
        if needs_version && self.version.is_none() {
            return Err(DocsError::InvalidStatusFile(format!(
                "{} is {} and needs a version",
                self.name, self.status
            )));
        }
        if status == Status::Unscheduled && self.version.is_some() {
            return Err(DocsError::InvalidStatusFile(format!(
                "{} is unscheduled and must not have a version",
                self.name
            )));
        }
        Ok(Capability {
            name: self.name,
            status,
            version: self.version,
        })
    }
}

impl StatusFile {
    /// Parses and validates the content of `docs/status.toml`.
    pub fn parse(text: &str) -> Result<Self, DocsError> {
        let raw: RawFile = toml::from_str(text)
            .map_err(|error| DocsError::InvalidStatusFile(error.to_string()))?;
        let mut capabilities: Vec<Capability> = Vec::with_capacity(raw.capability.len());
        for entry in raw.capability {
            if capabilities.iter().any(|known| known.name == entry.name) {
                return Err(DocsError::InvalidStatusFile(format!(
                    "duplicate capability name: {}",
                    entry.name
                )));
            }
            capabilities.push(entry.into_capability()?);
        }
        Ok(Self { capabilities })
    }
}

impl Capability {
    /// Renders the status as it must appear in the README table cell.
    #[must_use]
    pub fn status_cell(&self) -> String {
        match (self.status, self.version.as_deref()) {
            (Status::Alpha, Some(version)) => format!("alpha ({version})"),
            (Status::Planned, Some(version)) => format!("planned {version}"),
            (Status::Partial, Some(version)) => format!("partial, planned {version}"),
            (Status::Alpha, None) => "alpha".to_owned(),
            (Status::Planned, None) => "planned".to_owned(),
            (Status::Partial, None) => "partial".to_owned(),
            (Status::Unscheduled, _) => "unscheduled".to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
[[capability]]
name = "Crypto core"
status = "alpha"
version = "0.1.0"

[[capability]]
name = "PostgreSQL backend"
status = "partial"
version = "0.5.0"

[[capability]]
name = "Partial without target"
status = "partial"

[[capability]]
name = "Audit"
status = "planned"
version = "0.4.0"

[[capability]]
name = "PKI"
status = "unscheduled"
"#;

    fn invalid(text: &str) -> String {
        match StatusFile::parse(text) {
            Err(DocsError::InvalidStatusFile(message)) => message,
            other => panic!("expected InvalidStatusFile, got {other:?}"),
        }
    }

    #[test]
    fn parses_every_status_in_order() {
        let file = StatusFile::parse(VALID).expect("valid fixture");
        let cells: Vec<String> = file
            .capabilities
            .iter()
            .map(Capability::status_cell)
            .collect();
        assert_eq!(
            cells,
            [
                "alpha (0.1.0)",
                "partial, planned 0.5.0",
                "partial",
                "planned 0.4.0",
                "unscheduled"
            ]
        );
        assert_eq!(file.capabilities[0].name, "Crypto core");
    }

    #[test]
    fn rejects_unknown_status() {
        let message = invalid("[[capability]]\nname = \"A\"\nstatus = \"beta\"\n");
        assert!(message.contains("beta"), "{message}");
    }

    #[test]
    fn rejects_alpha_without_version() {
        let message = invalid("[[capability]]\nname = \"A\"\nstatus = \"alpha\"\n");
        assert!(message.contains('A'), "{message}");
    }

    #[test]
    fn rejects_planned_without_version() {
        invalid("[[capability]]\nname = \"A\"\nstatus = \"planned\"\n");
    }

    #[test]
    fn rejects_unscheduled_with_version() {
        invalid("[[capability]]\nname = \"A\"\nstatus = \"unscheduled\"\nversion = \"1.0.0\"\n");
    }

    #[test]
    fn rejects_duplicate_names() {
        let message = invalid(
            "[[capability]]\nname = \"A\"\nstatus = \"unscheduled\"\n\
             [[capability]]\nname = \"A\"\nstatus = \"unscheduled\"\n",
        );
        assert!(message.contains("duplicate"), "{message}");
    }

    #[test]
    fn rejects_malformed_toml() {
        invalid("[[capability");
    }
}
