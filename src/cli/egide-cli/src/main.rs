//! Egide CLI - Command line interface.

use std::collections::HashMap;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use reqwest::Client;
use serde::{Deserialize, Serialize};

// ============================================================================
// CLI Structure
// ============================================================================

#[derive(Parser)]
#[command(name = "egide")]
#[command(about = "Nubster Egide CLI - Manage secrets, keys, and certificates")]
#[command(version)]
struct Cli {
    /// Egide server address
    #[arg(long, default_value = "http://localhost:8200", env = "EGIDE_ADDR")]
    addr: String,

    /// Authentication token
    #[arg(long, env = "EGIDE_TOKEN")]
    token: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Operator commands (init, seal, unseal)
    Operator {
        #[command(subcommand)]
        command: OperatorCommands,
    },
    /// Secrets management
    Secrets {
        #[command(subcommand)]
        command: SecretsCommands,
    },
    /// Check server status
    Status,
}

#[derive(Subcommand)]
enum OperatorCommands {
    /// Initialize a new Egide server
    Init {
        /// Number of key shares
        #[arg(long, default_value = "5")]
        key_shares: u8,
        /// Key threshold required to unseal
        #[arg(long, default_value = "3")]
        key_threshold: u8,
        /// File holding the bootstrap token (or the `EGIDE_BOOTSTRAP_TOKEN` variable, or stdin)
        #[arg(long)]
        bootstrap_token_file: Option<PathBuf>,
    },
    /// Print a freshly generated bootstrap token
    BootstrapToken,
    /// Unseal the server
    Unseal {
        /// Unseal key (or read from stdin if not provided)
        key: Option<String>,
    },
    /// Seal the server
    Seal,
}

#[derive(Subcommand)]
enum SecretsCommands {
    /// Get a secret
    Get {
        /// Secret path
        path: String,
        /// Output format (json, value)
        #[arg(long, default_value = "json")]
        format: String,
        /// Specific field to extract (only with format=value)
        #[arg(long)]
        field: Option<String>,
    },
    /// Store a secret
    Put {
        /// Secret path
        path: String,
        /// Key=value pairs
        #[arg(required = true)]
        data: Vec<String>,
    },
    /// Delete a secret
    Delete {
        /// Secret path
        path: String,
    },
    /// List secrets
    List,
}

// ============================================================================
// API Types
// ============================================================================

#[derive(Debug, Deserialize)]
struct HealthResponse {
    status: String,
    version: String,
    sealed: bool,
    initialized: bool,
    uptime_secs: u64,
}

#[derive(Serialize)]
struct InitRequest {
    secret_shares: u8,
    secret_threshold: u8,
}

#[derive(Debug, Deserialize)]
struct InitResponse {
    root_token: String,
    keys: Vec<String>,
    keys_base64: Vec<String>,
}

#[derive(Serialize)]
struct UnsealRequest {
    key: String,
}

#[derive(Debug, Deserialize)]
struct UnsealResponse {
    sealed: bool,
    threshold: u8,
    progress: u8,
}

#[derive(Debug, Deserialize)]
struct SealResponse {
    sealed: bool,
}

#[derive(Debug, Deserialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Serialize)]
struct SecretPutRequest {
    data: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct SecretResponse {
    data: HashMap<String, String>,
    #[allow(dead_code)]
    metadata: SecretMetadata,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct SecretMetadata {
    version: u32,
    created_at: u64,
    deleted: bool,
}

#[derive(Debug, Deserialize)]
struct SecretWriteResponse {
    version: u32,
}

#[derive(Debug, Deserialize)]
struct SecretListResponse {
    keys: Vec<String>,
}

// ============================================================================
// HTTP Client
// ============================================================================

struct EgideClient {
    client: Client,
    base_url: String,
    token: Option<String>,
}

impl EgideClient {
    fn new(base_url: &str, token: Option<String>) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .context("Failed to create HTTP client")?;

        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            token,
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    async fn get_health(&self) -> Result<HealthResponse> {
        let resp = self
            .client
            .get(self.url("/v1/sys/health"))
            .send()
            .await
            .context("Failed to connect to server")?;

        if !resp.status().is_success() {
            let error: ErrorResponse = resp.json().await.unwrap_or(ErrorResponse {
                error: "Unknown error".into(),
            });
            bail!("Server error: {}", error.error);
        }

        resp.json().await.context("Failed to parse response")
    }

    async fn init(&self, bootstrap_token: &str, shares: u8, threshold: u8) -> Result<InitResponse> {
        let req = InitRequest {
            secret_shares: shares,
            secret_threshold: threshold,
        };

        let resp = self
            .client
            .post(self.url("/v1/sys/init"))
            .bearer_auth(bootstrap_token)
            .json(&req)
            .send()
            .await
            .context("Failed to connect to server")?;

        if !resp.status().is_success() {
            let error: ErrorResponse = resp.json().await.unwrap_or(ErrorResponse {
                error: "Unknown error".into(),
            });
            bail!("Init failed: {}", error.error);
        }

        resp.json().await.context("Failed to parse response")
    }

    async fn unseal(&self, key: &str) -> Result<UnsealResponse> {
        let req = UnsealRequest {
            key: key.to_string(),
        };

        let resp = self
            .client
            .post(self.url("/v1/sys/unseal"))
            .json(&req)
            .send()
            .await
            .context("Failed to connect to server")?;

        if !resp.status().is_success() {
            let error: ErrorResponse = resp.json().await.unwrap_or(ErrorResponse {
                error: "Unknown error".into(),
            });
            bail!("Unseal failed: {}", error.error);
        }

        resp.json().await.context("Failed to parse response")
    }

    async fn seal(&self) -> Result<SealResponse> {
        let mut req = self.client.post(self.url("/v1/sys/seal"));

        if let Some(token) = &self.token {
            req = req.bearer_auth(token);
        }

        let resp = req.send().await.context("Failed to connect to server")?;

        if !resp.status().is_success() {
            let error: ErrorResponse = resp.json().await.unwrap_or(ErrorResponse {
                error: "Unknown error".into(),
            });
            bail!("Seal failed: {}", error.error);
        }

        resp.json().await.context("Failed to parse response")
    }

    async fn secret_get(&self, path: &str) -> Result<SecretResponse> {
        let token = self
            .token
            .as_ref()
            .context("Authentication token required. Set EGIDE_TOKEN or use --token")?;

        let resp = self
            .client
            .get(self.url(&format!("/v1/secrets/{path}")))
            .bearer_auth(token)
            .send()
            .await
            .context("Failed to connect to server")?;

        if !resp.status().is_success() {
            let error: ErrorResponse = resp.json().await.unwrap_or(ErrorResponse {
                error: "Unknown error".into(),
            });
            bail!("Get secret failed: {}", error.error);
        }

        resp.json().await.context("Failed to parse response")
    }

    async fn secret_put(
        &self,
        path: &str,
        data: HashMap<String, String>,
    ) -> Result<SecretWriteResponse> {
        let token = self
            .token
            .as_ref()
            .context("Authentication token required. Set EGIDE_TOKEN or use --token")?;

        let req = SecretPutRequest { data };

        let resp = self
            .client
            .put(self.url(&format!("/v1/secrets/{path}")))
            .bearer_auth(token)
            .json(&req)
            .send()
            .await
            .context("Failed to connect to server")?;

        if !resp.status().is_success() {
            let error: ErrorResponse = resp.json().await.unwrap_or(ErrorResponse {
                error: "Unknown error".into(),
            });
            bail!("Put secret failed: {}", error.error);
        }

        resp.json().await.context("Failed to parse response")
    }

    async fn secret_delete(&self, path: &str) -> Result<()> {
        let token = self
            .token
            .as_ref()
            .context("Authentication token required. Set EGIDE_TOKEN or use --token")?;

        let resp = self
            .client
            .delete(self.url(&format!("/v1/secrets/{path}")))
            .bearer_auth(token)
            .send()
            .await
            .context("Failed to connect to server")?;

        if !resp.status().is_success() {
            let error: ErrorResponse = resp.json().await.unwrap_or(ErrorResponse {
                error: "Unknown error".into(),
            });
            bail!("Delete secret failed: {}", error.error);
        }

        Ok(())
    }

    async fn secret_list(&self) -> Result<SecretListResponse> {
        let token = self
            .token
            .as_ref()
            .context("Authentication token required. Set EGIDE_TOKEN or use --token")?;

        let resp = self
            .client
            .get(self.url("/v1/secrets"))
            .bearer_auth(token)
            .send()
            .await
            .context("Failed to connect to server")?;

        if !resp.status().is_success() {
            let error: ErrorResponse = resp.json().await.unwrap_or(ErrorResponse {
                error: "Unknown error".into(),
            });
            bail!("List secrets failed: {}", error.error);
        }

        resp.json().await.context("Failed to parse response")
    }
}

// ============================================================================
// Command Handlers
// ============================================================================

async fn cmd_status(client: &EgideClient) -> Result<()> {
    let health = client.get_health().await?;

    println!("Egide server status:");
    println!("  Status:      {}", health.status);
    println!("  Version:     {}", health.version);
    println!("  Initialized: {}", health.initialized);
    println!("  Sealed:      {}", health.sealed);
    println!("  Uptime:      {}s", health.uptime_secs);

    Ok(())
}

/// Prefix of every bootstrap token.
const BOOTSTRAP_TOKEN_PREFIX: &str = "egb_";

/// Generates a bootstrap token: the `egb_` prefix followed by 64 lowercase hex characters.
fn generate_bootstrap_token() -> Result<String> {
    let secret = egide_crypto::random::generate_token(32)
        .map_err(|_| anyhow::anyhow!("Failed to generate a bootstrap token"))?;
    Ok(format!("{BOOTSTRAP_TOKEN_PREFIX}{}", *secret))
}

/// Resolves the bootstrap token from, in order: a file, the environment value, then
/// stdin (only when stdin is not a terminal). The result is trimmed and never empty.
fn resolve_bootstrap_token(
    file: Option<&Path>,
    env_value: Option<String>,
    stdin: &mut dyn BufRead,
    stdin_is_terminal: bool,
) -> Result<String> {
    let raw = if let Some(path) = file {
        std::fs::read_to_string(path).context("Failed to read the bootstrap token file")?
    } else if let Some(value) = env_value {
        value
    } else if !stdin_is_terminal {
        let mut line = String::new();
        stdin
            .read_line(&mut line)
            .context("Failed to read the bootstrap token from stdin")?;
        line
    } else {
        bail!(
            "No bootstrap token provided: use --bootstrap-token-file, set EGIDE_BOOTSTRAP_TOKEN, \
             or pipe the token on stdin"
        );
    };

    let token = raw.trim();
    if token.is_empty() {
        bail!("The bootstrap token is empty");
    }
    Ok(token.to_string())
}

fn cmd_operator_bootstrap_token() -> Result<()> {
    println!("{}", generate_bootstrap_token()?);
    Ok(())
}

async fn cmd_operator_init(
    client: &EgideClient,
    bootstrap_token: &str,
    shares: u8,
    threshold: u8,
) -> Result<()> {
    println!("Initializing Egide with {shares} shares, threshold {threshold}...");

    let result = client.init(bootstrap_token, shares, threshold).await?;

    println!();
    println!("Egide initialized successfully!");
    println!();
    println!("Unseal Keys (hex):");
    for (i, key) in result.keys.iter().enumerate() {
        println!("  Key {}: {}", i + 1, key);
    }
    println!();
    println!("Unseal Keys (base64):");
    for (i, key) in result.keys_base64.iter().enumerate() {
        println!("  Key {}: {}", i + 1, key);
    }
    println!();
    println!("Root Token: {}", result.root_token);
    println!();
    println!("IMPORTANT: Save these keys securely! They are required to unseal Egide.");
    println!("The root token is needed for administrative operations.");

    Ok(())
}

async fn cmd_operator_unseal(client: &EgideClient, key: Option<String>) -> Result<()> {
    let key = if let Some(k) = key {
        k
    } else {
        print!("Enter unseal key: ");
        io::stdout().flush()?;
        let stdin = io::stdin();
        let mut line = String::new();
        stdin.lock().read_line(&mut line)?;
        line.trim().to_string()
    };

    if key.is_empty() {
        bail!("Unseal key cannot be empty");
    }

    let result = client.unseal(&key).await?;

    if result.sealed {
        println!(
            "Unseal progress: {}/{} keys provided",
            result.progress, result.threshold
        );
        println!("Egide is still sealed. Provide more keys to complete unseal.");
    } else {
        println!("Egide is now unsealed!");
    }

    Ok(())
}

async fn cmd_operator_seal(client: &EgideClient) -> Result<()> {
    let result = client.seal().await?;

    if result.sealed {
        println!("Egide is now sealed.");
    } else {
        println!("Warning: Seal operation returned but vault reports unsealed.");
    }

    Ok(())
}

async fn cmd_secrets_get(
    client: &EgideClient,
    path: &str,
    format: &str,
    field: Option<&str>,
) -> Result<()> {
    let secret = client.secret_get(path).await?;

    match format {
        "json" => {
            println!("{}", serde_json::to_string_pretty(&secret.data)?);
        },
        "value" => {
            if let Some(field) = field {
                if let Some(value) = secret.data.get(field) {
                    println!("{value}");
                } else {
                    bail!("Field '{field}' not found in secret");
                }
            } else {
                for (k, v) in &secret.data {
                    println!("{k}={v}");
                }
            }
        },
        _ => bail!("Unknown format: {format}. Use 'json' or 'value'"),
    }

    Ok(())
}

async fn cmd_secrets_put(client: &EgideClient, path: &str, pairs: &[String]) -> Result<()> {
    let mut data = HashMap::new();

    for pair in pairs {
        let parts: Vec<&str> = pair.splitn(2, '=').collect();
        if parts.len() != 2 {
            bail!("Invalid key=value pair: {pair}. Use format: key=value");
        }
        data.insert(parts[0].to_string(), parts[1].to_string());
    }

    let result = client.secret_put(path, data).await?;

    println!("Secret written successfully (version {})", result.version);

    Ok(())
}

async fn cmd_secrets_delete(client: &EgideClient, path: &str) -> Result<()> {
    client.secret_delete(path).await?;
    println!("Secret '{path}' deleted");
    Ok(())
}

async fn cmd_secrets_list(client: &EgideClient) -> Result<()> {
    let result = client.secret_list().await?;

    if result.keys.is_empty() {
        println!("No secrets found");
    } else {
        println!("Secrets:");
        for key in &result.keys {
            println!("  {key}");
        }
    }

    Ok(())
}

// ============================================================================
// Main
// ============================================================================

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let client = EgideClient::new(&cli.addr, cli.token)?;

    match cli.command {
        Commands::Status => cmd_status(&client).await,
        Commands::Operator { command } => match command {
            OperatorCommands::Init {
                key_shares,
                key_threshold,
                bootstrap_token_file,
            } => {
                let bootstrap_token = resolve_bootstrap_token(
                    bootstrap_token_file.as_deref(),
                    std::env::var("EGIDE_BOOTSTRAP_TOKEN").ok(),
                    &mut io::stdin().lock(),
                    io::stdin().is_terminal(),
                )?;
                cmd_operator_init(&client, &bootstrap_token, key_shares, key_threshold).await
            },
            OperatorCommands::BootstrapToken => cmd_operator_bootstrap_token(),
            OperatorCommands::Unseal { key } => cmd_operator_unseal(&client, key).await,
            OperatorCommands::Seal => cmd_operator_seal(&client).await,
        },
        Commands::Secrets { command } => match command {
            SecretsCommands::Get {
                path,
                format,
                field,
            } => cmd_secrets_get(&client, &path, &format, field.as_deref()).await,
            SecretsCommands::Put { path, data } => cmd_secrets_put(&client, &path, &data).await,
            SecretsCommands::Delete { path } => cmd_secrets_delete(&client, &path).await,
            SecretsCommands::List => cmd_secrets_list(&client).await,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn write_temp_file(name: &str, content: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("egide-cli-test-{}-{name}", std::process::id()));
        std::fs::write(&path, content).expect("write temp file");
        path
    }

    #[test]
    fn file_wins_over_env_and_stdin() {
        let path = write_temp_file("file-wins", "from-file\n");
        let mut stdin = Cursor::new(b"from-stdin\n".to_vec());
        let token =
            resolve_bootstrap_token(Some(&path), Some("from-env".into()), &mut stdin, false)
                .expect("resolve");
        let _ = std::fs::remove_file(&path);
        assert_eq!(token, "from-file");
    }

    #[test]
    fn env_wins_over_stdin() {
        let mut stdin = Cursor::new(b"from-stdin\n".to_vec());
        let token = resolve_bootstrap_token(None, Some("from-env".into()), &mut stdin, false)
            .expect("resolve");
        assert_eq!(token, "from-env");
    }

    #[test]
    fn stdin_used_when_not_terminal() {
        let mut stdin = Cursor::new(b"from-stdin\n".to_vec());
        let token = resolve_bootstrap_token(None, None, &mut stdin, false).expect("resolve");
        assert_eq!(token, "from-stdin");
    }

    #[test]
    fn terminal_without_source_is_error_naming_all_sources() {
        let mut stdin = Cursor::new(Vec::new());
        let error = resolve_bootstrap_token(None, None, &mut stdin, true)
            .expect_err("must fail")
            .to_string();
        assert!(error.contains("--bootstrap-token-file"));
        assert!(error.contains("EGIDE_BOOTSTRAP_TOKEN"));
        assert!(error.to_lowercase().contains("stdin"));
    }

    #[test]
    fn whitespace_is_trimmed_and_empty_is_rejected() {
        let mut stdin = Cursor::new(Vec::new());
        let token = resolve_bootstrap_token(None, Some("  \tabc \n".into()), &mut stdin, false)
            .expect("resolve");
        assert_eq!(token, "abc");

        let mut stdin = Cursor::new(Vec::new());
        assert!(resolve_bootstrap_token(None, Some("   ".into()), &mut stdin, false).is_err());

        let mut stdin = Cursor::new(b"\n".to_vec());
        assert!(resolve_bootstrap_token(None, None, &mut stdin, false).is_err());

        let path = write_temp_file("empty", "  \n");
        let mut stdin = Cursor::new(Vec::new());
        let result = resolve_bootstrap_token(Some(&path), None, &mut stdin, false);
        let _ = std::fs::remove_file(&path);
        assert!(result.is_err());
    }

    #[test]
    fn generated_bootstrap_token_has_valid_format_and_is_unique() {
        let first = generate_bootstrap_token().expect("generate");
        let second = generate_bootstrap_token().expect("generate");
        assert_eq!(first.len(), 68);
        assert!(first.starts_with("egb_"));
        assert!(first[4..]
            .chars()
            .all(|c| matches!(c, '0'..='9' | 'a'..='f')));
        assert_ne!(first, second);
    }
}
