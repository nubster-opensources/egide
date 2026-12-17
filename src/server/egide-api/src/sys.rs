//! System domain service methods: status, init, unseal, seal.

use egide_auth::{AuthContext, PresentedBootstrapToken};
use egide_seal::{SealError, SealStatus, ShamirConfig, Share};

use crate::{ServiceContext, ServiceError};

/// Snapshot of the vault system status.
#[derive(Debug)]
pub struct StatusView {
    /// Server version string.
    pub version: &'static str,
    /// Whether the vault has been initialized (Shamir shares distributed).
    pub initialized: bool,
    /// Whether the vault is currently sealed (master key not in memory).
    pub sealed: bool,
}

/// Result of a successful vault initialization.
#[derive(Debug)]
pub struct InitView {
    /// Root token shown exactly once; store it securely.
    pub root_token: String,
    /// Shamir key shares in hex encoding, one per holder.
    pub shares_hex: Vec<String>,
    /// Shamir key shares in standard base64 encoding (raw share bytes).
    ///
    /// Computed from the same source as `shares_hex`: the raw `Share::data` bytes.
    /// Provided so REST adapters can reproduce the `keys_base64` field without
    /// re-decoding hex, preserving byte-identical responses.
    pub shares_base64: Vec<String>,
}

/// Progress snapshot returned after each unseal share submission.
#[derive(Debug)]
pub struct UnsealView {
    /// Whether the vault is still sealed.
    pub sealed: bool,
    /// Threshold required to unseal.
    pub threshold: u8,
    /// Number of valid shares submitted so far.
    pub progress: u8,
}

impl ServiceContext {
    /// Returns a system status snapshot.
    ///
    /// Open to any caller; the transport layer may apply additional gating.
    pub async fn status(&self) -> StatusView {
        let seal = self.seal.read().await;
        let st = seal.status();
        StatusView {
            version: self.version,
            initialized: st != SealStatus::Uninitialized,
            sealed: st != SealStatus::Unsealed,
        }
    }

    /// Initializes the vault by generating Shamir shares and a root token.
    ///
    /// Requires the single-use bootstrap token. Verification, initialization and token
    /// consumption happen in one critical section under the seal write lock.
    ///
    /// Returns [`ServiceError::BadRequest`] if the vault is already initialized or if
    /// the Shamir configuration is invalid (e.g. threshold is 0, or shares < threshold);
    /// in the latter case the bootstrap token stays valid for a retry.
    /// Returns [`ServiceError::Unauthenticated`] if no bootstrap credential is held or
    /// the presented token does not match it.
    pub async fn init(
        &self,
        presented: &PresentedBootstrapToken,
        shares: u8,
        threshold: u8,
    ) -> Result<InitView, ServiceError> {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
        let config = ShamirConfig { shares, threshold };
        let mut seal = self.seal.write().await;
        if seal.status() != SealStatus::Uninitialized {
            return Err(ServiceError::BadRequest("already initialized".into()));
        }
        let mut bootstrap = self.bootstrap.lock().await;
        if !bootstrap
            .as_ref()
            .is_some_and(|credential| credential.matches(presented))
        {
            return Err(ServiceError::Unauthenticated(
                "bootstrap token required".into(),
            ));
        }
        let res = seal.initialize(config).await.map_err(|e| match e {
            SealError::InvalidConfig(msg) => ServiceError::BadRequest(msg),
            other => ServiceError::Internal(other.to_string()),
        })?;
        if let Some(credential) = bootstrap.take() {
            credential.consume();
        }
        Ok(InitView {
            root_token: res.root_token,
            shares_hex: res.shares.iter().map(egide_seal::Share::to_hex).collect(),
            shares_base64: res.shares.iter().map(|s| BASE64.encode(&s.data)).collect(),
        })
    }

    /// Submits one unseal share.
    ///
    /// Open to any caller (the share itself is the credential).
    /// Returns [`ServiceError::BadRequest`] if the vault is not initialized or the share is invalid.
    pub async fn unseal(&self, share_hex: &str) -> Result<UnsealView, ServiceError> {
        let share = Share::from_hex(share_hex)
            .map_err(|e| ServiceError::BadRequest(format!("invalid key: {e}")))?;
        let progress = {
            let mut seal = self.seal.write().await;
            match seal.status() {
                SealStatus::Uninitialized => {
                    return Err(ServiceError::BadRequest("not initialized".into()))
                },
                SealStatus::Unsealed => {
                    return Ok(UnsealView {
                        sealed: false,
                        threshold: 0,
                        progress: 0,
                    })
                },
                SealStatus::Sealed => seal
                    .unseal(&share)
                    .await
                    .map_err(|e| ServiceError::BadRequest(e.to_string()))?,
            }
        };
        if !progress.sealed {
            self.ensure_secrets_engine()
                .await
                .map_err(ServiceError::Internal)?;
            self.ensure_transit_engine()
                .await
                .map_err(ServiceError::Internal)?;
        }
        Ok(UnsealView {
            sealed: progress.sealed,
            threshold: progress.threshold,
            progress: progress.progress,
        })
    }

    /// Seals the vault, wiping the master key from memory.
    ///
    /// Requires a root [`AuthContext`]; returns [`ServiceError::Forbidden`] otherwise.
    /// Returns [`ServiceError::BadRequest`] if the vault is not currently unsealed.
    pub async fn seal(&self, ctx: &AuthContext) -> Result<(), ServiceError> {
        if !ctx.is_root() {
            return Err(ServiceError::Forbidden("seal requires root".into()));
        }
        {
            let mut seal = self.seal.write().await;
            if seal.status() != SealStatus::Unsealed {
                return Err(ServiceError::BadRequest("not unsealed".into()));
            }
            seal.seal();
        }
        self.clear_secrets_engine().await;
        self.clear_transit_engine().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egide_auth::{AuthContext, AuthMethod};

    use crate::test_support::{
        uninitialized_context, uninitialized_context_with_bootstrap, unsealed_context,
    };

    #[tokio::test]
    async fn status_reports_unsealed() {
        let (_t, c) = unsealed_context().await;
        let s = c.status().await;
        assert!(!s.sealed, "vault should be unsealed");
        assert!(s.initialized, "vault should be initialized");
    }

    #[tokio::test]
    async fn seal_requires_root() {
        let (_t, c) = unsealed_context().await;
        let non_root = AuthContext {
            account_id: "svc".into(),
            email: None,
            display_name: None,
            auth_method: AuthMethod::ServiceToken,
            expires_at: None,
        };
        let err = c.seal(&non_root).await.unwrap_err();
        assert!(
            matches!(err, ServiceError::Forbidden(_)),
            "expected Forbidden, got {err:?}"
        );
    }

    #[tokio::test]
    async fn seal_root_succeeds_and_reports_sealed() {
        let (_t, c) = unsealed_context().await;
        c.seal(&AuthContext::root()).await.expect("seal");
        let s = c.status().await;
        assert!(s.sealed, "vault should be sealed after seal()");
    }

    const TOKEN_A: &str = "egb_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TOKEN_B: &str = "egb_fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    #[tokio::test]
    async fn init_without_credential_is_unauthenticated() {
        let (_t, c) = uninitialized_context().await;
        let err = c
            .init(&PresentedBootstrapToken::new(TOKEN_A), 5, 3)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ServiceError::Unauthenticated(m) if m == "bootstrap token required"),
            "expected Unauthenticated, got {err:?}"
        );
    }

    #[tokio::test]
    async fn init_with_wrong_token_is_unauthenticated_and_leaves_vault_uninitialized() {
        let (_t, c) = uninitialized_context_with_bootstrap(TOKEN_A).await;
        let err = c
            .init(&PresentedBootstrapToken::new(TOKEN_B), 5, 3)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ServiceError::Unauthenticated(_)),
            "expected Unauthenticated, got {err:?}"
        );
        assert!(
            !c.status().await.initialized,
            "vault must stay uninitialized"
        );
    }

    #[tokio::test]
    async fn init_with_right_token_succeeds_and_consumes() {
        let (_t, c) = uninitialized_context_with_bootstrap(TOKEN_A).await;
        let view = c
            .init(&PresentedBootstrapToken::new(TOKEN_A), 5, 3)
            .await
            .expect("init");
        assert_eq!(view.shares_hex.len(), 5);
        assert_ne!(view.root_token, "");
        assert!(c.bootstrap.lock().await.is_none(), "credential consumed");
    }

    #[tokio::test]
    async fn replay_after_success_is_already_initialized() {
        let (_t, c) = uninitialized_context_with_bootstrap(TOKEN_A).await;
        c.init(&PresentedBootstrapToken::new(TOKEN_A), 5, 3)
            .await
            .expect("init");
        let err = c
            .init(&PresentedBootstrapToken::new(TOKEN_A), 5, 3)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ServiceError::BadRequest(m) if m.contains("already initialized")),
            "expected already initialized, got {err:?}"
        );
    }

    #[tokio::test]
    async fn invalid_config_keeps_token_for_retry() {
        // threshold=0 is rejected as InvalidConfig and must map to BadRequest (400).
        let (_t, c) = uninitialized_context_with_bootstrap(TOKEN_A).await;
        let right = PresentedBootstrapToken::new(TOKEN_A);
        let err = c.init(&right, 0, 0).await.unwrap_err();
        assert!(
            matches!(err, ServiceError::BadRequest(_)),
            "expected BadRequest for invalid Shamir config, got {err:?}"
        );
        c.init(&right, 5, 3).await.expect("retry with same token");
    }

    #[tokio::test]
    async fn already_initialized_wins_over_bad_token() {
        let (_t, c) = unsealed_context().await;
        let err = c
            .init(&PresentedBootstrapToken::new(TOKEN_B), 5, 3)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ServiceError::BadRequest(_)),
            "expected BadRequest, got {err:?}"
        );
    }
}
