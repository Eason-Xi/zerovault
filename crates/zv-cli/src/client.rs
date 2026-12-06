use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use uuid::Uuid;
use zv_core::crypto::{CipherEnvelope, KdfParams, RegistrationBundle};
use zv_core::models::{EncryptedRecord, SyncAccepted, SyncConflict, SyncPushChange};

use crate::store::LocalStore;

#[derive(Deserialize)]
struct ApiErrorEnvelope {
    error: ApiErrorBody,
}

#[derive(Deserialize)]
struct ApiErrorBody {
    code: String,
    message: String,
}

#[derive(Serialize)]
struct PreloginReq<'a> {
    email: &'a str,
}

#[derive(Deserialize)]
pub struct PreloginResp {
    pub kdf: KdfParams,
    pub kdf_salt: String,
}

#[derive(Serialize)]
struct RegisterReq<'a> {
    #[serde(flatten)]
    bundle: &'a RegistrationBundle,
    device_name: &'a str,
    platform: &'a str,
}

#[derive(Serialize)]
struct LoginReq<'a> {
    email: &'a str,
    auth_verifier: &'a str,
    device_name: &'a str,
    platform: &'a str,
}

#[derive(Deserialize)]
pub struct AuthSessionResp {
    pub device_id: Uuid,
    pub access_token: String,
    pub refresh_token: String,
}

#[derive(Deserialize)]
pub struct LoginResp {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub access_token: String,
    pub refresh_token: String,
    pub kdf: KdfParams,
    pub kdf_salt: String,
    pub master_wrapped_vault_key: CipherEnvelope,
}

#[derive(Serialize)]
struct RefreshReq<'a> {
    refresh_token: &'a str,
}

#[derive(Serialize)]
struct RecoverChallengeReq<'a> {
    email: &'a str,
    recovery_auth_verifier: &'a str,
}

#[derive(Deserialize)]
pub struct RecoverChallengeResp {
    pub user_id: Uuid,
    pub recovery_wrapped_vault_key: CipherEnvelope,
}

#[derive(Serialize)]
pub struct RecoverCompleteReq<'a> {
    pub email: &'a str,
    pub recovery_auth_verifier: &'a str,
    pub new_kdf: &'a KdfParams,
    pub new_kdf_salt: &'a str,
    pub new_auth_verifier: &'a str,
    pub new_master_wrapped_vault_key: &'a CipherEnvelope,
}

#[derive(Deserialize)]
pub struct PullSyncResp {
    pub latest_revision: i64,
    pub records: Vec<EncryptedRecord>,
}

#[derive(Serialize)]
struct PushSyncReq<'a> {
    changes: &'a [SyncPushChange],
}

#[derive(Deserialize)]
pub struct PushSyncResp {
    pub accepted: Vec<SyncAccepted>,
    pub conflicts: Vec<SyncConflict>,
}

/// 服务端 HTTP 客户端（支持在 Access Token 失效时自动轮换 Refresh Token 并重试）
pub struct ApiClient {
    http: reqwest::Client,
    pub base_url: String,
}

impl ApiClient {
    pub fn new(base_url: impl Into<String>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?;
        let clean = base_url.into().trim().trim_end_matches('/').to_string();
        if clean.is_empty() {
            bail!("服务端地址不能为空，请使用 `zv init --server <url>` 或传入 `--server`");
        }
        Ok(Self {
            http,
            base_url: clean,
        })
    }

    async fn parse_response<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T> {
        let status = resp.status();
        let bytes = resp.bytes().await?;
        if status.is_success() {
            return Ok(serde_json::from_slice(&bytes)?);
        }
        if let Ok(err) = serde_json::from_slice::<ApiErrorEnvelope>(&bytes) {
            bail!(
                "服务端返回错误 ({} {}): {}",
                status.as_u16(),
                err.error.code,
                err.error.message
            );
        }
        let text = String::from_utf8_lossy(&bytes);
        bail!("服务端请求失败 ({}): {text}", status.as_u16());
    }

    pub async fn prelogin(&self, email: &str) -> Result<PreloginResp> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/prelogin", self.base_url))
            .json(&PreloginReq { email })
            .send()
            .await?;
        Self::parse_response(resp).await
    }

    pub async fn register(
        &self,
        bundle: &RegistrationBundle,
        device_name: &str,
    ) -> Result<AuthSessionResp> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/register", self.base_url))
            .json(&RegisterReq {
                bundle,
                device_name,
                platform: "cli",
            })
            .send()
            .await?;
        Self::parse_response(resp).await
    }

    pub async fn login(
        &self,
        email: &str,
        auth_verifier: &str,
        device_name: &str,
    ) -> Result<LoginResp> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/login", self.base_url))
            .json(&LoginReq {
                email,
                auth_verifier,
                device_name,
                platform: "cli",
            })
            .send()
            .await?;
        Self::parse_response(resp).await
    }

    pub async fn refresh(&self, refresh_token: &str) -> Result<AuthSessionResp> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/refresh", self.base_url))
            .json(&RefreshReq { refresh_token })
            .send()
            .await?;
        Self::parse_response(resp).await
    }

    pub async fn recover_challenge(
        &self,
        email: &str,
        recovery_auth_verifier: &str,
    ) -> Result<RecoverChallengeResp> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/recover/challenge", self.base_url))
            .json(&RecoverChallengeReq {
                email,
                recovery_auth_verifier,
            })
            .send()
            .await?;
        Self::parse_response(resp).await
    }

    pub async fn recover_complete(&self, req: &RecoverCompleteReq<'_>) -> Result<()> {
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/recover/complete", self.base_url))
            .json(req)
            .send()
            .await?;
        let _: serde_json::Value = Self::parse_response(resp).await?;
        Ok(())
    }

    async fn try_refresh(&self, store: &LocalStore) -> Result<String> {
        let acc = store.require_account()?;
        if acc.refresh_token.is_empty() {
            return Err(anyhow!("本地会话已退出，请重新登录"));
        }
        let refreshed = self.refresh(&acc.refresh_token).await.map_err(|e| {
            let _ = store.clear_tokens();
            anyhow!("刷新访问令牌失败，请重新登录: {e}")
        })?;
        store.update_tokens(&refreshed.access_token, &refreshed.refresh_token)?;
        Ok(refreshed.access_token)
    }

    pub async fn logout(&self, store: &LocalStore) -> Result<()> {
        let acc = store.require_account()?;
        if acc.access_token.is_empty() {
            return Ok(());
        }
        let resp = self
            .http
            .post(format!("{}/api/v1/auth/logout", self.base_url))
            .bearer_auth(&acc.access_token)
            .send()
            .await?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            return Ok(());
        }
        let _: serde_json::Value = Self::parse_response(resp).await?;
        Ok(())
    }

    pub async fn pull_sync(
        &self,
        store: &LocalStore,
        since_revision: i64,
    ) -> Result<PullSyncResp> {
        let acc = store.require_account()?;
        let url = format!(
            "{}/api/v1/vault/sync?since_revision={since_revision}",
            self.base_url
        );
        let resp = self.http.get(&url).bearer_auth(&acc.access_token).send().await?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            let new_token = self.try_refresh(store).await?;
            let retry = self.http.get(&url).bearer_auth(new_token).send().await?;
            return Self::parse_response(retry).await;
        }
        Self::parse_response(resp).await
    }

    pub async fn push_sync(
        &self,
        store: &LocalStore,
        changes: &[SyncPushChange],
    ) -> Result<PushSyncResp> {
        let acc = store.require_account()?;
        let url = format!("{}/api/v1/vault/sync", self.base_url);
        let req = PushSyncReq { changes };
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&acc.access_token)
            .json(&req)
            .send()
            .await?;
        if resp.status() == StatusCode::UNAUTHORIZED {
            let new_token = self.try_refresh(store).await?;
            let retry = self
                .http
                .post(&url)
                .bearer_auth(new_token)
                .json(&req)
                .send()
                .await?;
            return Self::parse_response(retry).await;
        }
        Self::parse_response(resp).await
    }
}

#[allow(dead_code)]
fn _touch_dt(_: DateTime<Utc>) {}
