use crate::crypto::{self, CryptoError, SecretKeyBytes};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

const KEYRING_SERVICE: &str = "blindkey-vault";
const KEYRING_USER: &str = "session-dek";

#[derive(Error, Debug)]
pub enum VaultError {
    #[error("vault not initialized")]
    NotInitialized,
    #[error("vault is locked")]
    Locked,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("service '{0}' not found")]
    ServiceNotFound(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InjectionMode {
    /// Injects `Authorization: Bearer <key>`
    Bearer,
    /// Injects a custom header, e.g. `x-api-key: <key>`
    Header { name: String },
    /// Injects a query parameter, e.g. `?api_key=<key>`
    Query { param: String },
    /// Injects HTTP Basic auth with `<key>` as password (or `user:key` if key contains `:`)
    Basic,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ServiceEntry {
    pub name: String,
    pub description: String,
    pub api_key: String,
    #[zeroize(skip)]
    pub injection: InjectionMode,
    /// Allowed hostnames, e.g. ["api.github.com"]. Empty = denied by default for safety!
    pub allowed_hosts: Vec<String>,
    /// Allowed HTTP methods, e.g. ["GET", "POST"].
    pub allowed_methods: Vec<String>,
    pub enabled: bool,
    #[zeroize(skip)]
    pub created_at: DateTime<Utc>,
}

/// Safe public view of a service — NEVER contains the API key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceSummary {
    pub name: String,
    pub description: String,
    pub injection_type: String,
    pub allowed_hosts: Vec<String>,
    pub allowed_methods: Vec<String>,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

impl From<&ServiceEntry> for ServiceSummary {
    fn from(s: &ServiceEntry) -> Self {
        let injection_type = match &s.injection {
            InjectionMode::Bearer => "bearer".to_string(),
            InjectionMode::Header { name } => format!("header:{name}"),
            InjectionMode::Query { param } => format!("query:{param}"),
            InjectionMode::Basic => "basic".to_string(),
        };
        Self {
            name: s.name.clone(),
            description: s.description.clone(),
            injection_type,
            allowed_hosts: s.allowed_hosts.clone(),
            allowed_methods: s.allowed_methods.clone(),
            enabled: s.enabled,
            created_at: s.created_at,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub service: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub allowed: bool,
    pub note: String,
}

#[derive(Default, Serialize, Deserialize)]
pub struct VaultPayload {
    pub services: BTreeMap<String, ServiceEntry>,
    pub audit_log: Vec<AuditEntry>,
}

#[derive(Serialize, Deserialize)]
struct EncryptedVaultFile {
    version: u8,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

pub fn default_vault_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("BLINDKEY_HOME") {
        return PathBuf::from(dir);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".config").join("blindkey")
}

pub fn default_vault_path() -> PathBuf {
    default_vault_dir().join("vault.bk")
}

fn session_token_path(vault_path: &Path) -> PathBuf {
    vault_path.with_extension("session")
}

pub struct Vault {
    pub path: PathBuf,
    key: Option<SecretKeyBytes>,
    payload: VaultPayload,
}

impl Vault {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            key: None,
            payload: VaultPayload::default(),
        }
    }

    pub fn is_initialized(&self) -> bool {
        self.path.exists()
    }

    pub fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }

    /// Initializes a brand new encrypted vault with the given master password.
    pub fn init(&mut self, master_password: &str, remember_session: bool) -> Result<(), VaultError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let salt: [u8; 16] = crypto::random_bytes();
        let key = crypto::derive_key(master_password, &salt)?;
        self.key = Some(key);
        self.payload = VaultPayload::default();
        self.save_with_salt(&salt)?;
        if remember_session {
            self.store_session_key();
        }
        Ok(())
    }

    /// Unlocks an existing vault with the master password.
    pub fn unlock(&mut self, master_password: &str, remember_session: bool) -> Result<(), VaultError> {
        if !self.is_initialized() {
            return Err(VaultError::NotInitialized);
        }
        let file: EncryptedVaultFile = serde_json::from_str(&fs::read_to_string(&self.path)?)?;
        let salt = decode_fixed::<16>(&file.salt_b64)?;
        let key = crypto::derive_key(master_password, &salt)?;
        self.decrypt_with_key(key.clone(), &file)?;
        if remember_session {
            self.store_session_key();
        }
        Ok(())
    }

    /// Attempts automatic unlock from env var, OS Keyring, or local 0600 session key.
    pub fn unlock_auto(&mut self) -> Result<(), VaultError> {
        if !self.is_initialized() {
            return Err(VaultError::NotInitialized);
        }
        if let Ok(pw) = std::env::var("BLINDKEY_MASTER_PASSWORD") {
            return self.unlock(&pw, false);
        }
        let file: EncryptedVaultFile = serde_json::from_str(&fs::read_to_string(&self.path)?)?;
        if let Some(key) = self.load_session_key() {
            if self.decrypt_with_key(key, &file).is_ok() {
                return Ok(());
            }
        }
        Err(VaultError::Locked)
    }

    pub fn lock(&mut self) {
        self.key = None;
        self.payload = VaultPayload::default();
        self.clear_session_key();
    }

    fn decrypt_with_key(
        &mut self,
        key: SecretKeyBytes,
        file: &EncryptedVaultFile,
    ) -> Result<(), VaultError> {
        let nonce = decode_fixed::<24>(&file.nonce_b64)?;
        let ct = B64
            .decode(&file.ciphertext_b64)
            .map_err(|_| CryptoError::DecryptFailed)?;
        let pt = crypto::decrypt(&key, &nonce, &ct)?;
        let payload: VaultPayload = serde_json::from_slice(&pt)?;
        self.key = Some(key);
        self.payload = payload;
        Ok(())
    }

    pub fn save(&self) -> Result<(), VaultError> {
        let salt = if self.path.exists() {
            let file: EncryptedVaultFile = serde_json::from_str(&fs::read_to_string(&self.path)?)?;
            decode_fixed::<16>(&file.salt_b64)?
        } else {
            crypto::random_bytes()
        };
        self.save_with_salt(&salt)
    }

    fn save_with_salt(&self, salt: &[u8; 16]) -> Result<(), VaultError> {
        let key = self.key.as_ref().ok_or(VaultError::Locked)?;
        let pt = serde_json::to_vec(&self.payload)?;
        let (nonce, ct) = crypto::encrypt(key, &pt)?;
        let file = EncryptedVaultFile {
            version: 1,
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce),
            ciphertext_b64: B64.encode(ct),
        };
        let tmp = self.path.with_extension("bk.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(&file)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    pub fn upsert_service(&mut self, entry: ServiceEntry) -> Result<(), VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        self.payload.services.insert(entry.name.clone(), entry);
        self.save()
    }

    pub fn remove_service(&mut self, name: &str) -> Result<bool, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        let removed = self.payload.services.remove(name).is_some();
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    pub fn list_summaries(&self) -> Result<Vec<ServiceSummary>, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        Ok(self.payload.services.values().map(ServiceSummary::from).collect())
    }

    pub fn get_service(&self, name: &str) -> Result<&ServiceEntry, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        self.payload
            .services
            .get(name)
            .ok_or_else(|| VaultError::ServiceNotFound(name.to_string()))
    }

    pub fn record_audit(&mut self, entry: AuditEntry) -> Result<(), VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        self.payload.audit_log.push(entry);
        if self.payload.audit_log.len() > 200 {
            let drain_count = self.payload.audit_log.len() - 200;
            self.payload.audit_log.drain(0..drain_count);
        }
        self.save()
    }

    pub fn audit_log(&self) -> Result<&[AuditEntry], VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        Ok(&self.payload.audit_log)
    }

    fn store_session_key(&self) {
        let Some(key) = &self.key else { return };
        let b64 = B64.encode(key.0);
        let sp = session_token_path(&self.path);
        if fs::write(&sp, &b64).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&sp, fs::Permissions::from_mode(0o600));
            }
        }
        if std::env::var("BLINDKEY_USE_KEYRING").ok().as_deref() == Some("1") {
            if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER) {
                let _ = entry.set_password(&b64);
            }
        }
    }

    fn load_session_key(&self) -> Option<SecretKeyBytes> {
        let sp = session_token_path(&self.path);
        if let Ok(b64) = fs::read_to_string(sp) {
            if let Ok(bytes) = decode_fixed::<32>(b64.trim()) {
                return Some(SecretKeyBytes(bytes));
            }
        }
        if std::env::var("BLINDKEY_USE_KEYRING").ok().as_deref() == Some("1") {
            if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER) {
                if let Ok(b64) = entry.get_password() {
                    if let Ok(bytes) = decode_fixed::<32>(&b64) {
                        return Some(SecretKeyBytes(bytes));
                    }
                }
            }
        }
        None
    }

    fn clear_session_key(&self) {
        let _ = fs::remove_file(session_token_path(&self.path));
        if std::env::var("BLINDKEY_USE_KEYRING").ok().as_deref() == Some("1") {
            if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER) {
                let _ = entry.delete_credential();
            }
        }
    }
}

fn decode_fixed<const N: usize>(b64: &str) -> Result<[u8; N], CryptoError> {
    let vec = B64.decode(b64).map_err(|_| CryptoError::DecryptFailed)?;
    vec.try_into().map_err(|_| CryptoError::DecryptFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("blindkey_test_{}_{}.bk", name, std::process::id()));
        let _ = fs::remove_file(&p);
        let _ = fs::remove_file(p.with_extension("session"));
        p
    }

    #[test]
    fn vault_init_save_unlock_roundtrip() {
        let p = temp_vault_path("roundtrip");
        let mut v = Vault::new(p.clone());
        v.init("master-y2k-pass", false).unwrap();
        v.upsert_service(ServiceEntry {
            name: "github".into(),
            description: "GitHub REST API".into(),
            api_key: "ghp_secret_123456".into(),
            injection: InjectionMode::Bearer,
            allowed_hosts: vec!["api.github.com".into()],
            allowed_methods: vec!["GET".into()],
            enabled: true,
            created_at: Utc::now(),
        })
        .unwrap();

        let summaries = v.list_summaries().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].name, "github");

        // Re-open in fresh Vault instance
        let mut v2 = Vault::new(p.clone());
        assert!(v2.unlock("wrong", false).is_err());
        v2.unlock("master-y2k-pass", false).unwrap();
        assert_eq!(v2.get_service("github").unwrap().api_key, "ghp_secret_123456");

        let _ = fs::remove_file(&p);
    }
}
