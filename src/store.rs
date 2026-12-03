//! The client's durable state: a JSON file only its user can read, locked across processes.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use reqwest::Url;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use tokio::sync::{Mutex, OwnedMutexGuard};

use crate::moderator::CredentialKey;
use crate::wire::base64url;

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct State {
    pub endorsements: Vec<StoredEndorsement>,
    pub credentials: Vec<StoredCredential>,
    /// Presented credentials whose update hasn't arrived (Protocols §5.2.4).
    pub pending: Vec<PendingSpend>,
    /// World IdP tokens by the resource they are bound to (RFC 8707).
    pub tokens: BTreeMap<String, StoredToken>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct StoredEndorsement {
    /// The origin of the World IdP whose anchor granted it.
    pub issuer: String,
    #[serde(with = "base64url")]
    pub anchor_key: Vec<u8>,
    #[serde(with = "base64url")]
    pub ctx_iss: Vec<u8>,
    /// ec-ihat's encoding, secret until redeemed.
    #[serde(with = "base64url")]
    pub endorsement: Vec<u8>,
}

/// The Moderator and key that a credential is spent with.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct CredentialOrigin {
    #[serde(with = "url_string")]
    pub configuration_url: Url,
    #[serde(with = "url_string")]
    pub issuance_uri: Url,
    #[serde(flatten)]
    pub key: CredentialKey,
}

impl CredentialOrigin {
    /// Whether a credential from `self` can be spent where `other` is challenged.
    pub fn matches(&self, other: &Self) -> bool {
        self.configuration_url == other.configuration_url
            && self.key.public_key == other.key.public_key
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct StoredCredential {
    #[serde(flatten)]
    pub origin: CredentialOrigin,
    /// ec-act's encoding.
    #[serde(with = "base64url")]
    pub credential: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PendingSpend {
    #[serde(flatten)]
    pub origin: CredentialOrigin,
    #[serde(with = "base64url")]
    pub spend_state: Vec<u8>,
    #[serde(with = "base64url")]
    pub recovery_handle: Vec<u8>,
    /// Unix seconds.
    pub sent_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredToken {
    #[serde(with = "url_string")]
    pub token_endpoint: Url,
    pub access_token: String,
    /// Rotated on every refresh.
    pub refresh_token: Option<String>,
    /// Unix seconds, or `None` when the server didn't say.
    pub expires_at: Option<u64>,
}

impl State {
    pub fn remove_pending(&mut self, recovery_handle: &[u8]) {
        self.pending
            .retain(|spend| spend.recovery_handle != recovery_handle);
    }
}

#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    /// Queues this process's tasks before they block on the file lock.
    local: Arc<Mutex<()>>,
}

/// The state, loaded under both locks, which it holds until dropped.
pub(crate) struct Guard {
    pub state: State,
    path: PathBuf,
    _file_lock: File,
    _local: OwnedMutexGuard<()>,
}

impl Store {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            local: Arc::default(),
        }
    }

    /// Locks the state file against this process's other tasks and other processes, then loads it.
    pub(crate) async fn lock(&self) -> io::Result<Guard> {
        let local = self.local.clone().lock_owned().await;
        let path = self.path.clone();
        let (file_lock, state) = blocking(move || {
            let lock_path = path.with_extension("lock");
            create_private_dir(&lock_path)?;
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .open(&lock_path)?;
            file.lock()?;
            Ok((file, load(&path)?))
        })
        .await?;
        Ok(Guard {
            state,
            path: self.path.clone(),
            _file_lock: file_lock,
            _local: local,
        })
    }
}

impl Guard {
    /// Replaces the file atomically: a 0600 temporary file, fsync, rename, then fsync of the directory.
    pub async fn save(&self) -> io::Result<()> {
        let json = serde_json::to_vec_pretty(&self.state)?;
        let path = self.path.clone();
        blocking(move || {
            let temporary = path.with_extension("json.tmp");
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&temporary)?;
            file.write_all(&json)?;
            file.sync_all()?;
            fs::rename(&temporary, &path)?;
            File::open(parent(&path)?)?.sync_all()
        })
        .await
    }
}

mod url_string {
    use super::{Deserialize, Deserializer, Serializer, Url, de};

    pub fn serialize<S: Serializer>(url: &Url, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(url.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Url, D::Error> {
        Url::parse(&String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(io::Error::other)?
}

fn load(path: &Path) -> io::Result<State> {
    match fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(State::default()),
        Err(err) => Err(err),
    }
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent(path)?)
}

fn parent(path: &Path) -> io::Result<&Path> {
    path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the state file needs a parent directory",
        )
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[tokio::test]
    async fn saved_state_loads_back_readable_only_by_its_user() {
        let dir = std::env::temp_dir().join(format!("mole-plugin-store-{}", std::process::id()));
        let path = dir.join("state.json");
        let store = Store::new(path.clone());

        let mut guard = store.lock().await.unwrap();
        assert!(guard.state.endorsements.is_empty());
        guard.state.endorsements.push(StoredEndorsement {
            issuer: "https://auth.world.org".into(),
            anchor_key: vec![2; 33],
            ctx_iss: b"2026-12".to_vec(),
            endorsement: vec![9; 4],
        });
        guard.save().await.unwrap();
        drop(guard);

        let guard = store.lock().await.unwrap();
        assert_eq!(guard.state.endorsements[0].ctx_iss, b"2026-12");
        assert_eq!(guard.state.endorsements[0].endorsement, [9; 4]);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        drop(guard);
        fs::remove_dir_all(dir).unwrap();
    }
}
