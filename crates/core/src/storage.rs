//! Profile persistence.
//!
//! Profiles are stored as a pretty-printed JSON document in the platform configuration directory,
//! or in memory for tests. Secrets are never persisted here; only keyring entry names are.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::address;
use crate::error::{CoreError, CoreResult};
use crate::profile::{AuthMethod, ConnectionProfile, PROFILE_SCHEMA_VERSION, SecretKey};
use crate::secrets::SecretStore;

/// Persistence for connection profiles.
pub trait ProfileStore: Send + Sync + 'static {
    /// Returns every stored profile.
    fn load_all(&self) -> CoreResult<Vec<ConnectionProfile>>;

    /// Inserts a new profile or replaces the existing one with the same id.
    fn upsert(&self, profile: ConnectionProfile) -> CoreResult<()>;

    /// Removes the profile with the given id.
    fn remove(&self, id: Uuid) -> CoreResult<()>;
}

/// In-memory [`ProfileStore`], useful for tests and as a fallback when the config directory is
/// unavailable.
#[derive(Default)]
pub struct InMemoryProfileStore {
    profiles: Mutex<Vec<ConnectionProfile>>,
}

impl InMemoryProfileStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<ConnectionProfile>> {
        self.profiles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl ProfileStore for InMemoryProfileStore {
    fn load_all(&self) -> CoreResult<Vec<ConnectionProfile>> {
        Ok(self.lock().clone())
    }

    fn upsert(&self, profile: ConnectionProfile) -> CoreResult<()> {
        let mut profiles = self.lock();
        match profiles
            .iter_mut()
            .find(|existing| existing.id == profile.id)
        {
            Some(slot) => *slot = profile,
            None => profiles.push(profile),
        }
        Ok(())
    }

    fn remove(&self, id: Uuid) -> CoreResult<()> {
        let mut profiles = self.lock();
        let before = profiles.len();
        profiles.retain(|profile| profile.id != id);
        if profiles.len() == before {
            return Err(CoreError::ProfileNotFound(id));
        }
        Ok(())
    }
}

/// JSON file backed [`ProfileStore`] with atomic writes.
///
/// The whole read-modify-write cycle is serialized by an internal mutex, and writes go to a
/// temporary file in the same directory before being renamed over the target, so a crash can never
/// leave a half-written profile list.
pub struct JsonProfileStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl JsonProfileStore {
    /// Opens the default profile file inside the platform configuration directory.
    pub fn open_default() -> CoreResult<Self> {
        let project_dirs = ProjectDirs::from("dev", "infradeck", "infradeck")
            .ok_or(CoreError::ConfigDirUnavailable)?;
        Ok(Self::with_path(
            project_dirs.config_dir().join("profiles.json"),
        ))
    }

    /// Creates a store backed by an explicit file path.
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    /// Path of the JSON file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn tmp_path(&self) -> PathBuf {
        let file_name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("profiles.json");
        self.path.with_file_name(format!("{file_name}.tmp"))
    }

    fn read_all(&self) -> CoreResult<Vec<ConnectionProfile>> {
        match std::fs::read_to_string(&self.path) {
            Ok(raw) => {
                if raw.trim().is_empty() {
                    return Ok(Vec::new());
                }
                let file: ProfilesFile = serde_json::from_str(&raw)?;
                if file.version > PROFILE_SCHEMA_VERSION {
                    tracing::warn!(
                        file_version = file.version,
                        supported_version = PROFILE_SCHEMA_VERSION,
                        path = %self.path.display(),
                        "profiles file was written by a newer Infradeck version; loading it anyway"
                    );
                }
                Ok(file.profiles)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(err) => Err(err.into()),
        }
    }

    fn write_all(&self, profiles: &[ConnectionProfile]) -> CoreResult<()> {
        let parent = self.path.parent().ok_or_else(|| {
            CoreError::Internal(format!(
                "profile file path has no parent directory: {}",
                self.path.display()
            ))
        })?;
        std::fs::create_dir_all(parent)?;

        let document = ProfilesFile {
            version: PROFILE_SCHEMA_VERSION,
            profiles: profiles.to_vec(),
        };
        let bytes = serde_json::to_vec_pretty(&document)?;

        let tmp_path = self.tmp_path();
        let write_result = (|| -> std::io::Result<()> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&tmp_path, &self.path)
        })();

        if let Err(err) = write_result {
            // Best effort cleanup so a failed write does not leave a stale `.tmp` file behind.
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        Ok(())
    }
}

impl ProfileStore for JsonProfileStore {
    fn load_all(&self) -> CoreResult<Vec<ConnectionProfile>> {
        let _guard = self.lock();
        self.read_all()
    }

    fn upsert(&self, profile: ConnectionProfile) -> CoreResult<()> {
        let _guard = self.lock();
        let mut profiles = self.read_all()?;
        match profiles
            .iter_mut()
            .find(|existing| existing.id == profile.id)
        {
            Some(slot) => *slot = profile,
            None => profiles.push(profile),
        }
        self.write_all(&profiles)
    }

    fn remove(&self, id: Uuid) -> CoreResult<()> {
        let _guard = self.lock();
        let mut profiles = self.read_all()?;
        let before = profiles.len();
        profiles.retain(|profile| profile.id != id);
        if profiles.len() == before {
            return Err(CoreError::ProfileNotFound(id));
        }
        self.write_all(&profiles)
    }
}

/// On-disk document format.
#[derive(Debug, Serialize, Deserialize)]
struct ProfilesFile {
    #[serde(default = "default_schema_version")]
    version: u32,
    profiles: Vec<ConnectionProfile>,
}

fn default_schema_version() -> u32 {
    PROFILE_SCHEMA_VERSION
}

/// High level profile operations combining a [`ProfileStore`] with a [`SecretStore`].
pub struct ProfileService {
    store: Arc<dyn ProfileStore>,
    secrets: Arc<dyn SecretStore>,
    /// Serializes changes. A keyring prompt can keep one waiting for minutes, and a newer change
    /// of the same profile must not be overwritten when it continues.
    changes: Mutex<()>,
    /// Messages for [`Self::take_notices`].
    notices: Mutex<Vec<String>>,
}

impl ProfileService {
    /// Creates a service over the given store and secret backend.
    pub fn new(store: Arc<dyn ProfileStore>, secrets: Arc<dyn SecretStore>) -> Self {
        Self {
            store,
            secrets,
            changes: Mutex::new(()),
            notices: Mutex::default(),
        }
    }

    fn lock_changes(&self) -> std::sync::MutexGuard<'_, ()> {
        self.changes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_notices(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.notices
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Takes the messages the user must see about passwords that [`Self::list`] found but could
    /// not use. They contain no secret.
    pub fn take_notices(&self) -> Vec<String> {
        std::mem::take(&mut *self.lock_notices())
    }

    /// Lists the profiles exactly as they are stored.
    ///
    /// For callers that only look something up. Unlike [`Self::list`], this neither moves a login
    /// out of a host nor asks the secret store for anything.
    pub fn stored(&self) -> CoreResult<Vec<ConnectionProfile>> {
        self.store.load_all()
    }

    /// Lists all stored profiles.
    ///
    /// Older versions could store a login inside the host. Such a login is moved to the secret
    /// store first. A profile for which that fails is listed as it is stored.
    pub fn list(&self) -> CoreResult<Vec<ConnectionProfile>> {
        let has_login =
            |profile: &ConnectionProfile| address::has_credentials(&profile.host, profile.kind);

        let profiles = self.store.load_all()?;
        if !profiles.iter().any(has_login) {
            return Ok(profiles);
        }

        let _guard = self.lock_changes();
        // Another call may have moved the login while this one waited for the lock.
        let profiles = self.store.load_all()?;
        for profile in profiles.iter().filter(|profile| has_login(profile)) {
            if let Err(err) = self.move_login_out_of_host(profile) {
                tracing::warn!(
                    profile_id = %profile.id,
                    error = %err,
                    "could not move the login of a connection out of its host; the stored \
                     profile was not changed"
                );
            }
        }
        self.store.load_all()
    }

    /// Moves the login inside the host of `profile` to the secret store and saves the profile.
    ///
    /// The profile is saved only after the secret store has the password, so a failure never
    /// loses it. The login the profile already has stays in use. A different one in the host can
    /// still be the newer one, so its password is kept under a key of its own.
    fn move_login_out_of_host(&self, profile: &ConnectionProfile) -> CoreResult<()> {
        let port = profile.port.map(|port| port.to_string());
        let mut address = address::parse_with_port(
            &profile.host,
            profile.kind,
            port.as_deref().unwrap_or_default(),
        )
        // The address can belong to another service. Its password must go all the same.
        .or_else(|_| address::strip_credentials(&profile.host, profile.kind))
        .map_err(|err| CoreError::InvalidProfile(err.to_string()))?;

        let own_username = match &profile.auth {
            AuthMethod::Credentials { username, .. } => username.trim(),
            AuthMethod::ApiToken { username, .. } => username.as_deref().unwrap_or_default().trim(),
            AuthMethod::WindowsAuth | AuthMethod::Kubeconfig { .. } => "",
        };
        let host_key = SecretKey::for_host_password(profile.id);
        let mut stored_as = None;
        if let Some(password) = &address.password {
            let same_user = own_username.is_empty()
                || address
                    .username
                    .as_ref()
                    .is_none_or(|username| username == own_username);
            let own_key = password_key(profile);
            stored_as = match self.secrets.get(&own_key)? {
                Some(stored) if stored == *password => None,
                None if same_user => Some(own_key),
                _ => Some(host_key.clone()),
            };
            if let Some(key) = &stored_as {
                self.secrets.set(key, password)?;
            }
        }
        let is_second_login = stored_as.as_ref() == Some(&host_key);

        // The keyring can keep this waiting for minutes. Another Infradeck process may have changed
        // or deleted the connection in the meantime, and its change counts.
        let current = self.store.load_all()?;
        if !current.contains(profile) {
            if let Some(key) = stored_as
                && !current.iter().any(|current| current.id == profile.id)
            {
                self.secrets.delete(&key)?;
            }
            return Ok(());
        }

        let mut moved = profile.clone();
        // A TLS option that leaves the host must be kept in the TLS mode. One that stays, as in a
        // MongoDB URI, already applied next to the mode the user chose.
        let kept = address::parse(&address.host, profile.kind);
        if let Some(tls) = address.tls
            && !kept.is_ok_and(|kept| kept.tls.is_some())
        {
            moved.tls = moved.tls.max(tls);
        }
        moved.host = address.host;
        moved.port = address.port.or(moved.port);
        moved.database = moved.database.or(address.database);
        // A user name without its password would make a login of two halves.
        if own_username.is_empty() && !is_second_login {
            match &mut moved.auth {
                AuthMethod::Credentials { username, .. } => {
                    *username = address.username.take().unwrap_or_default();
                }
                AuthMethod::ApiToken { username, .. } => *username = address.username.take(),
                AuthMethod::WindowsAuth | AuthMethod::Kubeconfig { .. } => {}
            }
        }
        self.store.upsert(moved)?;

        if is_second_login {
            tracing::warn!(
                profile_id = %profile.id,
                secret_key = %host_key,
                "the host of a connection contained a second login; its password was kept in the \
                 secret store"
            );
            let user = address
                .username
                .map(|username| format!(" for user \"{username}\""))
                .unwrap_or_default();
            self.lock_notices().push(format!(
                "\"{}\" had a second login{user} in its address. Its password is not used, but kept \
                 in the keyring as {host_key}.",
                profile.name
            ));
        }
        Ok(())
    }

    /// Validates and persists a profile, optionally storing a new secret for it.
    ///
    /// The secret is written before the profile so a failed keyring write never leaves a profile
    /// pointing at a missing secret. When the profile no longer uses its previous secret (for
    /// example after switching from credentials to Windows authentication) the old keyring entry
    /// is deleted once the profile has been persisted.
    pub fn save(&self, profile: ConnectionProfile, new_secret: Option<String>) -> CoreResult<()> {
        profile.validate()?;

        let _guard = self.lock_changes();
        let previous = self
            .store
            .load_all()?
            .into_iter()
            .find(|existing| existing.id == profile.id);
        let previous_secret_key = previous
            .as_ref()
            .and_then(|existing| existing.auth.secret_key().cloned());
        let new_secret_key = profile.auth.secret_key().cloned();

        if let Some(secret) = new_secret
            && let Some(key) = profile.auth.secret_key()
        {
            self.secrets.set(key, &secret)?;
        }

        self.store.upsert(profile)?;

        if let Some(previous_key) = previous_secret_key
            && new_secret_key.as_ref() != Some(&previous_key)
            && let Err(err) = self.secrets.delete(&previous_key)
        {
            // The profile is already persisted; a failed cleanup must not fail the save. A stale
            // keyring entry is preferable to losing the user's edits.
            tracing::warn!(
                error = %err,
                secret_key = %previous_key,
                "failed to remove orphaned secret after authentication change"
            );
        }

        Ok(())
    }

    /// Removes a profile and its associated secret (if any).
    ///
    /// After an error of the secret store the profile is gone, but its secret may remain.
    pub fn delete(&self, id: Uuid) -> CoreResult<()> {
        let _guard = self.lock_changes();
        let profile = self
            .store
            .load_all()?
            .into_iter()
            .find(|profile| profile.id == id)
            .ok_or(CoreError::ProfileNotFound(id))?;

        self.store.remove(id)?;

        if let Err(err) = self.delete_passwords(&profile) {
            tracing::warn!(
                profile_id = %id,
                error = %err,
                "could not check the secret store for a password of the deleted connection"
            );
            // A login type without a secret only has a password there when `list` moved one.
            if profile.auth.secret_key().is_some() {
                return Err(CoreError::Secret(
                    "the connection was deleted, but its password may still be in the keyring"
                        .to_string(),
                ));
            }
        }

        Ok(())
    }

    /// Deletes every password that can be stored for `profile`.
    fn delete_passwords(&self, profile: &ConnectionProfile) -> CoreResult<()> {
        let own = self.secrets.delete(&password_key(profile));
        let from_host = self
            .secrets
            .delete(&SecretKey::for_host_password(profile.id));
        own.and(from_host)
    }
}

/// Key of the password of `profile`, also for a login type that does not use one.
fn password_key(profile: &ConnectionProfile) -> SecretKey {
    match profile.auth.secret_key() {
        Some(key) => key.clone(),
        None => SecretKey::for_profile(profile.id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{AuthMethod, Environment, SecretKey, ServiceKind};
    use crate::secrets::InMemorySecretStore;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn sample_profile(name: &str) -> ConnectionProfile {
        ConnectionProfile::new(
            name,
            ServiceKind::Postgres,
            Environment::Dev,
            "localhost",
            AuthMethod::Credentials {
                username: "app".to_string(),
                secret_key: SecretKey::for_profile(Uuid::new_v4()),
            },
        )
    }

    fn temp_store() -> (tempfile::TempDir, JsonProfileStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = JsonProfileStore::with_path(dir.path().join("profiles.json"));
        (dir, store)
    }

    fn directory_entries(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn missing_file_loads_empty() {
        let (_dir, store) = temp_store();
        assert!(store.load_all().unwrap().is_empty());
        assert!(!store.path().exists());
    }

    #[test]
    fn upsert_inserts_and_updates() {
        let (_dir, store) = temp_store();
        let mut profile = sample_profile("first");
        let id = profile.id;

        store.upsert(profile.clone()).unwrap();
        assert_eq!(store.load_all().unwrap(), vec![profile.clone()]);

        profile.name = "renamed".to_string();
        store.upsert(profile.clone()).unwrap();
        let loaded = store.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "renamed");

        assert_eq!(store.remove(id).unwrap(), ());
        assert!(store.load_all().unwrap().is_empty());
    }

    #[test]
    fn remove_unknown_profile_fails() {
        let (_dir, store) = temp_store();
        let id = Uuid::new_v4();
        assert!(matches!(
            store.remove(id),
            Err(CoreError::ProfileNotFound(missing)) if missing == id
        ));
    }

    #[test]
    fn writes_versioned_document_without_leaving_tmp_files() {
        let (dir, store) = temp_store();
        let profile = sample_profile("first");
        store.upsert(profile.clone()).unwrap();

        let raw = std::fs::read_to_string(store.path()).unwrap();
        let document: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(document["version"], PROFILE_SCHEMA_VERSION);
        assert_eq!(document["profiles"][0]["name"], "first");

        // Update path also has to clean up its temporary file.
        let mut renamed = profile;
        renamed.name = "second".to_string();
        store.upsert(renamed).unwrap();

        let entries = directory_entries(dir.path());
        assert_eq!(entries, vec!["profiles.json".to_string()]);
        assert!(entries.iter().all(|name| !name.ends_with(".tmp")));
    }

    #[test]
    fn corrupt_json_returns_serde_error_and_preserves_file() {
        let (dir, store) = temp_store();
        let corrupt = "{ \"version\": 1, \"profiles\": [ { \"id\": ";
        std::fs::write(store.path(), corrupt).unwrap();

        let err = store.load_all().unwrap_err();
        assert!(matches!(err, CoreError::Serde(_)));

        // An upsert must not overwrite the corrupt file either.
        let err = store.upsert(sample_profile("first")).unwrap_err();
        assert!(matches!(err, CoreError::Serde(_)));

        assert_eq!(std::fs::read_to_string(store.path()).unwrap(), corrupt);
        assert_eq!(
            directory_entries(dir.path()),
            vec!["profiles.json".to_string()]
        );
    }

    #[test]
    fn open_default_uses_profiles_json_in_config_dir() {
        let store = JsonProfileStore::open_default().unwrap();
        assert_eq!(store.path().file_name().unwrap(), "profiles.json");
    }

    #[test]
    fn in_memory_store_roundtrips() {
        let store = InMemoryProfileStore::new();
        let profile = sample_profile("first");
        store.upsert(profile.clone()).unwrap();
        assert_eq!(store.load_all().unwrap(), vec![profile.clone()]);
        store.remove(profile.id).unwrap();
        assert!(store.load_all().unwrap().is_empty());
    }

    #[test]
    fn save_persists_profile_without_secret_material_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let store = Arc::new(JsonProfileStore::with_path(&path));
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let profile = sample_profile("primary");
        let key = profile.auth.secret_key().unwrap().clone();
        let secret = "s3cr3t-value-that-must-not-leak";

        service
            .save(profile.clone(), Some(secret.to_string()))
            .unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(secret), "secret leaked into profiles.json");
        assert!(raw.contains(key.as_str()));
        assert_eq!(
            secrets.get(&key).unwrap().as_deref(),
            Some(secret),
            "secret must be stored in the secret backend"
        );

        let loaded = service.list().unwrap();
        assert_eq!(loaded, vec![profile]);
        assert!(
            directory_entries(dir.path())
                .iter()
                .all(|name| !name.ends_with(".tmp"))
        );
    }

    #[test]
    fn save_rejects_invalid_profile_without_persisting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let service = ProfileService::new(
            Arc::new(JsonProfileStore::with_path(&path)),
            Arc::new(InMemorySecretStore::new()),
        );

        let mut profile = sample_profile("primary");
        profile.name = "   ".to_string();

        let err = service.save(profile, None).unwrap_err();
        assert!(matches!(err, CoreError::InvalidProfile(_)));
        assert!(!path.exists());
    }

    #[test]
    fn save_stores_secret_before_persisting_profile() {
        struct FailingSecretStore;

        impl SecretStore for FailingSecretStore {
            fn set(&self, _key: &SecretKey, _secret: &str) -> CoreResult<()> {
                Err(CoreError::Secret("keyring offline".to_string()))
            }

            fn get(&self, _key: &SecretKey) -> CoreResult<Option<String>> {
                Err(CoreError::Secret("keyring offline".to_string()))
            }

            fn delete(&self, _key: &SecretKey) -> CoreResult<()> {
                Err(CoreError::Secret("keyring offline".to_string()))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let store = Arc::new(JsonProfileStore::with_path(&path));
        let service = ProfileService::new(store, Arc::new(FailingSecretStore));

        let err = service
            .save(sample_profile("primary"), Some("secret".to_string()))
            .unwrap_err();
        assert!(matches!(err, CoreError::Secret(_)));
        assert!(
            !path.exists(),
            "profile must not persist if secret write failed"
        );
    }

    #[test]
    fn delete_removes_profile_and_secret() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(JsonProfileStore::with_path(
            dir.path().join("profiles.json"),
        ));
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let profile = sample_profile("primary");
        let id = profile.id;
        let key = profile.auth.secret_key().unwrap().clone();
        service.save(profile, Some("secret".to_string())).unwrap();

        service.delete(id).unwrap();
        assert!(service.list().unwrap().is_empty());
        assert_eq!(secrets.get(&key).unwrap(), None);
    }

    #[test]
    fn switching_to_secretless_auth_removes_the_old_secret() {
        let store = Arc::new(InMemoryProfileStore::new());
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let mut profile = ConnectionProfile::new(
            "primary",
            ServiceKind::Mssql,
            Environment::Dev,
            "sql.internal",
            AuthMethod::Credentials {
                username: "app".to_string(),
                secret_key: SecretKey::for_profile(Uuid::new_v4()),
            },
        );
        let old_key = profile.auth.secret_key().unwrap().clone();
        service
            .save(profile.clone(), Some("secret".to_string()))
            .unwrap();
        assert_eq!(secrets.get(&old_key).unwrap().as_deref(), Some("secret"));

        profile.auth = AuthMethod::WindowsAuth;
        service.save(profile.clone(), None).unwrap();

        assert_eq!(
            secrets.get(&old_key).unwrap(),
            None,
            "the orphaned keyring entry must be deleted"
        );
        assert_eq!(service.list().unwrap(), vec![profile]);
    }

    #[test]
    fn switching_secret_keys_removes_the_previous_secret() {
        let store = Arc::new(InMemoryProfileStore::new());
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let mut profile = sample_profile("primary");
        let old_key = profile.auth.secret_key().unwrap().clone();
        service
            .save(profile.clone(), Some("old".to_string()))
            .unwrap();

        let new_key = SecretKey::for_profile(profile.id);
        profile.auth = AuthMethod::Credentials {
            username: "app".to_string(),
            secret_key: new_key.clone(),
        };
        service
            .save(profile.clone(), Some("new".to_string()))
            .unwrap();

        assert_eq!(secrets.get(&old_key).unwrap(), None);
        assert_eq!(secrets.get(&new_key).unwrap().as_deref(), Some("new"));
    }
    #[test]
    fn delete_unknown_profile_fails() {
        let service = ProfileService::new(
            Arc::new(InMemoryProfileStore::new()),
            Arc::new(InMemorySecretStore::new()),
        );
        let id = Uuid::new_v4();
        assert!(matches!(
            service.delete(id),
            Err(CoreError::ProfileNotFound(missing)) if missing == id
        ));
    }

    #[test]
    fn save_without_new_secret_leaves_secret_backend_untouched() {
        struct CountingSecretStore {
            sets: AtomicUsize,
            deletes: AtomicUsize,
        }

        impl SecretStore for CountingSecretStore {
            fn set(&self, _key: &SecretKey, _secret: &str) -> CoreResult<()> {
                self.sets.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            fn get(&self, _key: &SecretKey) -> CoreResult<Option<String>> {
                Ok(None)
            }

            fn delete(&self, _key: &SecretKey) -> CoreResult<()> {
                self.deletes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        let secrets = Arc::new(CountingSecretStore {
            sets: AtomicUsize::new(0),
            deletes: AtomicUsize::new(0),
        });
        let service = ProfileService::new(Arc::new(InMemoryProfileStore::new()), secrets.clone());

        service.save(sample_profile("primary"), None).unwrap();
        assert_eq!(secrets.sets.load(Ordering::SeqCst), 0);
        assert_eq!(secrets.deletes.load(Ordering::SeqCst), 0);
    }

    const HOST_SECRET: &str = "s3cr3t-in-host";

    /// Profile as an older version stored it, with the login inside the host.
    fn old_profile(kind: ServiceKind, host: &str, username: &str) -> ConnectionProfile {
        let mut profile = ConnectionProfile::new(
            "old",
            kind,
            Environment::Dev,
            host,
            AuthMethod::Credentials {
                username: username.to_string(),
                secret_key: SecretKey::for_profile(Uuid::nil()),
            },
        );
        profile.auth = AuthMethod::Credentials {
            username: username.to_string(),
            secret_key: SecretKey::for_profile(profile.id),
        };
        profile
    }

    fn username(profile: &ConnectionProfile) -> &str {
        match &profile.auth {
            AuthMethod::Credentials { username, .. } => username,
            other => panic!("unexpected authentication: {other:?}"),
        }
    }

    /// Secret store that counts every call and can refuse to work.
    #[derive(Default)]
    struct ProbeSecretStore {
        inner: InMemorySecretStore,
        calls: AtomicUsize,
        fail_get: bool,
        fail_set: bool,
        fail_delete: bool,
        /// Runs while a caller waits for a password to be stored.
        during_set: Option<Box<dyn Fn() + Send + Sync>>,
    }

    impl ProbeSecretStore {
        fn call(&self, fail: bool) -> CoreResult<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if fail {
                return Err(CoreError::Secret("keyring offline".to_string()));
            }
            Ok(())
        }
    }

    impl SecretStore for ProbeSecretStore {
        fn set(&self, key: &SecretKey, secret: &str) -> CoreResult<()> {
            self.call(self.fail_set)?;
            if let Some(during_set) = &self.during_set {
                during_set();
            }
            self.inner.set(key, secret)
        }

        fn get(&self, key: &SecretKey) -> CoreResult<Option<String>> {
            self.call(self.fail_get)?;
            self.inner.get(key)
        }

        fn delete(&self, key: &SecretKey) -> CoreResult<()> {
            self.call(self.fail_delete)?;
            self.inner.delete(key)
        }
    }

    /// Collects the text of every log event of the current thread.
    #[derive(Clone, Default)]
    struct LogCapture(Arc<Mutex<String>>);

    impl LogCapture {
        fn record(run: impl FnOnce()) -> String {
            let capture = Self::default();
            tracing::subscriber::with_default(capture.clone(), run);
            capture.0.lock().unwrap().clone()
        }
    }

    impl tracing::Subscriber for LogCapture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            struct Text<'a>(&'a mut String);
            impl tracing::field::Visit for Text<'_> {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0.push_str(&format!("{}={value:?} ", field.name()));
                }
            }
            event.record(&mut Text(&mut self.0.lock().unwrap()));
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn list_moves_a_login_out_of_an_old_host() {
        let (dir, store) = temp_store();
        let untouched = sample_profile("untouched");
        let old = old_profile(
            ServiceKind::Postgres,
            &format!("postgres://app:{HOST_SECRET}@db.internal:6432/orders?sslmode=require"),
            "",
        );
        store.upsert(untouched.clone()).unwrap();
        store.upsert(old.clone()).unwrap();
        let path = store.path().to_path_buf();
        let secrets = Arc::new(ProbeSecretStore::default());
        let service = ProfileService::new(Arc::new(store), secrets.clone());

        let listed = service.list().unwrap();

        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0], untouched);
        let moved = &listed[1];
        assert_eq!(moved.id, old.id);
        assert_eq!(moved.host, "db.internal");
        assert_eq!(moved.port, Some(6432));
        assert_eq!(moved.database.as_deref(), Some("orders"));
        assert_eq!(moved.tls, crate::profile::TlsMode::Require);
        assert_eq!(username(moved), "app");
        assert!(moved.validate().is_ok());
        let key = moved.auth.secret_key().unwrap();
        assert_eq!(
            secrets.inner.get(key).unwrap().as_deref(),
            Some(HOST_SECRET)
        );
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains(HOST_SECRET),
            "the file still has the password"
        );
        assert_eq!(directory_entries(dir.path()), vec!["profiles.json"]);

        // The second load has nothing left to do.
        let calls = secrets.calls.load(Ordering::SeqCst);
        assert_eq!(service.list().unwrap(), listed);
        assert_eq!(secrets.calls.load(Ordering::SeqCst), calls);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
    }

    #[test]
    fn list_does_not_touch_the_secret_store_without_an_old_host() {
        let secrets = Arc::new(ProbeSecretStore::default());
        let store = Arc::new(InMemoryProfileStore::new());
        store.upsert(sample_profile("plain")).unwrap();
        let service = ProfileService::new(store, secrets.clone());

        service.list().unwrap();
        assert_eq!(secrets.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn list_keeps_the_stored_secret_and_username() {
        let secrets = Arc::new(InMemorySecretStore::new());
        let store = Arc::new(InMemoryProfileStore::new());
        let old = old_profile(
            ServiceKind::RabbitMq,
            &format!("https://guest:{HOST_SECRET}@mq.internal/base"),
            "admin",
        );
        let key = old.auth.secret_key().unwrap().clone();
        secrets.set(&key, "newer").unwrap();
        store.upsert(old).unwrap();
        let service = ProfileService::new(store.clone(), secrets.clone());

        let listed = service.list().unwrap();
        assert_eq!(listed[0].host, "https://mq.internal/base");
        assert_eq!(username(&listed[0]), "admin");
        assert_eq!(secrets.get(&key).unwrap().as_deref(), Some("newer"));
        assert_eq!(store.load_all().unwrap(), listed);
    }

    #[test]
    fn list_never_mixes_or_loses_two_different_logins() {
        // The stored secret, the user name of the profile, and whether its login is complete.
        for (stored, own_username) in [(Some("old-token"), None), (None, Some("bob"))] {
            let store = Arc::new(InMemoryProfileStore::new());
            let secrets = Arc::new(InMemorySecretStore::new());
            let mut old = old_profile(
                ServiceKind::Jenkins,
                &format!("https://alice:{HOST_SECRET}@ci.internal"),
                "",
            );
            let key = SecretKey::for_profile(old.id);
            old.auth = AuthMethod::ApiToken {
                username: own_username.map(str::to_string),
                secret_key: key.clone(),
            };
            if let Some(stored) = stored {
                secrets.set(&key, stored).unwrap();
            }
            store.upsert(old.clone()).unwrap();
            let service = ProfileService::new(store, secrets.clone());

            let log = LogCapture::record(|| {
                let listed = service.list().unwrap();
                assert_eq!(listed[0].host, "https://ci.internal");
                assert_eq!(
                    listed[0].auth, old.auth,
                    "alice belongs to the other password"
                );
            });
            assert_eq!(secrets.get(&key).unwrap().as_deref(), stored);
            let host_key = SecretKey::for_host_password(old.id);
            assert_eq!(
                secrets.get(&host_key).unwrap().as_deref(),
                Some(HOST_SECRET)
            );

            let notices = service.take_notices();
            assert_eq!(notices.len(), 1);
            assert!(notices[0].contains("\"alice\""), "{}", notices[0]);
            for text in [&log, &notices[0]] {
                assert!(text.contains(host_key.as_str()), "{text}");
                assert!(!text.contains(HOST_SECRET) && !text.contains("old-token"));
            }
            service.list().unwrap();
            assert!(service.take_notices().is_empty(), "told once");

            service.delete(old.id).unwrap();
            assert_eq!(secrets.get(&key).unwrap(), None);
            assert_eq!(secrets.get(&host_key).unwrap(), None);
        }
    }

    #[test]
    fn list_moves_the_port_of_the_profile_into_a_new_mongodb_uri() {
        let store = Arc::new(InMemoryProfileStore::new());
        let mut old = old_profile(
            ServiceKind::MongoDb,
            &format!("app:{HOST_SECRET}@h1.internal/orders"),
            "",
        );
        old.port = Some(27018);
        store.upsert(old).unwrap();
        let service = ProfileService::new(store, Arc::new(InMemorySecretStore::new()));

        assert_eq!(
            service.list().unwrap()[0].host,
            "mongodb://h1.internal:27018/orders"
        );
    }

    #[test]
    fn list_keeps_the_rest_of_an_address_it_cannot_read() {
        let store = Arc::new(InMemoryProfileStore::new());
        let secrets = Arc::new(InMemorySecretStore::new());
        let address = "jdbc:jtds:sqlserver://sql.internal:1433/orders";
        let old = old_profile(
            ServiceKind::Mssql,
            &format!("{address};user=sa;password={HOST_SECRET}"),
            "",
        );
        store.upsert(old.clone()).unwrap();
        let service = ProfileService::new(store, secrets.clone());

        let listed = service.list().unwrap();
        assert_eq!(listed[0].host, address);
        assert_eq!(listed[0].database, None);
        assert_eq!(username(&listed[0]), "sa");
        let key = old.auth.secret_key().unwrap();
        assert_eq!(secrets.get(key).unwrap().as_deref(), Some(HOST_SECRET));
    }

    #[test]
    fn list_moves_the_password_even_from_an_address_of_another_service() {
        let secrets = Arc::new(InMemorySecretStore::new());
        let store = Arc::new(InMemoryProfileStore::new());
        let old = old_profile(
            ServiceKind::RabbitMq,
            &format!("amqp://guest:{HOST_SECRET}@mq.internal:5672"),
            "",
        );
        store.upsert(old.clone()).unwrap();
        let service = ProfileService::new(store, secrets.clone());

        let listed = service.list().unwrap();
        assert_eq!(listed[0].host, "amqp://mq.internal:5672");
        assert_eq!(username(&listed[0]), "guest");
        assert_eq!(
            secrets
                .get(old.auth.secret_key().unwrap())
                .unwrap()
                .as_deref(),
            Some(HOST_SECRET)
        );
    }

    #[test]
    fn list_keeps_the_tls_mode_next_to_an_option_that_stays_in_the_host() {
        for tls in crate::profile::TlsMode::ALL {
            let store = Arc::new(InMemoryProfileStore::new());
            let mut old = old_profile(
                ServiceKind::MongoDb,
                &format!("mongodb://app:{HOST_SECRET}@h1.internal/?tls=true"),
                "",
            );
            old.tls = tls;
            store.upsert(old).unwrap();
            let service = ProfileService::new(store, Arc::new(InMemorySecretStore::new()));

            let listed = service.list().unwrap();
            assert_eq!(listed[0].host, "mongodb://h1.internal/?tls=true");
            assert_eq!(listed[0].tls, tls);
        }
    }

    #[test]
    fn list_stores_the_password_of_a_profile_without_a_secret() {
        let secrets = Arc::new(InMemorySecretStore::new());
        let store = Arc::new(InMemoryProfileStore::new());
        let mut old = old_profile(
            ServiceKind::Mssql,
            &format!("sqlserver://sa:{HOST_SECRET}@sql.internal"),
            "",
        );
        old.auth = AuthMethod::WindowsAuth;
        store.upsert(old.clone()).unwrap();
        let service = ProfileService::new(store, secrets.clone());

        let listed = service.list().unwrap();
        assert_eq!(listed[0].host, "sql.internal");
        assert_eq!(listed[0].auth, AuthMethod::WindowsAuth);
        let key = SecretKey::for_profile(old.id);
        assert_eq!(secrets.get(&key).unwrap().as_deref(), Some(HOST_SECRET));

        service.delete(old.id).unwrap();
        assert_eq!(
            secrets.get(&key).unwrap(),
            None,
            "the password must not outlive the connection"
        );
    }

    #[test]
    fn a_profile_without_a_secret_can_be_deleted_while_the_secret_store_fails() {
        let store = Arc::new(InMemoryProfileStore::new());
        let mut profile = sample_profile("windows");
        profile.kind = ServiceKind::Mssql;
        profile.auth = AuthMethod::WindowsAuth;
        store.upsert(profile.clone()).unwrap();
        let service = ProfileService::new(
            store.clone(),
            Arc::new(ProbeSecretStore {
                fail_delete: true,
                ..ProbeSecretStore::default()
            }),
        );

        let log = LogCapture::record(|| service.delete(profile.id).unwrap());
        assert!(store.load_all().unwrap().is_empty());
        assert!(log.contains(&profile.id.to_string()), "no warning: {log}");
    }

    #[test]
    fn a_failed_delete_says_that_only_the_password_can_remain() {
        let store = Arc::new(InMemoryProfileStore::new());
        let profile = sample_profile("primary");
        store.upsert(profile.clone()).unwrap();
        let service = ProfileService::new(
            store.clone(),
            Arc::new(ProbeSecretStore {
                fail_delete: true,
                ..ProbeSecretStore::default()
            }),
        );

        let message = service.delete(profile.id).unwrap_err().to_string();
        assert!(store.load_all().unwrap().is_empty());
        assert!(message.contains("the connection was deleted"), "{message}");
    }

    #[test]
    fn list_leaves_the_file_unchanged_when_the_secret_store_fails() {
        for (fail_get, fail_set) in [(true, false), (false, true)] {
            let (_dir, store) = temp_store();
            let old = old_profile(
                ServiceKind::Postgres,
                &format!("postgres://dbuser:{HOST_SECRET}@db.internal/orders"),
                "",
            );
            let other = sample_profile("other");
            store.upsert(old.clone()).unwrap();
            store.upsert(other.clone()).unwrap();
            let path = store.path().to_path_buf();
            let before = std::fs::read_to_string(&path).unwrap();
            let service = ProfileService::new(
                Arc::new(store),
                Arc::new(ProbeSecretStore {
                    fail_get,
                    fail_set,
                    ..ProbeSecretStore::default()
                }),
            );

            let log = LogCapture::record(|| {
                assert_eq!(service.list().unwrap(), vec![old.clone(), other.clone()]);
            });

            assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
            assert!(log.contains(&old.id.to_string()), "no warning: {log}");
            for part in [HOST_SECRET, "dbuser", "db.internal", "orders"] {
                assert!(!log.contains(part), "the log repeats the address: {log}");
            }
        }
    }

    #[test]
    fn list_cleans_a_username_without_touching_the_secret_store() {
        let secrets = Arc::new(ProbeSecretStore::default());
        let store = Arc::new(InMemoryProfileStore::new());
        store
            .upsert(old_profile(
                ServiceKind::RabbitMq,
                "https://guest@mq.internal",
                "",
            ))
            .unwrap();
        let service = ProfileService::new(store, secrets.clone());

        let listed = service.list().unwrap();
        assert_eq!(listed[0].host, "https://mq.internal");
        assert_eq!(username(&listed[0]), "guest");
        assert_eq!(secrets.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn list_still_works_when_the_profiles_cannot_be_written() {
        struct ReadOnlyStore(ConnectionProfile);

        impl ProfileStore for ReadOnlyStore {
            fn load_all(&self) -> CoreResult<Vec<ConnectionProfile>> {
                Ok(vec![self.0.clone()])
            }

            fn upsert(&self, _profile: ConnectionProfile) -> CoreResult<()> {
                Err(CoreError::ConfigDirUnavailable)
            }

            fn remove(&self, _id: Uuid) -> CoreResult<()> {
                Err(CoreError::ConfigDirUnavailable)
            }
        }

        let old = old_profile(
            ServiceKind::Postgres,
            &format!("app:{HOST_SECRET}@db.internal"),
            "",
        );
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(Arc::new(ReadOnlyStore(old.clone())), secrets.clone());

        for _ in 0..2 {
            assert_eq!(service.list().unwrap(), vec![old.clone()]);
        }
        assert_eq!(
            secrets
                .get(old.auth.secret_key().unwrap())
                .unwrap()
                .as_deref(),
            Some(HOST_SECRET)
        );
    }

    #[test]
    fn list_leaves_an_unreadable_login_alone() {
        let secrets = Arc::new(ProbeSecretStore::default());
        let store = Arc::new(InMemoryProfileStore::new());
        let old = old_profile(
            ServiceKind::Postgres,
            &format!("postgres://app:12/{HOST_SECRET}@db.internal"),
            "",
        );
        store.upsert(old.clone()).unwrap();
        let service = ProfileService::new(store.clone(), secrets.clone());

        let log = LogCapture::record(|| {
            assert_eq!(service.list().unwrap(), vec![old.clone()]);
        });
        assert!(log.contains(&old.id.to_string()), "no warning: {log}");
        assert!(!log.contains(HOST_SECRET) && !log.contains("db.internal"));
        assert_eq!(store.load_all().unwrap(), vec![old]);
        assert_eq!(secrets.calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_change_made_during_the_move_is_not_overwritten() {
        /// Lets another thread save the profile while the move waits for the keyring.
        struct SlowSecretStore {
            inner: InMemorySecretStore,
            started: Mutex<std::sync::mpsc::Sender<()>>,
        }

        impl SecretStore for SlowSecretStore {
            fn set(&self, key: &SecretKey, secret: &str) -> CoreResult<()> {
                if secret == HOST_SECRET {
                    self.started.lock().unwrap().send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(50));
                }
                self.inner.set(key, secret)
            }

            fn get(&self, key: &SecretKey) -> CoreResult<Option<String>> {
                self.inner.get(key)
            }

            fn delete(&self, key: &SecretKey) -> CoreResult<()> {
                self.inner.delete(key)
            }
        }

        let (started, move_started) = std::sync::mpsc::channel();
        let secrets = Arc::new(SlowSecretStore {
            inner: InMemorySecretStore::new(),
            started: Mutex::new(started),
        });
        let store = Arc::new(InMemoryProfileStore::new());
        let old = old_profile(
            ServiceKind::Postgres,
            &format!("app:{HOST_SECRET}@db.internal"),
            "app",
        );
        store.upsert(old.clone()).unwrap();
        let service = Arc::new(ProfileService::new(store.clone(), secrets.clone()));

        let listing = std::thread::spawn({
            let service = service.clone();
            move || service.list().unwrap()
        });
        move_started
            .recv_timeout(Duration::from_secs(10))
            .expect("the load must move the password");
        let mut edited = old.clone();
        edited.host = "new.internal".to_string();
        service
            .save(edited.clone(), Some("new password".to_string()))
            .unwrap();
        listing.join().unwrap();

        assert_eq!(store.load_all().unwrap(), vec![edited]);
        assert_eq!(
            secrets
                .get(old.auth.secret_key().unwrap())
                .unwrap()
                .as_deref(),
            Some("new password")
        );
    }

    #[test]
    fn a_change_of_another_process_during_the_move_is_not_overwritten() {
        type Change = fn(&JsonProfileStore, ConnectionProfile);
        let delete: Change = |store, profile| store.remove(profile.id).unwrap();
        let edit: Change = |store, mut profile| {
            profile.host = "new.internal".to_string();
            profile.read_only = true;
            store.upsert(profile).unwrap();
        };
        for change in [delete, edit] {
            let (_dir, store) = temp_store();
            let old = old_profile(
                ServiceKind::Postgres,
                &format!("app:{HOST_SECRET}@db.internal"),
                "",
            );
            store.upsert(old.clone()).unwrap();
            // A second store on the same file stands for the other process.
            let other = JsonProfileStore::with_path(store.path());
            let secrets = Arc::new(ProbeSecretStore {
                during_set: Some(Box::new({
                    let old = old.clone();
                    move || change(&other, old.clone())
                })),
                ..ProbeSecretStore::default()
            });
            let service = ProfileService::new(Arc::new(store), secrets.clone());

            let listed = service.list().unwrap();

            let password = secrets.inner.get(old.auth.secret_key().unwrap()).unwrap();
            match listed.as_slice() {
                [] => assert_eq!(password, None, "a deleted connection leaves no password"),
                [edited] => {
                    assert_eq!(edited.host, "new.internal");
                    assert!(edited.read_only);
                }
                _ => panic!("{} connections", listed.len()),
            }
            assert_eq!(listed, service.list().unwrap());
        }
    }
}
