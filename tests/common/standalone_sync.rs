//! Synthetic standalone enrollment through the real owner-check and protected-store APIs.
use apassy::{
    broker::{
        SharedVault,
        approvals::{OwnerAction, OwnerCheck, OwnerGate, OwnerProof},
    },
    connect::{DeviceKeyError, DeviceKeyStore, MemoryKeyStore},
    sync::{
        RelayEnableReport, RelaySync, SyncError,
        standalone_bootstrap::PendingBootstrap,
        standalone_store::{ScopedDeviceKeyStore, register_platform_store},
    },
    vault::Vault,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, OnceLock},
};

#[derive(Default)]
struct Keys(Mutex<BTreeMap<String, Arc<MemoryKeyStore>>>);
impl ScopedDeviceKeyStore for Keys {
    fn for_key(&self, account: &str) -> Result<Arc<dyn DeviceKeyStore>, DeviceKeyError> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .entry(account.into())
            .or_default()
            .clone())
    }
}
struct Fixture {
    _dir: tempfile::TempDir,
    keys: Arc<Keys>,
}
static FIXTURE: OnceLock<Fixture> = OnceLock::new();
pub fn install() {
    FIXTURE.get_or_init(|| {
        let dir = tempfile::TempDir::new().unwrap();
        let keys = Arc::new(Keys::default());
        // The store requires 0700 and creates this private child itself; tempfile's
        // outer directory mode is platform/umask dependent.
        register_platform_store(dir.path().join("protected"), keys.clone()).unwrap();
        Fixture { _dir: dir, keys }
    });
}
/// Move the same unlocked vault instance through the app owner gate, retaining its epoch.
pub fn with_owner<T>(
    vault: &mut Vault,
    pass: &str,
    action: OwnerAction,
    f: impl FnOnce(&SharedVault, &OwnerProof) -> T,
) -> T {
    // Vault holds an exclusive sidecar lock for its whole lifetime. A placeholder
    // must use another disposable file, never reopen the already-held real vault.
    let scratch = tempfile::TempDir::new().unwrap();
    let placeholder = Vault::create(&scratch.path().join("placeholder.db"), pass).unwrap();
    let held = std::mem::replace(vault, placeholder);
    let shared: SharedVault = Arc::new(Mutex::new(Some(held)));
    let gate = OwnerGate::new(shared.clone(), None);
    let proof = gate
        .authorize(action, OwnerCheck::passphrase(pass))
        .unwrap();
    let result = f(&shared, &proof);
    *vault = shared.lock().unwrap().take().unwrap();
    result
}
pub fn create_team(
    sync: &RelaySync,
    vault: &mut Vault,
    pass: &str,
    name: &str,
    code: &str,
    device: &str,
) -> Result<RelayEnableReport, SyncError> {
    install();
    let scope = apassy::sync::sha256_hex(
        format!("{}:{}:{code}", sync.config().url, vault.path().display()).as_bytes(),
    );
    let pending = PendingBootstrap::load_or_new(&sync.config().relay_url()?, &scope)?;
    with_owner(vault, pass, pending.action(), |shared, proof| {
        sync.create_team_standalone_shared(shared, |_| true, name, code, device, &pending, proof)
    })
}
/// Synthetic private co-key access, only to construct adversarial signed test chains.
pub fn writer(vault: &Vault) -> apassy::sync::standalone_authority::SigningKey {
    let row = vault.relay_device().unwrap().unwrap();
    let account = apassy::sync::standalone_store::protected_account(
        &row.relay_url,
        &row.team_id,
        row.device_id,
        &row.public_key,
    )
    .unwrap();
    let secret = FIXTURE
        .get()
        .unwrap()
        .keys
        .for_key(&account)
        .unwrap()
        .read()
        .unwrap()
        .unwrap();
    let bytes = secret.strip_prefix(b"apassy-standalone-sync-v1\n").unwrap();
    let len = u16::from_be_bytes([bytes[64], bytes[65]]) as usize;
    apassy::sync::standalone_authority::SigningKey::from_pkcs8(&bytes[68..68 + len]).unwrap()
}
/// The locally generated synthetic owner root, only for publishing adversarial
/// authority changes independently of mutable vault/device-row cleanup in tests.
pub fn owner(vault: &Vault) -> apassy::sync::standalone_authority::SigningKey {
    let row = vault.relay_device().unwrap().unwrap();
    let account = apassy::sync::standalone_store::protected_account(
        &row.relay_url,
        &row.team_id,
        row.device_id,
        &row.public_key,
    )
    .unwrap();
    let secret = FIXTURE
        .get()
        .unwrap()
        .keys
        .for_key(&account)
        .unwrap()
        .read()
        .unwrap()
        .unwrap();
    let bytes = secret.strip_prefix(b"apassy-standalone-sync-v1\n").unwrap();
    let writer_len = u16::from_be_bytes([bytes[64], bytes[65]]) as usize;
    let owner_len = u16::from_be_bytes([bytes[66], bytes[67]]) as usize;
    assert!(
        owner_len > 0,
        "this synthetic device owns the enrollment root"
    );
    assert_eq!(bytes.len(), 68 + writer_len + owner_len);
    apassy::sync::standalone_authority::SigningKey::from_pkcs8(&bytes[68 + writer_len..]).unwrap()
}

pub trait FixtureTeam {
    fn create_fixture_team(
        &self,
        vault: &mut Vault,
        name: &str,
        code: &str,
        device: &str,
    ) -> Result<RelayEnableReport, SyncError>;
}
impl FixtureTeam for RelaySync {
    fn create_fixture_team(
        &self,
        vault: &mut Vault,
        name: &str,
        code: &str,
        device: &str,
    ) -> Result<RelayEnableReport, SyncError> {
        if self.state()?.is_some() {
            return Err(SyncError::AlreadyEnabled);
        }
        if vault.is_locked() {
            return Err(SyncError::Vault(apassy::vault::VaultErrorKind::Locked));
        }
        create_team(self, vault, "synthetic-relay-pass", name, code, device)
    }
}

pub fn create_codeless(
    sync: &RelaySync,
    vault: &mut Vault,
    pass: &str,
    name: &str,
) -> Result<RelayEnableReport, apassy::relay::connect::ConnectError> {
    install();
    if sync.state()?.is_some() {
        return Err(SyncError::AlreadyEnabled.into());
    }
    let scope = apassy::sync::sha256_hex(
        format!("codeless:{}:{}", sync.config().url, vault.path().display()).as_bytes(),
    );
    let pending = PendingBootstrap::load_or_new(&sync.config().relay_url()?, &scope)?;
    with_owner(vault, pass, pending.action(), |shared, proof| {
        sync.create_team_standalone_codeless_shared(shared, |_| true, name, &pending, proof)
    })
}
