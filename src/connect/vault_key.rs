//! The account device key of the Mac in the vault (ADR 0052).
//!
//! The key is a row of `device_secret`, a local table of the open vault that never
//! syncs ([`DeviceSecret::ConnectKey`]). An unlock of Apassy is enough to read it: macOS
//! asks for nothing.
//!
//! One key serves all vaults of the Mac, so each vault that uses the account has a copy:
//!
//! - **A switch of vaults** carries the key: [`DeviceKeyStore::carry`] takes it from the
//!   vault that the owner leaves, and the first read in the next vault writes it there. A
//!   lock drops a carried key ([`DeviceKeyStore::drop_carried`]).
//! - **The start screen** has no vault yet. A key that is made there stays in memory until
//!   a vault opens. If Apassy quits before that, this Mac must join again.
//! - **A vault without the key** of the account file says so
//!   ([`ConnectError::KeyInOtherVault`]). The key is not lost.
//!
//! Before ADR 0052 the key was a Keychain item. The first read that needs it moves it: the
//! vault has its copy before the item is deleted. A cancelled macOS prompt changes nothing.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zeroize::Zeroizing;

use super::ConnectError;
use super::account::{AccountState, account_file};
use super::device_key::{DeviceKeyError, DeviceKeyStore};
use crate::broker::SharedVault;
use crate::sync::DeviceKey;
use crate::vault::DeviceSecret;

type Key = Zeroizing<Vec<u8>>;

/// A key in memory that waits for a vault.
struct Held {
    key: Key,
    /// It came from a vault that the owner left, not from the start screen.
    carried: bool,
}

/// The account device key in the open vault. See the module text.
pub struct VaultKeyStore {
    vault: SharedVault,
    account: PathBuf,
    /// Where the key was before: the Keychain.
    old: Option<Arc<dyn DeviceKeyStore>>,
    /// Nothing is left in `old`.
    moved: Arc<AtomicBool>,
    held: Mutex<Option<Held>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn storage<E>(_: E) -> DeviceKeyError {
    DeviceKeyError::Failed("the vault cannot keep the Connect key".to_owned())
}

/// Whether `key` is a device key, and the one of the account file when there is one.
fn fits(key: &Key, expected: Option<&str>) -> bool {
    DeviceKey::from_pkcs8(key.clone())
        .is_ok_and(|key| expected.is_none_or(|expected| key.public_key_b64u() == expected))
}

fn delete_old(old: &dyn DeviceKeyStore, moved: &AtomicBool) {
    if !moved.swap(true, Ordering::SeqCst) && old.delete().is_err() {
        // The next read tries again.
        moved.store(false, Ordering::SeqCst);
    }
}

impl VaultKeyStore {
    /// The store for the data directory `dir`. `old` is where the key was before.
    pub fn new(vault: SharedVault, dir: &Path, old: Option<Arc<dyn DeviceKeyStore>>) -> Self {
        Self {
            vault,
            account: account_file(dir),
            moved: Arc::new(AtomicBool::new(old.is_none())),
            old,
            held: Mutex::new(None),
        }
    }

    /// The public key that the account file names.
    fn expected(&self) -> Option<String> {
        AccountState::load(&self.account)
            .ok()
            .flatten()
            .map(|state| state.public_key)
    }

    fn is_open(&self) -> bool {
        lock(&self.vault)
            .as_ref()
            .is_some_and(|vault| !vault.is_locked())
    }

    /// The copy of the open vault.
    fn row(&self) -> Result<Option<Key>, DeviceKeyError> {
        match lock(&self.vault)
            .as_ref()
            .filter(|vault| !vault.is_locked())
        {
            Some(vault) => vault
                .device_secret(DeviceSecret::ConnectKey)
                .map_err(storage),
            None => Ok(None),
        }
    }

    /// Write `key` in the open vault. False while no vault is open.
    fn write(&self, key: &[u8]) -> Result<bool, DeviceKeyError> {
        let written = match lock(&self.vault)
            .as_mut()
            .filter(|vault| !vault.is_locked())
        {
            Some(vault) => {
                vault
                    .set_device_secret(DeviceSecret::ConnectKey, key)
                    .map_err(storage)?;
                true
            }
            None => false,
        };
        if written {
            *lock(&self.held) = None;
        }
        Ok(written)
    }

    fn hold(&self, key: Key, carried: bool) {
        *lock(&self.held) = Some(Held { key, carried });
    }

    fn clear_old(&self) {
        if let Some(old) = &self.old {
            delete_old(old.as_ref(), &self.moved);
        }
    }
}

impl DeviceKeyStore for VaultKeyStore {
    fn read(&self) -> Result<Option<Key>, DeviceKeyError> {
        let was_open = self.is_open();
        let expected = self.expected();
        let expected = expected.as_deref();
        if let Some(key) = self.row()?.filter(|key| fits(key, expected)) {
            *lock(&self.held) = None;
            if expected.is_some() {
                self.clear_old();
            }
            return Ok(Some(key));
        }
        let held = lock(&self.held).as_ref().map(|held| held.key.clone());
        if let Some(key) = held.filter(|key| fits(key, expected)) {
            if self.write(&key)? && expected.is_some() {
                self.clear_old();
            }
            return Ok(Some(key));
        }
        let old = self
            .old
            .as_ref()
            .filter(|_| !self.moved.load(Ordering::SeqCst));
        let Some(old) = old else {
            return Ok(None);
        };
        // macOS can ask the owner here: the vault is not held.
        match old.read() {
            Ok(Some(key)) if fits(&key, expected) => {
                if self.write(&key)? {
                    self.clear_old();
                } else if !was_open {
                    // The start screen: the first vault that opens gets the key.
                    self.hold(key.clone(), false);
                }
                Ok(Some(key))
            }
            Ok(_) | Err(DeviceKeyError::Unavailable) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn store(&self, pkcs8: &[u8]) -> Result<(), DeviceKeyError> {
        if !self.write(pkcs8)? {
            self.hold(Zeroizing::new(pkcs8.to_vec()), false);
        }
        Ok(())
    }

    fn delete(&self) -> Result<bool, DeviceKeyError> {
        let mut found = lock(&self.held).take().is_some();
        if let Some(vault) = lock(&self.vault)
            .as_mut()
            .filter(|vault| !vault.is_locked())
        {
            found |= vault
                .delete_device_secret(DeviceSecret::ConnectKey)
                .map_err(storage)?;
        }
        if let Some(old) = &self.old
            && !self.moved.load(Ordering::SeqCst)
        {
            match old.delete() {
                Ok(deleted) => {
                    found |= deleted;
                    self.moved.store(true, Ordering::SeqCst);
                }
                Err(DeviceKeyError::Unavailable) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(found)
    }

    fn keychain_account(&self) -> Option<&'static str> {
        self.old
            .as_ref()
            .filter(|_| !self.moved.load(Ordering::SeqCst))
            .and_then(|old| old.keychain_account())
    }

    fn missing(&self) -> ConnectError {
        ConnectError::KeyInOtherVault
    }

    fn adopt(&self, pkcs8: &[u8]) {
        if !matches!(self.write(pkcs8), Ok(true)) {
            return;
        }
        if let Some(old) = self.old.clone() {
            // The helper process takes a moment, and the caller can be the UI thread.
            let moved = Arc::clone(&self.moved);
            std::thread::spawn(move || delete_old(old.as_ref(), &moved));
        }
    }

    fn carry(&self) {
        let expected = self.expected();
        if let Ok(Some(key)) = self.row()
            && fits(&key, expected.as_deref())
        {
            self.hold(key, true);
        }
    }

    fn drop_carried(&self) {
        let mut held = lock(&self.held);
        if held.as_ref().is_some_and(|held| held.carried) {
            *held = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connect::{AccountSession, AccountSigner, Follow, MemoryKeyStore, SessionState};
    use crate::vault::Vault;

    const PASS: &str = "synthetic-vault-key-pass";

    fn vault(dir: &Path, name: &str) -> Vault {
        let mut vault = Vault::create(&dir.join(name), PASS).unwrap();
        vault.unlock(PASS).unwrap();
        vault
    }

    fn slot(vault: Option<Vault>) -> SharedVault {
        Arc::new(Mutex::new(vault))
    }

    fn row(slot: &SharedVault) -> Option<Vec<u8>> {
        lock(slot)
            .as_ref()
            .unwrap()
            .device_secret(DeviceSecret::ConnectKey)
            .unwrap()
            .map(|key| key.to_vec())
    }

    /// The account file of a device with the key `signer`.
    fn account(dir: &Path, signer: &AccountSigner) {
        AccountState::for_root(
            "http://127.0.0.1:9",
            "acc_k7m2q4x3ca",
            "dev_k7m2q4x3ca",
            "Test Mac",
            &signer.public_key_b64u(),
            1_764_547_200,
        )
        .save(&account_file(dir))
        .unwrap();
    }

    struct Refusing(DeviceKeyError);

    impl DeviceKeyStore for Refusing {
        fn read(&self) -> Result<Option<Key>, DeviceKeyError> {
            Err(self.0.clone())
        }
        fn store(&self, _: &[u8]) -> Result<(), DeviceKeyError> {
            Err(self.0.clone())
        }
        fn delete(&self) -> Result<bool, DeviceKeyError> {
            Err(self.0.clone())
        }
    }

    #[test]
    fn the_keychain_key_moves_into_the_vault_once() {
        let dir = tempfile::tempdir().unwrap();
        let old = Arc::new(MemoryKeyStore::new());
        let signer = AccountSigner::open_or_create(old.as_ref()).unwrap();
        account(dir.path(), &signer);
        let reads = old.reads();
        let vault = slot(Some(vault(dir.path(), "a.db")));
        let store = VaultKeyStore::new(vault.clone(), dir.path(), Some(old.clone()));
        let key = store.read().unwrap().expect("the key");
        assert_eq!(row(&vault).as_deref(), Some(key.as_slice()));
        assert!(!old.has_key(), "deleted after the copy");
        assert_eq!(old.reads(), reads + 1);
        assert!(store.read().unwrap().is_some());
        assert_eq!(old.reads(), reads + 1, "no second read");
    }

    #[test]
    fn a_cancelled_prompt_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let vault = slot(Some(vault(dir.path(), "a.db")));
        let old = Arc::new(Refusing(DeviceKeyError::Cancelled));
        let store = VaultKeyStore::new(vault.clone(), dir.path(), Some(old));
        assert_eq!(store.read().unwrap_err(), DeviceKeyError::Cancelled);
        assert_eq!(row(&vault), None);
        // A build that cannot use the Keychain has no old key.
        let old = Arc::new(Refusing(DeviceKeyError::Unavailable));
        let store = VaultKeyStore::new(vault, dir.path(), Some(old));
        assert!(store.read().unwrap().is_none());
    }

    #[test]
    fn a_switch_carries_the_key_and_a_lock_drops_it() {
        let dir = tempfile::tempdir().unwrap();
        let shared = slot(Some(vault(dir.path(), "a.db")));
        let store = VaultKeyStore::new(shared.clone(), dir.path(), None);
        let signer = AccountSigner::open_or_create(&store).unwrap();
        account(dir.path(), &signer);

        store.carry();
        *lock(&shared) = Some(vault(dir.path(), "b.db"));
        assert_eq!(row(&shared), None);
        assert!(store.read().unwrap().is_some());
        assert!(row(&shared).is_some(), "the next vault has its copy");

        store.carry();
        store.drop_carried();
        *lock(&shared) = Some(vault(dir.path(), "c.db"));
        assert!(store.read().unwrap().is_none());
    }

    #[test]
    fn a_key_from_the_start_screen_goes_into_the_first_vault() {
        let dir = tempfile::tempdir().unwrap();
        let shared = slot(None);
        let store = VaultKeyStore::new(shared.clone(), dir.path(), None);
        let signer = AccountSigner::open_or_create(&store).unwrap();
        account(dir.path(), &signer);
        store.drop_carried();
        *lock(&shared) = Some(vault(dir.path(), "a.db"));
        assert!(store.read().unwrap().is_some());
        assert!(row(&shared).is_some());
    }

    #[test]
    fn an_earlier_key_of_a_vault_gives_way_to_the_key_of_the_account() {
        let dir = tempfile::tempdir().unwrap();
        let mut stale = vault(dir.path(), "b.db");
        let earlier = MemoryKeyStore::new();
        AccountSigner::open_or_create(&earlier).unwrap();
        let earlier = earlier.read().unwrap().unwrap();
        stale
            .set_device_secret(DeviceSecret::ConnectKey, &earlier)
            .unwrap();

        let shared = slot(Some(vault(dir.path(), "a.db")));
        let store = VaultKeyStore::new(shared.clone(), dir.path(), None);
        let signer = AccountSigner::open_or_create(&store).unwrap();
        account(dir.path(), &signer);
        store.carry();
        *lock(&shared) = Some(stale);
        let read = AccountSigner::open(&store).unwrap().expect("the key");
        assert_eq!(read.public_key_b64u(), signer.public_key_b64u());
        // Leaving a vault with an earlier key does not carry that key.
        lock(&shared)
            .as_mut()
            .unwrap()
            .set_device_secret(DeviceSecret::ConnectKey, &earlier)
            .unwrap();
        store.carry();
        assert!(lock(&store.held).is_none());
    }

    #[test]
    fn a_vault_without_the_key_says_so_and_a_vault_with_it_opens() {
        let dir = tempfile::tempdir().unwrap();
        let shared = slot(Some(vault(dir.path(), "a.db")));
        let store = Arc::new(VaultKeyStore::new(shared.clone(), dir.path(), None));
        let signer = AccountSigner::open_or_create(store.as_ref()).unwrap();
        account(dir.path(), &signer);
        let session = AccountSession::with(store, dir.path());
        let open = |epoch: u8| match session.follow(Some([epoch; 32])) {
            Follow::Read(ticket) => session.open_now(ticket),
            Follow::Nothing => panic!("a read"),
        };
        let first = lock(&shared).replace(vault(dir.path(), "b.db"));
        assert_eq!(
            open(1),
            SessionState::Removed(ConnectError::KeyInOtherVault)
        );
        *lock(&shared) = first;
        assert_eq!(open(2), SessionState::Open);
    }

    #[test]
    fn a_key_that_touch_id_read_is_kept_in_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let old = Arc::new(MemoryKeyStore::new());
        let signer = AccountSigner::open_or_create(old.as_ref()).unwrap();
        account(dir.path(), &signer);
        let key = old.read().unwrap().unwrap();
        let shared = slot(Some(vault(dir.path(), "a.db")));
        let store = Arc::new(VaultKeyStore::new(shared.clone(), dir.path(), Some(old)));
        let session = AccountSession::with(store, dir.path());
        session.offer_key(key.clone());
        assert!(session.open_offered([1; 32]));
        assert_eq!(session.state(), SessionState::Open);
        assert_eq!(row(&shared).as_deref(), Some(key.as_slice()));
    }

    #[test]
    fn a_forget_deletes_every_copy_that_this_store_reaches() {
        let dir = tempfile::tempdir().unwrap();
        let old = Arc::new(MemoryKeyStore::new());
        AccountSigner::open_or_create(old.as_ref()).unwrap();
        let shared = slot(Some(vault(dir.path(), "a.db")));
        let store = VaultKeyStore::new(shared.clone(), dir.path(), Some(old.clone()));
        AccountSigner::open_or_create(&store).unwrap();
        store.carry();
        assert!(store.delete().unwrap());
        assert_eq!(row(&shared), None);
        assert!(!old.has_key());
        assert!(!store.delete().unwrap());
    }
}
