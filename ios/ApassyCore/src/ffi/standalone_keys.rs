//! Scoped device-only Keychain storage for standalone sync authority. No vault key
//! or account single-slot alias crosses this boundary.
use super::*;
use apassy::sync::standalone_store::{ScopedDeviceKeyStore, register_platform_store};
use std::path::PathBuf;

type ScopedRead =
    unsafe extern "C" fn(*mut c_void, *const c_char, *mut u8, usize, *mut usize) -> i32;
type ScopedWrite = unsafe extern "C" fn(*mut c_void, *const c_char, *const u8, usize) -> i32;
type ScopedDelete = unsafe extern "C" fn(*mut c_void, *const c_char) -> i32;
const CAPACITY: usize = 3900;

struct Callbacks {
    context: *mut c_void,
    read: ScopedRead,
    write: ScopedWrite,
    delete: ScopedDelete,
}
// SAFETY: registration requires thread-safe callbacks/context valid for the process.
unsafe impl Send for Callbacks {}
unsafe impl Sync for Callbacks {}
struct Factory(Arc<Callbacks>);
struct ScopedStore {
    callbacks: Arc<Callbacks>,
    account: CString,
}

fn valid_account(account: &str) -> bool {
    if account.len() != 57 {
        return false;
    }
    let Some(suffix) = account.strip_prefix("standalone-v1.") else {
        return false;
    };
    apassy::sync::decode_b64u(suffix)
        .is_some_and(|bytes| bytes.len() == 32 && apassy::sync::encode_b64u(&bytes) == suffix)
}
impl ScopedDeviceKeyStore for Factory {
    fn for_key(&self, account: &str) -> Result<Arc<dyn DeviceKeyStore>, DeviceKeyError> {
        if !valid_account(account) {
            return Err(DeviceKeyError::Unavailable);
        }
        Ok(Arc::new(ScopedStore {
            callbacks: Arc::clone(&self.0),
            account: CString::new(account).map_err(|_| DeviceKeyError::Unavailable)?,
        }))
    }
}
impl DeviceKeyStore for ScopedStore {
    fn read(&self) -> Result<Option<Zeroizing<Vec<u8>>>, DeviceKeyError> {
        let mut bytes = Zeroizing::new(vec![0; CAPACITY]);
        let mut length = 0;
        // SAFETY: account is terminated; output capacity is exact and all buffers live
        // until callback return. The callback never retains any borrowed pointer.
        let code = unsafe {
            (self.callbacks.read)(
                self.callbacks.context,
                self.account.as_ptr(),
                bytes.as_mut_ptr(),
                bytes.len(),
                &raw mut length,
            )
        };
        match code {
            0 if (1..=CAPACITY).contains(&length) => {
                bytes.truncate(length);
                Ok(Some(bytes))
            }
            1 => Ok(None),
            _ => Err(DeviceKeyError::Unavailable),
        }
    }
    fn store(&self, bytes: &[u8]) -> Result<(), DeviceKeyError> {
        if !(1..=CAPACITY).contains(&bytes.len()) {
            return Err(DeviceKeyError::Unavailable);
        }
        // SAFETY: input and account remain live through this synchronous copy.
        let code = unsafe {
            (self.callbacks.write)(
                self.callbacks.context,
                self.account.as_ptr(),
                bytes.as_ptr(),
                bytes.len(),
            )
        };
        if code == 0 {
            Ok(())
        } else {
            Err(DeviceKeyError::Unavailable)
        }
    }
    fn delete(&self) -> Result<bool, DeviceKeyError> {
        // SAFETY: callbacks/context are process-lived; account is a live C string.
        match unsafe { (self.callbacks.delete)(self.callbacks.context, self.account.as_ptr()) } {
            0 => Ok(true),
            1 => Ok(false),
            _ => Err(DeviceKeyError::Unavailable),
        }
    }
}

/// Register once, before core creation. The native app creates and verifies the
/// private, backup-excluded support root. Rust authenticates all scoped claims and
/// public-log checkpoints separately; a missing protected item never recreates one.
///
/// # Safety
/// data_dir is a live terminated UTF-8 path. Callbacks/context are thread-safe and
/// process-lived. Identifiers are exactly `standalone-v1.` plus 43 canonical base64url
/// characters. Read returns 0/copied, 1/missing, other/unavailable and writes at most
/// capacity; write atomically replaces/adds the exact item, returning 0 on success;
/// delete returns 0/deleted, 1/absent. No callback retains a borrowed buffer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apassy_core_register_standalone_key_store(
    data_dir: *const c_char,
    read: Option<ScopedRead>,
    write: Option<ScopedWrite>,
    delete: Option<ScopedDelete>,
    context: *mut c_void,
) -> bool {
    let (Some(read), Some(write), Some(delete)) = (read, write, delete) else {
        return false;
    };
    if data_dir.is_null() || context.is_null() {
        return false;
    }
    // SAFETY: caller provides a terminated path valid for this call.
    let bytes = unsafe { CStr::from_ptr(data_dir) }.to_bytes();
    if bytes.is_empty() || bytes.len() > 4096 {
        return false;
    }
    let Ok(path) = std::str::from_utf8(bytes) else {
        return false;
    };
    let path = PathBuf::from(path);
    if !path.is_absolute() {
        return false;
    }
    catch_unwind(AssertUnwindSafe(|| {
        register_platform_store(
            path,
            Arc::new(Factory(Arc::new(Callbacks {
                context,
                read,
                write,
                delete,
            }))),
        )
        .is_ok()
    }))
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    #[derive(Default)]
    struct Memory {
        keys: Mutex<BTreeMap<String, Vec<u8>>>,
        failed_write: std::sync::atomic::AtomicBool,
    }
    unsafe extern "C" fn read(
        context: *mut c_void,
        account: *const c_char,
        out: *mut u8,
        capacity: usize,
        length: *mut usize,
    ) -> i32 {
        // SAFETY: the test retains Memory and Factory supplies terminated accounts and buffers.
        let memory = unsafe { &*context.cast::<Memory>() };
        let account = unsafe { CStr::from_ptr(account) }.to_str().unwrap();
        let keys = memory.keys.lock().unwrap();
        let Some(key) = keys.get(account) else {
            return 1;
        };
        if key.len() > capacity {
            return 2;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(key.as_ptr(), out, key.len());
            *length = key.len();
        }
        0
    }
    unsafe extern "C" fn write(
        context: *mut c_void,
        account: *const c_char,
        bytes: *const u8,
        length: usize,
    ) -> i32 {
        // SAFETY: all borrowed pointers are valid through this synchronous test call.
        let memory = unsafe { &*context.cast::<Memory>() };
        if memory
            .failed_write
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return 2;
        }
        let account = unsafe { CStr::from_ptr(account) }.to_str().unwrap();
        let bytes = unsafe { std::slice::from_raw_parts(bytes, length) };
        memory
            .keys
            .lock()
            .unwrap()
            .insert(account.to_owned(), bytes.to_vec());
        0
    }
    unsafe extern "C" fn delete(context: *mut c_void, account: *const c_char) -> i32 {
        // SAFETY: same retained test context and bounded terminated account.
        let memory = unsafe { &*context.cast::<Memory>() };
        let account = unsafe { CStr::from_ptr(account) }.to_str().unwrap();
        if memory.keys.lock().unwrap().remove(account).is_some() {
            0
        } else {
            1
        }
    }
    fn account(byte: u8) -> String {
        format!("standalone-v1.{}", apassy::sync::encode_b64u(&[byte; 32]))
    }
    #[test]
    fn native_factory_isolates_scopes_and_never_recreates_missing_authority() {
        let mut memory = Memory::default();
        let factory = Factory(Arc::new(Callbacks {
            context: (&mut memory as *mut Memory).cast(),
            read,
            write,
            delete,
        }));
        let first = factory.for_key(&account(1)).unwrap();
        let second = factory.for_key(&account(2)).unwrap();
        assert!(first.read().unwrap().is_none());
        assert!(
            memory.keys.lock().unwrap().is_empty(),
            "read is not enrollment"
        );
        first.store(b"synthetic writer record").unwrap();
        assert!(second.read().unwrap().is_none());
        memory
            .failed_write
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(first.store(b"failed replacement").is_err());
        assert_eq!(
            &**first.read().unwrap().as_ref().unwrap(),
            b"synthetic writer record"
        );
        assert!(first.store(&vec![0; CAPACITY + 1]).is_err());
        assert!(first.delete().unwrap());
        assert!(!first.delete().unwrap());
        assert!(first.read().unwrap().is_none());
        for invalid in [
            "connect-account-device-key".to_owned(),
            "../device".to_owned(),
            account(1) + "=",
            "standalone-v1.".to_owned(),
        ] {
            assert!(factory.for_key(&invalid).is_err());
        }
    }
}
