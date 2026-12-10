//! Noninteractive device-local standalone sync keys. These commands have a separate
//! Keychain service from the biometric vault unlock, Connect and owner approval keys.

use super::{ACCOUNT_RULE, base64, bool_field, check_identifier, request, take_secret};
use super::{HelperErrorCode, KeychainSecret, NativeError, NativeHelper, Role, Value};

const MAX_BYTES: usize = 3900;
const PREFIX: &str = "standalone-v1.";

fn check_account(account: &str) -> Result<(), NativeError> {
    check_identifier(account, ACCOUNT_RULE)?;
    let valid = account.strip_prefix(PREFIX).is_some_and(|suffix| {
        suffix.len() == 43
            && base64::decode_url(suffix)
                .is_some_and(|digest| digest.len() == 32 && base64::encode_url(&digest) == suffix)
    });
    if !valid {
        return Err(NativeError::InvalidArgument(
            "a standalone key requires its canonical scoped SHA-256 account",
        ));
    }
    Ok(())
}

impl NativeHelper {
    /// Store the entire device-local envelope atomically without a biometric prompt.
    /// The signed helper checks the app caller, exact account and separate service.
    pub fn standalone_keychain_store(
        &self,
        account: &str,
        secret: &KeychainSecret,
    ) -> Result<(), NativeError> {
        check_account(account)?;
        if secret.expose().len() > MAX_BYTES {
            return Err(NativeError::InvalidArgument(
                "a standalone key record must contain at most 3900 bytes",
            ));
        }
        let mut req = request("standalone_key_store");
        req.insert("account".into(), Value::String(account.to_owned()));
        req.insert(
            "secret_b64".into(),
            Value::String(base64::encode(secret.expose())),
        );
        self.call(Role::Keychain, req, self.timeouts.quick)
            .map(drop)
    }

    /// Read without UI or biometric hardware. A locked Keychain fails closed; only
    /// a genuinely absent item returns `None`. Never falls back to biometric items.
    pub fn standalone_keychain_read(
        &self,
        account: &str,
    ) -> Result<Option<KeychainSecret>, NativeError> {
        check_account(account)?;
        let mut req = request("standalone_key_read");
        req.insert("account".into(), Value::String(account.to_owned()));
        let mut response = match self.call(Role::Keychain, req, self.timeouts.quick) {
            Ok(response) => response,
            Err(error) if error.code() == Some(HelperErrorCode::NotFound) => return Ok(None),
            Err(error) => return Err(error),
        };
        let secret = take_secret(&mut response, "secret_b64")?;
        if secret.expose().len() > MAX_BYTES {
            return Err(NativeError::Protocol(
                "the standalone key record exceeds its size limit".into(),
            ));
        }
        Ok(Some(secret))
    }

    /// Delete only this device's scoped standalone item, without a biometric prompt.
    pub fn standalone_keychain_delete(&self, account: &str) -> Result<bool, NativeError> {
        check_account(account)?;
        let mut req = request("standalone_key_delete");
        req.insert("account".into(), Value::String(account.to_owned()));
        let response = self.call(Role::Keychain, req, self.timeouts.quick)?;
        bool_field(&response, "deleted")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn account() -> String {
        format!("{PREFIX}{}", base64::encode_url(&[7; 32]))
    }

    #[test]
    fn malformed_or_oversized_standalone_requests_start_no_helper() {
        let helper = NativeHelper::with_paths("/nonexistent/main", "/nonexistent/keychain");
        for invalid in [
            "connect-device-key",
            "standalone-v1.short",
            "standalone-v1.___________________________________________",
        ] {
            assert!(matches!(
                helper.standalone_keychain_read(invalid),
                Err(NativeError::InvalidArgument(_))
            ));
            assert!(matches!(
                helper.standalone_keychain_delete(invalid),
                Err(NativeError::InvalidArgument(_))
            ));
        }
        let oversized = KeychainSecret::new(vec![1; MAX_BYTES + 1]).unwrap();
        assert!(matches!(
            helper.standalone_keychain_store(&account(), &oversized),
            Err(NativeError::InvalidArgument(_))
        ));
    }

    #[test]
    fn standalone_commands_route_only_to_the_keychain_helper_without_owner_prompt_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fake-keychain-helper");
        std::fs::write(
            &path,
            r#"#!/usr/bin/env python3
import json,sys,base64
request=json.loads(sys.stdin.readline())
assert request['account'].startswith('standalone-v1.')
assert 'reason' not in request and 'also_account' not in request
cmd=request['cmd']
if cmd=='standalone_key_store':
    assert base64.b64decode(request['secret_b64'])==b'synthetic-device-only'
    print(json.dumps({'ok':True}))
elif cmd=='standalone_key_read':
    print(json.dumps({'ok':True,'secret_b64':base64.b64encode(b'synthetic-device-only').decode()}))
elif cmd=='standalone_key_delete':
    print(json.dumps({'ok':True,'deleted':True}))
else:
    raise AssertionError('unexpected command')
"#,
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let helper = NativeHelper::with_paths("/nonexistent/main", &path);
        let secret = KeychainSecret::new(b"synthetic-device-only".to_vec()).unwrap();
        helper
            .standalone_keychain_store(&account(), &secret)
            .unwrap();
        assert_eq!(
            helper
                .standalone_keychain_read(&account())
                .unwrap()
                .unwrap()
                .expose(),
            secret.expose()
        );
        assert!(helper.standalone_keychain_delete(&account()).unwrap());
    }

    #[test]
    fn standalone_service_source_is_device_bound_noninteractive_and_separate_from_biometry() {
        let source = include_str!("../../native/ApassyHelper/Keychain.swift");
        let standalone = source
            .split("let standaloneKeychainService =")
            .nth(1)
            .unwrap();
        assert!(standalone.contains("com.wydrox.apassy.standalone-sync"));
        assert!(standalone.contains("kSecAttrAccessibleWhenUnlockedThisDeviceOnly"));
        assert!(standalone.contains("kSecAttrSynchronizable as String: false"));
        let query = standalone
            .split("func standaloneQuery(")
            .nth(1)
            .unwrap()
            .split("func standaloneKeychainError(")
            .next()
            .unwrap();
        assert!(query.contains("let context = LAContext()"));
        assert!(query.contains("context.interactionNotAllowed = true"));
        let fields = query.split("return [").nth(1).unwrap();
        assert!(fields.contains("kSecUseAuthenticationContext as String: context"));
        assert!(!standalone.contains("biometricContext("));
        assert!(!standalone.contains(".biometryCurrentSet"));
        assert!(!standalone.contains("baseQuery("));
        let store = standalone
            .split("func handleStandaloneKeyStore")
            .nth(1)
            .unwrap()
            .split("func handleStandaloneKeyRead")
            .next()
            .unwrap();
        assert!(store.contains("SecItemUpdate("));
        assert!(!store.contains("SecItemDelete("));
        let generic = source
            .split("let standaloneKeychainService =")
            .next()
            .unwrap();
        assert!(generic.contains("let context = try biometricContext()"));
        assert!(generic.contains(".biometryCurrentSet"));
        let store = include_str!("../sync/standalone_store.rs");
        let adapter = store
            .split("impl DeviceKeyStore for KeychainStore")
            .nth(1)
            .unwrap()
            .split("fn native_error")
            .next()
            .unwrap();
        assert!(adapter.contains(".standalone_keychain_read("));
        assert!(adapter.contains(".standalone_keychain_store("));
        assert!(adapter.contains(".standalone_keychain_delete("));
        assert!(!adapter.contains(".keychain_read("));
        assert!(!adapter.contains(".keychain_exists("));
        let dispatcher = include_str!("../../native/ApassyHelper/main.swift");
        assert!(dispatcher.contains("case \"standalone_key_read\":"));
        assert!(dispatcher.contains("try requireApassyParent()"));
    }
}
