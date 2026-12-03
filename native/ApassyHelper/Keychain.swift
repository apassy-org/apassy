// Device-only unlock keys in the data protection keychain.
//
// The item is a generic password with:
// - kSecUseDataProtectionKeychain = true,
// - SecAccessControl .biometryCurrentSet (vault/node) or .userPresence
//   (new Connect keys) with
//   kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
// - the Apassy keychain access group from the helper entitlements.
//
// The data protection keychain needs the `keychain-access-groups`
// entitlement. On macOS that entitlement needs a provisioning profile. When
// the helper has no access group, each keychain command returns
// `keychain_unavailable`.
//
// Biometric-only items use kSecAttrGeneric for the biometric state hash at
// store time. A different hash returns `biometry_changed` without a prompt.
// New Connect keys have no hash: macOS may confirm user presence with Touch ID
// or the Mac login password. Existing keys retain their original stored ACL.

import Foundation
import LocalAuthentication
import Security

let keychainService = "com.wydrox.apassy.vault-unlock"
let maxSecretBytes = 4096

func isConnectDeviceKey(_ account: String) -> Bool {
    account == "connect-account-device-key"
}

/// The first keychain access group in the signed entitlements of this
/// process, or nil.
func keychainAccessGroup() -> String? {
    guard let task = SecTaskCreateFromSelf(nil),
          let value = SecTaskCopyValueForEntitlement(task, "keychain-access-groups" as CFString, nil)
    else {
        return nil
    }
    return (value as? [String])?.first
}

func requireAccessGroup() throws -> String {
    guard let group = keychainAccessGroup() else {
        throw HelperError(
            .keychainUnavailable,
            "The helper has no keychain access group. Build the app with a provisioning profile. Touch ID can confirm actions but cannot unlock the vault."
        )
    }
    return group
}

func baseQuery(group: String, account: String) -> Fields {
    [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: keychainService,
        kSecAttrAccount as String: account,
        kSecAttrAccessGroup as String: group,
        kSecUseDataProtectionKeychain as String: true,
    ]
}

/// Map a keychain status that is not success.
func keychainError(_ status: OSStatus, _ action: String) -> HelperError {
    switch status {
    case errSecMissingEntitlement:
        return HelperError(.keychainUnavailable, "The keychain refused the \(action): missing entitlement (\(status)). Touch ID can confirm actions but cannot unlock the vault.")
    case errSecItemNotFound:
        return HelperError(.notFound, "No Apassy unlock key is in the keychain.")
    case errSecUserCanceled:
        return HelperError(.cancelled, "The owner or the system cancelled keychain authentication.")
    case errSecAuthFailed:
        return HelperError(.failed, "Keychain authentication did not confirm the owner.")
    case errSecInteractionNotAllowed:
        return HelperError(.failed, "The keychain cannot show the authentication prompt now (\(status)).")
    case errSecNotAvailable:
        return HelperError(.keychainUnavailable, "The keychain is not available (\(status)).")
    default:
        let text = (SecCopyErrorMessageString(status, nil) as String?) ?? "unknown"
        return HelperError(.failed, "The keychain \(action) failed with status \(status): \(text).")
    }
}

/// Item attributes without the value. This never shows a prompt.
func findAttributes(group: String, account: String) throws -> Fields? {
    var query = baseQuery(group: group, account: account)
    query[kSecReturnAttributes as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    let context = LAContext()
    context.interactionNotAllowed = true
    query[kSecUseAuthenticationContext as String] = context
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    switch status {
    case errSecSuccess:
        return (result as? Fields) ?? [:]
    case errSecItemNotFound:
        return nil
    case errSecInteractionNotAllowed:
        // The item exists, but the attribute read wants authentication.
        return [:]
    default:
        throw keychainError(status, "lookup")
    }
}

/// True when the stored biometric state differs from the current state.
/// False when either state is unknown, for example when the Touch ID
/// keyboard is not connected. The item's stored access control still applies
/// to the data read, even when no state hash is available.
func biometryChanged(attributes: Fields) -> Bool {
    guard let stored = attributes[kSecAttrGeneric as String] as? Data, !stored.isEmpty,
          let current = currentBiometryStateHash()
    else {
        return false
    }
    return stored != current
}

/// `keychain_store {account, secret_b64}`: create a Connect key, or replace a
/// biometric unlock key. Connect creation is insert-only, including for legacy
/// items: a duplicate or failed operation must never replace their secret/ACL.
func handleKeychainStore(_ request: Request) throws -> Fields {
    let account = try request.identifier("account")
    let encoded = try request.string("secret_b64")
    guard var secret = Data(base64Encoded: encoded), (1...maxSecretBytes).contains(secret.count) else {
        throw HelperError(.invalidRequest, "The field \"secret_b64\" must be standard base64 of 1 to \(maxSecretBytes) bytes.")
    }
    defer { secret.resetBytes(in: 0..<secret.count) }
    let group = try requireAccessGroup()
    let connect = isConnectDeviceKey(account)
    var stateHash: Data?
    if !connect {
        // Vault/node unlock remains tied to the enrolled fingerprint set.
        let context = try biometricContext()
        stateHash = context.domainState.biometry.stateHash ?? Data()
    }

    var acError: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        connect ? .userPresence : .biometryCurrentSet,
        &acError
    ) else {
        let detail = acError.map { String(describing: $0.takeRetainedValue()) } ?? "unknown"
        throw HelperError(.internalError, "The helper could not create the access control: \(detail).")
    }

    let query = baseQuery(group: group, account: account)
    if !connect {
        let deleteStatus = SecItemDelete(query as CFDictionary)
        if deleteStatus != errSecSuccess && deleteStatus != errSecItemNotFound {
            throw keychainError(deleteStatus, "delete before store")
        }
    }

    var add = query
    add[kSecAttrAccessControl as String] = access
    add[kSecAttrLabel as String] = connect ? "Apassy Connect device key" : "Apassy vault unlock key"
    add[kSecAttrDescription as String] = connect ? "Apassy Connect owner authentication" : "Apassy Touch ID unlock"
    if let stateHash {
        add[kSecAttrGeneric as String] = stateHash
    }
    add[kSecValueData as String] = secret
    let status = SecItemAdd(add as CFDictionary, nil)
    guard status == errSecSuccess else {
        throw keychainError(status, "store")
    }
    return ["ok": true, "access_group": group]
}

/// `keychain_read {account, reason, also_account?}`: authenticate the stored key and
/// return the unlock key. With `also_account`, the helper then reads that item too with
/// the same authenticated context and no second prompt, when its stored access
/// control accepts that context. The second read never fails the first:
/// `also_status` says what it gave.
func handleKeychainRead(_ request: Request) throws -> Fields {
    let account = try request.identifier("account")
    var also: String?
    if request.fields["also_account"] != nil {
        also = try request.identifier("also_account")
    }
    let reason = try request.text("reason", min: 1, max: 200)
    let title = try request.authenticationTitle()
    let group = try requireAccessGroup()
    let connect = isConnectDeviceKey(account)
    guard let attributes = try findAttributes(group: group, account: account) else {
        throw HelperError(.notFound, "No Apassy unlock key is in the keychain.")
    }
    if !connect {
        // Vault/node unlock continues to require Touch ID before its prompt.
        _ = try biometricContext()
    }
    if biometryChanged(attributes: attributes) {
        throw HelperError(.biometryChanged, "The Touch ID fingerprints changed after setup. Unlock with the passphrase and set up Touch ID again.")
    }

    let context = LAContext()
    context.localizedReason = reason
    var embedded = false
    if !connect {
        context.localizedFallbackTitle = ""
        var acError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, &acError) else {
            throw HelperError(.internalError, "The helper could not create the unlock access control.")
        }
        if let outcome = evaluateInAuthPanel(context: context, title: title, reason: reason, evaluate: { reply in
            context.evaluateAccessControl(access, operation: .useItem, localizedReason: reason, reply: reply)
        }) {
            try requireAuthPanelSuccess(outcome)
            embedded = true
        }
    }
    var query = baseQuery(group: group, account: account)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var readContext = context
    if embedded {
        // Reuse the evaluated context without allowing another authentication UI.
        context.interactionNotAllowed = true
    } else if !connect {
        context.invalidate()
        readContext = LAContext()
        readContext.localizedReason = reason
        readContext.localizedFallbackTitle = ""
    }
    // Connect uses the standard secure system prompt and the item's real ACL.
    // Do not synthesize/evaluate an ACL or hide the system password option. An
    // old item with an empty/missing state hash still has its original ACL.
    query[kSecUseAuthenticationContext as String] = readContext
    var result: CFTypeRef?
    var status = SecItemCopyMatching(query as CFDictionary, &result)
    if embedded && (status == errSecInteractionNotAllowed || status == errSecAuthFailed) {
        // Some OS/keychain combinations do not accept a pre-evaluated equivalent
        // access control. Retry the unchanged system-dialog path, never bypass ACLs.
        logAuthPanelFallback("keychain rejected pre-evaluated context")
        context.invalidate()
        let systemContext = LAContext()
        systemContext.localizedReason = reason
        systemContext.localizedFallbackTitle = ""
        query[kSecUseAuthenticationContext as String] = systemContext
        readContext = systemContext
        result = nil
        status = SecItemCopyMatching(query as CFDictionary, &result)
    }
    if status == errSecItemNotFound && connect {
        // We already observed the item. A stale read is not permission to
        // enroll a replacement key, even if a subsequent lookup cannot see it.
        throw HelperError(.failed, "The existing Apassy Connect key could not be read. Its protection was not changed.")
    }
    if status == errSecItemNotFound, (try? findAttributes(group: group, account: account)) != nil {
        // The item is present but its access control no longer matches.
        throw HelperError(.biometryChanged, "The keychain item is no longer valid for the current fingerprints. Unlock with the passphrase and set up Touch ID again.")
    }
    guard status == errSecSuccess, var secret = result as? Data else {
        throw keychainError(status == errSecSuccess ? errSecDecode : status, "read")
    }
    defer { secret.resetBytes(in: 0..<secret.count) }
    var response: Fields = ["ok": true, "secret_b64": secret.base64EncodedString()]
    if let also {
        response.merge(readAlso(group: group, account: also, context: readContext)) { _, new in new }
    }
    return response
}

/// The second item of `keychain_read {also_account}`, read with the context that the
/// first read authenticated, never with a prompt of its own. It never throws:
/// `also_status` is `read` (with `also_secret_b64`), `not_found`, `biometry_changed`,
/// or `not_read` (the keychain wanted another authentication, or the read failed); the
/// app then reads the item on its own.
func readAlso(group: String, account: String, context: LAContext) -> Fields {
    let attributes: Fields?
    do {
        attributes = try findAttributes(group: group, account: account)
    } catch {
        return ["also_status": "not_read"]
    }
    guard let attributes else {
        return ["also_status": "not_found"]
    }
    if biometryChanged(attributes: attributes) {
        return ["also_status": "biometry_changed"]
    }
    context.interactionNotAllowed = true
    var query = baseQuery(group: group, account: account)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    query[kSecUseAuthenticationContext as String] = context
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess, var secret = result as? Data,
          (1...maxSecretBytes).contains(secret.count)
    else {
        // A disappearing Connect item must not be interpreted as permission to
        // create a replacement. A standalone read can report the actual state.
        let missing = status == errSecItemNotFound && !isConnectDeviceKey(account)
        return ["also_status": missing ? "not_found" : "not_read"]
    }
    defer { secret.resetBytes(in: 0..<secret.count) }
    return ["also_status": "read", "also_secret_b64": secret.base64EncodedString()]
}

/// `keychain_delete {account}`.
func handleKeychainDelete(_ request: Request) throws -> Fields {
    let account = try request.identifier("account")
    let group = try requireAccessGroup()
    let status = SecItemDelete(baseQuery(group: group, account: account) as CFDictionary)
    switch status {
    case errSecSuccess:
        return ["ok": true, "deleted": true]
    case errSecItemNotFound:
        return ["ok": true, "deleted": false]
    default:
        throw keychainError(status, "delete")
    }
}

/// `keychain_exists {account}`: never shows a prompt.
func handleKeychainExists(_ request: Request) throws -> Fields {
    let account = try request.identifier("account")
    let group = try requireAccessGroup()
    guard let attributes = try findAttributes(group: group, account: account) else {
        return ["ok": true, "exists": false, "biometry_changed": false]
    }
    return ["ok": true, "exists": true, "biometry_changed": biometryChanged(attributes: attributes)]
}
