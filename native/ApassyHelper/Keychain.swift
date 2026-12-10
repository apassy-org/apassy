// The Touch ID unlock key in the data protection keychain.
//
// The item is a generic password with:
// - kSecUseDataProtectionKeychain = true,
// - SecAccessControl .biometryCurrentSet with
//   kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
// - the Apassy keychain access group from the helper entitlements.
//
// The data protection keychain needs the `keychain-access-groups`
// entitlement. On macOS that entitlement needs a provisioning profile. When
// the helper has no access group, each keychain command returns
// `keychain_unavailable`.
//
// kSecAttrGeneric holds the biometric state hash at store time. It is not a
// secret. A different hash at read time means that the owner changed the
// fingerprints, and the helper returns `biometry_changed` without a prompt.

import Foundation
import LocalAuthentication
import Security

let keychainService = "com.wydrox.apassy.vault-unlock"
let maxSecretBytes = 4096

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
        return HelperError(.cancelled, "The owner or the system cancelled Touch ID.")
    case errSecAuthFailed:
        return HelperError(.failed, "Touch ID did not confirm the owner.")
    case errSecInteractionNotAllowed:
        return HelperError(.failed, "The keychain cannot show the Touch ID prompt now (\(status)).")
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
/// keyboard is not connected. A read then reports the Touch ID state.
func biometryChanged(attributes: Fields) -> Bool {
    guard let current = currentBiometryStateHash(),
          let stored = attributes[kSecAttrGeneric as String] as? Data, !stored.isEmpty
    else {
        return false
    }
    return stored != current
}

/// `keychain_store {account, secret_b64}`: replace the unlock key.
func handleKeychainStore(_ request: Request) throws -> Fields {
    let account = try request.identifier("account")
    let encoded = try request.string("secret_b64")
    guard var secret = Data(base64Encoded: encoded), (1...maxSecretBytes).contains(secret.count) else {
        throw HelperError(.invalidRequest, "The field \"secret_b64\" must be standard base64 of 1 to \(maxSecretBytes) bytes.")
    }
    defer { secret.resetBytes(in: 0..<secret.count) }
    let group = try requireAccessGroup()
    // The item is only useful when Touch ID works now.
    let context = try biometricContext()
    let stateHash = context.domainState.biometry.stateHash ?? Data()

    var acError: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        .biometryCurrentSet,
        &acError
    ) else {
        let detail = acError.map { String(describing: $0.takeRetainedValue()) } ?? "unknown"
        throw HelperError(.internalError, "The helper could not create the access control: \(detail).")
    }

    let query = baseQuery(group: group, account: account)
    let deleteStatus = SecItemDelete(query as CFDictionary)
    if deleteStatus != errSecSuccess && deleteStatus != errSecItemNotFound {
        throw keychainError(deleteStatus, "delete before store")
    }

    var add = query
    add[kSecAttrAccessControl as String] = access
    add[kSecAttrLabel as String] = "Apassy vault unlock key"
    add[kSecAttrDescription as String] = "Apassy Touch ID unlock"
    add[kSecAttrGeneric as String] = stateHash
    add[kSecValueData as String] = secret
    let status = SecItemAdd(add as CFDictionary, nil)
    guard status == errSecSuccess else {
        throw keychainError(status, "store")
    }
    return ["ok": true, "access_group": group]
}

/// `keychain_read {account, reason, also_account?}`: show the Touch ID prompt and
/// return the unlock key. With `also_account`, the helper then reads that item too with
/// the same authenticated context and no second prompt (both items have the same
/// access control): the Apassy Connect key that the vault unlock opens with it. The
/// second read never fails the first: `also_status` says what it gave.
func handleKeychainRead(_ request: Request) throws -> Fields {
    let account = try request.identifier("account")
    var also: String?
    if request.fields["also_account"] != nil {
        also = try request.identifier("also_account")
    }
    let reason = try request.text("reason", min: 1, max: 200)
    let title = try request.authenticationTitle()
    let group = try requireAccessGroup()
    guard let attributes = try findAttributes(group: group, account: account) else {
        throw HelperError(.notFound, "No Apassy unlock key is in the keychain.")
    }
    // Map an unusable Touch ID state before the keychain prompt.
    _ = try biometricContext()
    if biometryChanged(attributes: attributes) {
        throw HelperError(.biometryChanged, "The Touch ID fingerprints changed after setup. Unlock with the passphrase and set up Touch ID again.")
    }

    let context = LAContext()
    context.localizedReason = reason
    context.localizedFallbackTitle = ""
    var acError: Unmanaged<CFError>?
    guard let access = SecAccessControlCreateWithFlags(nil,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, &acError) else {
        throw HelperError(.internalError, "The helper could not create the unlock access control.")
    }
    var embedded = false
    if let outcome = evaluateInAuthPanel(context: context, title: title, reason: reason, evaluate: { reply in
        context.evaluateAccessControl(access, operation: .useItem, localizedReason: reason, reply: reply)
    }) {
        try requireAuthPanelSuccess(outcome)
        embedded = true
    }
    var query = baseQuery(group: group, account: account)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var readContext = context
    if embedded {
        // Reuse the evaluated context without allowing another authentication UI.
        context.interactionNotAllowed = true
    } else {
        context.invalidate()
        readContext = LAContext()
        readContext.localizedReason = reason
        readContext.localizedFallbackTitle = ""
    }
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
        return ["also_status": status == errSecItemNotFound ? "not_found" : "not_read"]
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

// Standalone sync keys authorize an owner-enrolled transport identity, not an owner
// approval. Their background use must not require Touch ID or a Touch ID keyboard.
// These commands have a distinct service and never access biometric vault/Connect
// items. The existing caller check admits only the signed containing Apassy app.
let standaloneKeychainService = "com.wydrox.apassy.standalone-sync"
let maxStandaloneSecretBytes = 3900

func standaloneAccount(_ request: Request) throws -> String {
    let account = try request.identifier("account")
    let prefix = "standalone-v1."
    guard account.hasPrefix(prefix), account.utf8.count == 57 else {
        throw HelperError(.invalidRequest, "A standalone key needs its exact scoped account.")
    }
    let suffix = String(account.dropFirst(prefix.count))
    let standard = suffix.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    guard let digest = Data(base64Encoded: standard + "="), digest.count == 32,
          digest.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") == suffix
    else {
        throw HelperError(.invalidRequest, "A standalone key needs a canonical SHA-256 account.")
    }
    return account
}

func standaloneQuery(group: String, account: String) -> Fields {
    let context = LAContext()
    context.interactionNotAllowed = true
    return [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: standaloneKeychainService,
        kSecAttrAccount as String: account,
        kSecAttrAccessGroup as String: group,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecAttrSynchronizable as String: false,
        kSecUseDataProtectionKeychain as String: true,
        kSecUseAuthenticationContext as String: context,
    ]
}

func standaloneKeychainError(_ status: OSStatus, _ action: String) -> HelperError {
    if status == errSecItemNotFound {
        return HelperError(.notFound, "No device-local standalone sync key is stored.")
    }
    if status == errSecInteractionNotAllowed || status == errSecAuthFailed {
        return HelperError(.failed, "The device-local standalone sync key is unavailable while the Keychain is locked.")
    }
    return keychainError(status, action)
}

/// Atomic replacement preserves the previous key/checkpoint if an update fails.
/// New records are device-only, nonsynchronizable and require no biometric hardware.
func handleStandaloneKeyStore(_ request: Request) throws -> Fields {
    let account = try standaloneAccount(request)
    let encoded = try request.string("secret_b64")
    guard var secret = Data(base64Encoded: encoded), (1...maxStandaloneSecretBytes).contains(secret.count) else {
        throw HelperError(.invalidRequest, "The standalone key record must contain 1 to 3900 bytes.")
    }
    defer { secret.resetBytes(in: 0..<secret.count) }
    let query = standaloneQuery(group: try requireAccessGroup(), account: account)
    let changes: Fields = [kSecValueData as String: secret]
    let updated = SecItemUpdate(query as CFDictionary, changes as CFDictionary)
    if updated == errSecSuccess { return ["ok": true] }
    guard updated == errSecItemNotFound else {
        throw standaloneKeychainError(updated, "update standalone key")
    }
    var add = query
    add[kSecValueData as String] = secret
    add[kSecAttrLabel as String] = "Apassy standalone sync device key"
    let status = SecItemAdd(add as CFDictionary, nil)
    guard status == errSecSuccess else { throw standaloneKeychainError(status, "add standalone key") }
    return ["ok": true]
}

func handleStandaloneKeyRead(_ request: Request) throws -> Fields {
    let account = try standaloneAccount(request)
    var query = standaloneQuery(group: try requireAccessGroup(), account: account)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    guard status == errSecSuccess, var secret = result as? Data,
          (1...maxStandaloneSecretBytes).contains(secret.count)
    else { throw standaloneKeychainError(status == errSecSuccess ? errSecDecode : status, "read standalone key") }
    defer { secret.resetBytes(in: 0..<secret.count) }
    return ["ok": true, "secret_b64": secret.base64EncodedString()]
}

func handleStandaloneKeyDelete(_ request: Request) throws -> Fields {
    let account = try standaloneAccount(request)
    let status = SecItemDelete(standaloneQuery(group: try requireAccessGroup(), account: account) as CFDictionary)
    switch status {
    case errSecSuccess: return ["ok": true, "deleted": true]
    case errSecItemNotFound: return ["ok": true, "deleted": false]
    default: throw standaloneKeychainError(status, "delete standalone key")
    }
}
