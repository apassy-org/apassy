// Compiled with the actual Protocol.swift and Keychain.swift, without Auth.swift,
// AuthPanel.swift or the helper entry point. Module-local platform functions below
// shadow the imported APIs: no real Keychain, entitlement or authentication access.
// Security constructs ACLs only in memory so their requested flags can be checked.
import Foundation
import LocalAuthentication
import Security

var failures = 0
var assertions = 0

func expect(_ condition: @autoclosure () -> Bool, _ name: String,
            line: UInt = #line) {
    assertions += 1
    if !condition() {
        failures += 1
        print("FAIL line \(line): \(name)")
    }
}

func expectError(_ code: ErrorCode, _ name: String, _ body: () throws -> Fields) {
    do {
        _ = try body()
        expect(false, name + " must throw")
    } catch let error as HelperError {
        expect(error.code == code, name + " error is " + error.code.rawValue)
    } catch {
        expect(false, name + " unexpected error")
    }
}

let connectAccount = "connect-account-device-key"
let vaultAccount = "synthetic-vault"
let secret = Data([1, 2, 3, 4])
let otherSecret = Data([5, 6, 7, 8])
let oldHash = Data([11])
let newHash = Data([12])

struct Read {
    let account: String
    let attributes: Bool
    let status: OSStatus
    let value: Any?
}

struct Observation {
    let account: String
    let attributes: Bool
    let context: LAContext
    let allowsInteraction: Bool
    let fallbackTitle: String?
    let reason: String
}

var reads: [Read] = []
var observations: [Observation] = []
var added: [Fields] = []
var deleted: [Fields] = []
var aclFlags: [SecAccessControlCreateFlags] = []
var accessibility: [CFTypeRef] = []
var addStatus = errSecSuccess
var deleteStatus = errSecSuccess
var biometricFailure: ErrorCode?
var biometricChecks = 0
var hashChecks = 0
var currentHash: Data? = oldHash
var panelChecks = 0
var panelOutcome: AuthPanelOutcome?

func reset() {
    expect(reads.isEmpty, "all planned Keychain calls were consumed")
    reads = []
    observations = []
    added = []
    deleted = []
    aclFlags = []
    accessibility = []
    addStatus = errSecSuccess
    deleteStatus = errSecSuccess
    biometricFailure = nil
    biometricChecks = 0
    hashChecks = 0
    currentHash = oldHash
    panelChecks = 0
    panelOutcome = nil
}

// Entirely synthetic LocalAuthentication context. It has no underlying system
// context and cannot show UI, probe the owner's fingerprints, or authenticate.
final class LAContext {
    struct DomainState {
        struct Biometry { var stateHash: Data? = oldHash }
        var biometry = Biometry()
    }
    var domainState = DomainState()
    var interactionNotAllowed = false
    var localizedReason = ""
    var localizedFallbackTitle: String?
    func invalidate() {}
    func evaluateAccessControl(_ access: SecAccessControl, operation: LAAccessControlOperation,
                               localizedReason: String, reply: @escaping @Sendable (Bool, Error?) -> Void) {
        expect(false, "the synthetic panel must not invoke platform authentication")
    }
}

func biometricContext() throws -> LAContext {
    biometricChecks += 1
    if let biometricFailure { throw HelperError(biometricFailure, "synthetic biometric error") }
    return LAContext()
}

func currentBiometryStateHash() -> Data? {
    hashChecks += 1
    return currentHash
}

enum AuthPanelOutcome { case success, cancelled }

func evaluateInAuthPanel(context: LAContext, title: String, reason: String,
                         evaluate: @escaping (@escaping @Sendable (Bool, Error?) -> Void) -> Void) -> AuthPanelOutcome? {
    panelChecks += 1
    return panelOutcome
}

func requireAuthPanelSuccess(_ outcome: AuthPanelOutcome) throws {
    if case .cancelled = outcome { throw HelperError(.cancelled, "synthetic panel cancellation") }
}

func logAuthPanelFallback(_ reason: String) {}

// The task token and entitlement are synthetic; this never inspects the process.
let SecTaskCreateFromSelf: (CFAllocator?) -> Int? = { _ in 1 }
func SecTaskCopyValueForEntitlement(_ task: Int, _ entitlement: CFString,
                                    _ error: UnsafeMutablePointer<Unmanaged<CFError>?>?) -> CFTypeRef? {
    ["SYNTHETIC.apassy"] as CFArray
}

func SecAccessControlCreateWithFlags(_ allocator: CFAllocator?, _ protection: CFTypeRef,
                                    _ flags: SecAccessControlCreateFlags,
                                    _ error: UnsafeMutablePointer<Unmanaged<CFError>?>?) -> SecAccessControl? {
    aclFlags.append(flags)
    accessibility.append(protection)
    return Security.SecAccessControlCreateWithFlags(allocator, protection, flags, error)
}

func SecItemAdd(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
    added.append(query as! Fields)
    return addStatus
}

func SecItemDelete(_ query: CFDictionary) -> OSStatus {
    deleted.append(query as! Fields)
    return deleteStatus
}

func SecItemCopyMatching(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
    let fields = query as! Fields
    guard let account = fields[kSecAttrAccount as String] as? String,
          let context = fields[kSecUseAuthenticationContext as String] as? LAContext else {
        expect(false, "each read specifies the account and authentication context")
        return errSecParam
    }
    let attributes = fields[kSecReturnAttributes as String] as? Bool == true
    expect(fields[kSecAttrService as String] as? String == keychainService, "service is scoped")
    expect(fields[kSecAttrAccessGroup as String] as? String == "SYNTHETIC.apassy", "access group is scoped")
    expect(fields[kSecUseDataProtectionKeychain as String] as? Bool == true, "data protection Keychain is selected")
    expect(fields[kSecAttrAccessControl as String] == nil, "reads never replace the stored ACL")
    observations.append(Observation(account: account, attributes: attributes, context: context,
                                    allowsInteraction: !context.interactionNotAllowed,
                                    fallbackTitle: context.localizedFallbackTitle, reason: context.localizedReason))
    guard !reads.isEmpty else {
        expect(false, "unexpected Keychain read")
        return errSecParam
    }
    let read = reads.removeFirst()
    expect(account == read.account && attributes == read.attributes, "expected account and read operation")
    if let value = read.value { result?.pointee = value as CFTypeRef }
    return read.status
}

func store(_ account: String) -> Request {
    Request(cmd: "keychain_store", fields: ["account": account, "secret_b64": secret.base64EncodedString()])
}

func read(_ account: String, also: String? = nil) -> Request {
    var fields: Fields = ["account": account, "reason": "Synthetic Connect test"]
    if let also { fields["also_account"] = also }
    return Request(cmd: "keychain_read", fields: fields)
}

func plan(_ account: String, attributes: Fields = [:], dataStatus: OSStatus = errSecSuccess,
          data: Data = secret) {
    reads.append(Read(account: account, attributes: true, status: errSecSuccess, value: attributes))
    reads.append(Read(account: account, attributes: false, status: dataStatus,
                      value: dataStatus == errSecSuccess ? data : nil))
}

func storeTests() {
    reset()
    biometricFailure = .notAvailable
    expect((try? handleKeychainStore(store(connectAccount)))?["ok"] as? Bool == true,
           "Connect creation works without available Touch ID")
    expect(biometricChecks == 0 && hashChecks == 0, "Connect store does not probe biometrics")
    expect(aclFlags == [.userPresence], "new Connect key requires user presence")
    expect(accessibility.count == 1 && CFEqual(accessibility[0], kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly),
           "Connect protection stays passcode-set and device-only")
    expect(deleted.isEmpty && added.count == 1, "Connect creation is insert-only")
    expect(added.first?[kSecAttrGeneric as String] == nil, "new Connect key has no fingerprint hash")
    expect(added.first?[kSecValueData as String] as? Data == secret, "synthetic secret reaches the scoped add")

    reset()
    addStatus = errSecDuplicateItem
    expectError(.failed, "duplicate Connect store") { try handleKeychainStore(store(connectAccount)) }
    expect(deleted.isEmpty && added.count == 1, "a duplicate never deletes or retries an existing key")

    for account in [vaultAccount, "connect-account-device-key-other"] {
        reset()
        expect((try? handleKeychainStore(store(account)))?["ok"] as? Bool == true, "non-Connect store works")
        expect(aclFlags == [.biometryCurrentSet], "vault and similar account remain biometric-only")
        expect(biometricChecks == 1 && deleted.count == 1, "biometric store retains preflight and replacement")
        expect(added.first?[kSecAttrGeneric as String] as? Data == oldHash, "biometric store retains state hash")
    }
    reset()
    biometricFailure = .notAvailable
    expectError(.notAvailable, "vault requires biometrics") { try handleKeychainStore(store(vaultAccount)) }
    expect(added.isEmpty && deleted.isEmpty, "unavailable biometric store does not mutate items")
}

func connectReadTests() {
    // Missing and empty generic include older biometric ACLs. The account name
    // never upgrades their ACL: every data read delegates to the existing item.
    for attributes in [[:], [kSecAttrGeneric as String: Data()], [kSecAttrGeneric as String: oldHash]] as [Fields] {
        reset()
        biometricFailure = .notAvailable
        currentHash = nil
        plan(connectAccount, attributes: attributes)
        let response = try? handleKeychainRead(read(connectAccount))
        expect(response?["secret_b64"] as? String == secret.base64EncodedString(), "Connect uses the stored item without Touch ID preflight")
        expect(biometricChecks == 0 && panelChecks == 0 && aclFlags.isEmpty, "Connect read synthesizes no authentication policy")
        expect(observations.count == 2 && !observations[0].allowsInteraction && observations[1].allowsInteraction,
               "attributes are silent and data allows the system prompt")
        expect(observations.last?.fallbackTitle == nil, "Connect preserves the system password fallback title")
        expect(observations.last?.reason == "Synthetic Connect test", "the system context receives the reason")
        expect(added.isEmpty && deleted.isEmpty, "legacy reads never replace or migrate an item")
    }

    reset()
    currentHash = newHash
    plan(connectAccount)
    expect((try? handleKeychainRead(read(connectAccount)))?["ok"] as? Bool == true,
           "new user-presence key remains readable after fingerprint changes")
    expect(hashChecks == 0, "an item without a biometric hash never probes the fingerprint set")

    reset()
    currentHash = newHash
    reads = [Read(account: connectAccount, attributes: true, status: errSecSuccess,
                  value: [kSecAttrGeneric as String: oldHash])]
    expectError(.biometryChanged, "legacy known changed fingerprints") { try handleKeychainRead(read(connectAccount)) }
    expect(added.isEmpty && deleted.isEmpty && observations.count == 1, "changed legacy state is rejected before secret read")

    for status in [errSecUserCanceled, errSecAuthFailed, errSecInteractionNotAllowed, errSecItemNotFound] {
        reset()
        plan(connectAccount, dataStatus: status)
        expectError(status == errSecUserCanceled ? .cancelled : .failed, "Connect read failure \(status)") {
            try handleKeychainRead(read(connectAccount))
        }
        expect(observations.count == 2 && added.isEmpty && deleted.isEmpty, "failure never retries or replaces the key")
    }

    reset()
    reads = [Read(account: connectAccount, attributes: true, status: errSecItemNotFound, value: nil)]
    expectError(.notFound, "truly absent Connect key") { try handleKeychainRead(read(connectAccount)) }

    reset()
    reads = [Read(account: connectAccount, attributes: true, status: errSecInteractionNotAllowed, value: nil),
             Read(account: connectAccount, attributes: false, status: errSecUserCanceled, value: nil)]
    expectError(.cancelled, "silent attributes refusal still delegates to stored ACL") { try handleKeychainRead(read(connectAccount)) }
    expect(panelChecks == 0 && biometricChecks == 0, "silent attributes refusal adds no biometric requirement")
}

func biometricReadTests() {
    reset()
    biometricFailure = .notAvailable
    reads = [Read(account: vaultAccount, attributes: true, status: errSecSuccess, value: [:])]
    expectError(.notAvailable, "vault read remains biometric-only") { try handleKeychainRead(read(vaultAccount)) }
    expect(observations.count == 1 && panelChecks == 0, "vault fails before data access when Touch ID is unavailable")

    reset()
    panelOutcome = .cancelled
    reads = [Read(account: vaultAccount, attributes: true, status: errSecSuccess, value: [:])]
    expectError(.cancelled, "vault panel cancellation") { try handleKeychainRead(read(vaultAccount)) }
    expect(aclFlags == [.biometryCurrentSet] && observations.count == 1, "vault panel remains biometric and cancellation reads no data")
}

func combinedReadTests() {
    for status in [errSecSuccess, errSecInteractionNotAllowed, errSecUserCanceled, errSecItemNotFound] {
        reset()
        panelOutcome = .success
        plan(vaultAccount)
        plan(connectAccount, dataStatus: status, data: otherSecret)
        let response = try? handleKeychainRead(read(vaultAccount, also: connectAccount))
        expect(response?["secret_b64"] as? String == secret.base64EncodedString(), "secondary result never fails the vault read")
        expect(response?["also_status"] as? String == (status == errSecSuccess ? "read" : "not_read"),
               "secondary result preserves mixed-ACL fallback")
        let values = observations.filter { !$0.attributes }
        expect(values.count == 2 && values[0].context === values[1].context, "combined read reuses the authenticated context")
        expect(values.count == 2 && !values[1].allowsInteraction, "secondary read cannot show a new prompt")
        expect(panelChecks == 1 && aclFlags == [.biometryCurrentSet], "secondary read adds no authentication policy")
        if status == errSecSuccess {
            expect(response?["also_secret_b64"] as? String == otherSecret.base64EncodedString(), "secondary secret is returned on success")
        } else {
            expect(response?["also_secret_b64"] == nil, "failed secondary read returns no secret")
        }
        expect(added.isEmpty && deleted.isEmpty, "combined read never mutates storage")
    }
}

storeTests()
connectReadTests()
biometricReadTests()
combinedReadTests()
expect(reads.isEmpty, "all planned Keychain calls were consumed")
print("keychain-tests: \(assertions) assertions, \(failures) failures")
exit(failures == 0 ? 0 : 1)
