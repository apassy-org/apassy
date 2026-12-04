import Foundation
import Security
import Synchronization
import Testing
@testable import ApassyVaultKit

private final class ScopedKeyMemory: Sendable {
    struct State { var values: [String: Data] = [:]; var calls = 0; var failWrites = false }
    let state = Mutex(State())
    var backend: KeychainStandaloneKeyStore.Backend {
        .init(read: { [self] account in state.withLock { state in
            state.calls += 1
            return state.values[account].map(KeychainStandaloneKeyStore.ReadResult.value) ?? .missing
        } }, write: { [self] account, value in state.withLock { state in
            state.calls += 1
            guard !state.failWrites else { return false }
            state.values[account] = value
            return true
        } }, delete: { [self] account in state.withLock { state in
            state.calls += 1
            return state.values.removeValue(forKey: account) != nil
        } })
    }
}

@Suite("Standalone sync device-only protected records")
struct KeychainStandaloneKeyStoreTests {
    private func account(_ byte: UInt8) -> String { "standalone-v1." + Base64URL.encode(Data(repeating: byte, count: 32)) }

    @Test("scoped writers stay separate and missing records never generate authority")
    func independentWriters() {
        let memory = ScopedKeyMemory()
        let store = KeychainStandaloneKeyStore(backend: memory.backend)
        #expect(store.read(account: account(1)) == .missing)
        #expect(memory.state.withLock { $0.values.isEmpty })
        let original = Data("synthetic protected writer".utf8)
        #expect(store.write(account: account(1), data: original))
        #expect(store.read(account: account(2)) == .missing)
        #expect(store.write(account: account(2), data: Data([2])))
        memory.state.withLock { $0.failWrites = true }
        #expect(!store.write(account: account(1), data: Data([3])))
        #expect(store.read(account: account(1)) == .value(original))
        #expect(store.delete(account: account(2)) == true)
        #expect(store.read(account: account(2)) == .missing)
        #expect(store.read(account: account(1)) == .value(original))
    }

    @Test("invalid namespaces and sizes never reach the Keychain backend")
    func rejectedInputs() {
        let memory = ScopedKeyMemory()
        let store = KeychainStandaloneKeyStore(backend: memory.backend)
        for invalid in ["", "device", "connect-account-device-key", "../" + account(1), account(1) + "=",
            account(1).uppercased(), account(1) + "\0", String(account(1).dropLast()) + "B"] {
            #expect(!KeychainStandaloneKeyStore.isValidAccount(invalid))
            #expect(store.read(account: invalid) == .unavailable)
            #expect(!store.write(account: invalid, data: Data([1])))
            #expect(store.delete(account: invalid) == nil)
        }
        #expect(!store.write(account: account(1), data: Data()))
        #expect(!store.write(account: account(1), data: Data(repeating: 1, count: 3901)))
        #expect(memory.state.withLock { $0.calls } == 0)
    }

    @Test("corrupt protected records remain unavailable and are never replaced during reads")
    func corruptRecord() {
        let memory = ScopedKeyMemory()
        let store = KeychainStandaloneKeyStore(backend: memory.backend)
        for corrupt in [Data(), Data(repeating: 1, count: 3901)] {
            memory.state.withLock { $0.values[account(1)] = corrupt }
            #expect(store.read(account: account(1)) == .unavailable)
            #expect(memory.state.withLock { $0.values[account(1)] } == corrupt)
        }
    }

    @Test("Security query is exactly scoped, non-synchronizing and ThisDeviceOnly")
    func keychainPolicy() {
        let query = KeychainStandaloneKeyStore.query(account: account(1))
        #expect(query[kSecAttrService as String] as? String == "com.wydrox.apassy.standalone-writer-v1")
        #expect(query[kSecAttrAccount as String] as? String == account(1))
        #expect(query[kSecAttrAccessible as String] as? String == kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String)
        #expect(query[kSecAttrSynchronizable as String] as? Bool == false)
        #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
        #expect(query[kSecAttrAccessGroup as String] == nil)
    }
}
