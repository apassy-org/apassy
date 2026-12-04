import ApassyVaultKit
import Foundation
import Synchronization
import Testing
@testable import ApassyVaultCore

@Suite("Standalone native Keychain bridge bounds")
struct StandaloneKeyStoreBridgeTests {
    @Test("native reads validate the exact identifier and output capacity before copying")
    func readBounds() {
        let calls = Mutex<[String]>([])
        let store = KeychainStandaloneKeyStore(backend: .init(read: { account in
            calls.withLock { $0.append(account) }
            return .value(Data([1, 2, 3]))
        }, write: { _, _ in false }, delete: { _ in nil }))
        let valid = "standalone-v1." + Base64URL.encode(Data(repeating: 2, count: 32))
        let context = Unmanaged.passUnretained(store).toOpaque()
        var buffer = [UInt8](repeating: 0xAA, count: 4)
        var length = 99
        valid.withCString { account in
            buffer.withUnsafeMutableBufferPointer { output in
                #expect(StandaloneKeyStoreBridge.read(context, account, output.baseAddress!, 2, &length) == 2)
            }
        }
        #expect(length == 0)
        #expect(buffer == [0xAA, 0xAA, 0xAA, 0xAA])
        valid.withCString { account in
            buffer.withUnsafeMutableBufferPointer { output in
                #expect(StandaloneKeyStoreBridge.read(context, account, output.baseAddress!, 4, &length) == 0)
            }
        }
        #expect(length == 3)
        #expect(buffer == [1, 2, 3, 0xAA])
        "connect-account-device-key".withCString { account in
            buffer.withUnsafeMutableBufferPointer { output in
                #expect(StandaloneKeyStoreBridge.read(context, account, output.baseAddress!, 4, &length) == 2)
            }
        }
        #expect(calls.withLock { $0 } == [valid, valid])
        withExtendedLifetime(store) {}
    }

    @Test("identifier parsing rejects suffixes and noncanonical hashes")
    func identifierBounds() {
        let valid = "standalone-v1." + Base64URL.encode(Data(repeating: 0, count: 32))
        #expect(valid.withCString { StandaloneKeyStoreBridge.account($0) } == valid)
        for invalid in [valid + "x", String(repeating: "a", count: 4096), String(valid.dropLast()) + "B", "../device"] {
            #expect(invalid.withCString { StandaloneKeyStoreBridge.account($0) } == nil)
        }
    }
}
