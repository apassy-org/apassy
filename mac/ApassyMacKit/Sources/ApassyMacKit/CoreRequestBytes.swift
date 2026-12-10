import Darwin
import Foundation
import Synchronization

/// One request in a NUL-terminated buffer. Read it once and erase it after use.
public final class CoreRequestBytes: Sendable {
    @TaskLocal public static var discardQueuedOnCancellation = false

    private let storage: Mutex<[UInt8]>

    init(_ bytes: consuming [UInt8]) {
        storage = Mutex(bytes)
    }

    deinit {
        storage.withLock { Self.erase(&$0) }
    }

    /// Read the operation name from the compact request without copying any payload.
    public var operationName: String? {
        storage.withLock { bytes in
            let marker = #""op":""#.utf8
            var depth = 0
            var cursor = bytes.startIndex
            while cursor < bytes.endIndex {
                switch bytes[cursor] {
                case 34: // Quote
                    if depth == 1, bytes[cursor...].starts(with: marker) {
                        let start = cursor + marker.count
                        let name = bytes[start...].prefix { $0 == 95 || (97...122).contains($0) }
                        guard !name.isEmpty, name.endIndex < bytes.endIndex,
                              bytes[name.endIndex] == 34 else { return nil }
                        return String(decoding: name, as: UTF8.self)
                    }
                    cursor += 1
                    while cursor < bytes.endIndex, bytes[cursor] != 34 {
                        cursor += bytes[cursor] == 92 ? 2 : 1 // Skip an escaped byte.
                    }
                case 123, 91: depth += 1 // Object or array start
                case 125, 93: depth -= 1 // Object or array end
                default: break
                }
                cursor += 1
            }
            return nil
        }
    }

    /// The buffer includes the trailing NUL.
    public func consume<Result: Sendable>(_ body: (UnsafeBufferPointer<UInt8>) throws -> Result) throws -> Result {
        try storage.withLock { bytes in
            guard !bytes.isEmpty else { throw CoreError.transportFailed("The core request was already used.") }
            defer { Self.erase(&bytes) }
            return try bytes.withUnsafeBufferPointer(body)
        }
    }

    private static func erase(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { buffer in
            if let address = buffer.baseAddress {
                _ = memset_s(address, buffer.count, 0, buffer.count)
            }
        }
        bytes.removeAll()
    }
}

/// A reply that keeps its UTF-8 bytes in erasable storage.
public struct SecretReply: Sendable {
    private let storage: CoreRequestBytes

    public init(_ bytes: consuming [UInt8]) {
        storage = CoreRequestBytes(bytes)
    }

    /// The buffer contains reply bytes without a trailing NUL.
    public func consume<Result: Sendable>(_ body: (UnsafeBufferPointer<UInt8>) throws -> Result) throws -> Result {
        try storage.consume(body)
    }
}

/// Copy the field's UTF-8 bytes before clearing its String binding.
public struct VaultPassphrase: Sendable {
    /// The minimum from the Mac core session contract (`MIN_PASSPHRASE_BYTES`).
    public static let minimumBytes = 12

    public static func meetsMinimumLength(_ text: String) -> Bool {
        text.utf8.count >= minimumBytes
    }

    private let storage: CoreRequestBytes

    public init(_ text: String) {
        // This buffer stores raw UTF-8. An escaped NUL in a passphrase is valid JSON.
        var bytes = [UInt8]()
        bytes.reserveCapacity(text.utf8.count + 1)
        bytes.append(contentsOf: text.utf8)
        bytes.append(0)
        storage = CoreRequestBytes(bytes)
    }

    func append(to request: Data) throws -> CoreRequestBytes {
        try storage.consume { password in
            let field = Array(#","passphrase":""#.utf8)
            let hex = Array("0123456789abcdef".utf8)
            var bytes = [UInt8]()
            bytes.reserveCapacity(request.count + field.count + 6 * (password.count - 1) + 2)
            bytes.append(contentsOf: request.dropLast()) // Replace the closing brace.
            bytes.append(contentsOf: field)
            for byte in password.dropLast() {
                switch byte {
                case 34, 92:
                    bytes.append(92)
                    bytes.append(byte)
                case 0...31:
                    bytes.append(contentsOf: [92, 117, 48, 48, hex[Int(byte >> 4)], hex[Int(byte & 15)]])
                default:
                    bytes.append(byte)
                }
            }
            bytes.append(contentsOf: [34, 125, 0])
            return CoreRequestBytes(bytes)
        }
    }
}
