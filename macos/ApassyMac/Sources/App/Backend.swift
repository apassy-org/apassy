import Foundation
#if APASSY_FFI
import ApassyDesktopFFI
#endif

/// A JSON value: the fields of a call, and a demo answer.
enum JSONValue: Codable, Sendable, Hashable, ExpressibleByStringLiteral, ExpressibleByIntegerLiteral,
    ExpressibleByBooleanLiteral, ExpressibleByFloatLiteral, ExpressibleByArrayLiteral,
    ExpressibleByDictionaryLiteral, ExpressibleByNilLiteral {
    case string(String)
    case number(Double)
    case bool(Bool)
    case array([JSONValue])
    case object([String: JSONValue])
    case null

    init(stringLiteral value: String) { self = .string(value) }
    init(integerLiteral value: Int) { self = .number(Double(value)) }
    init(booleanLiteral value: Bool) { self = .bool(value) }
    init(floatLiteral value: Double) { self = .number(value) }
    init(arrayLiteral elements: JSONValue...) { self = .array(elements) }
    init(dictionaryLiteral elements: (String, JSONValue)...) {
        self = .object(Dictionary(elements, uniquingKeysWith: { $1 }))
    }
    init(nilLiteral: ()) { self = .null }

    init(_ value: UInt64) { self = .number(Double(value)) }
    init(_ value: String?) { self = value.map(JSONValue.string) ?? .null }

    init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() { self = .null }
        else if let value = try? container.decode(Bool.self) { self = .bool(value) }
        else if let value = try? container.decode(Double.self) { self = .number(value) }
        else if let value = try? container.decode(String.self) { self = .string(value) }
        else if let value = try? container.decode([JSONValue].self) { self = .array(value) }
        else { self = .object(try container.decode([String: JSONValue].self)) }
    }

    func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let value): try container.encode(value)
        case .number(let value):
            // Whole numbers go out as integers: the backend reads ids with `as_u64`.
            if value.rounded() == value, abs(value) < 9.0e15 { try container.encode(Int64(value)) }
            else { try container.encode(value) }
        case .bool(let value): try container.encode(value)
        case .array(let value): try container.encode(value)
        case .object(let value): try container.encode(value)
        case .null: try container.encodeNil()
        }
    }

    subscript(key: String) -> JSONValue {
        if case .object(let object) = self { return object[key] ?? .null }
        return .null
    }

    var string: String? { if case .string(let value) = self { value } else { nil } }
    var uint64: UInt64? { if case .number(let value) = self, value >= 0 { UInt64(value) } else { nil } }
    var bool: Bool? { if case .bool(let value) = self { value } else { nil } }
}

struct BackendError: Error, Codable, Sendable, Equatable {
    var code: String
    var message: String
}

extension BackendError: LocalizedError {
    var errorDescription: String? { message }
}

/// JSON in, JSON out: the Rust backend in this process, or the demo.
protocol Backend: Sendable {
    func send(_ request: Data) async -> Data
    func stop()
}

private struct Envelope<T: Decodable>: Decodable {
    var ok: Bool
    var result: T?
    var error: BackendError?
}

/// The calls of `src/desktop/headless`: `{"method": ..., fields...}`.
struct Client: Sendable {
    let backend: any Backend

    static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return decoder
    }()

    func call<T: Decodable & Sendable>(_ method: String, _ fields: [String: JSONValue] = [:], as type: T.Type = T.self) async throws -> T {
        var request = fields
        request["method"] = .string(method)
        let answer = await backend.send(try JSONEncoder().encode(request))
        let envelope = try Self.decoder.decode(Envelope<T>.self, from: answer)
        if envelope.ok, let result = envelope.result { return result }
        throw envelope.error ?? BackendError(code: "internal", message: "Apassy did not answer.")
    }
}

#if APASSY_FFI
/// The desktop backend linked into this process (`crates/apassy-desktop-core`). The owner
/// channel stays in the process: no port, no socket (ADR 0050). Sendable because `host` is
/// read and written only on the serial `queue` (calls, then `stop`).
final class FFIBackend: Backend, @unchecked Sendable {
    /// Nil once stopped: a later call answers "stopped" instead of using a freed backend.
    private var host: OpaquePointer?
    private let queue = DispatchQueue(label: "com.wydrox.apassy.desktop", qos: .userInitiated)
    private let wakeBox: Unmanaged<WakeBox>

    /// Called on the backend thread; `onWake` must hop to the main actor itself.
    final class WakeBox: @unchecked Sendable {
        let onWake: @Sendable () -> Void
        init(_ onWake: @escaping @Sendable () -> Void) { self.onWake = onWake }
    }

    init?(onWake: @escaping @Sendable () -> Void) {
        let box = Unmanaged.passRetained(WakeBox(onWake))
        let wake: ApassyDesktopWake = { context in
            guard let context else { return }
            Unmanaged<WakeBox>.fromOpaque(context).takeUnretainedValue().onWake()
        }
        guard let host = apassy_desktop_start(wake, box.toOpaque()) else {
            box.release()
            return nil
        }
        self.host = host
        self.wakeBox = box
    }

    func send(_ request: Data) async -> Data {
        await withCheckedContinuation { continuation in
            // Capture self, not the pointer: the pointer is not Sendable, the backend is.
            queue.async { [self] in
                guard let host else {
                    continuation.resume(returning: Data(#"{"ok":false,"error":{"code":"stopped","message":"Apassy stopped."}}"#.utf8))
                    return
                }
                var bytes = [UInt8](request)
                bytes.append(0)
                let answer = bytes.withUnsafeBufferPointer { buffer in
                    buffer.withMemoryRebound(to: CChar.self) { apassy_desktop_call(host, $0.baseAddress) }
                }
                // The request can hold a passphrase: erase our copy (best effort, as on iOS).
                bytes.withUnsafeMutableBufferPointer { buffer in
                    for index in buffer.indices { buffer[index] = 0 }
                }
                let data = answer.map { Data(bytes: $0, count: strlen($0)) } ?? Data()
                apassy_desktop_free_string(answer)
                continuation.resume(returning: data)
            }
        }
    }

    /// Stop once, after the calls before it. The wake's box goes after the backend stopped:
    /// `apassy_desktop_stop` returns only when no wake can come any more.
    func stop() {
        queue.sync {
            guard let host else { return }
            self.host = nil
            apassy_desktop_stop(host)
            wakeBox.release()
        }
    }
}
#endif
