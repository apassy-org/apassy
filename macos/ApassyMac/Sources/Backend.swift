import Foundation
#if APASSY_FFI
import ApassyDesktopFFI
#endif

/// One call to the desktop backend (`src/desktop/headless.rs`). Nil fields are left out.
struct Request: Codable, Sendable {
    var method: String
    var id: UInt64?
    var name: String?
    var passphrase: String?
    var kind: String?
    var username: String?
    var website: String?
    var secret: String?
    var folder: String?

    init(_ method: String) { self.method = method }
}

struct BackendError: Error, Codable, Sendable {
    var code: String
    var message: String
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

struct Client: Sendable {
    let backend: any Backend

    func call<T: Decodable>(_ request: Request, as type: T.Type = T.self) async throws -> T {
        let answer = await backend.send(try JSONEncoder().encode(request))
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let envelope = try decoder.decode(Envelope<T>.self, from: answer)
        if envelope.ok, let result = envelope.result { return result }
        throw envelope.error ?? BackendError(code: "internal", message: "Apassy did not answer.")
    }
}

#if APASSY_FFI
/// The desktop backend linked into this process (`crates/apassy-desktop-core`). The owner
/// channel stays in the process: no port, no socket (ADR 0050).
final class FFIBackend: Backend, @unchecked Sendable {
    private let host: OpaquePointer
    private let queue = DispatchQueue(label: "com.wydrox.apassy.desktop", qos: .userInitiated)

    init?() {
        guard let host = apassy_desktop_start() else { return nil }
        self.host = host
    }

    func send(_ request: Data) async -> Data {
        await withCheckedContinuation { continuation in
            queue.async { [host] in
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

    func stop() {
        queue.sync { apassy_desktop_stop(host) }
    }
}
#endif
