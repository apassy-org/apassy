import ApassyMacCoreFFI
import ApassyMacKit
import Foundation

private final class EventBox: Sendable {
    let continuation: AsyncStream<String>.Continuation

    init(_ continuation: AsyncStream<String>.Continuation) {
        self.continuation = continuation
    }
}

private let onEvent: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> Void = { context, json in
    guard let context, let json else { return }
    let box = Unmanaged<EventBox>.fromOpaque(context).takeUnretainedValue()
    box.continuation.yield(String(cString: json))
}

private let onOwnerCheck: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> Void = { _, _ in }

/// Calls retain this transport until they leave the serial queue. Only the queue uses the
/// handle after initialization. The Rust event callback only uses the retained EventBox.
final class FFITransport: CoreTransport, @unchecked Sendable {
    let events: AsyncStream<String>

    private let queue = DispatchQueue(label: "com.wydrox.apassy.mac-core")
    private let handle: OpaquePointer
    private let context: Unmanaged<EventBox>

    /// Transport failures throw CoreError.transportFailed. Operation errors come in JSON replies.
    init(dataDirectory: URL? = nil) throws(CoreError) {
        struct Config: Encodable {
            let dataDirectory: URL?
            enum CodingKeys: String, CodingKey { case dataDir = "data_dir", startBroker = "start_broker", updates }

            func encode(to encoder: any Encoder) throws {
                var fields = encoder.container(keyedBy: CodingKeys.self)
                try fields.encode(dataDirectory?.path, forKey: .dataDir)
                try fields.encode(true, forKey: .startBroker)
                try fields.encode(false, forKey: .updates)
            }
        }

        guard let data = try? JSONEncoder().encode(Config(dataDirectory: dataDirectory)) else {
            throw .transportFailed("Apassy could not prepare the core configuration.")
        }
        let (events, continuation) = AsyncStream<String>.makeStream()
        let context = Unmanaged.passRetained(EventBox(continuation))
        let config = String(decoding: data, as: UTF8.self)
        guard let handle = config.withCString({
            apassy_mac_new($0, onEvent, onOwnerCheck, context.toOpaque())
        }) else {
            continuation.finish()
            context.release()
            throw .transportFailed("Apassy could not start the core.")
        }
        self.events = events
        self.context = context
        self.handle = handle
    }

    deinit {
        apassy_mac_free(handle)
        context.takeUnretainedValue().continuation.finish()
        context.release()
    }

    func call(_ request: CoreRequestBytes) async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { [self] in
                do {
                    let reply = try request.consume { buffer in
                        let response = buffer.withMemoryRebound(to: CChar.self) {
                            apassy_mac_call(handle, $0.baseAddress)
                        }
                        guard let response else {
                            throw CoreError.transportFailed("The core did not return a response.")
                        }
                        defer { apassy_mac_free_string(response) }
                        guard let reply = String(validatingCString: response) else {
                            throw CoreError.transportFailed("The core returned an invalid response.")
                        }
                        return reply
                    }
                    continuation.resume(returning: reply)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }
}
