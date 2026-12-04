import ApassyMacCoreFFI
import ApassyMacKit
import Foundation

private final class EventBox: Sendable {
    let events: AsyncStream<String>.Continuation
    let checks: AsyncStream<String>.Continuation

    init(events: AsyncStream<String>.Continuation, checks: AsyncStream<String>.Continuation) {
        self.events = events
        self.checks = checks
    }
}

private let onEvent: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> Void = { context, json in
    guard let context, let json else { return }
    Unmanaged<EventBox>.fromOpaque(context).takeUnretainedValue().events.yield(String(cString: json))
}

private let onOwnerCheck: @convention(c) (UnsafeMutableRawPointer?, UnsafePointer<CChar>?) -> Void = { context, json in
    guard let context, let json else { return }
    Unmanaged<EventBox>.fromOpaque(context).takeUnretainedValue().checks.yield(String(cString: json))
}

/// Calls retain the transport until they leave their queues. Owner check replies have their own
/// queue so that they can finish while another core call waits.
final class FFITransport: CoreTransport, @unchecked Sendable {
    let events: AsyncStream<String>
    let ownerChecks: AsyncStream<String>

    private let queue = DispatchQueue(label: "com.wydrox.apassy.mac-core")
    private let checkQueue = DispatchQueue(label: "com.wydrox.apassy.mac-core.owner-check")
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
        let (ownerChecks, checkContinuation) = AsyncStream<String>.makeStream()
        let context = Unmanaged.passRetained(EventBox(events: continuation, checks: checkContinuation))
        let config = String(decoding: data, as: UTF8.self)
        guard let handle = config.withCString({
            apassy_mac_new($0, onEvent, onOwnerCheck, context.toOpaque())
        }) else {
            continuation.finish()
            checkContinuation.finish()
            context.release()
            throw .transportFailed("Apassy could not start the core.")
        }
        self.events = events
        self.ownerChecks = ownerChecks
        self.context = context
        self.handle = handle
    }

    deinit {
        apassy_mac_free(handle)
        let box = context.takeUnretainedValue()
        box.events.finish()
        box.checks.finish()
        context.release()
    }

    func call(_ request: CoreRequestBytes) async throws -> String {
        try await call(request, on: queue)
    }

    func finishOwnerCheck(_ request: CoreRequestBytes) async throws -> String {
        try await call(request, on: checkQueue)
    }

    private func call(_ request: CoreRequestBytes, on queue: DispatchQueue) async throws -> String {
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
