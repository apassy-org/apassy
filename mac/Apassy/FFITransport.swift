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
    private var handle: OpaquePointer?
    private let context: Unmanaged<EventBox>

    /// Transport failures throw CoreError.transportFailed. Operation errors come in JSON replies.
    init(configuration: CoreConfiguration) throws(CoreError) {
        guard let data = try? JSONEncoder().encode(configuration) else {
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
        freeHandle()
    }

    func close() {
        // Keep the check queue available until calls on the main queue finish.
        queue.sync {
            checkQueue.sync { freeHandle() }
        }
    }

    private func freeHandle() {
        guard let handle else { return }
        self.handle = nil
        apassy_mac_free(handle)
        let box = context.takeUnretainedValue()
        box.events.finish()
        box.checks.finish()
        context.release()
    }

    func call(_ request: CoreRequestBytes) async throws -> String {
        try await call(request, on: queue, copy: Self.copyString)
    }

    func finishOwnerCheck(_ request: CoreRequestBytes) async throws -> String {
        try await call(request, on: checkQueue, copy: Self.copyString)
    }

    func callSecret(_ request: CoreRequestBytes) async throws -> SecretReply {
        try await call(request, on: queue) { response in
            let bytes = UnsafeRawPointer(response).assumingMemoryBound(to: UInt8.self)
            return SecretReply(Array(UnsafeBufferPointer(start: bytes, count: strlen(response))))
        }
    }

    private static func copyString(_ response: UnsafePointer<CChar>) throws -> String {
        guard let reply = String(validatingCString: response) else {
            throw CoreError.transportFailed("The core returned an invalid response.")
        }
        return reply
    }

    private func call<Result: Sendable>(
        _ request: CoreRequestBytes, on queue: DispatchQueue,
        copy: @escaping @Sendable (UnsafePointer<CChar>) throws -> Result
    ) async throws -> Result {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { [self] in
                do {
                    guard let handle else {
                        throw CoreError.transportFailed("The Apassy core is unavailable.")
                    }
                    let reply = try request.consume { buffer in
                        let response = buffer.withMemoryRebound(to: CChar.self) {
                            apassy_mac_call(handle, $0.baseAddress)
                        }
                        guard let response else {
                            throw CoreError.transportFailed("The core did not return a response.")
                        }
                        defer { apassy_mac_free_string(response) }
                        return try copy(response)
                    }
                    continuation.resume(returning: reply)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }
}
