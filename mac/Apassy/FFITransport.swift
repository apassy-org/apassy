import ApassyMacCoreFFI
import ApassyMacKit
import Foundation
import os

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

/// Calls retain the transport until they leave their queues. Owner check replies can
/// finish independently of requests that wait for an owner check.
final class FFITransport: CoreTransport, @unchecked Sendable {
    let events: AsyncStream<String>
    let ownerChecks: AsyncStream<String>

    // Reserve capacity for short reads and controls as other calls wait for I/O,
    // an owner check, or passphrase processing. New operations use the work queue.
    private static let interactiveOperations: Set<String> = {
        let base: Set<String> = [
            "info", "session", "vaults", "lock", "activity", "window_visibility",
            "items", "item", "item_actions", "item_form", "item_attempt", "item_revealed", "item_cancel",
            "menu", "quick_search", "panel_presence", "history", "history_entry", "agents", "agent", "agent_report",
            "folders", "item_folders", "links", "link_attempt", "link_cancel",
            "people", "people_confirm", "people_cancel",
            "questions", "question_items", "question_later",
            "devices", "pair_status", "pair_code", "pair_cancel", "requests_here", "requests_cancel", "sync", "settings", "settings_visibility",
        ]
        return [
            CardsDomain.readOperations, UpdatesDomain.readOperations, RemoteDomain.readOperations,
            ToolsDomain.readOperations, ConnectDomain.readOperations, ReviewDomain.readOperations,
            NoticesDomain.readOperations, MultiVaultDomain.readOperations, VaultTransferDomain.readOperations,
        ].reduce(base) { $0.union($1) }
    }()

    private static func makeQueue(_ suffix: String, workers: Int) -> OperationQueue {
        let queue = OperationQueue()
        queue.name = "com.wydrox.apassy.mac-core.\(suffix)"
        queue.qualityOfService = .userInitiated
        queue.maxConcurrentOperationCount = workers
        return queue
    }

    private let interactiveQueue: OperationQueue
    private let workQueue: OperationQueue
    private let checkQueue = DispatchQueue(label: "com.wydrox.apassy.mac-core.owner-check")
    private let admission = NSLock()
    private let closeLock = NSLock()
    // Admission protects this flag. The handle is freed only after all queues drain.
    private var closing = false
    private var handle: OpaquePointer?
    private let context: Unmanaged<EventBox>

    /// Transport failures throw CoreError.transportFailed. Operation errors come in JSON replies.
    init(configuration: CoreConfiguration, workers: Int = 4) throws(CoreError) {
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
        self.interactiveQueue = Self.makeQueue("interactive", workers: workers)
        self.workQueue = Self.makeQueue("work", workers: workers)
    }

    deinit {
        freeHandle()
    }

    func prepareToClose() async {
        await withCheckedContinuation { continuation in
            checkQueue.async {
                self.seal()
                continuation.resume()
            }
        }
    }

    /// The check queue serializes this with owner-check replies.
    private func seal() {
        let first = admission.withLock {
            guard !closing else { return false }
            closing = true
            return true
        }
        guard first, let handle else { return }
        let reply = #"{"op":"prepare_shutdown"}"#.withCString { apassy_mac_call(handle, $0) }
        apassy_mac_free_string(reply)
    }

    func closeForTermination() async {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                self.close()
                continuation.resume()
            }
        }
    }

    func close() {
        closeLock.withLock {
            checkQueue.sync { seal() }
            // Keep the check queue available until accepted calls finish.
            interactiveQueue.waitUntilAllOperationsAreFinished()
            workQueue.waitUntilAllOperationsAreFinished()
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
        try await call(request, copy: Self.copyString)
    }

    func finishOwnerCheck(_ request: CoreRequestBytes) async throws -> String {
        try await call(request, ownerCheck: true, copy: Self.copyString)
    }

    func callSecret(_ request: CoreRequestBytes) async throws -> SecretReply {
        try await call(request) { response in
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

    /// Put the fence before the request, as `split_fence` of the core reads it. The copy can have a
    /// secret, so it is erased after the call.
    private static func withFence<Result>(
        _ unlockID: String?, _ request: UnsafeBufferPointer<UInt8>,
        _ body: (UnsafePointer<CChar>?) throws -> Result
    ) rethrows -> Result {
        guard let unlockID, let source = request.baseAddress else {
            return try request.withMemoryRebound(to: CChar.self) { try body($0.baseAddress) }
        }
        let fence = Array(#"{"in_vault":"\#(unlockID)"}"#.utf8)
        let count = fence.count + request.count
        let bytes = UnsafeMutablePointer<UInt8>.allocate(capacity: count)
        defer {
            _ = memset_s(bytes, count, 0, count)
            bytes.deallocate()
        }
        bytes.initialize(from: fence, count: fence.count)
        (bytes + fence.count).initialize(from: source, count: request.count)
        return try bytes.withMemoryRebound(to: CChar.self, capacity: count) { try body($0) }
    }

    private func call<Result: Sendable>(
        _ request: CoreRequestBytes, ownerCheck: Bool = false,
        copy: @escaping @Sendable (UnsafePointer<CChar>) throws -> Result
    ) async throws -> Result {
        let discardIfCancelled = CoreRequestBytes.discardQueuedOnCancellation
        let cancelled = OSAllocatedUnfairLock(initialState: false)
        let isInteractive = !ownerCheck
            && (request.operationName.map(Self.interactiveOperations.contains) ?? false)
        // Read the fence before the request waits in a queue. The core fences only operations of the
        // work queue, so a switch of the vault never holds the interactive queue.
        let fence = ownerCheck || isInteractive ? nil : VaultFence.unlockID
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let run: @Sendable () -> Void = { [self] in
                    do {
                        if discardIfCancelled && cancelled.withLock({ $0 }) {
                            throw CancellationError()
                        }
                        guard let handle else {
                            throw CoreError.transportFailed("The Apassy core is unavailable.")
                        }
                        let reply = try request.consume { buffer in
                            let response = Self.withFence(fence, buffer) { apassy_mac_call(handle, $0) }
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
                if ownerCheck {
                    checkQueue.async(execute: run)
                } else {
                    let queue = isInteractive ? interactiveQueue : workQueue
                    admission.withLock {
                        if closing {
                            continuation.resume(throwing: CoreError.transportFailed("The Apassy core is unavailable."))
                        } else {
                            queue.addOperation(run)
                        }
                    }
                }
            }
        } onCancel: {
            cancelled.withLock { $0 = true }
        }
    }
}
