import ApassyCoreFFI
import ApassyVaultKit
import Foundation
import Synchronization

/// A fixed, installer-configured Watch carrier. Outer requests contain only session
/// capabilities, sequencing metadata and inner TLS ciphertext; Rust retains all HTTP
/// credentials, certificate verification and hybrid key exchange.
final class WatchCiphertextTransport: Sendable {
    private static let installed = Mutex<WatchCiphertextTransport?>(nil)
    static var isInstalled: Bool { installed.withLock { $0 != nil } }
    let configuration: WatchCarrierConfiguration
    private let http: any CarrierHTTP
    init(configuration: WatchCarrierConfiguration, http: (any CarrierHTTP)? = nil) throws {
        try configuration.validate()
        self.configuration = configuration
        self.http = http ?? WatchCarrierHTTP(config: configuration)
    }

    static func install(_ configuration: WatchCarrierConfiguration) throws {
        try installed.withLock { installed in
            if let installed {
                guard installed.configuration == configuration else { throw CarrierFailure.invalid }
                return
            }
            let transport = try WatchCiphertextTransport(configuration: configuration)
            guard apassy_core_set_pinned_stream_transport(open, read, write, cancel, release,
                Unmanaged.passUnretained(transport).toOpaque()) else { throw CarrierFailure.invalid }
            installed = transport
        }
    }

    struct Metadata: Decodable { let origin: String; let pin: String; let timeout_ms: UInt64 }
    func stream(for metadata: Metadata) throws -> WatchCiphertextStream {
        guard metadata.origin == configuration.targetOrigin, metadata.pin == configuration.targetLeafSHA256,
            (1...120_000).contains(metadata.timeout_ms) else { throw CarrierFailure.invalid }
        return WatchCiphertextStream(http: http, timeoutMS: metadata.timeout_ms)
    }

    private static let open: apassy_stream_open = { context, json in
        guard let context else { return nil }
        let transport = Unmanaged<WatchCiphertextTransport>.fromOpaque(context).takeUnretainedValue()
        let data = Data(String(cString: json).utf8)
        guard data.count <= 4096,
            let metadata = try? JSONDecoder().decode(Metadata.self, from: data),
            let stream = try? transport.stream(for: metadata) else { return nil }
        return Unmanaged.passRetained(stream).toOpaque()
    }
    private static let read: apassy_pipe_read = { context, buffer, capacity, timeout in
        let stream = Unmanaged<WatchCiphertextStream>.fromOpaque(context).takeUnretainedValue()
        do {
            let bytes = try stream.read(maximum: capacity, timeoutMS: timeout)
            bytes.copyBytes(to: buffer, count: bytes.count)
            return bytes.count
        } catch { stream.cancel(); return -1 }
    }
    private static let write: apassy_pipe_write = { context, buffer, count, timeout in
        let stream = Unmanaged<WatchCiphertextStream>.fromOpaque(context).takeUnretainedValue()
        let amount = min(count, WatchCiphertextStream.maxChunk)
        do { try stream.write(Data(bytes: buffer, count: amount), timeoutMS: timeout); return amount }
        catch { stream.cancel(); return -1 }
    }
    private static let cancel: apassy_pipe_close = { context in
        Unmanaged<WatchCiphertextStream>.fromOpaque(context).takeUnretainedValue().cancel()
    }
    private static let release: apassy_pipe_close = { context in
        let stream = Unmanaged<WatchCiphertextStream>.fromOpaque(context).takeRetainedValue()
        stream.cancel()
    }
}

/// Rust makes serial read/write calls; a lock also enforces that contract in tests.
/// Cancellation uses separate state so it can interrupt a blocked POST at once.
final class WatchCiphertextStream: @unchecked Sendable {
    static let maxChunk = 65_536
    private static let maxTotal = 16 * 1024 * 1024
    private let http: any CarrierHTTP
    private let cancellation = CarrierCancellation()
    private let operation = NSLock()
    private let closeSession = Mutex<String?>(nil)
    private var deadline: DispatchTime
    private var session: String?
    private var sequence: UInt64 = 0
    private var sentTotal = 0
    private var receivedTotal = 0
    private var buffered = Data()
    private var eof = false

    init(http: any CarrierHTTP, timeoutMS: UInt64) {
        self.http = http
        deadline = .now() + .milliseconds(Int(min(timeoutMS, 120_000)))
    }
    deinit { cancel() }

    func cancel() {
        cancellation.cancel()
        let session = closeSession.withLock { session in defer { session = nil }; return session }
        if let session { delete(session) }
    }
    private func delete(_ session: String) {
        // Best effort, bounded, and independent of the cancelled request. An uncertain
        // DELETE cannot duplicate inner HTTP; server expiry remains the final cleanup.
        let http = http
        DispatchQueue.global(qos: .utility).async {
            guard let body = try? JSONSerialization.data(withJSONObject: ["version": 1, "session": session]) else { return }
            _ = try? http.request(method: "DELETE", path: "/v1/tls-carrier", body: body,
                                 timeoutMS: 1000, cancellation: CarrierCancellation())
        }
    }
    private func remainingMS(cap: UInt64) throws -> UInt64 {
        if cancellation.isCancelled { throw CarrierFailure.cancelled }
        let now = DispatchTime.now().uptimeNanoseconds
        guard deadline.uptimeNanoseconds > now else { throw CarrierFailure.expired }
        return max(1, min(cap, (deadline.uptimeNanoseconds - now) / 1_000_000))
    }
    private func ensureSession(timeoutMS: UInt64) throws {
        guard session == nil else { return }
        let reply = try http.request(method: "POST", path: "/v1/tls-carrier", body: Data(#"{"version":1}"#.utf8),
                                    timeoutMS: try remainingMS(cap: timeoutMS), cancellation: cancellation)
        struct Created: Decodable { let version: Int; let session: String; let expires_ms: UInt64; let max_chunk: Int }
        guard reply.status == 201, reply.body.count <= 4096 else { throw CarrierFailure.invalid }
        try checkFields(reply.body, exact: ["version", "session", "expires_ms", "max_chunk"])
        let created = try JSONDecoder().decode(Created.self, from: reply.body)
        guard created.version == 1, let token = Base64URL.decode(created.session), token.count == 32,
            Base64URL.encode(token) == created.session, created.max_chunk == Self.maxChunk,
            (1...120_000).contains(created.expires_ms) else { throw CarrierFailure.invalid }
        session = created.session
        closeSession.withLock { $0 = created.session }
        if cancellation.isCancelled { cancel(); throw CarrierFailure.cancelled }
        deadline = min(deadline, .now() + .milliseconds(Int(created.expires_ms)))
    }

    func read(maximum: Int, timeoutMS: UInt64) throws -> Data {
        operation.lock(); defer { operation.unlock() }
        guard maximum > 0 else { return Data() }
        let operationEnd = DispatchTime.now() + .milliseconds(Int(min(timeoutMS, 120_000)))
        while buffered.isEmpty && !eof {
            let now = DispatchTime.now().uptimeNanoseconds
            guard operationEnd.uptimeNanoseconds > now else { throw CarrierFailure.expired }
            let left = max(1, (operationEnd.uptimeNanoseconds - now) / 1_000_000)
            try step(send: Data(), waitMS: min(left, 30_000), timeoutMS: left)
        }
        _ = try remainingMS(cap: timeoutMS)
        let count = min(maximum, buffered.count)
        let result = Data(buffered.prefix(count))
        buffered.removeFirst(count)
        return result
    }

    func write(_ data: Data, timeoutMS: UInt64) throws {
        operation.lock(); defer { operation.unlock() }
        guard !eof, data.count <= Self.maxChunk else { throw CarrierFailure.invalid }
        try step(send: data, waitMS: 1, timeoutMS: timeoutMS)
    }

    private func step(send: Data, waitMS: UInt64, timeoutMS: UInt64) throws {
        try ensureSession(timeoutMS: timeoutMS)
        guard let session, sequence < 1024, sentTotal + send.count <= Self.maxTotal else { throw CarrierFailure.invalid }
        let budget = try remainingMS(cap: timeoutMS)
        let serverWait = max(1, min(waitMS, min(30_000, budget > 1000 ? budget - 1000 : 1)))
        let body = try JSONSerialization.data(withJSONObject: [
            "version": 1, "session": session, "sequence": sequence,
            "send_b64u": Base64URL.encode(send), "receive_max": Self.maxChunk,
            "wait_ms": serverWait,
        ])
        let operationEnd = DispatchTime.now() + .milliseconds(Int(min(timeoutMS, 120_000)))
        func sendOnce() throws -> CarrierReply {
            let now = DispatchTime.now().uptimeNanoseconds
            guard operationEnd.uptimeNanoseconds > now else { throw CarrierFailure.expired }
            let left = max(1, (operationEnd.uptimeNanoseconds - now) / 1_000_000)
            return try http.request(method: "POST", path: "/v1/tls-carrier/step", body: body,
                                    timeoutMS: remainingMS(cap: left), cancellation: cancellation)
        }
        let reply: CarrierReply
        do { reply = try sendOnce() }
        catch CarrierFailure.transport {
            // Same serialized body and same sequence: the gateway must replay its cached
            // last answer, never write these TLS bytes to the target twice.
            reply = try sendOnce()
        }
        struct Stepped: Decodable {
            let version: Int; let sequence: UInt64; let received_b64u: String; let eof: Bool
            let sent_total: Int; let received_total: Int
        }
        guard reply.status == 200, reply.body.count <= 100 * 1024 else { throw CarrierFailure.invalid }
        try checkFields(reply.body, exact: ["version", "sequence", "received_b64u", "eof", "sent_total", "received_total"])
        let answer = try JSONDecoder().decode(Stepped.self, from: reply.body)
        guard answer.version == 1, answer.sequence == sequence,
            let received = Base64URL.decode(answer.received_b64u), Base64URL.encode(received) == answer.received_b64u,
            received.count <= Self.maxChunk, buffered.count + received.count <= 256 * 1024,
            answer.sent_total == sentTotal + send.count,
            answer.received_total == receivedTotal + received.count,
            answer.sent_total <= Self.maxTotal, answer.received_total <= Self.maxTotal else { throw CarrierFailure.invalid }
        _ = try remainingMS(cap: timeoutMS)
        sequence += 1; sentTotal = answer.sent_total; receivedTotal = answer.received_total
        buffered.append(received); eof = answer.eof
    }

    private func checkFields(_ body: Data, exact: Set<String>) throws {
        guard let object = try JSONSerialization.jsonObject(with: body) as? [String: Any],
            Set(object.keys) == exact else { throw CarrierFailure.invalid }
    }
}
