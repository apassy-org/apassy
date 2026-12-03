import ApassyCompanionKit
import ApassyCoreFFI
import ApassyVaultKit
import Foundation
import Network
import Synchronization

/// Companion HTTP authenticated by the Rust core's strict pinned TLS provider.
/// Network.framework supplies TCP only, preserving the local/cellular policy.
/// Neither native certificate trust nor URLSession can downgrade the handshake.
public final class CoreCompanionTransport: CompanionTransport {
    private let endpoint: CompanionEndpoint
    private let queue = DispatchQueue(label: "com.wydrox.apassy.companion-tls", attributes: .concurrent)

    public init(endpoint: CompanionEndpoint) { self.endpoint = endpoint }

    public func send(_ request: TransportRequest) async throws(TransportFailure) -> TransportResponse {
        guard endpoint.hosts.contains(request.host), endpoint.port == request.port,
            endpoint.pin.count == 32, request.port != 0 else { throw .connection }
        #if os(watchOS)
        // TN3135: a normal Watch app has no low-level TCP, even via NWConnection.
        // This companion is an iPhone route. Never substitute classical URLSession.
        throw .tls
        #else
        let pipe = CompanionTCP(host: request.host, port: request.port)
        let result: Result<TransportResponse, TransportFailure> = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                queue.async { [endpoint] in
                    defer { pipe.cancel() }
                    do {
                        try pipe.connect()
                        let input: [String: Any] = [
                            "host": request.host, "port": request.port, "pin": Base64URL.encode(endpoint.pin),
                            "method": request.method, "path": request.path,
                            "headers": request.headers.map { [$0.key, $0.value] },
                            "body_b64u": Base64URL.encode(request.body),
                        ]
                        let json = String(decoding: try JSONSerialization.data(withJSONObject: input), as: UTF8.self)
                        let answer = json.withCString {
                            apassy_companion_exchange($0, CompanionTCP.read, CompanionTCP.write,
                                CompanionTCP.close, Unmanaged.passUnretained(pipe).toOpaque())
                        }
                        defer { apassy_core_free_string(answer) }
                        let decoded = try JSONDecoder().decode(Answer.self, from: Data(String(cString: answer).utf8))
                        // Cancellation remains cancellation even if it raced an I/O failure.
                        if pipe.wasCancelled { throw TransportFailure.cancelled }
                        if let error = decoded.error {
                            switch error {
                            case "pin_mismatch": throw TransportFailure.pinMismatch
                            case "tls": throw TransportFailure.tls
                            default: throw TransportFailure.connection
                            }
                        }
                        guard let status = decoded.status, (100...599).contains(status),
                            let bodyText = decoded.body_b64u, let body = Base64URL.decode(bodyText)
                        else { throw TransportFailure.connection }
                        continuation.resume(returning: .success(TransportResponse(status: status, body: body)))
                    } catch {
                        continuation.resume(returning: .failure(error as? TransportFailure ?? .connection))
                    }
                }
            }
        } onCancel: { pipe.cancel() }
        switch result {
        case .success(let response): return response
        case .failure(let failure): throw failure
        }
        #endif
    }

    private struct Answer: Decodable { let status: Int?; let body_b64u: String?; let error: String? }

    /// Only canonical numeric Tailscale IPv4 may use cellular, as in the companion
    /// URLSession policy. Do not prohibit `.other`: the Tailscale tunnel needs it.
    static func permitsCellular(_ host: String) -> Bool {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        let octets = parts.compactMap { part -> UInt8? in
            guard !part.isEmpty, part.count <= 3,
                part.utf8.allSatisfy({ (48...57).contains($0) }),
                part.count == 1 || part.first != "0" else { return nil }
            return UInt8(part)
        }
        return octets.count == 4 && octets[0] == 100 && (64...127).contains(octets[1])
    }
}

/// Callbacks never retain Rust pointers. Each completion writes to its own Swift
/// result box, so a timeout/cancellation cannot leave a callback accessing freed FFI
/// memory. Blocking runs on the transport queue, not the Network completion queue.
private final class CompanionTCP: Sendable {
    private let connection: NWConnection
    private let networkQueue = DispatchQueue(label: "com.wydrox.apassy.companion-tcp")
    private let deadline = DispatchTime.now() + .seconds(5)
    private struct State { var cancelled = false; var waiter: DispatchSemaphore? }
    private let state = Mutex(State())

    init(host: String, port: UInt16) {
        let parameters = NWParameters.tcp
        if !CoreCompanionTransport.permitsCellular(host) { parameters.prohibitedInterfaceTypes = [.cellular] }
        connection = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!, using: parameters)
    }

    var wasCancelled: Bool { state.withLock { $0.cancelled } }

    func cancel() {
        let waiter = state.withLock { state in
            state.cancelled = true
            return state.waiter
        }
        waiter?.signal()
        connection.cancel()
    }

    // Rust closes the finished pipe; this is not an owner cancellation.
    func finish() { connection.cancel() }

    private final class Operation<Value: Sendable>: Sendable {
        let value = Mutex<Result<Value, TransportFailure>?>(nil)
        let ready = DispatchSemaphore(value: 0)
        func complete(_ result: Result<Value, TransportFailure>) {
            let first = value.withLock { value in
                guard value == nil else { return false }
                value = result
                return true
            }
            if first { ready.signal() }
        }
    }

    private func wait<T: Sendable>(_ operation: Operation<T>, milliseconds: UInt64 = 5000) throws -> T {
        let active = state.withLock { state in
            guard !state.cancelled else { return false }
            state.waiter = operation.ready
            return true
        }
        guard active else { throw TransportFailure.cancelled }
        defer { state.withLock { $0.waiter = nil } }
        let end = min(deadline, .now() + .milliseconds(Int(min(milliseconds, 5000))))
        guard operation.ready.wait(timeout: end) == .success else {
            finish()
            throw TransportFailure.connection
        }
        if wasCancelled { throw TransportFailure.cancelled }
        guard let result = operation.value.withLock({ $0 }) else { throw TransportFailure.connection }
        return try result.get()
    }

    func connect() throws {
        if wasCancelled { throw TransportFailure.cancelled }
        let operation = Operation<Bool>()
        connection.stateUpdateHandler = { [weak self] value in
            switch value {
            case .ready: operation.complete(.success(true))
            case .failed, .waiting:
                let denied = self?.connection.currentPath?.unsatisfiedReason == .localNetworkDenied
                operation.complete(.failure(denied ? .localNetworkDenied : .connection))
            case .cancelled: operation.complete(.failure(.connection))
            default: break
            }
        }
        connection.start(queue: networkQueue)
        _ = try wait(operation)
        connection.stateUpdateHandler = nil
    }

    private func receive(maximum: Int, milliseconds: UInt64) throws -> Data {
        let operation = Operation<Data>()
        connection.receive(minimumIncompleteLength: 1, maximumLength: min(maximum, 64 * 1024)) { data, _, complete, error in
            if let data, !data.isEmpty { operation.complete(.success(data)) }
            else if error == nil && complete { operation.complete(.success(Data())) }
            else { operation.complete(.failure(.connection)) }
        }
        return try wait(operation, milliseconds: milliseconds)
    }

    private func send(_ data: Data, milliseconds: UInt64) throws {
        let operation = Operation<Bool>()
        connection.send(content: data, completion: .contentProcessed { error in
            operation.complete(error == nil ? .success(true) : .failure(.connection))
        })
        _ = try wait(operation, milliseconds: milliseconds)
    }

    static let read: apassy_pipe_read = { context, buffer, capacity, timeout in
        let pipe = Unmanaged<CompanionTCP>.fromOpaque(context).takeUnretainedValue()
        do {
            let data = try pipe.receive(maximum: capacity, milliseconds: timeout)
            data.copyBytes(to: buffer, count: data.count)
            return data.count
        } catch { return -1 }
    }
    static let write: apassy_pipe_write = { context, buffer, count, timeout in
        let pipe = Unmanaged<CompanionTCP>.fromOpaque(context).takeUnretainedValue()
        do { try pipe.send(Data(bytes: buffer, count: count), milliseconds: timeout); return count }
        catch { return -1 }
    }
    static let close: apassy_pipe_close = { context in
        Unmanaged<CompanionTCP>.fromOpaque(context).takeUnretainedValue().finish()
    }
}
