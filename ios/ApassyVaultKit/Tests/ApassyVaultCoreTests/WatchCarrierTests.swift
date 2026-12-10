import ApassyVaultKit
import Foundation
import Synchronization
import Testing
@testable import ApassyVaultCore

private final class MockCarrier: CarrierHTTP {
    struct State {
        var requests: [(String, String, Data)] = []
        var previous: Data?
        var cached: CarrierReply?
        var sent = 0
        var received = 0
        var dropped = false
    }
    let state = Mutex(State())
    let dropFirstStep: Bool
    let badSequence: Bool
    init(dropFirstStep: Bool = false, badSequence: Bool = false) {
        self.dropFirstStep = dropFirstStep; self.badSequence = badSequence
    }
    func request(method: String, path: String, body: Data, timeoutMS: UInt64,
                 cancellation: CarrierCancellation) throws -> CarrierReply {
        if cancellation.isCancelled { throw CarrierFailure.cancelled }
        return try state.withLock { state in
            state.requests.append((method, path, body))
            if method == "DELETE" { return CarrierReply(status: 204, body: Data()) }
            if path == "/v1/tls-carrier" {
                return CarrierReply(status: 201, body: try JSONSerialization.data(withJSONObject: [
                    "version": 1, "session": Base64URL.encode(Data(repeating: 7, count: 32)),
                    "expires_ms": 120000, "max_chunk": 65536,
                ]))
            }
            if body == state.previous, let cached = state.cached { return cached }
            let object = try #require(JSONSerialization.jsonObject(with: body) as? [String: Any])
            #expect(Set(object.keys) == ["version", "session", "sequence", "send_b64u", "receive_max", "wait_ms"])
            let encoded = try #require(object["send_b64u"] as? String)
            let bytes = try #require(Base64URL.decode(encoded))
            state.sent += bytes.count
            let replyBytes = Data("synthetic TLS response".utf8)
            state.received += replyBytes.count
            let response = CarrierReply(status: 200, body: try JSONSerialization.data(withJSONObject: [
                "version": 1, "sequence": badSequence ? UInt64(999) : (object["sequence"] as? NSNumber)?.uint64Value ?? UInt64.max,
                "received_b64u": Base64URL.encode(replyBytes), "eof": false,
                "sent_total": state.sent, "received_total": state.received,
            ]))
            state.previous = body; state.cached = response
            if dropFirstStep && !state.dropped { state.dropped = true; throw CarrierFailure.transport }
            return response
        }
    }
}

private final class BlockingCarrier: CarrierHTTP {
    let started = DispatchSemaphore(value: 0)
    func request(method: String, path: String, body: Data, timeoutMS: UInt64,
                 cancellation: CarrierCancellation) throws -> CarrierReply {
        let ended = DispatchSemaphore(value: 0)
        cancellation.register { ended.signal() }
        defer { cancellation.clear() }
        started.signal()
        _ = ended.wait(timeout: .now() + .seconds(2))
        throw cancellation.isCancelled ? CarrierFailure.cancelled : CarrierFailure.transport
    }
}

@Suite("Watch ciphertext carrier boundaries")
struct WatchCarrierTests {
    private func configuration() throws -> WatchCarrierConfiguration {
        try WatchCarrierConfiguration(carrierOrigin: "https://carrier.example.test",
            carrierLeafSHA256: Base64URL.encode(Data(repeating: 1, count: 32)),
            targetOrigin: "https://relay.example.test",
            targetLeafSHA256: Base64URL.encode(Data(repeating: 2, count: 32)))
    }

    @Test("opening is nonblocking and exact origin/pin trust precedes any carrier POST")
    func trustBinding() throws {
        let config = try configuration()
        let http = MockCarrier()
        let transport = try WatchCiphertextTransport(configuration: config, http: http)
        let stream = try transport.stream(for: .init(origin: config.targetOrigin, pin: config.targetLeafSHA256, timeout_ms: 5000))
        #expect(http.state.withLock { $0.requests.isEmpty })
        for origin in ["https://other.example.test", "http://relay.example.test", config.targetOrigin + "/"] {
            #expect(throws: CarrierFailure.invalid) {
                try transport.stream(for: .init(origin: origin, pin: config.targetLeafSHA256, timeout_ms: 5000))
            }
        }
        #expect(throws: CarrierFailure.invalid) {
            try transport.stream(for: .init(origin: config.targetOrigin, pin: config.carrierLeafSHA256, timeout_ms: 5000))
        }
        stream.cancel()
        #expect(throws: CarrierFailure.cancelled) { try stream.write(Data([1, 2, 3]), timeoutMS: 1000) }
        #expect(http.state.withLock { $0.requests.isEmpty })
    }

    @Test("an uncertain step replays the exact request once and never repeats TLS bytes")
    func exactRetry() throws {
        let http = MockCarrier(dropFirstStep: true)
        let stream = WatchCiphertextStream(http: http, timeoutMS: 5000)
        let sent = Data([0x16, 0x03, 0x03, 0, 1, 7])
        try stream.write(sent, timeoutMS: 1000)
        #expect(try stream.read(maximum: 64, timeoutMS: 1000) == Data("synthetic TLS response".utf8))
        http.state.withLock { state in
            let steps = state.requests.filter { $0.1 == "/v1/tls-carrier/step" }
            #expect(steps.count == 2)
            #expect(steps[0].2 == steps[1].2)
            #expect(state.sent == sent.count)
        }
        stream.cancel()
    }

    @Test("out-of-order carrier replies never reach the TLS reader")
    func sequenceMismatch() {
        let http = MockCarrier(badSequence: true)
        let stream = WatchCiphertextStream(http: http, timeoutMS: 5000)
        #expect(throws: CarrierFailure.invalid) { try stream.write(Data([1]), timeoutMS: 1000) }
        stream.cancel()
    }

    @Test("configured carrier origins cannot carry paths, userinfo, queries or plaintext")
    func invalidConfiguration() throws {
        let good = try configuration()
        for origin in ["http://carrier.example.test", "https://user@carrier.example.test", "https://carrier.example.test/x",
            "https://carrier.example.test?target=x", "https://carrier.example.test#fragment"] {
            #expect(throws: CarrierFailure.invalid) {
                try WatchCarrierConfiguration(carrierOrigin: origin, carrierLeafSHA256: good.carrierLeafSHA256,
                    targetOrigin: good.targetOrigin, targetLeafSHA256: good.targetLeafSHA256)
            }
        }
    }

    @Test("cancellation interrupts an in-flight ordinary carrier POST")
    func cancellationInterruptsPOST() throws {
        let http = BlockingCarrier()
        let stream = WatchCiphertextStream(http: http, timeoutMS: 5000)
        let result = Mutex<CarrierFailure?>(nil)
        let ended = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            defer { ended.signal() }
            do { try stream.write(Data([1]), timeoutMS: 2000) }
            catch { result.withLock { $0 = error as? CarrierFailure } }
        }
        try #require(http.started.wait(timeout: .now() + .seconds(1)) == .success)
        stream.cancel()
        #expect(ended.wait(timeout: .now() + .seconds(1)) == .success)
        #expect(result.withLock { $0 } == .cancelled)
    }
}
