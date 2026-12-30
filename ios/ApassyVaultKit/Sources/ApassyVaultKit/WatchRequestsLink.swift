import Foundation
import Synchronization

// What the Apple Watch and its iPhone say to each other for the requests through Apassy Connect. The
// app gives `send` over WatchConnectivity (`sendMessage` with a reply, never a queued transfer, so
// iOS and watchOS keep no copy). Every value is text.

/// The keys and the limits of the messages.
public enum WatchRequestsMessage {
    /// The kind of a message.
    public static let kind = "apassy.requests"
    /// iPhone to watch: make an offer for `vault`. The reply holds `offer`.
    public static let begin = "begin"
    /// Watch to iPhone: the sealed keys for `offer` in `vault`. The reply holds `handoff`.
    public static let handoff = "handoff"
    /// Watch to iPhone: take back the ask for `offer` in `vault`. The reply holds `state`.
    public static let cancel = "cancel"
    /// Watch to iPhone: send `request`; then `part` for each next piece of the answer, then `end`.
    public static let forward = "forward"
    public static let part = "part"
    public static let end = "end"

    /// iPhone to watch: the keys of `vault` changed, so ask for them again. No key is in it.
    public static let refresh = "refresh"

    static let vault = "vault"
    static let offer = "offer"
    static let id = "id"
    static let request = "request"
    static let index = "index"
    static let count = "count"
    static let text = "text"
    static let state = "state"
    static let error = "error"
    static let fresh = "fresh"

    /// WatchConnectivity refuses a message above about 64 KiB. This leaves room for the keys.
    public static let maxText = 48 * 1024
    /// An answer body of 2 MiB in b64u, with 16 KiB of headers and the JSON around them.
    static let maxAnswer = 3 * 1024 * 1024
    static let maxPieces = maxAnswer / (maxText - 3) + 1

    /// `fresh`: the switch of the iPhone starts over, so the watch makes new keys. An earlier version of
    /// the watch app offers the keys that it has, and the core of the iPhone refuses them then.
    public static func beginMessage(vaultID: String, fresh: Bool = false) -> [String: String] {
        fresh ? [kind: begin, vault: vaultID, Self.fresh: "yes"] : [kind: begin, vault: vaultID]
    }

    /// Whether a `begin` message asks for new keys.
    public static func beginIsFresh(_ message: [String: String]) -> Bool { message[fresh] == "yes" }

    /// The vault of a `begin` message, or nil for another message.
    public static func beginVault(_ message: [String: String]) -> String? {
        message[kind] == begin ? message[vault] : nil
    }

    public static func refreshMessage(vaultID: String) -> [String: String] { [kind: refresh, vault: vaultID] }

    /// The vault of a `refresh` message, or nil for another message.
    public static func refreshVault(_ message: [String: String]) -> String? {
        message[kind] == refresh ? message[vault] : nil
    }

    public static func refreshReply() -> [String: String] { [state: "refreshing"] }

    public static func offerReply(_ text: String) -> [String: String] { [offer: text] }
    public static func errorReply(_ text: String) -> [String: String] { [error: text] }
    public static func offerText(in reply: [String: String]) -> String? { reply[offer] }
    public static func errorText(in reply: [String: String]) -> String? { reply[error] }

    /// The vault and the offer of a `handoff` message.
    public static func handoffRequest(_ message: [String: String]) -> (vaultID: String, offer: String)? {
        offerRequest(handoff, message)
    }

    /// The vault and the offer of a `cancel` message.
    public static func cancelRequest(_ message: [String: String]) -> (vaultID: String, offer: String)? {
        offerRequest(cancel, message)
    }

    private static func offerRequest(_ wanted: String, _ message: [String: String]) -> (vaultID: String, offer: String)? {
        guard message[kind] == wanted, let vaultID = message[vault], let text = message[offer] else { return nil }
        return (vaultID, text)
    }

    public static func handoffReply(_ text: String) -> [String: String] {
        text.utf8.count <= maxText
            ? [state: "ready", handoff: text] : errorReply("The keys for this watch are too large to send.")
    }

    /// `true`: the ask is closed. `false`: no ask was open, so a Mac may have allowed the watch.
    public static func cancelReply(_ cancelled: Bool) -> [String: String] {
        [state: cancelled ? "cancelled" : "not_pending"]
    }

    /// The open ask is not the one of this offer and this iPhone. It stays.
    public static func cancelRefusedReply() -> [String: String] { [state: "not_allowed"] }

    public static func notReadyReply() -> [String: String] { [state: "not_ready"] }

    /// Nothing was asked for this offer, and nothing will be: the watch stops waiting. An earlier version
    /// shows the text.
    public static func endedReply(_ text: String) -> [String: String] { [state: "ended", error: text] }

    /// `text` in pieces of at most `limit` UTF-8 bytes, each cut between two characters.
    static func pieces(of text: String, limit: Int = maxText) -> [String] {
        let bytes = Array(text.utf8)
        var pieces: [String] = []
        var start = 0
        repeat {
            var end = min(start + limit, bytes.count)
            while end < bytes.count, end > start, bytes[end] & 0xC0 == 0x80 { end -= 1 }
            pieces.append(String(decoding: bytes[start..<end], as: UTF8.self))
            start = end
        } while start < bytes.count
        return pieces
    }
}

/// A message without a reply.
public enum WatchMessageFailure: Error, Sendable {
    /// It did not leave this device.
    case notSent
    /// The other device may have it.
    case unknown
}

public typealias WatchMessageSend = @Sendable ([String: String]) async throws(WatchMessageFailure) -> [String: String]

// MARK: - The keys of the watch

/// Where the watch gets its sealed keys: its iPhone.
public protocol WatchRequestsPhone: Sendable {
    /// Throws `notReady` until a Mac allowed the watch, and `cancelled` when the iPhone gave up this offer.
    /// Every other error can end later too.
    func handoff(vaultID: String, offer: String) async throws -> String
    /// Take back the ask for exactly `offer`. False: no ask was open. An error: the ask can still be open.
    func cancelAsk(vaultID: String, offer: String) async throws -> Bool
}

public struct WatchPhoneClient: WatchRequestsPhone {
    private let send: WatchMessageSend

    public init(send: @escaping WatchMessageSend) { self.send = send }

    public func handoff(vaultID: String, offer: String) async throws -> String {
        typealias M = WatchRequestsMessage
        let reply: [String: String]
        do {
            reply = try await send([M.kind: M.handoff, M.vault: vaultID, M.offer: offer])
        } catch {
            throw VaultError(.relayUnreachable, "Keep your iPhone near this watch.")
        }
        if reply[M.state] == "ready", let handoff = reply[M.handoff] { return handoff }
        if reply[M.state] == "not_ready" { throw VaultError(.notReady, "Allow this watch on your Mac.") }
        if reply[M.state] == "ended" {
            throw VaultError(.cancelled, reply[M.error] ?? "Start again on your iPhone.")
        }
        throw VaultError(.busy, reply[M.error] ?? "Open Apassy on your iPhone.")
    }

    public func cancelAsk(vaultID: String, offer: String) async throws -> Bool {
        typealias M = WatchRequestsMessage
        let reply: [String: String]
        do {
            reply = try await send([M.kind: M.cancel, M.vault: vaultID, M.offer: offer])
        } catch {
            throw VaultError(.relayUnreachable, "Keep your iPhone near this watch.")
        }
        switch reply[M.state] {
        case "cancelled": return true
        case "not_pending": return false
        case "not_allowed": throw VaultError(.notAllowed, "This iPhone did not send the request.")
        default: throw VaultError(.busy, reply[M.error] ?? "Open Apassy on your iPhone.")
        }
    }
}

// MARK: - The relay requests of the watch

/// Sends a relay request of the watch core another way than its own network.
public protocol WatchRequestForwarding: Sendable {
    /// Blocks its thread until the answer text of contract section 2.1. Nil: nothing was sent, and the
    /// caller uses its own network.
    func forward(id: UInt64, request: String, seconds: Double) -> String?
    /// End that request: `forward` answers `broken` at once.
    func cancel(id: UInt64)
}

/// The side of the watch: one request goes out once, and its answer comes in pieces that the watch
/// asks for. A lost reply repeats only the question for a piece, never the request.
public final class WatchForwardClient: WatchRequestForwarding {
    static let broken = #"{"error":"broken"}"#

    private final class Exchange: Sendable {
        private struct State {
            var outcome: String??
            var task: Task<Void, Never>?
        }
        let id = UUID().uuidString
        let done = DispatchSemaphore(value: 0)
        private let state = Mutex(State())

        /// The first outcome counts. The inner nil: nothing was sent.
        func finish(_ outcome: String?) {
            let first = state.withLock { state in
                guard state.outcome == nil else { return false }
                state.outcome = .some(outcome)
                return true
            }
            if first { done.signal() }
        }

        var outcome: String? {
            state.withLock { state in
                if let outcome = state.outcome { return outcome }
                return WatchForwardClient.broken
            }
        }

        func run(_ task: Task<Void, Never>) { state.withLock { $0.task = task } }
        func stop() { state.withLock { $0.task }?.cancel() }
    }

    private struct State {
        var running: [UInt64: Exchange] = [:]
        /// Cancelled before `forward` started.
        var cancelled: Set<UInt64> = []
        /// An iPhone that does not know these messages (an older version) gets none for a while.
        var pausedUntil: ContinuousClock.Instant?
    }

    private let send: WatchMessageSend
    private let isReachable: @Sendable () -> Bool
    private let retryDelay: Duration
    private let state = Mutex(State())

    public init(
        isReachable: @escaping @Sendable () -> Bool, retryDelay: Duration = .milliseconds(300),
        send: @escaping WatchMessageSend
    ) {
        self.isReachable = isReachable
        self.retryDelay = retryDelay
        self.send = send
    }

    public func forward(id: UInt64, request: String, seconds: Double) -> String? {
        guard isReachable(), request.utf8.count <= WatchRequestsMessage.maxText else { return nil }
        let exchange = Exchange()
        let mayStart = state.withLock { state -> Bool? in
            if state.cancelled.remove(id) != nil { return false }
            if let paused = state.pausedUntil, ContinuousClock.now < paused { return nil }
            state.running[id] = exchange
            return true
        }
        guard let mayStart else { return nil }
        guard mayStart else { return Self.broken }
        defer { state.withLock { state in state.running[id] = nil } }
        exchange.run(Task.detached { [self] in exchange.finish(await run(exchange.id, request: request)) })
        if exchange.done.wait(timeout: .now() + seconds) == .timedOut { exchange.finish(Self.broken) }
        exchange.stop()
        let outcome = exchange.outcome
        if outcome != nil {
            // The iPhone drops the answer now, not after its time limit.
            Task.detached { [send] in
                _ = try? await send([
                    WatchRequestsMessage.kind: WatchRequestsMessage.end, WatchRequestsMessage.id: exchange.id,
                ])
            }
        }
        return outcome
    }

    public func cancel(id: UInt64) {
        let exchange = state.withLock { state -> Exchange? in
            if let running = state.running[id] { return running }
            state.cancelled.insert(id)
            // Keep only recent marks: the ids of the core grow.
            if state.cancelled.count > 64, let oldest = state.cancelled.min() { state.cancelled.remove(oldest) }
            return nil
        }
        exchange?.finish(Self.broken)
        exchange?.stop()
    }

    private func pause() {
        state.withLock { $0.pausedUntil = ContinuousClock.now + .seconds(60) }
    }

    /// The answer text, or nil when nothing was sent.
    private func run(_ id: String, request: String) async -> String? {
        typealias M = WatchRequestsMessage
        var reply: [String: String]
        do {
            reply = try await send([M.kind: M.forward, M.id: id, M.request: request])
        } catch .notSent {
            return nil
        } catch {
            reply = [M.state: "pending"]
        }
        var answer = ""
        var next = 0
        var count: Int?
        var failures = 0
        while !Task.isCancelled {
            switch reply[M.state] {
            case "pending":
                break
            case "refused" where next == 0:
                return nil
            case "part":
                guard let text = reply[M.text], reply[M.index] == String(next),
                    let all = reply[M.count].flatMap(Int.init), (1...M.maxPieces).contains(all),
                    count == nil || count == all, answer.utf8.count + text.utf8.count <= M.maxAnswer
                else { return Self.broken }
                count = all
                answer += text
                next += 1
                if next == all { return answer }
            default:
                // The request may have reached the Mac.
                return Self.broken
            }
            do {
                reply = try await send([M.kind: M.part, M.id: id, M.index: String(next)])
                failures = 0
            } catch {
                failures += 1
                guard failures < 3 else {
                    pause()
                    return Self.broken
                }
                try? await Task.sleep(for: retryDelay)
                reply = [M.state: "pending"]
            }
        }
        return Self.broken
    }
}

/// The side of the iPhone: it runs each request once and keeps the answer in memory, only until the
/// watch has it, says `end`, or 60 seconds passed.
public actor WatchForwardServer {
    private enum Outcome {
        case pieces([String])
        case refused, failed
    }

    private struct Entry {
        var outcome: Outcome?
        var waiting: [UUID: CheckedContinuation<Void, Never>] = [:]
    }

    /// The watch has one long poll to each Mac at a time, and the answers it reads.
    static let maxEntries = 24
    private let forward: @Sendable (String) async throws -> String
    private let wait: Duration
    private let keep: Duration
    private var entries: [String: Entry] = [:]

    /// - Parameter wait: a reply comes after this time at the latest, `pending` without an answer:
    ///   WatchConnectivity gives up a reply that takes long, and a long poll takes 25 seconds.
    public init(
        wait: Duration = .seconds(5), keep: Duration = .seconds(60),
        forward: @escaping @Sendable (String) async throws -> String
    ) {
        self.wait = wait
        self.keep = keep
        self.forward = forward
    }

    /// The number of answers in memory, for tests.
    var kept: Int { entries.count }

    /// The reply for a `forward`, `part`, or `end` message; nil for another one.
    public func reply(to message: [String: String]) async -> [String: String]? {
        typealias M = WatchRequestsMessage
        switch message[M.kind] {
        case M.forward?:
            guard let id = Self.id(message), let request = message[M.request], request.utf8.count <= M.maxText else {
                return [M.state: "refused"]
            }
            if entries[id] == nil {
                guard entries.count < Self.maxEntries else { return [M.state: "refused"] }
                entries[id] = Entry()
                Task { [forward] in
                    let outcome: Outcome
                    do {
                        let answer = try await forward(request)
                        outcome = answer.utf8.count <= M.maxAnswer ? .pieces(M.pieces(of: answer)) : .failed
                    } catch let error as VaultError where error.code != .internal {
                        outcome = .refused
                    } catch {
                        outcome = .failed
                    }
                    finish(id, outcome)
                }
            }
            return await part(id, index: 0)
        case M.part?:
            guard let id = Self.id(message), let index = message[M.index].flatMap(Int.init) else {
                return [M.state: "gone"]
            }
            return await part(id, index: index)
        case M.end?:
            if let id = Self.id(message) { remove(id) }
            return [M.state: "ended"]
        default:
            return nil
        }
    }

    /// Drop every answer: the account left, or the vault locked.
    public func reset() {
        for id in Array(entries.keys) { remove(id) }
    }

    private static func id(_ message: [String: String]) -> String? {
        message[WatchRequestsMessage.id].flatMap { UUID(uuidString: $0) }?.uuidString
    }

    private func part(_ id: String, index: Int) async -> [String: String] {
        typealias M = WatchRequestsMessage
        guard let entry = entries[id] else { return [M.state: "gone"] }
        if entry.outcome == nil { await waitForOutcome(id) }
        guard let entry = entries[id] else { return [M.state: "gone"] }
        switch entry.outcome {
        case nil: return [M.state: "pending"]
        case .refused?: return [M.state: "refused"]
        case .failed?: return [M.state: "failed"]
        case .pieces(let pieces)?:
            guard pieces.indices.contains(index) else { return [M.state: "gone"] }
            return [M.state: "part", M.index: String(index), M.count: String(pieces.count), M.text: pieces[index]]
        }
    }

    private func waitForOutcome(_ id: String) async {
        let ticket = UUID()
        let timer = Task { [wait] in
            try? await Task.sleep(for: wait)
            wake(id, ticket)
        }
        await withCheckedContinuation { continuation in
            if entries[id] == nil { continuation.resume() } else { entries[id]?.waiting[ticket] = continuation }
        }
        timer.cancel()
    }

    private func wake(_ id: String, _ ticket: UUID) {
        entries[id]?.waiting.removeValue(forKey: ticket)?.resume()
    }

    private func finish(_ id: String, _ outcome: Outcome) {
        guard entries[id] != nil else { return }
        entries[id]?.outcome = outcome
        wakeAll(id)
        Task { [keep] in
            try? await Task.sleep(for: keep)
            remove(id)
        }
    }

    private func remove(_ id: String) {
        wakeAll(id)
        entries[id] = nil
    }

    private func wakeAll(_ id: String) {
        let waiting = entries[id]?.waiting ?? [:]
        entries[id]?.waiting = [:]
        for continuation in waiting.values { continuation.resume() }
    }
}
