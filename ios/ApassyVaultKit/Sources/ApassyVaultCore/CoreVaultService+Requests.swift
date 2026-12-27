#if !os(watchOS)
import ApassyVaultKit
import Foundation

/// The requests through Apassy Connect (contract ios-core-v1 section 5.17).
extension CoreVaultService: ConnectRequestsCalling, WatchRequestsCalling {
    private struct Handed: Decodable, Sendable { var handoff: String }
    private struct Cancelled: Decodable, Sendable { var cancelled: Bool }
    private struct Forwarded: Decodable, Sendable { var answer: String }
    private struct Revision: Decodable, Sendable { var revision: String? }

    public func requestsState() async throws -> ConnectRequestsState { try await call("requests_state") }

    public func requestsAsk(name: String?, answerKey: Data) async throws -> ConnectRequestsState {
        var params: [String: Any] = ["answer_key": Base64URL.encode(answerKey)]
        if let name { params["name"] = name }
        return try await call("requests_ask", params)
    }

    public func requestsAskCancel() async throws -> ConnectRequestsState { try await call("requests_ask_cancel") }

    public func requestsSet(on: Bool) async throws -> ConnectRequestsState {
        try await call("requests_set", ["on": on])
    }

    public func requestsWatchAsk(offer: String) async throws {
        try await call("requests_watch_ask", ["offer": offer])
    }

    public func requestsWatchCancel(offer: String) async throws -> Bool {
        try await call("requests_watch_cancel", ["offer": offer], as: Cancelled.self).cancelled
    }

    public func requestsWatchHandoff(offer: String) async throws -> String {
        try await call("requests_watch_handoff", ["offer": offer], as: Handed.self).handoff
    }

    public func requestsForward(request: String) async throws -> String {
        try await call("requests_forward", ["request": request], as: Forwarded.self).answer
    }

    public func requestsWatchRevision() async throws -> String? {
        try await call("requests_watch_revision", as: Revision.self).revision
    }
}
#endif
