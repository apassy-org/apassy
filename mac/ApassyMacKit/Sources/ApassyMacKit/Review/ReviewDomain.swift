import Observation

public enum ReviewDomain {
    public static let readOperations: Set<String> = ["review_items"]
}

struct ReviewCount: Codable, Sendable {
    let count: Int
}

extension MacCore {
    func reviewCount() async throws -> Int {
        let response: ReviewCount = try await send(CoreRequest(op: "review_items"))
        return response.count
    }
}

@MainActor @Observable
public final class ReviewModel {
    public private(set) var count = 0

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private let reload = CoreEventReload()

    public init(core: MacCore) { self.core = core }

    @discardableResult
    public func refresh() -> Task<Void, Never>? {
        receive(CoreEvent(topics: ["session"]))
    }

    @discardableResult
    public func receive(_ event: CoreEvent) -> Task<Void, Never>? {
        let sessionChanged = event.topics.contains("session")
        guard sessionChanged || event.topics.contains("review") || event.topics.contains("items") else { return nil }
        if sessionChanged { count = 0 }
        return reload.schedule(event) { [weak self] _ in
            guard let self else { return }
            let count = (try? await core.reviewCount()) ?? 0
            guard !Task.isCancelled, !reload.hasPending("session") else { return }
            self.count = count
        }
    }

    public func stop() {
        reload.cancel()
        count = 0
    }
}
