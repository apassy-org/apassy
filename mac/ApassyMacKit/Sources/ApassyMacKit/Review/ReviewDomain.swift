import Observation

public enum ReviewDomain {
    public static let readOperations: Set<String> = ["review_items"]
}

public struct ReviewItem: Codable, Equatable, Identifiable, Sendable {
    public let id: Int64
    public let name: String
}

struct ReviewItems: Codable, Sendable {
    let items: [ReviewItem]
}

extension MacCore {
    func reviewItems() async throws -> [ReviewItem] {
        let response: ReviewItems = try await send(CoreRequest(op: "review_items"))
        return response.items
    }
}

@MainActor @Observable
public final class ReviewModel {
    public private(set) var items: [ReviewItem] = []
    public var count: Int { items.count }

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
        guard sessionChanged || event.topics.contains("review") || event.topics.contains("items")
            || event.topics.contains("sync") else { return nil }
        if sessionChanged { items = [] }
        return reload.schedule(event) { [weak self] _ in
            guard let self else { return }
            let items = (try? await core.reviewItems()) ?? []
            guard !Task.isCancelled, !reload.hasPending("session") else { return }
            self.items = items
        }
    }

    public func stop() {
        reload.cancel()
        items = []
    }
}
