public enum NoticesDomain {
    public static let readOperations: Set<String> = ["notices"]
}

public struct Notice: Codable, Equatable, Identifiable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case info, warning
    }

    public let id: UInt64
    public let source: String
    public let kind: Kind
    public let text: String

    public init(id: UInt64, source: String, kind: Kind, text: String) {
        self.id = id
        self.source = source
        self.kind = kind
        self.text = text
    }
}

struct NoticeList: Codable {
    let notices: [Notice]
}

struct NoticeDismiss: Codable {
    let op: String
    let id: UInt64

    init(id: UInt64) {
        op = "notice_dismiss"
        self.id = id
    }
}

extension MacCore {
    func notices() async throws -> [Notice] {
        let reply: NoticeList = try await send(CoreRequest(op: "notices"))
        return reply.notices
    }

    func dismissNotice(_ id: UInt64) async throws {
        let _: EmptyResult = try await send(NoticeDismiss(id: id))
    }
}
