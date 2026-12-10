public enum HistoryRoute: Equatable, Sendable {
    case entry(UInt64)
    case agent(UInt64)

    public init?(_ value: String?) {
        guard let value else { return nil }
        let fields = value.split(separator: "=", omittingEmptySubsequences: false)
        guard fields.count == 2, let id = UInt64(fields[1]), id > 0 else { return nil }
        switch fields[0] {
        case "entry": self = .entry(id)
        case "agent": self = .agent(id)
        default: return nil
        }
    }
}
