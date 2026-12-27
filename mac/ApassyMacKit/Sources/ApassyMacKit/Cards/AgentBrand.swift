/// An agent with a mark of its own.
public enum AgentBrand: Equatable, Sendable {
    case claude, codex, cursor, t3

    /// Only for the exact name: "codex-helper" is not Codex, so it gets its letter.
    public init?(name: String) {
        switch name.lowercased() {
        case "claude", "claude-code", "claude code": self = .claude
        case "codex": self = .codex
        case "cursor": self = .cursor
        case "t3-code", "t3 code": self = .t3
        default: return nil
        }
    }

    public var name: String {
        switch self {
        case .claude: "Claude Code"
        case .codex: "Codex"
        case .cursor: "Cursor"
        case .t3: "T3 Code"
        }
    }

    /// "claude-code" reads as "Claude Code"; an agent that Apassy does not know keeps its name.
    public static func display(_ agent: String) -> String { Self(name: agent)?.name ?? agent }

    /// The image in Assets.xcassets/Marks. T3 Code has letters.
    public var asset: String? {
        switch self {
        case .claude: "mark-claude"
        case .codex: "mark-codex"
        case .cursor: "mark-cursor"
        case .t3: nil
        }
    }
}
