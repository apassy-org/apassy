import Foundation

/// An online agent that the owner can connect to this Mac, with the steps in its own app.
///
/// The texts state only what the maker of the app documents and what the cloud agents contract
/// promises. No app here has an end-to-end test with Apassy yet (cloud-agents-v1, section 16).
public enum OnlineAgent: String, CaseIterable, Identifiable, Sendable {
    case chatGPT, hermes, grokBot, other

    public struct Step: Equatable, Sendable {
        public let text: String
        /// A command or a message to paste into the app.
        public var copy: String?
        public var link: URL?
        /// The details, for a tooltip.
        public var help: String?

        init(_ text: String, copy: String? = nil, link: URL? = nil, help: String? = nil) {
            self.text = text
            self.help = help
            self.copy = copy
            self.link = link
        }

        /// The last step in each app: the match code protects against a request of someone else.
        public static let approval = Step(
            "Allow it in Apassy if the codes match.",
            help: "Apassy and the browser show the same code. The request ends after 5 minutes."
        )
        public static let install = Step("Install the Terminal commands of Apassy.")
        public static func run(_ commands: String) -> Step {
            Step("Run these in Terminal.", copy: commands, help: "The last one shows the token once.")
        }
    }

    /// The way in for an app without OAuth: the owner command of the contract, section 4.3.
    public struct TokenFallback: Equatable, Sendable {
        /// The owner runs these in Terminal. Only the last one prints the token, one time.
        public let commands: String
        /// Where the token goes in this app.
        public let use: Step
    }

    /// The lifetime of the fallback token. The command takes 1 to 365 days.
    public static let tokenDays = 90
    public static let untested = "Not tested with Apassy yet."

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .chatGPT: "ChatGPT and Dots"
        case .hermes: "Hermes Agent"
        case .grokBot: "Grok Bot"
        case .other: "Another app"
        }
    }

    public var summary: String {
        switch self {
        case .chatGPT: "On the web, if your plan has custom MCP servers"
        case .hermes: "One command where Hermes runs"
        case .grokBot: "One message to the Bot"
        case .other: "Any app with remote MCP"
        }
    }

    public func steps(address: String) -> [Step] {
        switch self {
        case .chatGPT:
            [Step("In Plugins, press + and choose Add custom MCP server.", link: URL(string: "https://chatgpt.com/plugins")),
             Step("Paste the address as Server URL and choose OAuth."),
             Step("Create and install the plugin.", help: "Then select it with @ in a chat.")]
        case .hermes:
            [Step("Run this in a terminal where Hermes runs.",
                  copy: "hermes mcp add apassy --url \(Self.shellWord(address)) --auth oauth"),
             Step("Open the sign-in page in a browser.")]
        case .grokBot:
            [Step("Send this message to the Bot.", copy: "Add a custom MCP server named \"apassy\" with the URL \(address)"),
             Step("Press Authorize.")]
        case .other:
            [Step("Add a remote MCP server with this address."),
             Step("Choose OAuth and sign in.", help: "Leave the client ID and secret empty.")]
        }
    }

    /// What is not confirmed, or can go wrong, in this app.
    public func cautions(address: String) -> [Step] {
        switch self {
        case .chatGPT:
            (URLComponents(string: address)?.port.map { [Step("Not confirmed: ChatGPT with port \($0).")] } ?? [])
                + [Step("Not confirmed: custom plugins in Dots.", help: "Dots use the plugins of your ChatGPT account.")]
        case .hermes:
            [Step("Hermes on another computer: paste the last browser address back into Hermes.",
                  help: "Paste the full address, with iss. The code and state alone are not enough.")]
        case .grokBot:
            [Step("If Authorize fails, use a token.", help: "Grok Bot can send a return address that Apassy refuses.")]
        case .other:
            [Step("An app that needs its own client ID cannot use OAuth here.")]
        }
    }

    /// Nil: the app cannot send a token.
    public func tokenFallback(address: String) -> TokenFallback? {
        let use: Step
        let name: String
        switch self {
        case .chatGPT: return nil
        case .hermes:
            use = Step("Hermes asks for the token.",
                       copy: "hermes mcp add apassy --url \(Self.shellWord(address)) --auth header")
            name = title
        case .grokBot:
            use = Step("In Connect apps, add a custom connector with the header Authorization: Bearer and the token.")
            name = title
        case .other:
            use = Step("Send it in the header Authorization: Bearer and the token.")
            name = "Remote agent"
        }
        return TokenFallback(
            commands: "eval \"$(apassy login)\"\napassy agent add-remote \"\(name)\" --days \(Self.tokenDays)", use: use
        )
    }

    /// The address as one word of a shell command. A normal address stays as it is.
    static func shellWord(_ text: String) -> String {
        let safe = text.unicodeScalars.allSatisfy {
            $0.isASCII && (CharacterSet.alphanumerics.contains($0) || ":/.-_".unicodeScalars.contains($0))
        }
        return safe && !text.isEmpty ? text : "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}

/// The steps to connect an online agent. It changes no setting: the connection step uses
/// `RemoteModel`, and the owner allows the agent on its own card.
public struct OnlineAgentSetup: Equatable, Sendable {
    public enum Step: Equatable, Sendable {
        case choosing
        /// No address works yet. The owner chooses a route, or repairs it.
        case connection
        case instructions
        /// The vault has a new remote agent. The name comes from its app.
        case added(name: String)
    }

    public private(set) var step = Step.choosing
    public private(set) var agent = OnlineAgent.chatGPT
    /// The address of the instructions. It stays while the copy of the core loads again.
    public private(set) var address: String?
    /// The new agent. With a token it comes before its app has the token, so the steps stay.
    public private(set) var addedAgent: RemoteSnapshot.Agent?
    public var addedName: String? { addedAgent?.name }
    public var usesToken = false
    /// The agents before the owner went to the app. Nil until a snapshot has them.
    private var known: Set<UInt64>?
    private var vault: String?

    public init(vault: String? = nil) { self.vault = vault }

    public mutating func choose(_ agent: OnlineAgent) {
        guard step == .choosing else { return }
        self.agent = agent
    }

    /// The instructions need an address that works now. Without one, the connection comes first.
    public mutating func next(_ snapshot: RemoteSnapshot?) {
        switch step {
        case .choosing: step = snapshot?.shownAddress == nil ? .connection : .instructions
        case .connection where snapshot?.shownAddress != nil: step = .instructions
        default: return
        }
        known = nil
        observe(snapshot, vault: vault)
    }

    public mutating func back() {
        switch step {
        case .connection, .instructions: step = .choosing
        case .choosing, .added: return
        }
        known = nil
        addedAgent = nil
        usesToken = false
    }

    /// The address stopped while the owner read the instructions.
    public mutating func repairConnection() {
        guard step == .instructions else { return }
        step = .connection
        known = nil
    }

    /// Follow the core. An agent of another vault is not the one that the owner adds here.
    public mutating func observe(_ snapshot: RemoteSnapshot?, vault: String?) {
        if vault != self.vault {
            self = OnlineAgentSetup(vault: vault)
            return
        }
        guard step == .instructions, let snapshot, snapshot.unlocked, snapshot.loaded else { return }
        address = snapshot.shownAddress
        guard let known else {
            self.known = Set(snapshot.agents.map(\.id))
            return
        }
        if addedAgent == nil, let new = snapshot.agents.first(where: { !known.contains($0.id) }) {
            addedAgent = new
            if !usesToken { step = .added(name: new.name) }
        }
    }
}
