import Foundation

extension FakeTransport {
    static let cardsHandlers: [String: Handler] = [
        "cards": { _, _ in #"{"ok":true,"result":{"questions":[],"attempt":null}}"# },
        "notification_activation": { _, _ in #"{"ok":true,"result":{"route":null}}"# },
        "notification_activated": { _, _ in #"{"ok":true,"result":{}}"# }
    ]

    public func showCards(_ cards: [CardRequest]) {
        register(op: "cards") { _, _ in
            let snapshot = CardSnapshot(questions: cards, attempt: nil)
            let data = try JSONEncoder().encode(snapshot)
            return #"{"ok":true,"result":"# + String(decoding: data, as: UTF8.self) + "}"
        }
    }
}

extension CardRequest {
    public static func fixture(_ source: CardSource, long: Bool = false, accounts: Bool = false) -> Self {
        let paragraph = long
            ? String(repeating: "A sample request uses https://example.test/ and **literal text**.\n", count: 100)
            : "A sample request uses https://example.test/ and **literal text**."
        let details: (String, [String]) = switch source {
        case .cli: ("Show a verification code", ["Account: Test account", paragraph])
        case .browser: ("Fill a credential", ["Page: example.test", "Account: Test account", paragraph])
        case .autofill, .platform: ("Use a passkey", ["Site: example.test", "Account: Test account", paragraph])
        case .access: ("Agent asks for Test credential", ["Action: Read", "Host: example.test", paragraph])
        case .mail: ("Review a mail task", ["All recipients\nfirst@example.test\nsecond@example.test", "Body\n" + paragraph])
        case .connect: ("Connect a remote agent", ["Match code: K7Q-4MD", "Returns to example.test", paragraph])
        case .remote: ("Agent requests access", ["Credential: Test credential", paragraph])
        case .other: ("Review a request", [paragraph])
        }
        return Self(
            id: 1 << 53, title: details.0, source: source, facts: details.1,
            secondsLeft: 120, readOnly: source == .remote, canAllow: source != .remote,
            device: source == .remote ? "Office Mac" : nil, notificationKey: nil,
            choices: accounts ? (1...(long ? 20 : 2)).map { index in
                CardChoice(label: "Test account", detail: "Passkey \(index) · example.test")
            } : []
        )
    }
}
