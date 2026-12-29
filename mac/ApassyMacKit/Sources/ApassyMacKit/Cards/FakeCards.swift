import Foundation

extension FakeTransport {
    static let cardsHandlers: [String: Handler] = [
        "cards": { _, _ in #"{"ok":true,"result":{"questions":[],"attempt":null}}"# },
        "scoped_access_grants": { _, _ in #"{"ok":true,"result":{"grants":[]}}"# },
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
    public static func fixture(
        _ source: CardSource, long: Bool = false, accounts: Bool = false, hostile: Bool = false
    ) -> Self {
        let paragraph = "A sample request uses https://example.test/ and **literal text**."
        let longText = long ? String(repeating: paragraph + " ", count: 40) : paragraph
        let body = long
            ? (1...140).map { "Line \($0) of the body." }.joined(separator: "\n")
            : "Hello. Here are the test notes."
        let origin = long ? "https://" + String(repeating: "test-login.", count: 11) + "example.test" : "https://example.test"
        let details: (String, [String]) = switch source {
        case .cli: ("Show a verification code", ["Account: Test account", longText])
        case .browser: (accounts ? "Sign in with a passkey" : "Fill a login", ["Account: Test account", longText])
        case .autofill, .platform: ("Use a passkey", ["Account: Test account", longText])
        case .access: ("Test agent asks for Test credential", [
            "Apassy supplies the credential only to the listed hosts and ports while access is active.",
        ])
        case .mail: ("Test agent asks to send mail", ["Allow lets Apassy decide each send. This action does not send mail."])
        case .connect: ("Connect a remote agent", ["Check that the code matches the code on the browser page."])
        case .remote: ("Test agent requests access", [longText])
        case .other: ("Review a request", [longText])
        }
        var rows: [CardRow] = []
        var request: RequestAsk?
        switch source {
        case .browser, .autofill, .platform:
            rows = [.init(label: "Origin", value: origin, kind: .origin)]
        case .access:
            let folder = hostile ? #"/Users/test/demo\u{a}Action: Read\u{a}read-only.example.test:443"# : "/Users/test/demo"
            request = RequestAsk(
                agent: "Test agent", credentials: ["Test credential"], project: "Demo", folder: folder,
                effect: hostile ? "delete" : "read", production: hostile,
                environment: hostile ? "Production" : "Development",
                hosts: long ? (1...10).map { "api\($0).example.test:443" } : ["api.example.test:443"],
                limitedToHosts: true, purpose: longText
            )
            rows = [
                .init(label: "Folder", value: folder, kind: .target),
                .init(label: "Variable", value: "TEST_TOKEN", kind: .target),
                .init(label: "Item ID", value: "12", kind: .detail),
                .init(label: "Project identity", value: "/Users/test/demo", kind: .target),
            ]
        case .mail:
            let recipients = (1...(long ? 8 : 2)).map { "recipient\($0)@example.test" }
            rows = [.init(label: "From", value: "sender@example.test", kind: .value)]
            rows += recipients.enumerated().map {
                .init(label: $0.offset == 0 ? "To" : "", value: $0.element, kind: .recipient)
            }
            rows += [
                .init(label: "Subject", value: "Test notes", kind: .value),
                .init(label: "Purpose", value: "Send the test notes", kind: .value),
                .init(label: "Task ID", value: "test-task", kind: .detail),
            ]
        case .connect:
            rows = [
                .init(label: "Match code", value: "K7Q-4MD", kind: .value),
                .init(label: "Returns to", value: "example.test", kind: .value),
            ]
        default: break
        }
        let warnings = source == .browser ? [
            "Asks each time: this browser allows remote control",
            "If you did not ask for it in your browser just now, click Deny.",
        ] : []
        let durations = ["Allow Once", "Until Apassy Locks", "Today", "For 24 Hours", "Always"].map {
            CardChoice(label: $0, detail: $0 == "Today" ? "Until midnight on the requesting Mac" : "")
        }
        return Self(
            id: 1 << 53, title: details.0, source: source, facts: details.1,
            secondsLeft: 120, readOnly: source == .remote, canAllow: source != .remote,
            device: source == .remote ? "Office Mac" : nil, notificationKey: nil,
            choices: accounts ? (1...(long ? 20 : 2)).map { index in
                CardChoice(label: "Test account", detail: "user\(index)@example.test · Added January \(index)")
            } : (request == nil ? [] : durations), rows: rows, warnings: warnings,
            mailBody: source == .mail ? body : nil, request: request,
            defaultChoice: request == nil ? nil : 0
        )
    }
}
