/// What a request does, as the headline of its page. The Mac panel has the same words
/// (`RequestEffect` in ApassyMacKit).
enum RequestEffect: String, Equatable, Sendable {
    case read, change, deploy, delete
    case sendMail = "send_mail"
    /// A command or a file gives Apassy a credential to save. The run uses none.
    case capture
    /// The request names no kind of action, or one that this app does not know.
    case unknown

    init(_ name: String?) {
        self = name.flatMap { Self(rawValue: $0.lowercased()) } ?? .unknown
    }

    func headline(production: Bool) -> String {
        switch self {
        case .read: production ? "Read live data" : "Read data"
        case .change: production ? "Change live data" : "Change data"
        case .deploy: production ? "Deploy to production" : "Deploy"
        case .delete: production ? "Delete live data" : "Delete data"
        case .sendMail: "Send one email"
        case .capture: "Capture a credential"
        case .unknown: production ? "Use a live credential" : "Use a credential"
        }
    }
}
