import Foundation

/// The Share sheet of the demo: the calls of `src/desktop/headless/share.rs` on synthetic
/// links in memory. No link has a key; Copy only says it copied.
///
/// `-ApassyDemoShareState links|form|emails|made|no_account|blocked|no_email` (with
/// `-ApassyDemoShare`) opens the sheet in one state, for the snapshot tool.
actor DemoShare: DemoArea {
    private static let expiries: [ShareView.Expiry] = [
        .init(seconds: 600, label: "10 minutes"), .init(seconds: 3600, label: "1 hour"),
        .init(seconds: 86_400, label: "1 day"), .init(seconds: 7 * 86_400, label: "7 days"),
        .init(seconds: 30 * 86_400, label: "30 days"),
    ]

    private var links: [String: [ConnectData.Link]] = [:]
    private var form: ShareView.Form?
    private var made: String?
    private var ready = "yes"
    private var blocked: String?
    private var noEmail = false
    private var error: String?
    private var next = 1
    /// The vault whose credential or folder the sheet names.
    private let vault: DemoVault

    init(vault: DemoVault) {
        self.vault = vault
        let arguments = CommandLine.arguments
        let state = arguments.firstIndex(of: "-ApassyDemoShareState")
            .flatMap { $0 + 1 < arguments.count ? arguments[$0 + 1] : nil } ?? ""
        let first = "item-1"
        switch state {
        case "links", "made":
            links[first] = [
                Self.link(1, "Anyone with the link", "Expires 11 Dec 2026 · Opened 2 times"),
                Self.link(2, "ada@example.com", "Expires 5 Dec 2026 · Not opened · Show once"),
                .init(uuid: "demo-3", linkId: "demo-link-3", title: "Anyone with the link",
                      detail: "Expires 20 Dec 2026 · Made by Ola", canCopy: false, canRevoke: false),
            ]
            if state == "made" { made = "demo-2" }
        case "form", "no_email":
            form = Self.newForm
            noEmail = state == "no_email"
        case "emails":
            form = .init(expiresIn: 86_400, oneTime: true, emails: true, addresses: "ada@example.com\ngrace@example.com")
        case "no_account":
            ready = "no_account"
        case "blocked":
            links[first] = [Self.link(1, "Anyone with the link", "Expires 11 Dec 2026 · Opened 2 times")]
            blocked = "This account has 25 live links, the most it can have. Revoke one in Settings › Connect › Public Links."
        default:
            break
        }
    }

    private static let newForm = ShareView.Form(expiresIn: 7 * 86_400, oneTime: false, emails: false, addresses: "")

    private static func link(_ number: Int, _ title: String, _ detail: String) -> ConnectData.Link {
        .init(uuid: "demo-\(number)", linkId: "demo-link-\(number)", title: title, detail: detail, canCopy: true, canRevoke: true)
    }

    func summary() async -> JSONValue { ["busy": false] }

    func handle(_ method: String, _ request: JSONValue) async -> DemoReply? {
        guard method == "share" || method == "share_act" else { return nil }
        guard let name = await vault.name(of: request) else {
            return .fail("not_found", "The credential is gone.")
        }
        let key = request["folder"].string.map { "folder-\($0)" } ?? "item-\(request["id"].uint64 ?? 0)"
        if method == "share" { return .encode(view(key, name)) }
        error = nil
        switch request["action"].string {
        case "open_form": form = Self.newForm; made = nil
        case "cancel_form": form = nil
        case "done": form = nil; made = nil
        case "copy", "copy_made": break
        case "retry": break
        case "revoke":
            links[key]?.removeAll { $0.uuid == request["uuid"].string }
            if made == request["uuid"].string { made = nil }
        case "submit":
            let emails = request["emails"] == .bool(true)
            let addresses = (request["addresses"].string ?? "").split(whereSeparator: \.isWhitespace)
            if emails, addresses.isEmpty || addresses.contains(where: { !$0.contains("@") }) {
                error = "Type 1 to 20 e-mail addresses, one per line."
                return .ok(.null)
            }
            let expiry = request["expires_in"].uint64 ?? 7 * 86_400
            let label = Self.expiries.first { $0.seconds == expiry }?.label ?? "7 days"
            let oneTime = request["one_time"] == .bool(true)
            let who = !emails ? "Anyone with the link" : addresses.count == 1 ? String(addresses[0]) : "\(addresses.count) e-mail addresses"
            return .ownerCheck(action: "Create a public link to “\(name)” for \(who), for \(label)\(oneTime ? ", shown once" : "")?") { [self] in
                await self.create(key, who: who, detail: "Expires in \(label) · Not opened\(oneTime ? " · Show once" : "")")
            }
        default:
            return .fail("invalid_input", "Apassy does not know this action.")
        }
        return .ok(.null)
    }

    private func create(_ key: String, who: String, detail: String) {
        next += 1
        let link = ConnectData.Link(uuid: "demo-new-\(next)", linkId: "demo-new-link-\(next)", title: who, detail: detail,
                                    canCopy: true, canRevoke: true)
        links[key, default: []].insert(link, at: 0)
        form = nil
        made = link.uuid
    }

    private func view(_ key: String, _ name: String) -> ShareView {
        ShareView(name: name, lead: key.hasPrefix("folder-")
                      ? "A copy of the folder that opens in a browser. Later changes do not reach it."
                      : "A copy that opens in a browser. Later changes do not reach it.",
                  ready: ready, links: links[key] ?? [], form: form, made: made, busy: false, error: error,
                  retry: false, blocked: blocked, noEmail: noEmail, expiries: Self.expiries)
    }
}
