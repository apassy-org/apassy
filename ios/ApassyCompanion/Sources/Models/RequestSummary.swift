import ApassyCompanionKit
import ApassyVaultKit
import Foundation

/// What the card and the page of a request show, for a run and for an access request: the effect
/// first, then who gets which key for which place, then the words of the agent. Both views read it,
/// so they never say different things. The Mac panel has the same order (`RequestSummary` in
/// ApassyMacKit).
struct RequestSummary: Equatable, Sendable {
    /// The color of the headline. Only a risk has one, so a routine request stays quiet.
    enum Tone: Equatable, Sendable {
        case calm, caution, danger
    }

    /// A name with a short note below it.
    struct Party: Equatable, Sendable {
        let name: String
        let note: String
        /// The note has a color: the command gets the key.
        var isRisk = false
    }

    struct Detail: Equatable, Sendable {
        let label: String
        let value: String

        init(_ label: String, _ value: String) {
            self.label = label
            self.value = value
        }
    }

    let headline: String
    let tone: Tone
    /// Why the owner is asked, in the words of Apassy.
    let why: String
    /// What to check first, when it says more than `why`.
    let risk: String

    let agent: Party
    let credentials: [Party]
    /// The hosts as the owner reads them, without the usual port.
    let hosts: [String]
    let hostNote: String

    /// What the request is for. `purposeLabel` names the author.
    let purpose: String
    /// "Codex says", or "Purpose" for a sentence that has words of Apassy too.
    let purposeLabel: String
    /// The words of Apassy about a run that no agent described.
    let note: String
    /// What the owner asked the agent for, as the Mac reports it.
    let userRequest: String
    let command: String?

    /// What an approval covers and how long, in whole sentences. Empty for a run: its answers say it.
    let scopeLabel: String
    let scope: [String]

    let details: [Detail]

    /// The destinations to show: an unknown one is named, never left out.
    var destinations: [String] { hosts.isEmpty ? ["Destination unknown"] : hosts }

    /// In place of the reason, when nobody gave one.
    var missingReason: String? { purpose.isEmpty && note.isEmpty ? "\(agent.name) gave no reason." : nil }
}

extension RequestSummary {
    /// A run that waits on a Mac.
    init(_ card: QuestionCard, vault: String?) {
        let run = card.run
        let question = card.question
        let effect = RequestEffect(question.effect ?? question.action.rawValue)
        let production = question.production || question.items.contains(where: \.production)
        headline = effect.headline(production: production)
        tone = Self.tone(effect, production: production)
        let reason = question.why.isEmpty ? run.risk : question.why
        why = reason.isEmpty ? "Apassy did not report why it asks." : reason
        risk = run.risk == reason ? "" : run.risk

        agent = Party(
            name: AgentName.display(run.agent), note: Self.place(project: question.project?.label, folder: run.cwd))
        credentials = question.items.isEmpty
            ? [effect == .capture
                ? Party(name: "New value", note: "not saved yet") : Party(name: "A credential", note: "")]
            : question.items.map { Party(name: $0.name, note: Self.key($0)) }
        hosts = run.hosts ?? []
        hostNote = switch hosts.count {
        case 0: run.command.isEmpty ? "" : "see the command"
        case 1: "destination in the command, not a limit"
        default: "\(hosts.count) destinations in the command, not a limit"
        }

        // Without the core's word, only a run that Apassy itself made has no folder.
        let byApassy = run.purposeAuthor.map { $0 == "apassy" } ?? run.cwd.isEmpty
        purposeLabel = run.purposeAuthor == "both" ? "Purpose" : "\(agent.name) says"
        let agentPurpose = byApassy ? "" : run.purpose
        purpose = agentPurpose.isEmpty ? run.agentRequest : agentPurpose
        note = byApassy ? run.purpose : ""
        command = run.command.isEmpty ? nil : CommandDisplay.line(run.command)

        userRequest = run.userRequest
        scopeLabel = ""
        scope = []

        var details: [Detail] = []
        if !run.agentRequest.isEmpty, run.agentRequest != purpose {
            details.append(Detail("Reason from the agent", run.agentRequest))
        }
        if !run.cwd.isEmpty { details.append(Detail("Folder", run.cwd)) }
        if !run.envNames.isEmpty {
            details.append(Detail(run.envNames.count == 1 ? "Variable" : "Variables", run.envNames.joined(separator: ", ")))
        }
        if let vault, !vault.isEmpty { details.append(Detail("Vault", vault)) }
        self.details = details
    }

    /// An access request. `AccessText.escaped` writes each text of the card, so no text can hide
    /// or reorder what is around it.
    init(_ card: RelayAccessCard, receipt: AccessReceipt?) {
        let effect = RequestEffect(card.action)
        let environment = card.item.environment.lowercased()
        let production = environment == "production"
        headline = effect.headline(production: production)
        tone = Self.tone(effect, production: production)
        why = environment == "unconfirmed"
            ? "Environment not confirmed" : AccessText.escaped(card.item.environment).capitalized
        risk = ""

        agent = Party(
            name: AgentName.display(AccessText.escaped(card.agent.name)),
            note: Self.place(
                project: card.project.map { AccessText.escaped($0.label) }, folder: AccessText.escaped(card.cwd)))
        let limited = card.item.delivery != "real_value"
        credentials = [
            Party(
                name: AccessText.escaped(card.item.name),
                note: limited ? "stays in Apassy" : "the command gets the key", isRisk: !limited)
        ]
        let written = card.hosts.map(AccessText.escaped)
        hosts = written.map(Self.withoutUsualPort)
        hostNote = switch (limited, hosts.count) {
        case (_, 0): ""
        case (true, 1): "only this host"
        case (true, let count): "only these \(count) hosts"
        case (false, 1): "not limited to this host"
        case (false, let count): "not limited to these \(count) hosts"
        }

        purpose = AccessText.escaped(card.reason)
        purposeLabel = "\(agent.name) says"
        note = ""
        userRequest = ""
        command = nil

        let coversOnce = receipt.map { $0.outcome == "allowed_once" } ?? card.valid_answers.contains(.allow_once)
        scopeLabel = coversOnce ? "Allow once covers" : "How the key is used"
        scope = Self.scope(card, limited: limited, coversOnce: coversOnce)
        details = Self.details(card, hidesPort: hosts != written)
    }

    private static func details(_ card: RelayAccessCard, hidesPort: Bool) -> [Detail] {
        let host = switch (card.agent.host, card.agent.host_source) {
        case (nil, _): Detail("Agent host", "Unknown")
        case (let name?, "agent_claimed"): Detail("Agent-reported host (not verified)", name)
        case (let name?, _): Detail("Connection label (not executable attestation)", name)
        }
        let deadline = Date(timeIntervalSince1970: TimeInterval(card.expires_at))
        let all = [
            Detail("Folder", card.cwd),
            Detail("Variable", card.item.binding_name),
            Detail("Vault", card.vault_name),
            Detail("Asked on", card.asker.name),
            hidesPort ? Detail("Port", "443") : nil,
            Detail("Request deadline", deadline.formatted(date: .omitted, time: .standard)),
            host,
            Detail("Project identity", card.project?.key ?? "Incomplete"),
            Detail("Agent ID", card.agent.id),
            Detail("Mac ID", card.asker.device),
            Detail("Vault ID", card.vault_id),
            Detail("Credential ID", "\(card.item.local_id) / \(card.item.uuid)"),
            Detail("Revision", card.item.revision),
            Detail("Request ID", card.request_id),
        ]
        return all.compactMap(\.self).map { Detail($0.label, AccessText.escaped($0.value)) }
    }

    /// The permit of "Allow once" ends with the request (ADR 0033).
    private static func scope(_ card: RelayAccessCard, limited: Bool, coversOnce: Bool) -> [String] {
        let end = Date(timeIntervalSince1970: TimeInterval(card.expires_at))
            .formatted(date: .omitted, time: .shortened)
        let delivery =
            switch (limited, card.hosts.isEmpty) {
            case (true, false): "The key goes only to the hosts above, while access is active."
            case (true, true): "The request names no host for this key."
            case (false, false): "The command gets the real key. The hosts above do not limit where it can send it."
            case (false, true): "The command gets the real key. Nothing limits where it can send it."
            }
        guard coversOnce else { return [delivery] }
        return [
            "One attempt before \(end). It can make several network calls.", delivery,
            "Apassy checks each command and remembers no answer.",
        ]
    }

    private static func tone(_ effect: RequestEffect, production: Bool) -> Tone {
        if effect == .delete { return .danger }
        return production ? .caution : .calm
    }

    private static func place(project: String?, folder: String) -> String {
        if let project, !project.isEmpty { return "in \(project)" }
        // Without a project, the folder is the only place that the owner can know.
        return folder.isEmpty ? "no project" : "in \(folder)"
    }

    private static func key(_ item: QuestionInfo.Item) -> String {
        if item.unconfirmed { return "environment not confirmed" }
        // The card says only whether it is production, so staging must not read as development.
        return item.production ? "production key" : "not a production key"
    }

    /// "api.stripe.com:443" reads as "api.stripe.com"; another port stays.
    private static func withoutUsualPort(_ host: String) -> String {
        host.hasSuffix(":443") ? String(host.dropLast(4)) : host
    }
}
