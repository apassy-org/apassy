import Foundation

/// What the card of a request shows, for a run on this Mac, a run of another Mac, and an access
/// request: the effect first, then who gets which key for which place, then the words of the agent.
public struct RequestSummary: Equatable, Sendable {
    /// The color of the headline. Only a risk has one, so a routine request stays quiet.
    public enum Tone: Equatable, Sendable {
        case calm, caution, danger
    }

    public struct Detail: Equatable, Sendable {
        public let label: String
        public let value: String

        public init(_ label: String, _ value: String) {
            self.label = label
            self.value = value
        }
    }

    public let headline: String
    public let tone: Tone
    /// Why the owner is asked, in the words of Apassy.
    public let why: String

    public let agent: String
    public let agentNote: String

    public let credentials: [String]
    public let credentialNote: String
    /// The key belongs to another project, or the command gets it: its note has a color.
    public let isCredentialRisk: Bool

    /// The hosts as the owner reads them, without the usual port.
    public let hosts: [String]
    public let hostNote: String

    /// What the request is for. `purposeLabel` names the author.
    public let purpose: String
    /// "Codex says", or "Purpose" for a sentence that has words of Apassy too.
    public let purposeLabel: String
    /// The words of Apassy about a run that no agent described.
    public let note: String
    public let command: String?

    public let details: [Detail]
    /// Whole sentences below the details.
    public let remarks: [String]
}

extension RequestSummary {
    /// A run of an agent on this Mac.
    public init(_ question: Question, vault: String) {
        let effect = RequestEffect(question.effect ?? question.action)
        let isForeign = question.isForeignProject
        isCredentialRisk = isForeign
        headline = effect.headline(production: question.production)
        // A run that a safety rule stopped, or that sends the key to a new place, is a risk too.
        let isRisk = question.production || isForeign || ["ForeignHost", "HookFlags"].contains(question.reason)
        tone = effect == .delete ? .danger : (isRisk ? .caution : .calm)
        why = question.title

        agent = AgentBrand.display(question.agent)
        agentNote = Self.place(cloud: question.cloud, project: question.project?.label, folder: question.folder ?? "")
        credentials = Self.named(question.credentials, effect)
        credentialNote = isForeign
            ? "from another project"
            : Self.keys(question.credentials.count, production: question.production, effect)
        hosts = Self.shown(question.hosts)
        hostNote = Self.destinations(question.hosts.count)

        purpose = question.purpose ?? ""
        purposeLabel = question.purposeIsMixed == true ? "Purpose" : "\(agent) says"
        note = question.note ?? ""
        command = question.command.flatMap { $0.isEmpty ? nil : $0 }

        var details: [Detail] = []
        if !question.why.isEmpty, question.why != question.title {
            details.append(Detail("Why you are asked", question.why))
        }
        if let folder = question.folder, !folder.isEmpty { details.append(Detail("Folder", Self.homeRelative(folder))) }
        if let names = question.variables, !names.isEmpty {
            details.append(Detail(names.count == 1 ? "Variable" : "Variables", names.joined(separator: ", ")))
        }
        details.append(Detail("Vault", vault))
        self.details = details
        remarks = []
    }

    /// An access request, or a run of another Mac.
    public init(_ ask: RequestAsk, rows: [CardRow], facts: [String]) {
        let effect = RequestEffect(ask.effect)
        isCredentialRisk = ask.limitedToHosts == false
        headline = effect.headline(production: ask.production)
        tone = effect == .delete ? .danger : (ask.production ? .caution : .calm)
        why = !ask.why.isEmpty ? ask.why : Self.environment(ask.environment)

        agent = AgentBrand.display(ask.agent)
        agentNote = Self.place(cloud: ask.cloud, project: ask.project, folder: ask.folder)
        credentials = Self.named(ask.credentials, effect)
        hosts = Self.shown(ask.hosts)
        switch ask.limitedToHosts {
        case true?:
            credentialNote = "stays in Apassy"
            hostNote = ask.hosts.count == 1 ? "only this host" : "only these \(ask.hosts.count) hosts"
        case false?:
            credentialNote = "the command gets the key"
            hostNote = ask.hosts.count == 1 ? "not limited to this host" : "not limited to these \(ask.hosts.count) hosts"
        case nil:
            credentialNote = Self.keys(ask.credentials.count, production: ask.production, effect)
            hostNote = Self.destinations(ask.hosts.count)
        }

        purpose = ask.purpose
        purposeLabel = ask.purposeIsMixed ? "Purpose" : "\(agent) says"
        note = ask.note
        command = ask.command

        var details = rows.map { row in
            Detail(row.label, row.label == "Folder" ? Self.homeRelative(row.value) : row.value)
        }
        if hosts != ask.hosts { details.append(Detail("Port", "443")) }
        self.details = details
        remarks = facts
    }

    private static func place(cloud: Bool, project: String?, folder: String) -> String {
        if cloud { return "in the cloud" }
        if let project, !project.isEmpty { return "in \(project)" }
        // Without a project, the folder is the only place that the owner can know.
        return folder.isEmpty ? "no project" : "in \(homeRelative(folder))"
    }

    private static func named(_ credentials: [String], _ effect: RequestEffect) -> [String] {
        guard credentials.isEmpty else { return credentials }
        return [effect == .capture ? "New value" : "A credential"]
    }

    private static func keys(_ count: Int, production: Bool, _ effect: RequestEffect) -> String {
        if effect == .capture { return "not saved yet" }
        if count > 1 { return production ? "\(count) keys, production" : "\(count) keys" }
        return production ? "production key" : "key"
    }

    private static func destinations(_ count: Int) -> String {
        switch count {
        case 0: "see the command"
        case 1: "destination"
        default: "\(count) destinations"
        }
    }

    private static func environment(_ name: String) -> String {
        name == "Unconfirmed" ? "Environment not confirmed" : name
    }

    /// "api.stripe.com:443" reads as "api.stripe.com"; another port stays.
    private static func shown(_ hosts: [String]) -> [String] {
        hosts.map { $0.hasSuffix(":443") ? String($0.dropLast(4)) : $0 }
    }

    private static func homeRelative(_ path: String) -> String {
        (path as NSString).abbreviatingWithTildeInPath
    }
}
