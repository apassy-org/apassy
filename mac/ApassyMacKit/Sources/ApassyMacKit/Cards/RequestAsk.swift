/// What an access request, or a run of another Mac, asks for, by field. The rows of a card with
/// this object have only the rest: the panel shows them behind Details.
public struct RequestAsk: Codable, Equatable, Sendable {
    public var agent: String
    /// The agent runs in the cloud, as far as this Mac can tell.
    public var cloud = false
    public var credentials: [String]
    public var project: String?
    public var folder = ""
    public var effect: String
    public var production = false
    /// `Development`, `Staging`, `Production`, or `Unconfirmed`. Empty: not reported.
    public var environment = ""
    public var hosts: [String]
    /// Whether Apassy gives the credential to `hosts` only. Nil for a run: nothing limits it.
    public var limitedToHosts: Bool?
    /// Why the owner is asked, in the words of Apassy.
    public var why = ""
    /// What the agent says that it needs this for.
    public var purpose = ""
    /// `purpose` is a sentence of Apassy with the words of the agent in it.
    public var purposeIsMixed = false
    /// What the run does, in the words of Apassy, when no agent wrote a purpose.
    public var note = ""
    public var command: String?

    enum CodingKeys: String, CodingKey {
        case agent, cloud, credentials, project, folder, effect, production, environment, hosts
        case why, purpose, note, command
        case limitedToHosts = "limited_to_hosts"
        case purposeIsMixed = "purpose_is_mixed"
    }
}
