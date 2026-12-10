import Foundation

struct AgentRequest: Codable, Sendable {
    let op: String
    var id: UInt64?
    var since: UInt64?
    var host: AgentHost?
    var name: String?
    var setup: String?
    var replace: Bool?

    enum CodingKeys: String, CodingKey { case op, id, since, host, name, setup, replace }

    func encode(to encoder: any Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        try fields.encode(op, forKey: .op)
        try fields.encodeIfPresent(id, forKey: .id)
        try fields.encodeIfPresent(since, forKey: .since)
        try fields.encodeIfPresent(host, forKey: .host)
        if op == "agent_add" { try fields.encode(name, forKey: .name) }
        try fields.encodeIfPresent(setup, forKey: .setup)
        try fields.encodeIfPresent(replace, forKey: .replace)
    }
}

public extension MacCore {
    func agents() async throws -> AgentList {
        try await send(AgentRequest(op: "agents"))
    }

    func agent(id: UInt64, since: UInt64? = nil) async throws -> AgentDetails {
        try await send(AgentRequest(op: "agent", id: id, since: since))
    }

    /// With `replace`, the setup replaces the connection of another vault that the
    /// last failed setup showed. The core accepts only those exact files.
    func addAgent(_ host: AgentHost, name: String? = nil, replace: Bool = false) async throws -> AgentSetupStarted {
        try await send(AgentRequest(op: "agent_add", host: host, name: name, replace: replace ? true : nil))
    }

    func agentSetup(_ setup: String) async throws -> SetupStatus {
        let request = try JSONEncoder().encode(AgentRequest(op: "agent_setup", setup: setup))
        let reply = try await callSecret(CoreRequestBytes(Array(request) + [0]))
        return try reply.consume { bytes in
            guard let start = bytes.baseAddress else { throw CoreError.invalidInput }
            let data = Data(bytesNoCopy: UnsafeMutableRawPointer(mutating: start), count: bytes.count, deallocator: .none)
            let response = try JSONDecoder().decode(CoreEnvelope<SetupStatus>.self, from: data)
            guard response.ok, let result = response.result else {
                throw response.error?.error ?? CoreError.invalidInput
            }
            return result
        }
    }

    func finishAgentSetup(_ setup: String) async throws {
        let _: EmptyResult = try await send(AgentRequest(op: "agent_setup_finish", setup: setup))
    }

    func removeAgent(id: UInt64) async throws -> AgentRemoval {
        try await send(AgentRequest(op: "agent_remove", id: id))
    }
}
