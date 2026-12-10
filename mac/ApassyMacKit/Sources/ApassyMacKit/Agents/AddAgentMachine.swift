public struct AddAgentMachine {
    public enum Phase {
        case choosing(AgentHost)
        case checking
        case writing
        case done(AgentSetupToken?, mcpCommand: String?)
        case failed(code: String, message: String)
        /// The host is connected to another vault. The owner can replace that connection.
        case otherVault(message: String)
        case cancelled
    }

    public private(set) var phase: Phase
    public private(set) var host: AgentHost

    public init(host: AgentHost = .claudeCode) {
        self.host = host
        phase = .choosing(host)
    }

    public var inProgress: Bool {
        switch phase {
        case .checking, .writing: true
        default: false
        }
    }

    public mutating func choose(_ host: AgentHost) {
        guard case .choosing = phase else { return }
        self.host = host
        phase = .choosing(host)
    }

    public mutating func begin() {
        guard case .choosing = phase else { return }
        phase = .checking
    }

    /// Start the setup again after the owner chose Replace.
    public mutating func beginReplace() -> Bool {
        guard case .otherVault = phase else { return false }
        phase = .checking
        return true
    }

    public mutating func apply(_ status: SetupStatus) {
        guard inProgress else {
            status.token?.clear()
            return
        }
        switch status.state {
        case .checking: break
        case .writing: phase = .writing
        case .done: phase = .done(status.token, mcpCommand: status.mcpCommand)
        case .failed where status.error?.reason == "other_vault":
            phase = .otherVault(message: status.error?.message ?? "")
        case .failed, .unknown:
            fail(code: status.error?.code ?? "setup_failed",
                 message: status.error?.message ?? "Apassy cannot set up this agent.")
        case .cancelled: phase = .cancelled
        }
    }

    public mutating func fail(code: String, message: String) {
        guard inProgress else { return }
        phase = .failed(code: code, message: message)
    }

    public mutating func clearToken() {
        if case .done(let token, let command) = phase {
            token?.clear()
            phase = .done(nil, mcpCommand: command)
        }
    }

    public mutating func dismiss() {
        clearToken()
        phase = .cancelled
    }
}
