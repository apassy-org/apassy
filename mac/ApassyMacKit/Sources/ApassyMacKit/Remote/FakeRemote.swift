import CryptoKit
import Foundation

extension FakeTransport {
    static let remoteHandlers: [String: Handler] = [
        "remote_visibility": { fake, _ in try fake.success(EmptyResult()) },
        "remote": { fake, _ in
            try fake.success(FakeRemote.snapshot(.unavailable, unlocked: false))
        }
    ]
}

public enum FakeRemote {
    public enum State: String, CaseIterable, Identifiable, Sendable {
        case unavailable, locked, loading, off, starting, on, onWithAgent, onWithThreeAgents, onWithTenAgents
        case notInstalled, notConnected, policy, portTaken, httpsPublic, failed, offWithAgent
        case connectOff, connectStarting, connectCertificate, connectOn, connectReconnecting, connectNoPlan, connectNoAccount
        case connectSignedOut, connectOffline, connectTooManyMacs, connectOtherVault, connectRemoved, connectFailed
        /// Remote access is on, and an agent connects some seconds later.
        case onThenAgent
        /// Connect is on, but its public name does not work.
        case connectNoAddress

        public var id: String { rawValue }
    }

    static func snapshot(
        _ state: State, unlocked: Bool = true, agents override: [RemoteSnapshot.Agent]? = nil
    ) -> RemoteSnapshot {
        let on = [.starting, .on, .onWithAgent, .onWithThreeAgents, .onWithTenAgents, .policy, .portTaken, .httpsPublic, .failed,
                  .connectStarting, .connectCertificate, .connectOn, .connectReconnecting, .connectNoPlan, .connectNoAccount,
                  .connectSignedOut, .connectOffline, .connectTooManyMacs, .connectOtherVault, .connectRemoved,
                  .connectFailed, .onThenAgent, .connectNoAddress].contains(state)
        let onConnect = [.connectCertificate, .connectNoAddress, .connectOn, .connectReconnecting].contains(state)
        let running = onConnect || [.on, .onWithAgent, .onWithThreeAgents, .onWithTenAgents, .onThenAgent].contains(state)
        let connect: RemoteSnapshot.Connect? = switch state {
        case .connectOff: .init(available: true, state: .off)
        case .connectStarting: .init(available: true, state: .connecting)
        case .connectCertificate: .init(available: true, state: .on, certificate: RemoteSnapshot.Connect.certificateOnItsWay)
        case .connectNoAddress:
            .init(available: true, state: .on, certificate: "the certificate authority could not reach this Mac")
        case .connectOn: .init(available: true, state: .on)
        case .connectReconnecting: .init(available: true, state: .reconnecting, why: "the connection to Apassy Connect ended")
        case .connectNoPlan: .init(available: true, state: .notOnConnect, reason: .noPlan)
        case .connectNoAccount: .init(available: false, state: .notOnConnect, reason: .noAccount)
        case .connectSignedOut: .init(available: true, state: .reconnecting, reason: .signedOut)
        case .connectOffline:
            .init(available: true, state: .reconnecting, why: "Apassy Connect did not answer in time", reason: .offline)
        case .connectTooManyMacs: .init(available: true, state: .reconnecting, reason: .tooManyMacs)
        case .connectOtherVault: .init(available: true, state: .reconnecting, reason: .keyInOtherVault)
        case .connectRemoved: .init(available: true, state: .notOnConnect, reason: .removed)
        case .connectFailed:
            .init(available: true, state: .reconnecting, why: "Apassy Connect refused the registration", reason: .failed)
        default: nil
        }
        let problem: RemoteSnapshot.Problem? = switch state {
        case .notInstalled: .init(kind: .notInstalled)
        case .notConnected: .init(kind: .notConnected)
        case .policy: .init(kind: .policy)
        case .portTaken: .init(kind: .portTaken, port: 8443, alternative: 10000)
        case .httpsPublic: .init(kind: .httpsPublic)
        case .failed: .init(kind: .failed, message: "Tailscale did not respond before the time limit. Make sure Tailscale is running, then check again.")
        default: nil
        }
        let agents: [RemoteSnapshot.Agent] = switch state {
        case .onWithAgent, .offWithAgent:
            [.init(id: 1, name: "Remote agent")]
        case .onWithThreeAgents:
            [.init(id: 1, name: "Build agent", lastUsedAt: 1_796_696_400),
             .init(id: 2, name: "Deployment agent", lastUsedAt: 1_796_610_000),
             .init(id: 3, name: "Review agent")]
        case .onWithTenAgents:
            (1...10).map { .init(id: $0, name: "Synthetic agent \($0)", lastUsedAt: 1_796_696_400) }
        default: []
        }
        // Connect has an address only with its tunnel and its certificate.
        let address: String? = switch state {
        case .connectOn: "https://k7m2q4x3ca.node.example.test/mcp"
        case .connectCertificate, .connectNoAddress, .connectReconnecting: nil
        default: running ? "https://mac.example.ts.net:8443/mcp" : nil
        }
        return RemoteSnapshot(
            available: state != .unavailable, unlocked: unlocked && state != .locked,
            routeOn: on, starting: state == .starting, running: running, loaded: state != .loading,
            address: address, problem: problem, agents: override ?? agents,
            route: connect != nil ? .connect : on ? .funnel : nil,
            connect: connect ?? .init(available: true, state: .off)
        )
    }

    public static func transport(_ state: State) async -> FakeTransport {
        let fake = FakeTransport(state: state == .locked ? .locked : .unlocked)
        await Session(state).install(fake)
        return fake
    }

    /// Give a fake core that already runs this state of remote access.
    public static func install(_ state: State, on fake: FakeTransport, agentAfter: Duration = .seconds(20)) async {
        let session = Session(state)
        await session.install(fake)
        await fake.emit(topics: ["remote"])
        guard state == .onThenAgent else { return }
        Task {
            try? await Task.sleep(for: agentAfter)
            await session.connect(.init(id: 7, name: "Synthetic online agent"), on: fake)
        }
    }

    // Only the fake transport actor reads or writes the fixture.
    private final class Session: @unchecked Sendable {
        var state: State
        var next = 0
        var active: String?
        var agents: [RemoteSnapshot.Agent]
        var choices: [UInt64: Set<UInt64>] = [:]

        init(_ state: State) {
            self.state = state
            agents = FakeRemote.snapshot(state).agents
        }

        func connect(_ agent: RemoteSnapshot.Agent, on fake: isolated FakeTransport) {
            agents.append(agent)
            fake.emit(topics: ["remote"])
        }

        private func credentials(_ id: UInt64, on fake: isolated FakeTransport) -> RemoteCredentials {
            let items = fake.activeItems.filter { !$0.archived }.map { item in
                RemoteCredential(id: UInt64(item.id), name: item.name, kind: item.kind,
                                 chosen: choices[id]?.contains(UInt64(item.id)) == true, fixed: false)
            }
            let stamp = "\(fake.syntheticSessionRevision):\(id):\(items)"
            let seen = SHA256.hash(data: Data(stamp.utf8)).map { String(format: "%02x", $0) }.joined()
            return RemoteCredentials(seen: seen, restricted: true, items: items)
        }

        func install(_ fake: FakeTransport) async {
            let revision = await fake.syntheticSessionRevision
            await fake.register(op: "remote") { [self] fake, _ in
                let current = fake.syntheticSessionRevision == revision
                return try fake.success(FakeRemote.snapshot(state, unlocked: current, agents: current ? agents : []))
            }
            await fake.register(op: "remote_off") { [self] fake, _ in
                state = .off
                fake.emit(topics: ["remote"])
                return try fake.success(EmptyResult())
            }
            await fake.register(op: "remote_route") { [self] fake, data in
                let request = try JSONDecoder().decode(RemoteRequest.self, from: data)
                let on = FakeRemote.snapshot(state).routeOn
                state = request.route == .connect ? (on ? .connectOn : .connectOff) : (on ? .on : .off)
                fake.emit(topics: ["remote"])
                return try fake.success(EmptyResult())
            }
            await fake.register(op: "remote_agent_remove") { [self] fake, data in
                let request = try JSONDecoder().decode(RemoteRequest.self, from: data)
                guard agents.contains(where: { $0.id == request.id }) else {
                    return try fake.failure("not_found", "Apassy cannot find this remote agent.")
                }
                agents.removeAll { $0.id == request.id }
                fake.emit(topics: ["remote"])
                return try fake.success(EmptyResult())
            }
            await fake.register(op: "remote_retry") { [self] fake, _ in
                state = .off
                fake.emit(topics: ["remote"])
                return try fake.success(EmptyResult())
            }
            await fake.register(op: "remote_credentials") { [self] fake, data in
                let request = try JSONDecoder().decode(RemoteRequest.self, from: data)
                guard fake.syntheticSessionRevision == revision else { return try fake.failure("locked", "Vault locked.") }
                guard let id = request.id, agents.contains(where: { $0.id == id }) else {
                    return try fake.failure("not_found", "This remote agent is gone.")
                }
                return try fake.success(credentials(id, on: fake))
            }
            let gate: FakeTransport.CallGate = { [self] fake, data in
                let request = try JSONDecoder().decode(RemoteRequest.self, from: data)
                let route = request.route ?? FakeRemote.snapshot(state).route
                let saving = request.op == "remote_credentials_save"
                if saving {
                    guard fake.syntheticSessionRevision == revision else { return try fake.failure("locked", "Vault locked.") }
                    guard let id = request.id, agents.contains(where: { $0.id == id }) else {
                        return try fake.failure("not_found", "This remote agent is gone.")
                    }
                    let list = credentials(id, on: fake)
                    guard list.seen == request.seen else { return try fake.failure("changed", "The list changed.") }
                    guard let wanted = request.wanted, wanted.count <= 500, Set(wanted).count == wanted.count,
                          Set(wanted).isSubset(of: list.items.map(\.id)) else {
                        return try fake.failure("invalid_input", "Check the selected credentials.")
                    }
                    if Set(wanted).isSubset(of: choices[id] ?? []) {
                        choices[id] = Set(wanted)
                        return try fake.success(EmptyResult())
                    }
                }
                guard active == nil else { return try fake.failure("busy", "An owner check is active.") }
                next += 1
                let id = "remote-\(next)"
                active = id
                let (replies, reply) = AsyncStream<OwnerCheckOutcome>.makeStream()
                fake.registerOwnerCheckFinish(subject: "remote") { fake, bytes in
                    let response = try JSONDecoder().decode(CoreRequest.self, from: bytes)
                    if response.checkID == id, let outcome = response.outcome { reply.yield(outcome) }
                    return try fake.success(EmptyResult())
                }
                fake.emitOwnerCheck(.check(check(id, method: .touchID, saving: saving)))
                var iterator = replies.makeAsyncIterator()
                var outcome = await iterator.next()
                if outcome == .usePassphrase {
                    // Use a new check ID for the new method, as the real prompt does.
                    let passphraseID = "\(id)-passphrase"
                    fake.emitOwnerCheck(.cancel(id))
                    fake.registerOwnerCheckFinish(subject: "remote") { fake, bytes in
                        let response = try JSONDecoder().decode(CoreRequest.self, from: bytes)
                        if response.checkID == passphraseID, let outcome = response.outcome { reply.yield(outcome) }
                        return try fake.success(EmptyResult())
                    }
                    fake.emitOwnerCheck(.check(check(passphraseID, method: .passphrase, saving: saving)))
                    outcome = await iterator.next()
                    fake.emitOwnerCheck(.cancel(passphraseID))
                }
                reply.finish()
                fake.emitOwnerCheck(.cancel(id))
                active = nil
                guard fake.syntheticSessionRevision == revision, outcome == .passed || outcome == .passphrase else {
                    return try fake.failure("cancelled", "The owner check ended.")
                }
                if saving {
                    guard let agent = request.id, agents.contains(where: { $0.id == agent }),
                          credentials(agent, on: fake).seen == request.seen else {
                        return try fake.failure("changed", "The list changed.")
                    }
                    choices[agent] = Set(request.wanted ?? [])
                } else {
                    state = route == .connect ? .connectOn : .on
                }
                fake.emit(topics: ["remote"])
                return try fake.success(EmptyResult())
            }
            for operation in ["remote_on", "remote_credentials_save"] {
                await fake.register(op: operation) { fake, _ in try fake.failure("unavailable", "No owner check.") }
                await fake.registerCallGate(op: operation, gate: gate)
            }
        }

        private func check(_ id: String, method: OwnerCheck.Method, saving: Bool) -> OwnerCheck {
            OwnerCheck(
                checkID: id, attempt: UInt64(next), question: nil, method: method,
                title: saving ? "Allow credential access" : "Turn on remote access from the internet",
                reason: saving ? "Give this agent access to the selected credentials." : "Allow remote agents to reach this Mac.",
                fresh: true, allowPassphrase: method == .touchID, error: nil, subject: "remote"
            )
        }
    }
}
