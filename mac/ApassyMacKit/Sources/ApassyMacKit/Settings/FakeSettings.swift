import Foundation
import Synchronization

extension FakeTransport {
    static func settingsDomain(
        installPreview: ModelInstallProgress.State? = nil, lowDisk: Bool = false
    ) -> (handlers: [String: Handler], gates: [String: CallGate]) {
        var fixture = FakeSettings()
        fixture.lowDisk = lowDisk
        if let installPreview { fixture.setInstall(installPreview) }
        let state = Mutex(fixture)
        let ownerGate: CallGate = { fake, data in
            let request = try JSONDecoder().decode(SettingsRequest.self, from: data)
            if let error = state.withLock({ $0.validateProtected(request, session: fake.session) }) {
                return try fake.failure(error.code, error.message)
            }
            let revision = fake.syntheticSessionRevision
            if request.op != "tools_trust", state.withLock({ $0.canReuseCheck(revision: revision) }) { return nil }
            guard state.withLock({ $0.beginCheck() }) else {
                return try fake.failure("busy", "An owner check is active.")
            }
            defer { state.withLock { $0.checkActive = false } }
            let title = switch request.op {
            case "backup": "Back up the vault"
            case "tools_trust": "Trust a browser profile"
            default: "Change owner checks"
            }
            let verifiedAt = try await settingsCheck(fake, title: title)
            guard let verifiedAt else { return try fake.failure("cancelled", "The owner check stopped.") }
            guard revision == fake.syntheticSessionRevision else {
                return try fake.failure("changed", "The vault changed. Try again.")
            }
            if request.op != "tools_trust" { state.withLock { $0.lastCheck = (revision, verifiedAt) } }
            return nil
        }
        let handlers: [String: Handler] = [
            "settings": { fake, _ in
                let session = fake.session
                return try fake.success(state.withLock { $0.snapshot(session: session) })
            },
            "settings_visibility": { fake, _ in try fake.success(EmptyResult()) },
            "set_lock_after": { fake, data in
                let request = try JSONDecoder().decode(SettingsRequest.self, from: data)
                let changed = state.withLock { $0.setLockAfter(request.value) }
                guard changed else { return try fake.failure("invalid_input", "The policy value is invalid.") }
                fake.emit(topics: ["settings"])
                return try fake.success(EmptyResult())
            },
            "set_ask_touch_id": { fake, data in
                let request = try JSONDecoder().decode(SettingsRequest.self, from: data)
                if let error = state.withLock({ $0.validateProtected(request, session: fake.session) }) {
                    return try fake.failure(error.code, error.message)
                }
                guard let value = request.value else { return try fake.failure("invalid_input", "Select an interval.") }
                state.withLock { $0.security.askTouchID.value = value }
                fake.emit(topics: ["settings"])
                return try fake.success(SettingsValue(value: value))
            },
            "touch_id_unlock_on": { fake, data in
                let request = try JSONDecoder().decode(FakeSettingsSecrets.self, from: data)
                guard fake.session.state == .unlocked else { return try lockedSettings(fake) }
                guard let passphrase = request.passphrase, fake.syntheticVaultMatches(passphrase) else {
                    return try fake.failure("wrong_passphrase", "The passphrase is incorrect.")
                }
                fake.setSyntheticTouchID(true)
                fake.emit(topics: ["settings"])
                return try fake.success(EmptyResult())
            },
            "touch_id_unlock_off": { fake, _ in
                guard fake.session.vault != nil else { return try lockedSettings(fake) }
                fake.setSyntheticTouchID(false)
                fake.emit(topics: ["settings"])
                return try fake.success(EmptyResult())
            },
            "change_passphrase": { fake, data in
                let request = try JSONDecoder().decode(FakeSettingsSecrets.self, from: data)
                guard fake.session.state == .unlocked else { return try lockedSettings(fake) }
                guard let current = request.current, let new = request.new, let repeated = request.repeated,
                      new == repeated, new != current, new.utf8.count >= 12 else {
                    return try fake.failure("invalid_input", "Enter a new passphrase of at least 12 characters two times.")
                }
                guard fake.syntheticVaultMatches(current) else {
                    return try fake.failure("wrong_passphrase", "The current passphrase is incorrect.")
                }
                fake.changeSyntheticPassphrase(to: new)
                fake.emit(topics: ["settings"])
                return try fake.success(EmptyResult())
            },
            "bouncer_stop": { fake, _ in
                state.withLock { $0.setBouncer(false) }
                fake.emit(topics: ["settings"])
                return try fake.success(EmptyResult())
            },
            "bouncer_start": { fake, _ in
                state.withLock { $0.setBouncer(true) }
                fake.emit(topics: ["settings"])
                return try fake.success(EmptyResult())
            },
            "bouncer_install_info": { fake, _ in
                try fake.success(state.withLock { $0.installInfo() })
            },
            "bouncer_install": { fake, _ in
                if let space = state.withLock({ $0.installInfo().spaceProblem }) {
                    return try fake.failure("unavailable", space)
                }
                state.withLock { $0.setInstall(.installing) }
                fake.emit(topics: ["settings"])
                return try fake.success(EmptyResult())
            },
            "bouncer_cancel_install": { fake, _ in
                state.withLock { $0.setInstall(.idle) }
                fake.emit(topics: ["settings"])
                return try fake.success(EmptyResult())
            },
            "settings_take_restore": { fake, _ in try fake.success(SettingsRestorePath(path: nil)) },
            "backup": { fake, data in
                let request = try JSONDecoder().decode(SettingsRequest.self, from: data)
                guard let path = request.path, path.hasPrefix("/") else {
                    return try fake.failure("invalid_input", "Select an absolute file path.")
                }
                guard let backup = fake.syntheticBackup() else { return try lockedSettings(fake) }
                let inserted = state.withLock { $0.addBackup(backup, at: path) }
                fake.simulateAutoLock()
                fake.emit(topics: ["settings"])
                guard inserted else { return try fake.failure("exists", "A backup already exists at this path.") }
                return try fake.success(SettingsBackup(locked: true))
            },
            "restore": { fake, data in
                let request = try JSONDecoder().decode(SettingsRequest.self, from: data)
                let secret = try JSONDecoder().decode(FakeSettingsSecrets.self, from: data)
                guard let path = request.backup, let name = request.name, !name.isEmpty else {
                    return try fake.failure("invalid_input", "Select a backup and enter a name.")
                }
                guard let backup = state.withLock({ $0.backups[path] }) else {
                    return try fake.failure("not_a_backup", "Select an Apassy backup file.")
                }
                guard let passphrase = secret.passphrase, backup.matches(passphrase) else {
                    return try fake.failure("wrong_passphrase", "The passphrase is incorrect.")
                }
                guard let vault = fake.restoreSyntheticVault(backup, name: name) else {
                    return try fake.failure("exists", "A vault with that name already exists.")
                }
                fake.emit(topics: ["settings"])
                return try fake.success(RestoredVault(vault: .init(id: vault.path, name: vault.name), state: .locked))
            },
            "settings_notify": { fake, data in
                let request = try JSONDecoder().decode(SettingsRequest.self, from: data)
                if request.action == "allow" {
                    state.withLock { $0.notifications = .init(text: "On", detail: nil, canAllow: false, canOpen: false, canRefresh: false) }
                }
                fake.emit(topics: ["settings"])
                return try fake.success(EmptyResult())
            },
        ]
        return (handlers.merging(makeToolsHandlers()) { settings, _ in settings }, [
            "set_ask_touch_id": ownerGate, "backup": ownerGate, "tools_trust": ownerGate,
        ])
    }

    public func configureModelInstallPreview(_ progress: ModelInstallProgress.State, lowDisk: Bool = false) {
        let domain = Self.settingsDomain(installPreview: progress, lowDisk: lowDisk)
        for op in ["settings", "bouncer_install_info", "bouncer_install", "bouncer_cancel_install"] {
            if let handler = domain.handlers[op] { register(op: op, handler: handler) }
        }
    }

    public func queueRestorePreview(path: String) {
        let pending = Mutex<String?>(path)
        register(op: "settings_take_restore") { fake, _ in
            let path = pending.withLock { path in
                defer { path = nil }
                return path
            }
            return try fake.success(SettingsRestorePath(path: path))
        }
        emit(topics: ["tools"])
    }

    private static func lockedSettings(_ fake: isolated FakeTransport) throws -> String {
        if fake.session.vault == nil { return try fake.failure("no_vault", "No vault is open.") }
        return try fake.failure("locked", "Unlock the vault first.")
    }

    static func settingsCheck(_ fake: isolated FakeTransport, title: String) async throws -> ContinuousClock.Instant? {
        var method = OwnerCheck.Method.touchID
        var failure: OwnerCheck.Failure?
        var retries = 0
        while !Task.isCancelled {
            let id = UUID().uuidString
            let (replies, reply) = AsyncStream<OwnerCheckOutcome>.makeStream()
            fake.registerOwnerCheckFinish(subject: "settings") { fake, data in
                let request = try JSONDecoder().decode(CoreRequest.self, from: data)
                guard request.checkID == id, let outcome = request.outcome else {
                    return try fake.failure("not_found", "The owner check ended.")
                }
                if outcome == .passphrase {
                    reply.yield(request.passphrase.map { fake.syntheticVaultMatches($0) } == true ? .passed : .failed)
                } else {
                    reply.yield(outcome)
                }
                reply.finish()
                return try fake.success(EmptyResult())
            }
            let check = OwnerCheck(
                checkID: id, attempt: 0, question: nil, method: method, title: title, reason: title,
                fresh: false, allowPassphrase: method == .touchID, error: failure, subject: "settings"
            )
            fake.emitOwnerCheck(.check(check))
            var iterator = replies.makeAsyncIterator()
            let outcome = await iterator.next()
            fake.emitOwnerCheck(.cancel(id))
            switch outcome {
            case .passed:
                return .now
            case .cancelled, nil:
                return nil
            case .failed where method == .passphrase:
                failure = .wrongPassphrase
            case .failed where retries < 2:
                retries += 1
                failure = .touchIDFailed
            default:
                method = .passphrase
                failure = nil
            }
        }
        return nil
    }
}

private struct FakeSettingsSecrets: Decodable {
    let passphrase: String?
    let current: String?
    let new: String?
    let repeated: String?

    enum CodingKeys: String, CodingKey {
        case passphrase, current, new
        case repeated = "repeat"
    }
}

private struct FakeSettings: Sendable {
    var lowDisk = false
    var security = SettingsSnapshot.Security(
        touchIDUnlock: .init(available: true, on: false),
        lockAfter: .init(value: "never", storable: true, options: [
            .init(code: "never", label: "Never"), .init(code: "15m", label: "15 minutes"),
            .init(code: "1h", label: "1 hour"), .init(code: "4h", label: "4 hours"),
            .init(code: "session", label: "When the Mac locks or sleeps"),
        ]),
        askTouchID: .init(value: "every_time", storable: true, options: [
            .init(code: "every_time", label: "Every time"), .init(code: "1m", label: "1 minute"),
            .init(code: "5m", label: "5 minutes"), .init(code: "15m", label: "15 minutes"),
            .init(code: "1h", label: "1 hour"), .init(code: "until_lock", label: "Until the Mac locks"),
        ])
    )
    var approvals = SettingsSnapshot.Approvals(
        state: .ready, text: "Ready", canStop: true, canStart: false,
        today: .init(byApassy: 14, asked: 3, failed: 0),
        reasons: [.init(text: "First time in this project.", count: 2)],
        learning: .init(active: 4, learning: 2),
        alwaysAsks: "Production asks the first time in each project, then Apassy checks each run. Deleting asks every time.",
        install: .init(state: .idle)
    )
    var notifications = SettingsSnapshot.Notifications(
        text: "Permission required", detail: "Allow notifications for requests that need an answer.",
        canAllow: true, canOpen: false, canRefresh: true
    )
    var backups: [String: FakeTransport.SyntheticVaultBackup] = [:]
    var checkActive = false
    var lastCheck: (revision: UInt64, at: ContinuousClock.Instant)?

    mutating func beginCheck() -> Bool {
        guard !checkActive else { return false }
        checkActive = true
        return true
    }

    func canReuseCheck(revision: UInt64) -> Bool {
        guard let lastCheck, lastCheck.revision == revision else { return false }
        let elapsed = lastCheck.at.duration(to: .now)
        switch security.askTouchID.value {
        case "1m": return elapsed < .seconds(60)
        case "5m": return elapsed < .seconds(300)
        case "15m": return elapsed < .seconds(900)
        case "1h": return elapsed < .seconds(3600)
        case "until_lock": return true
        default: return false
        }
    }

    func validateProtected(_ request: SettingsRequest, session: Session) -> SettingsFailure? {
        if session.vault == nil { return .init(code: "no_vault", message: "No vault is open.") }
        if session.state != .unlocked { return .init(code: "locked", message: "Unlock the vault first.") }
        if request.op == "set_ask_touch_id" {
            guard security.askTouchID.options.contains(where: { $0.code == request.value }) else {
                return .init(code: "invalid_input", message: "The policy value is invalid.")
            }
            if security.askTouchID.value != request.old { return .init(code: "changed", message: "The setting changed.") }
        }
        return nil
    }

    func snapshot(session: Session) -> SettingsSnapshot {
        var security = self.security
        security.touchIDUnlock.on = session.touchIDUnlock
        var approvals = self.approvals
        let unlocked = session.state == .unlocked
        if !unlocked {
            approvals.today = nil
            approvals.reasons = nil
            approvals.learning = nil
        }
        let vault: SettingsSnapshot.Vault? = unlocked ? session.vault.map { .init(name: $0.name, canBackUp: true) } : nil
        return SettingsSnapshot(security: security, approvals: approvals, vault: vault, notifications: notifications)
    }

    mutating func setLockAfter(_ value: String?) -> Bool {
        guard let value, security.lockAfter.options.contains(where: { $0.code == value }) else { return false }
        security.lockAfter.value = value
        return true
    }

    mutating func setInstall(_ progress: ModelInstallProgress.State) {
        switch progress {
        case .idle, .installing, .cancelling, .failed:
            approvals.state = .notInstalled
            approvals.text = "Cannot start"
            approvals.canStop = false
            approvals.canStart = false
        case .done:
            setBouncer(false)
        }
        approvals.install = switch progress {
        case .installing: .init(state: progress, step: 4, total: 4, label: "Downloading the model weights")
        case .failed: .init(state: progress, reason: "Apassy could not download the model weights.")
        default: .init(state: progress)
        }
    }

    func installInfo() -> ModelInstallInfo {
        let state = approvals.install?.state
        let available: Int64 = lowDisk ? 1_200_000_000 : 32_000_000_000
        let space = lowDisk ? "Apassy needs 4 GB of free space. This Mac has 1.2 GB." : nil
        return ModelInstallInfo(
            canInstall: space == nil && (state == .failed || (state == .idle && approvals.state == .notInstalled)),
            downloadBytes: 800_000_000,
            neededBytes: state == .failed || state == .done ? 1_000_000_000 : 4_000_000_000,
            weightsOnly: state == .failed || state == .done, availableBytes: available,
            spaceProblem: space,
            log: state == .idle ? nil : "/fake/logs/bouncer-install.log", detail: nil,
            installed: state == .done ? .init(name: "Laya base model", bytes: 798_000_000) : nil
        )
    }

    mutating func setBouncer(_ on: Bool) {
        approvals.state = on ? .ready : .stopped
        approvals.text = on ? "Ready" : "Not running"
        approvals.canStart = !on
        approvals.canStop = on
    }

    mutating func addBackup(_ backup: FakeTransport.SyntheticVaultBackup, at path: String) -> Bool {
        guard backups[path] == nil else { return false }
        backups[path] = backup
        return true
    }
}
