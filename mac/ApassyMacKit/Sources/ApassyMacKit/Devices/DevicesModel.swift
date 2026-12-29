import Foundation
import Observation

@MainActor @Observable
public final class DevicesModel: OwnerCheckHandling {
    public let syncControls: SyncModel
    public let openVault: OpenVaultModel
    public let requests: DeviceRequestsModel

    public private(set) var devices: DevicesSnapshot?
    public private(set) var sync: VaultSyncSnapshot?
    public private(set) var devicesFailure: DevicesFailure?
    public private(set) var syncFailure: DevicesFailure?
    public private(set) var pairFailure: DevicesFailure?
    public private(set) var removing = false
    public private(set) var syncAction: String?
    public private(set) var pairing: PairingMachine?
    public private(set) var pairBusy = false
    /// A new code is on its way. For the route of this Mac it can take a minute after the owner check.
    public private(set) var issuingCode = false
    public private(set) var ownerCheck: OwnerCheck?
    public private(set) var isSending = false
    public var message: String? { pairFailure?.message }
    public var isClosingPairing: Bool { closeRequested }
    /// This Mac cannot serve the iPhone, and the owner can take the relay instead.
    public var offersRelay: Bool {
        pairing?.route == .thisMac && pairFailure?.relayHelps == true && devices?.choices.routes.contains(.relay) == true
    }

    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private var checkReader: Task<Void, Never>?
    @ObservationIgnored private var devicesReload: Task<Void, Never>?
    @ObservationIgnored private var syncReload: Task<Void, Never>?
    @ObservationIgnored private var touchLease: TouchCheckLease?
    @ObservationIgnored private var devicesVisible = false
    @ObservationIgnored private var syncVisible = false
    @ObservationIgnored private var deviceRead = 0
    @ObservationIgnored private var syncRead = 0
    @ObservationIgnored private var pairRead = 0
    /// The unlock that the steps of `requests` belong to.
    @ObservationIgnored private var unlock: (path: String?, id: String)?
    @ObservationIgnored private var unlockKnown = false
    @ObservationIgnored private var sessionRead = 0
    /// The last read of the session. Each read of the list comes after it.
    @ObservationIgnored private var sessionCheck: Task<Void, Never>?
    private var closeRequested = false
    /// The owner chose another route while a pairing action ran. The new route starts after it.
    @ObservationIgnored private var routeChanged = false
    /// The session of the earlier route. It ends before the new route starts.
    @ObservationIgnored private var replacedPairing: String?
    @ObservationIgnored private var waitCancelled = false
    @ObservationIgnored private var expectsOwnerCheck = false

    public init(core: MacCore) {
        self.core = core
        syncControls = SyncModel(core: core)
        openVault = OpenVaultModel(core: core)
        requests = DeviceRequestsModel(core: core)
        requests.reload = { [weak self] in await self?.loadDevices() }
    }

    public func start() {
        guard checkReader == nil else { return }
        Task { [weak self] in
            guard let self else { return }
            await self.checkSession(ends: false)
            await self.openVault.probe()
            await self.syncControls.reload()
        }
        checkReader = Task { [weak self, checks = core.ownerChecks] in
            for await json in checks {
                guard let self, !Task.isCancelled else { return }
                if let event = try? JSONDecoder().decode(OwnerCheckEvent.self, from: Data(json.utf8)) {
                    await self.handle(event)
                }
            }
        }
    }

    public func stop() {
        devicesReload?.cancel()
        syncReload?.cancel()
        checkReader?.cancel()
        checkReader = nil
        clearCheck()
        syncControls.hideControls()
        openVault.close()
        requests.endSession()
    }

    public func prepareToLock() {
        openVault.close()
        requests.endSession()
        syncControls.prepareToLock()
        if pairing != nil {
            closeRequested = true
            Task { await closePairing() }
        }
    }

    public func receive(_ event: CoreEvent) {
        syncControls.receive(event)
        openVault.receive(event)
        let sessionChanged = event.topics.contains("session")
        if sessionChanged { sessionCheck = Task { [weak self] in await self?.checkSession() } }
        // The asks and the state of this Mac also depend on the account.
        if sessionChanged || event.topics.contains("devices") || event.topics.contains("connect") {
            if closeRequested, !pairBusy {
                // A close changes core state and must finish even if another event arrives.
                Task { [weak self] in await self?.closePairing() }
            }
            if devicesVisible {
                if sessionChanged {
                    devices = nil
                    deviceRead += 1
                }
                devicesReload?.cancel()
                devicesReload = Task { [weak self] in
                    guard let self, !Task.isCancelled else { return }
                    await self.refreshPairing()
                    guard self.devicesVisible, !Task.isCancelled else { return }
                    await self.loadDevices()
                }
            }
        }
        if syncVisible, sessionChanged || event.topics.contains("sync") {
            if sessionChanged {
                sync = nil
                syncRead += 1
            }
            syncReload?.cancel()
            syncReload = Task { [weak self] in
                guard !Task.isCancelled else { return }
                await self?.loadSync()
            }
        }
    }

    /// The core sends `session` also without a lock: for the Touch ID setting, or to show the window.
    /// Only a lock, another vault, or a new unlock ends the step of a device and closes its sheet. A lock
    /// and an unlock can come as one event: the `unlock_id` of the session shows them.
    /// `ends`: false for the first read, before any step.
    private func checkSession(ends: Bool = true) async {
        sessionRead += 1
        let read = sessionRead
        let mark = try? await core.sessionMark()
        guard read == sessionRead else { return }
        let now = mark.flatMap { mark in
            mark.state == "unlocked" ? mark.unlockID.map { (path: mark.vault?.path, id: $0) } : nil
        }
        if ends, now == nil || (unlockKnown && (now?.id != unlock?.id || now?.path != unlock?.path)) {
            requests.endSession()
            if pairing != nil { Task { await closePairing() } }
        }
        unlock = now
        unlockKnown = true
    }

    public func showDevices() async {
        devicesVisible = true
        await loadDevices()
    }

    public func hideDevices() async {
        devicesVisible = false
        devicesReload?.cancel()
        deviceRead += 1
        requests.dismiss()
        await closePairing()
    }

    public func loadDevices() async {
        // The end of a session clears the state of this Mac: read it after that.
        await sessionCheck?.value
        if devices == nil { devicesFailure = nil }
        deviceRead += 1
        let read = deviceRead
        do {
            let result: DevicesSnapshot = try await core.devicesReply(.init(op: "devices"))
            guard read == deviceRead, !Task.isCancelled else { return }
            devices = result
            await requests.loadHere(isCurrent: { read == self.deviceRead })
        } catch {
            if read == deviceRead, !Task.isCancelled, let failure = Self.failure(error) {
                devices = nil
                devicesFailure = failure
            }
        }
    }

    public func showSync() async {
        syncVisible = true
        await loadSync()
        await syncControls.showControls()
    }

    public func hideSync() {
        syncVisible = false
        syncControls.hideControls()
        syncReload?.cancel()
        syncRead += 1
    }

    public func loadSync() async {
        if sync == nil { syncFailure = nil }
        syncRead += 1
        let read = syncRead
        do {
            let result: VaultSyncSnapshot = try await core.devicesReply(.init(op: "sync"))
            if read == syncRead, !Task.isCancelled { sync = result }
        } catch {
            if read == syncRead, !Task.isCancelled, let failure = Self.failure(error) {
                sync = nil
                syncFailure = failure
            }
        }
    }

    /// Starts the node of this Mac again for the paired devices.
    public func retryThisMac() async {
        devicesFailure = nil
        do {
            let _: EmptyResult = try await core.devicesReply(.init(op: "remote_retry"))
        } catch {
            devicesFailure = Self.failure(error)
        }
        await loadDevices()
    }

    public func clearDevicesFeedback() { devicesFailure = nil }
    public func clearSyncFeedback() { syncFailure = nil }

    public func remove(_ rows: [DeviceRow], watches: [DeviceRow] = []) async {
        guard !removing, !rows.isEmpty else { return }
        removing = true
        devicesFailure = nil
        defer { removing = false }
        var failures: [String] = []
        for row in rows {
            do {
                let _: EmptyResult = try await core.devicesReply(.init(
                    op: "device_remove", id: row.id, watches: watches.map(\.id)
                ))
            } catch {
                if let failure = Self.failure(error) { failures.append("\(row.name) — \(failure.message)") }
            }
        }
        if !failures.isEmpty { devicesFailure = .init(code: "device_remove", message: failures.joined(separator: "\n")) }
        await loadDevices()
    }

    public func syncNow(_ vault: String) async {
        await runSync(.init(op: "sync_now", vault: vault))
    }

    public func syncPassphrase(_ vault: String, passphrase: VaultPassphrase) async -> Bool {
        await runSync(.init(op: "sync_passphrase", vault: vault), passphrase: passphrase)
    }

    @discardableResult
    private func runSync(_ request: DevicesRequest, passphrase: VaultPassphrase? = nil) async -> Bool {
        guard syncAction == nil else { return false }
        let revision = syncControls.sessionRevision
        syncAction = request.vault
        syncFailure = nil
        defer { syncAction = nil }
        do {
            let _: EmptyResult = try await core.devicesReply(request, passphrase: passphrase)
            guard revision == syncControls.sessionRevision else { return false }
            await loadSync()
            return revision == syncControls.sessionRevision
        } catch {
            if revision == syncControls.sessionRevision { syncFailure = Self.failure(error) }
            return false
        }
    }

    /// `route`: for an iPhone only. Nil takes the route of the present team, else the first one.
    public func startPairing(_ kind: PairKind, route: PairRoute? = nil) async {
        guard pairing == nil else { return }
        start()
        let machine = PairingMachine(
            kind: kind, route: kind == .iphone ? route ?? devices?.choices.defaultRoute : nil
        )
        pairing = machine
        await issueCode(Self.startRequest(machine))
    }

    /// Ends the code of the present route, then asks for one of `route`.
    public func choosePairRoute(_ route: PairRoute) async {
        guard let pairing, pairing.kind == .iphone, pairing.route != route, !closeRequested,
              devices?.choices.routes.contains(route) == true else { return }
        switch pairing.step(at: .now) {
        case nil, .code, .expired: break
        default: return
        }
        replacedPairing = pairing.started?.pairing ?? replacedPairing
        let machine = PairingMachine(kind: .iphone, route: route)
        self.pairing = machine
        pairFailure = nil
        pairRead += 1
        guard !pairBusy else {
            routeChanged = true
            if let id = ownerCheck?.checkID { await cancel(checkID: id) }
            await cancelPairWait()
            return
        }
        await issueCode(Self.startRequest(machine))
    }

    public func newPairingCode() async {
        guard let pairing else { return }
        if let id = pairing.started?.pairing, pairing.step != .failed {
            await issueCode(.init(op: "pair_new_code", pairing: id))
        } else {
            await issueCode(Self.startRequest(pairing))
        }
    }

    private static func startRequest(_ pairing: PairingMachine) -> DevicesRequest {
        .init(op: "pair_start", kind: pairing.kind, route: pairing.route)
    }

    private func issueCode(_ request: DevicesRequest) async {
        guard beginPairAction(expectsCheck: request.op == "pair_start") else { return }
        pairRead += 1
        let ready = await endReplacedPairing()
        if ready, !closeRequested, !routeChanged { await requestCode(request) }
        await finishPairAction()
    }

    private func requestCode(_ request: DevicesRequest) async {
        issuingCode = true
        waitCancelled = false
        defer { issuingCode = false }
        do {
            let started: PairStarted = try await core.devicesReply(request)
            if routeChanged { replacedPairing = started.pairing } else { pairing?.begin(started) }
        } catch {
            guard !routeChanged else { return }
            pairFailure = Self.failure(error)
            if pairFailure?.code == "changed", request.op == "pair_new_code" { resetPairing() }
        }
    }

    /// False: the core still uses the session. It keeps its ID, and the next try ends it.
    private func endReplacedPairing() async -> Bool {
        guard let id = replacedPairing else { return true }
        do {
            let _: EmptyResult = try await core.devicesReply(.init(op: "pair_cancel", pairing: id))
        } catch {
            if let failure = Self.failure(error), failure.code == "busy" {
                pairFailure = failure
                return false
            }
        }
        replacedPairing = nil
        return true
    }

    /// Stops a code request that waits for this Mac. The request then answers `cancelled`.
    private func cancelPairWait() async {
        guard issuingCode, !waitCancelled else { return }
        waitCancelled = true
        let _: EmptyResult? = try? await core.devicesReply(.init(op: "pair_cancel"))
    }

    /// Forgets the session and keeps what the owner chose.
    private func resetPairing() {
        if let current = pairing { pairing = PairingMachine(kind: current.kind, route: current.route) }
    }

    public func refreshPairing() async {
        guard let id = pairing?.started?.pairing, !closeRequested, !issuingCode else { return }
        pairRead += 1
        let read = pairRead
        do {
            let status: PairStatus = try await core.devicesReply(.init(op: "pair_status", pairing: id))
            if read == pairRead, !Task.isCancelled { pairing?.update(status, for: id) }
        } catch {
            guard read == pairRead, !Task.isCancelled, let failure = Self.failure(error) else { return }
            if failure.code == "changed" || failure.code == "locked" || failure.code == "no_vault" {
                resetPairing()
            }
            pairFailure = failure
        }
    }

    public func pairingCode<Result: Sendable>(
        _ id: String, render: @escaping @Sendable (UnsafeBufferPointer<UInt8>) throws -> Result
    ) async -> Result? {
        guard pairing?.started?.pairing == id, pairing?.step(at: .now) == .code else { return nil }
        do {
            let reply = try await core.callSecret(PairCodeRequest(pairing: id).bytes())
            let worker = Task.detached(priority: .userInitiated) {
                try PairCodeWire.withLinkBytes(reply) { bytes in
                    try Task.checkCancellation()
                    return try render(bytes)
                }
            }
            let result = try await withTaskCancellationHandler {
                try await worker.value
            } onCancel: {
                worker.cancel()
            }
            guard !Task.isCancelled, pairing?.started?.pairing == id,
                  pairing?.step(at: .now) == .code else { return nil }
            return result
        } catch {
            guard let failure = Self.failure(error) else { return nil }
            await refreshPairing()
            if pairing?.started?.pairing == id, pairing?.step(at: .now) == .code {
                pairFailure = failure
            }
            return nil
        }
    }

    public func confirmPairing() async { await answerPairing("pair_confirm") }
    public func refusePairing() async { await answerPairing("pair_refuse") }

    private func answerPairing(_ op: String) async {
        guard let pairing, let id = pairing.started?.pairing, pairing.step(at: .now) == .words,
              pairing.status?.words.count == 6, beginPairAction(expectsCheck: op == "pair_confirm") else { return }
        do {
            let _: EmptyResult = try await core.devicesReply(.init(op: op, pairing: id))
        } catch {
            pairFailure = Self.failure(error)
        }
        await finishPairAction()
    }

    public func closePairing() async {
        guard pairing != nil else { return }
        closeRequested = true
        // Reject checks emitted after the window closes, even if the request has no session ID yet.
        if let id = ownerCheck?.checkID { await cancel(checkID: id) }
        guard !pairBusy else {
            await cancelPairWait()
            return
        }
        pairBusy = true
        defer { pairBusy = false }
        if let id = pairing?.started?.pairing ?? replacedPairing {
            do {
                let _: EmptyResult = try await core.devicesReply(.init(op: "pair_cancel", pairing: id))
            } catch {
                if let failure = Self.failure(error), failure.code == "busy" {
                    pairFailure = failure
                    return
                }
            }
        }
        pairRead += 1
        pairing = nil
        replacedPairing = nil
        pairFailure = nil
        routeChanged = false
        closeRequested = false
    }

    private func beginPairAction(expectsCheck: Bool) -> Bool {
        guard !pairBusy, !closeRequested else { return false }
        pairBusy = true
        pairFailure = nil
        expectsOwnerCheck = expectsCheck
        return true
    }

    private func finishPairAction() async {
        expectsOwnerCheck = false
        clearCheck()
        if !closeRequested, !routeChanged { await refreshPairing() }
        pairBusy = false
        if closeRequested {
            await closePairing()
        } else if routeChanged {
            routeChanged = false
            if let pairing { await issueCode(Self.startRequest(pairing)) }
        }
    }

    private static func failure(_ error: any Error) -> DevicesFailure? {
        if let failure = error as? DevicesFailure { return failure.code == "cancelled" ? nil : failure }
        if let error = error as? PairCodeFailure { return .init(code: error.code, message: error.message) }
        if (error as? CoreError) == .cancelled || error is CancellationError { return nil }
        return .init(code: "internal", message: "Apassy could not complete the request.")
    }

    private func handle(_ event: OwnerCheckEvent) async {
        switch event {
        case .check(let check) where check.subject == "sync":
            await syncControls.receiveCheck(event)
        case .check(let check) where check.subject == "open":
            await openVault.receiveCheck(event)
        case .cancel:
            await syncControls.receiveCheck(event)
            await openVault.receiveCheck(event)
            await requests.receiveCheck(event)
            if case .cancel(let id) = event, ownerCheck?.checkID == id { clearCheck() }
        case .check(let check) where check.subject == "devices" && requests.isRunning:
            // The core runs one step of the devices at a time, so this check is of the requests.
            await requests.receiveCheck(event)
        case .check(let check) where check.subject == "devices":
            guard expectsOwnerCheck, !closeRequested, !routeChanged else {
                try? await core.ownerCheckFinish(check.checkID, outcome: .cancelled)
                return
            }
            clearCheck()
            ownerCheck = check
        default:
            break
        }
    }

    public func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool {
        guard ownerCheck?.checkID == checkID, ownerCheck?.method == .touchID else {
            lease.invalidate()
            return false
        }
        if touchLease !== lease { touchLease?.invalidate() }
        touchLease = lease
        return true
    }

    public func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {
        guard ownerCheck?.method == .touchID, outcome != .passphrase else { return }
        await finishCheck(id, outcome: outcome)
    }

    public func usePassphrase(checkID: String?) async {
        guard let checkID, ownerCheck?.allowPassphrase == true else { return }
        await finishCheck(checkID, outcome: .usePassphrase)
    }

    public func cancel(checkID: String?) async {
        guard let checkID else { return }
        await finishCheck(checkID, outcome: .cancelled)
    }

    public func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {
        guard ownerCheck?.method == .passphrase else { return }
        await finishCheck(checkID, outcome: .passphrase, passphrase: passphrase)
    }

    private func finishCheck(_ id: String, outcome: OwnerCheckOutcome, passphrase: VaultPassphrase? = nil) async {
        guard ownerCheck?.checkID == id else { return }
        clearCheck()
        isSending = true
        defer { isSending = false }
        do {
            try await core.ownerCheckFinish(id, outcome: outcome, passphrase: passphrase)
        } catch {
            pairFailure = Self.failure(error)
        }
    }

    private func clearCheck() {
        ownerCheck = nil
        touchLease?.invalidate()
        touchLease = nil
    }
}
