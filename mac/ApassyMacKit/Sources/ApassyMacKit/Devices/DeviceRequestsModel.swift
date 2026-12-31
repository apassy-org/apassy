import Foundation
import Observation

/// The requests of the devices without a code (contract mac-core-v1 devices.md, `requests_*`).
///
/// A step that needs the owner has a sheet. The core runs one such step at a time and the step can
/// wait for a minute, so `isRunning` stays true until the core answers, also after its sheet closed.
@MainActor @Observable
public final class DeviceRequestsModel {
    public enum Step: Equatable, Identifiable, Sendable {
        case allow(DeviceAsk)
        case turnOn(DeviceRow)
        case move(DeviceMove)
        case askHere

        public var id: String {
            switch self {
            case .allow(let ask): "allow:\(ask.id)"
            case .turnOn(let row): "on:\(row.id)"
            case .move: "move"
            case .askHere: "here"
            }
        }

        var request: DevicesRequest {
            switch self {
            case .allow(let ask):
                // Exactly what the owner saw, never a value of a later read.
                .init(op: "requests_allow", ask: ask.id, fingerprint: ask.fingerprint, revision: ask.revision)
            case .turnOn(let row): .init(op: "requests_set", id: row.id, on: true)
            case .move: .init(op: "requests_move")
            case .askHere: .init(op: "requests_ask")
            }
        }
    }

    public let check: DeviceFlowCheck
    /// The step that the sheet shows.
    public private(set) var sheet: Step?
    /// The core works on a step. Its sheet can be closed already.
    public private(set) var isRunning = false
    public private(set) var isCancelling = false
    /// Why the step of the sheet failed.
    public private(set) var failure: DevicesFailure?
    /// Why an action of the list failed.
    public private(set) var listFailure: DevicesFailure?
    /// The rows and asks whose action has no answer yet.
    public private(set) var pending: Set<String> = []
    /// Nil: not known, for example with a core that does not know the operation.
    public private(set) var here: RequestsHere?

    /// Reads the list of the pane again.
    @ObservationIgnored var reload: @MainActor () async -> Void = {}

    @ObservationIgnored private let core: MacCore
    /// Changes when a sheet opens or closes and at each end of the vault session.
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var session = 0

    init(core: MacCore) {
        self.core = core
        check = DeviceFlowCheck(core: core)
    }

    // MARK: The sheet

    public func present(_ step: Step) {
        guard sheet == nil else { return }
        if case .move(let move) = step, !move.ready { return }
        generation += 1
        failure = nil
        listFailure = nil
        sheet = step
    }

    /// Closes the sheet. A step that runs ends in the background.
    public func dismiss() {
        guard sheet != nil || isRunning else { return }
        generation += 1
        sheet = nil
        failure = nil
        cancel()
    }

    /// Runs the step that the owner read in the sheet.
    public func confirm() async {
        guard let step = sheet, !isRunning else { return }
        isRunning = true
        isCancelling = false
        failure = nil
        let mine = generation
        defer {
            isRunning = false
            isCancelling = false
            check.end()
        }
        // The ask of this ID can have other keys or another name by now. The core refuses it then too;
        // here it ends before the core asks Apassy Connect. The owner must choose the new row again.
        let snapshot: DevicesSnapshot
        do {
            snapshot = try await core.devicesReply(.init(op: "devices"))
        } catch {
            if mine == generation, !isCancelling { failure = .from(error) }
            return
        }
        guard mine == generation, !isCancelling else { return }
        guard Self.isCurrent(step, in: snapshot) else {
            failure = .init(code: "changed", message: "")
            await reload()
            return
        }
        do {
            let _: EmptyResult = try await core.devicesReply(step.request)
        } catch {
            if mine == generation {
                let failed = DevicesFailure.from(error)
                if failed.code != "cancelled" { failure = failed }
            }
            await reload()
            return
        }
        await reload()
        if mine == generation {
            generation += 1
            sheet = nil
        }
    }

    /// Ends the step that waits for the owner, Apassy Connect, or this Mac.
    public func cancel() {
        guard isRunning, !isCancelling else { return }
        isCancelling = true
        // A cancel that arrives before the step has no effect in the core. The step then asks the
        // owner, and `receiveCheck` refuses that check.
        check.end()
        Task { [core] in
            let _: EmptyResult? = try? await core.devicesReply(.init(op: "requests_cancel"))
        }
    }

    /// A lock, another vault, or the end of the app.
    func endSession() {
        session += 1
        dismiss()
        listFailure = nil
        pending = []
        here = nil
    }

    static func isCurrent(_ step: Step, in snapshot: DevicesSnapshot) -> Bool {
        switch step {
        case .allow(let ask): snapshot.asks?.contains { $0.isSameAsk(as: ask) } == true
        // The time of the last contact can change; the device behind the ID does not.
        case .turnOn(let row): snapshot.devices.contains { $0.id == row.id && $0.name == row.name && $0.requests == .off }
        case .move: snapshot.move?.ready == true
        case .askHere: true
        }
    }

    func receiveCheck(_ event: OwnerCheckEvent) async {
        await check.receive(event, accepts: isRunning && !isCancelling && sheet != nil)
    }

    // MARK: Actions without a check

    /// Off takes effect at once and keeps the device paired.
    public func turnOff(_ row: DeviceRow) async {
        guard row.requests == .on else { return }
        await act(row.id, .init(op: "requests_set", id: row.id, on: false))
    }

    public func refuse(_ ask: DeviceAsk) async {
        await act(ask.id, .init(op: "requests_refuse", ask: ask.id))
    }

    /// Takes back the ask of this Mac. The other Mac can have allowed it first, and that wins: the answer
    /// of the core says nothing about it, so `act` reads the state again and `here` is never guessed.
    public func cancelAsk() async {
        await act("this", .init(op: "requests_ask_cancel"))
    }

    private func act(_ id: String, _ request: DevicesRequest) async {
        guard !isRunning, pending.insert(id).inserted else { return }
        listFailure = nil
        let mine = session
        do {
            let _: EmptyResult = try await core.devicesReply(request)
        } catch {
            let failed = DevicesFailure.from(error)
            if mine == session, failed.code != "cancelled" { listFailure = failed }
        }
        guard mine == session else { return }
        await reload()
        if mine == session { pending.remove(id) }
    }

    /// `isCurrent`: no newer read of the list started meanwhile.
    func loadHere(isCurrent: () -> Bool) async {
        let mine = session
        let result: RequestsHere? = try? await core.devicesReply(.init(op: "requests_here"))
        guard mine == session, isCurrent(), !Task.isCancelled else { return }
        here = result
    }
}
