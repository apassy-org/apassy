import Foundation
import Observation

@MainActor @Observable
public final class DeviceFlowCheck: OwnerCheckHandling {
    public private(set) var ownerCheck: OwnerCheck?
    public private(set) var isSending = false
    public private(set) var message: String?
    @ObservationIgnored private let core: MacCore
    @ObservationIgnored private var lease: TouchCheckLease?

    init(core: MacCore) { self.core = core }

    func receive(_ event: OwnerCheckEvent, accepts: Bool) async {
        switch event {
        case .check(let check):
            guard accepts else {
                try? await core.ownerCheckFinish(check.checkID, outcome: .cancelled)
                return
            }
            clear()
            message = nil
            ownerCheck = check
        case .cancel(let id):
            if ownerCheck?.checkID == id { clear() }
        }
    }

    public func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool {
        guard ownerCheck?.checkID == checkID, ownerCheck?.method == .touchID else {
            lease.invalidate()
            return false
        }
        if self.lease !== lease { self.lease?.invalidate() }
        self.lease = lease
        return true
    }

    public func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async {
        guard ownerCheck?.method == .touchID, outcome != .passphrase else { return }
        await finish(id, outcome: outcome)
    }

    public func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async {
        guard ownerCheck?.method == .passphrase, ownerCheck?.allowPassphrase == true else { return }
        await finish(checkID, outcome: .passphrase, passphrase: passphrase)
    }

    public func usePassphrase(checkID: String?) async {
        guard let checkID, ownerCheck?.allowPassphrase == true else { return }
        await finish(checkID, outcome: .usePassphrase)
    }

    public func cancel(checkID: String?) async {
        guard let checkID else { return }
        await finish(checkID, outcome: .cancelled)
    }

    func end() {
        let id = ownerCheck?.checkID
        clear()
        if let id { Task { [core] in try? await core.ownerCheckFinish(id, outcome: .cancelled) } }
    }

    private func finish(_ id: String, outcome: OwnerCheckOutcome, passphrase: VaultPassphrase? = nil) async {
        guard ownerCheck?.checkID == id, !isSending else { return }
        // Keep the check visible until Rust accepts the answer.
        isSending = true
        defer { isSending = false }
        do {
            try await core.ownerCheckFinish(id, outcome: outcome, passphrase: passphrase)
            if ownerCheck?.checkID == id { clear() }
        } catch {
            if ownerCheck?.checkID == id { message = "Apassy could not complete the owner check." }
        }
    }

    private func clear() {
        ownerCheck = nil
        lease?.invalidate()
        lease = nil
    }
}

// Render external names and messages on one line. Remove formatting controls
// such as bidirectional overrides before inserting the value into UI text.
public func deviceDisplayText(_ value: String) -> String {
    String(value.unicodeScalars.map { scalar in
        if CharacterSet.newlines.contains(scalar) { return " " }
        if scalar.properties.generalCategory == .control || scalar.properties.generalCategory == .format { return "" }
        return String(scalar)
    }.joined().prefix(400))
}

extension DevicesFailure {
    static func from(_ error: any Error) -> Self {
        if let failure = error as? Self { return failure }
        if let account = error as? AccountSyncError {
            // Keep the account code: the device sheets decide by it (`AccountFailure`), never by the text.
            return .init(code: account.code, message: AccountFailure.text(code: account.code, text: account.text))
        }
        if let core = error as? CoreError {
            return .init(code: core == .cancelled ? "cancelled" : "internal", message: core.userMessage)
        }
        return .init(code: "internal", message: "Apassy could not complete the request.")
    }

    var displayMessage: String { deviceDisplayText(message) }
}
