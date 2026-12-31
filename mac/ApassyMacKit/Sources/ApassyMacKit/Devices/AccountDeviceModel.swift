import Foundation
import Observation

/// The device that an account code adds. The code is the same for both; only the words differ.
public enum AccountDeviceTarget: String, CaseIterable, Sendable {
    case iphone, computer

    public var title: String {
        switch self {
        case .iphone: "Add an iPhone to Connect"
        case .computer: "Add a Computer to Connect"
        }
    }

    public var icon: String {
        switch self {
        case .iphone: "smartphone"
        case .computer: "laptop"
        }
    }

    public var instruction: String {
        switch self {
        case .iphone: "On the iPhone, open Settings › Apassy Connect and scan this code."
        case .computer: "On the other computer, choose Add This Mac to an Account and enter this code."
        }
    }

    public var codeLabel: String {
        switch self {
        case .iphone: "Code to scan on the iPhone"
        case .computer: "Code to scan on the other computer"
        }
    }

    public var failure: String {
        switch self {
        case .iphone: "Apassy could not add this iPhone."
        case .computer: "Apassy could not add this computer."
        }
    }

    /// What the join alone does not do. Nil: nothing is missing.
    public var nextStep: String? {
        switch self {
        case .iphone: "For requests, open the vault on the iPhone and turn on requests there. Then allow it in Settings › Devices on your Mac."
        case .computer: nil
        }
    }

    public func done(_ name: String?) -> String {
        let device = name.map { "“\($0)”" }
        return switch self {
        case .iphone: "\(device ?? "The iPhone") was added to your account."
        case .computer: "\(device ?? "The device") was added. It can now use your synced vaults."
        }
    }
}

@MainActor @Observable
public final class AccountDeviceModel {
    public private(set) var attempt: UInt64?
    /// The sentence of a failed start, chosen by the error code (`AccountFailure`).
    public private(set) var error: String?
    /// The code of a failed start, or `nil`.
    public private(set) var errorCode: String?
    public private(set) var busy = false

    @ObservationIgnored private var startTask: Task<Void, Never>?
    @ObservationIgnored private var account: (any AccountDevices)?
    @ObservationIgnored private var closings = 0

    public init() {}

    public func flow(_ account: any AccountDevices) -> AccountFlow? {
        guard let attempt, account.deviceFlow?.attempt == attempt else { return nil }
        return account.deviceFlow
    }

    /// An account action that waits until the owner closes the open payment page.
    public enum PaymentWait: Equatable {
        case link
        case removal(AccountDevice)
    }

    /// Set while "A payment page is open. Close it first?" waits for an answer.
    public private(set) var paymentWait: PaymentWait?

    /// The action that this sheet started, until the sheet closes.
    @ObservationIgnored private var started: PaymentWait?

    /// An owner check belongs to this sheet only for its own attempt. Before the attempt
    /// returns, only a check of a device flow of the same kind (link or remove) counts.
    public func owns(_ check: OwnerCheck, account: any AccountDevices) -> Bool {
        if let attempt { return check.attempt == attempt }
        guard busy, let started, let flow = account.deviceFlow, flow.attempt == check.attempt else { return false }
        switch started {
        case .link: return flow.kind == "link"
        case .removal: return flow.kind == "remove"
        }
    }

    public func startLink(using account: any AccountDevices) {
        guard account.paymentFlow == nil else { return wait(.link) }
        start(.link, using: account) { try await account.link() }
    }

    public func startRemoval(_ device: AccountDevice, using account: any AccountDevices) {
        guard !device.this, device.removable, account.snapshot?.state == "open",
              account.devices.contains(where: { $0 == device }) else { return }
        guard account.paymentFlow == nil else { return wait(.removal(device)) }
        start(.removal(device), using: account) { try await account.remove(device: device.id) }
    }

    /// The owner chose "Stop Waiting for the Payment": end the payment, then start the action that waited.
    public func closePaymentAndContinue(using account: any AccountDevices) async {
        guard let waiting = paymentWait, !busy, attempt == nil else { return }
        paymentWait = nil
        busy = true
        let generation = closings
        await account.endPayment()
        // The sheet can close while the payment ends: then nothing starts.
        guard generation == closings else { return }
        busy = false
        guard account.paymentFlow == nil else {
            // The core still waits for the payment: keep the question and say why.
            paymentWait = waiting
            error = "Apassy could not stop waiting for the payment. Try again."
            return
        }
        switch waiting {
        case .link: startLink(using: account)
        case .removal(let device): startRemoval(device, using: account)
        }
    }

    public func keepPayment() { paymentWait = nil }

    /// The one sentence that the sheet shows for its own attempt, chosen by code, or `nil`.
    /// A failed start comes first, then the error of the flow, then a message of the account's owner check.
    public func failureText(_ account: any AccountDevices, action: AccountDeviceAction) -> String? {
        if let error { return error }
        guard let flow = flow(account) else { return nil }
        if let failure = flow.error {
            return AccountFailure.text(device: action, code: failure.code, text: failure.text)
        }
        if let message = account.message { return message }
        return account.deviceErrorCode.map { AccountFailure.text(device: action, code: $0, text: nil) }
    }

    private func fail(_ error: any Error, action: PaymentWait) {
        let code: String = if (error as? CoreError) == .cancelled { "cancelled" } else { ConnectModel.code(for: error) }
        let device: AccountDeviceAction = if case .link = action { .link } else { .remove }
        errorCode = code
        self.error = AccountFailure.text(device: device, code: code, text: ConnectModel.text(for: error))
    }

    private func wait(_ action: PaymentWait) {
        guard !busy, attempt == nil else { return }
        error = nil
        errorCode = nil
        paymentWait = action
    }

    private func start(_ action: PaymentWait, using account: any AccountDevices, _ operation: @escaping @MainActor () async throws -> UInt64) {
        guard !busy, attempt == nil else { return }
        self.account = account
        started = action
        busy = true
        error = nil
        errorCode = nil
        startTask = Task { [weak self] in
            do {
                let id = try await operation()
                guard let self, !Task.isCancelled else {
                    account.endDeviceFlow(attempt: id)
                    return
                }
                self.attempt = id
            } catch let error as AccountSyncError where error.code == "payment_open" {
                // A payment page opened after the check: ask the same question as before the start.
                if !Task.isCancelled { self?.paymentWait = action }
            } catch {
                if !Task.isCancelled { self?.fail(error, action: action) }
            }
            if !Task.isCancelled { self?.busy = false }
        }
    }

    public func close() {
        closings += 1
        startTask?.cancel()
        startTask = nil
        if let attempt { account?.endDeviceFlow(attempt: attempt) }
        account = nil
        attempt = nil
        started = nil
        error = nil
        errorCode = nil
        paymentWait = nil
        busy = false
    }

    /// One row for one device. Only the IDs of the core join a row with a device of the account
    /// (`account_device`, or the ID of a standalone account row), never a name. An Apple Watch has no
    /// account device. A device that asks shows as its ask, so it gets no second row here.
    public static func rows(
        _ existing: [DeviceRow], asks: [DeviceAsk] = [], account: any AccountDevices
    ) -> [AccountDeviceRow] {
        let snapshot = DevicesSnapshot(devices: existing, canAdd: false, addNote: nil, asks: asks)
        let devices = Dictionary(account.devices.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let current = account.devices.first(where: { $0.this })
        var linked = snapshot.askingAccountDevices
        var rows = snapshot.listed.map { row in
            let accountDevice: AccountDevice?
            if row.id.hasPrefix("account:") {
                accountDevice = devices[String(row.id.dropFirst("account:".count))]
            } else if row.id == "this", row.state == .thisMac {
                accountDevice = current
            } else if row.kind != .watch {
                accountDevice = row.accountDevice.flatMap { devices[$0] }
            } else {
                accountDevice = nil
            }
            if let accountDevice { linked.insert(accountDevice.id) }
            return AccountDeviceRow(existing: row, account: accountDevice)
        }
        rows.append(contentsOf: account.devices.filter { linked.insert($0.id).inserted }.map {
            AccountDeviceRow(existing: nil, account: $0)
        })
        return rows
    }

    /// The account device of an ask that has no other row. Its ask must then offer the account removal.
    public static func device(
        of ask: DeviceAsk, in existing: [DeviceRow], account: any AccountDevices
    ) -> AccountDevice? {
        guard ask.kind != .watch, let id = ask.accountDevice,
              !existing.contains(where: { !$0.id.hasPrefix("account:") && $0.accountDevice == id }) else { return nil }
        return account.devices.first { $0.id == id }
    }
}

public struct AccountDeviceRow: Identifiable {
    public let existing: DeviceRow?
    public let account: AccountDevice?
    public var id: String { existing?.id ?? "account:\(account?.id ?? "")" }
    public var isAccountOnly: Bool { existing == nil || existing?.id.hasPrefix("account:") == true }
}
