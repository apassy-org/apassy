import Foundation
import Observation

@MainActor @Observable
public final class AccountDeviceModel {
    public private(set) var attempt: UInt64?
    public private(set) var error: String?
    public private(set) var busy = false

    @ObservationIgnored private var startTask: Task<Void, Never>?
    @ObservationIgnored private var account: (any AccountDevices)?

    public init() {}

    public func flow(_ account: any AccountDevices) -> AccountFlow? {
        guard let attempt, account.deviceFlow?.attempt == attempt else { return nil }
        return account.deviceFlow
    }

    public func startLink(using account: any AccountDevices) {
        start(using: account) { try await account.link() }
    }

    public func startRemoval(_ device: AccountDevice, using account: any AccountDevices) {
        guard !device.this, device.removable, account.snapshot?.state == "open",
              account.devices.contains(where: { $0 == device }) else { return }
        start(using: account) { try await account.remove(device: device.id) }
    }

    private func start(using account: any AccountDevices, _ operation: @escaping @MainActor () async throws -> UInt64) {
        guard !busy, attempt == nil else { return }
        self.account = account
        busy = true
        error = nil
        startTask = Task { [weak self] in
            do {
                let id = try await operation()
                guard let self, !Task.isCancelled else {
                    account.endDeviceFlow(attempt: id)
                    return
                }
                self.attempt = id
            } catch {
                if !Task.isCancelled { self?.error = DevicesFailure.from(error).displayMessage }
            }
            if !Task.isCancelled { self?.busy = false }
        }
    }

    public func close() {
        startTask?.cancel()
        startTask = nil
        if let attempt { account?.endDeviceFlow(attempt: attempt) }
        account = nil
        attempt = nil
        error = nil
        busy = false
    }

    /// The core uses account IDs for standalone account rows. It identifies
    /// the current device with explicit structured markers in both snapshots.
    public static func rows(_ existing: [DeviceRow], account: any AccountDevices) -> [AccountDeviceRow] {
        let devices = Dictionary(account.devices.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let current = account.devices.first(where: { $0.this })
        var linked: Set<String> = []
        var rows = existing.map { row in
            let accountDevice: AccountDevice?
            if row.id.hasPrefix("account:") {
                accountDevice = devices[String(row.id.dropFirst("account:".count))]
            } else if row.id == "this", row.state == .thisMac {
                accountDevice = current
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
}

public struct AccountDeviceRow: Identifiable {
    public let existing: DeviceRow?
    public let account: AccountDevice?
    public var id: String { existing?.id ?? "account:\(account?.id ?? "")" }
    public var isAccountOnly: Bool { existing == nil || existing?.id.hasPrefix("account:") == true }
}
