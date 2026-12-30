import Foundation

public enum ConnectDomain {
    public static let readOperations: Set<String> = [
        "account", "account_secret", "account_cancel",
        "backups", "backup_cancel",
        "sync_options", "sync_flow", "sync_choice", "sync_conflicts", "sync_cancel",
        "open_status", "open_cancel"
    ]
    public static let isAvailable = true
}

public enum AccountSecretKind: String, Sendable {
    case recoveryCode = "recovery_code"
    case linkCode = "link_code"
}

@MainActor
public protocol AccountDevices: OwnerCheckHandling {
    var snapshot: AccountSnapshot? { get }
    var devices: [AccountDevice] { get }
    /// The flow started by link or remove. Other account flows do not appear here.
    var deviceFlow: AccountFlow? { get }
    var deviceErrorCode: String? { get }
    /// Cancel the task if the sheet closes before an attempt is returned.
    func link() async throws -> UInt64
    func remove(device: String) async throws -> UInt64
    func confirmLink(attempt: UInt64, join: String) async
    func refuseLink(attempt: UInt64, join: String) async
    func secret(_ attempt: UInt64, kind: AccountSecretKind) async throws -> SecretReply
    /// Clear the flow for this attempt. Cancel its work if it has not finished.
    func endDeviceFlow(attempt: UInt64)
    /// A checkout that waits for the payment. While it is set, `link()` and `remove(device:)` throw
    /// `AccountSyncError` with code `payment_open`: ask "Stop Waiting for the Payment?" and
    /// call `endPayment()` only after the owner confirms.
    var paymentFlow: AccountFlow? { get }
    func endPayment() async
}

public extension AccountDevices {
    var paymentFlow: AccountFlow? { nil }
    func endPayment() async {}
}

@MainActor
public protocol OpenVaultPresenting {
    func presentOpenVault(file: URL?)
}
