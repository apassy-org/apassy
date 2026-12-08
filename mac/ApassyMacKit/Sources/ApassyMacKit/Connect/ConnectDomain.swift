import Foundation

public enum ConnectDomain {
    public static let readOperations: Set<String> = [
        "account", "account_secret", "account_cancel",
        "sync_options", "sync_flow", "sync_choice", "sync_conflicts",
        "open_status", "open_cancel"
    ]
    public static let isAvailable = false
}

@MainActor
public protocol AccountDevices {
    var devices: [AccountDevice] { get }
    func link() async throws -> UInt64
    func remove(device: String) async throws -> UInt64
}

@MainActor
public protocol OpenVaultPresenting {
    func presentOpenVault(file: URL?)
}
