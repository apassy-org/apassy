@MainActor
public protocol OwnerCheckHandling: AnyObject, Sendable {
    var ownerCheck: OwnerCheck? { get }
    var message: String? { get }
    var isSending: Bool { get }

    func usePassphrase(checkID: String?) async
    func cancel(checkID: String?) async
    func attachTouch(_ lease: TouchCheckLease, checkID: String) -> Bool
    func finishTouch(_ id: String, outcome: OwnerCheckOutcome) async
    func submitOwnerCheck(passphrase: VaultPassphrase, checkID: String) async
}
