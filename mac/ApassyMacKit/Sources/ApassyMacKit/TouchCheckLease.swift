import LocalAuthentication

@MainActor
public protocol LAContextProtocol: AnyObject {
    var touchIDAuthenticationAllowableReuseDuration: Double { get set }
    var localizedFallbackTitle: String? { get set }

    func canEvaluatePolicy(_ policy: LAPolicy, error: NSErrorPointer) -> Bool
    func evaluatePolicy(_ policy: LAPolicy, localizedReason: String, reply: @escaping @Sendable (Bool, (any Error)?) -> Void)
    func invalidate()
}

extension LAContext: LAContextProtocol {}

/// One LAContext belongs to one Rust check. A reply is accepted only while the lease is valid.
@MainActor
public final class TouchCheckLease {
    public let checkID: String
    private let context: any LAContextProtocol
    private var started = false
    private var valid = true

    public init(checkID: String, context: any LAContextProtocol) {
        self.checkID = checkID
        self.context = context
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.localizedFallbackTitle = ""
    }

    isolated deinit { invalidate() }

    public func start(reason: String, reply: @escaping @MainActor @Sendable (String, OwnerCheckOutcome) -> Void) {
        guard valid, !started else { return }
        started = true
        let policy = LAPolicy.deviceOwnerAuthenticationWithBiometrics
        var error: NSError?
        guard context.canEvaluatePolicy(policy, error: &error) else {
            complete(Self.outcome(error), reply: reply)
            return
        }
        context.evaluatePolicy(policy, localizedReason: reason.isEmpty ? "Confirm this request." : reason) { [weak self] success, error in
            let outcome: OwnerCheckOutcome = success ? .passed : Self.outcome(error)
            Task { @MainActor in self?.complete(outcome, reply: reply) }
        }
    }

    public func invalidate() {
        guard valid else { return }
        valid = false
        context.invalidate()
    }

    private func complete(_ outcome: OwnerCheckOutcome, reply: (String, OwnerCheckOutcome) -> Void) {
        guard valid else { return }
        invalidate()
        reply(checkID, outcome)
    }

    private nonisolated static func outcome(_ error: (any Error)?) -> OwnerCheckOutcome {
        guard let error = error as? LAError else { return .failed }
        return switch error.code {
        case .biometryNotAvailable, .notInteractive, .passcodeNotSet: .unavailable
        case .biometryNotEnrolled: .notEnrolled
        case .biometryLockout: .lockedOut
        case .userFallback: .usePassphrase
        case .appCancel, .systemCancel, .userCancel, .invalidContext: .cancelled
        default: .failed
        }
    }
}
