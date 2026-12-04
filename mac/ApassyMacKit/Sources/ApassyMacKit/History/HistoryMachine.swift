public struct HistoryMachine: Equatable, Sendable {
    public enum State: Equatable, Sendable {
        case idle
        case checking(UInt64)
        case success(String)
        case failed(String)
    }

    public enum Strip: Equatable, Sendable {
        case touch(OwnerCheck)
        case passphrase(OwnerCheck)

        public var check: OwnerCheck {
            switch self {
            case .touch(let check), .passphrase(let check): check
            }
        }
    }

    public private(set) var state: State = .idle
    public private(set) var strip: Strip?

    public init() {}

    mutating func begin(_ id: UInt64) {
        state = .checking(id)
        strip = nil
    }

    @discardableResult
    mutating func update(_ attempt: HistoryAttempt) -> String? {
        guard case .checking(attempt.id) = state else { return nil }
        switch attempt.state {
        case .checking: return nil
        case .success:
            let text = attempt.message ?? "Saved."
            state = .success(text)
            strip = nil
            return text
        case .failed:
            let text = attempt.message ?? "The rule did not change."
            state = .failed(text)
            strip = nil
            return text
        }
    }

    mutating func show(_ check: OwnerCheck) -> Bool {
        guard case .checking(check.attempt) = state else { return false }
        switch check.method {
        case .touchID: strip = .touch(check)
        case .passphrase: strip = .passphrase(check)
        case .unknown: return false
        }
        return true
    }

    @discardableResult
    mutating func hide(checkID: String) -> Bool {
        guard strip?.check.checkID == checkID else { return false }
        strip = nil
        return true
    }

    mutating func reset() {
        state = .idle
        strip = nil
    }
}
