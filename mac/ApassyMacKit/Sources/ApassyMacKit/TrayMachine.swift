/// The tray follows the core's attempt. A biometric reply does not authorize an answer.
public struct TrayMachine: Equatable, Sendable {
    public enum State: Equatable, Sendable {
        case answers
        case locked
        case unlockPassphrase
        case touch(OwnerCheck)
        case passphrase(OwnerCheck)
        case waitingCore
        case success(QuestionAnswer)
        case closed(ClosedQuestion)
    }

    public private(set) var state: State = .answers
    public private(set) var check: OwnerCheck?
    public private(set) var answer: QuestionAnswer?
    public private(set) var attempt: UInt64?
    private var question: UInt64?
    private var subject = "question"
    private var automatic = false

    var hasOwnerAnswer: Bool { answer != nil && !automatic }

    /// The automatic Touch ID check that waits for a finger while the answers stay in the tray.
    /// A touch allows once, so the tray shows "Touch ID to allow" in place of the Allow button.
    public var automaticTouch: OwnerCheck? {
        guard state == .answers, let check, check.method == .touchID else { return nil }
        return check
    }

    mutating func engagePassphrase(_ id: String) -> Bool {
        guard automatic, check?.checkID == id, check?.method == .passphrase else { return false }
        automatic = false
        return true
    }

    public init() {}

    public mutating func show(_ question: Question) {
        self = Self()
        self.question = question.id
        subject = question.ownerSubject
        state = question.waitingForUnlock ? .locked : .answers
    }

    mutating func begin(_ answer: QuestionAnswer, automatic: Bool) {
        reset()
        self.answer = answer
        self.automatic = automatic
        if !automatic { state = .waitingCore }
    }

    mutating func bind(_ attempt: UInt64) { self.attempt = attempt }

    @discardableResult
    public mutating func handle(_ event: OwnerCheckEvent) -> Bool {
        switch event {
        case .check(let check):
            guard let question, check.subject == subject, check.question == question, check.attempt == attempt,
                  self.check == nil else { return false }
            self.check = check
            switch check.method {
            case .passphrase: state = .passphrase(check)
            case .unknown: state = .waitingCore
            case .touchID:
                state = automatic && check.error == nil ? .answers : .touch(check)
            }
        case .cancel(let id):
            guard id == check?.checkID else { return false }
            check = nil
            state = .waitingCore
        }
        return true
    }

    @discardableResult
    mutating func finish(_ id: String, outcome: OwnerCheckOutcome) -> Bool {
        guard id == check?.checkID else { return false }
        check = nil
        state = .waitingCore
        if outcome == .usePassphrase || outcome == .passphrase { automatic = false }
        return true
    }

    @discardableResult
    mutating func update(_ attempt: QuestionAttempt) -> Bool {
        guard attempt.id == self.attempt, attempt.question == question,
              attempt.answer == answer, attempt.state != .checking else { return false }
        reset()
        if attempt.state == .success { state = .success(attempt.answer) }
        return true
    }

    mutating func done(_ answer: QuestionAnswer) {
        reset()
        state = .success(answer)
    }

    mutating func close(_ closed: ClosedQuestion) {
        reset()
        state = .closed(closed)
    }

    mutating func enterUnlockPassphrase() { state = .unlockPassphrase }
    mutating func endUnlockPassphrase() { state = .locked }

    mutating func reset() {
        check = nil
        answer = nil
        attempt = nil
        automatic = false
        state = .answers
    }
}
