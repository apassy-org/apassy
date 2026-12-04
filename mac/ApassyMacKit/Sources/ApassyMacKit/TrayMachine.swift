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
    public private(set) var attempt: Int64?
    private var question: Int64?
    private var automatic = false

    public init() {}

    public mutating func show(_ question: Question) {
        self = Self()
        self.question = question.id
        state = question.waitingForUnlock ? .locked : .answers
    }

    mutating func begin(_ answer: QuestionAnswer, automatic: Bool) {
        reset()
        self.answer = answer
        self.automatic = automatic
        if !automatic { state = .waitingCore }
    }

    mutating func bind(_ attempt: Int64) { self.attempt = attempt }

    mutating func presentAutomaticCheck() -> Bool {
        guard automatic, state == .answers else { return false }
        automatic = false
        state = check.map(State.touch) ?? .waitingCore
        return true
    }

    @discardableResult
    public mutating func handle(_ event: OwnerCheckEvent) -> Bool {
        switch event {
        case .check(let check):
            guard check.question == question, check.attempt == attempt, attempt != nil,
                  self.check == nil else { return false }
            self.check = check
            switch check.method {
            case .passphrase: state = .passphrase(check)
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
        if outcome != .passed { automatic = false }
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
