import Foundation

/// The core owns pairing progress. The Mac can hide a code as soon as its deadline passes.
public struct PairingMachine: Equatable, Sendable {
    public let kind: PairKind
    public private(set) var started: PairStarted?
    public private(set) var status: PairStatus?

    public var step: PairStep? { status?.step ?? started?.step }
    public var expiresAt: UInt64? { status?.expiresAt ?? started?.expiresAt }

    public init(kind: PairKind) {
        self.kind = kind
    }

    mutating func begin(_ started: PairStarted) {
        self.started = started
        status = nil
    }

    mutating func update(_ status: PairStatus, for id: String) {
        guard id == started?.pairing else { return }
        self.status = status
    }

    public func step(at now: Date) -> PairStep? {
        guard let expiresAt, now.timeIntervalSince1970 >= Double(expiresAt) else { return step }
        return step == .code || step == .words ? .expired : step
    }
}
