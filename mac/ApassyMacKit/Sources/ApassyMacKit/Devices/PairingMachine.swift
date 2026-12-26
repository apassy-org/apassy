import Foundation

/// The core owns pairing progress. The Mac can hide a code as soon as its deadline passes.
public struct PairingMachine: Equatable, Sendable {
    public let kind: PairKind
    /// The route that the owner chose for an iPhone. Nil for an Apple Watch.
    public let route: PairRoute?
    public private(set) var started: PairStarted?
    public private(set) var status: PairStatus?

    public var step: PairStep? { status?.step ?? started?.step }
    public var expiresAt: UInt64? { status?.expiresAt ?? started?.expiresAt }

    /// The routes that the present code carries.
    public var via: [PairVia] { status?.via ?? started?.via ?? [] }

    /// One line about the routes of the code. Nil for the relay: the route control names it.
    public var viaText: String? {
        switch (via.contains(.tailscale), via.contains(.connect)) {
        case (true, true): "Through Tailscale or Apassy Connect"
        case (true, false): "Through Tailscale"
        case (false, true): "Through Apassy Connect"
        case (false, false): nil
        }
    }

    public init(kind: PairKind, route: PairRoute? = nil) {
        self.kind = kind
        self.route = route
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
