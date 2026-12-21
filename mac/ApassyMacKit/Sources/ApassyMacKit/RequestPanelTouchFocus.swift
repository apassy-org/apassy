/// The panel asks for keyboard focus once per visible automatic Touch ID check.
/// If the owner moves to another app, the same check must not take focus back.
public struct RequestPanelTouchFocus: Equatable, Sendable {
    private var handled: String?

    public init() {}

    /// Returns true when the panel must become key now.
    /// - Parameters:
    ///   - check: The automatic Touch ID check that waits (`TrayMachine.automaticTouch`).
    ///   - shown: The request that the panel shows.
    ///   - current: The request that the model holds now.
    ///   - visible: The panel is on screen and its entry animation has ended.
    ///   - isKey: The panel is the key window.
    public mutating func shouldFocus(
        _ check: OwnerCheck?, shown: UInt64?, current: UInt64?, visible: Bool, isKey: Bool
    ) -> Bool {
        guard let check, check.method == .touchID, check.error == nil,
              let shown, shown == current, check.question == shown,
              visible, handled != check.checkID else { return false }
        handled = check.checkID
        return !isKey
    }

    public mutating func reset() { handled = nil }
}
