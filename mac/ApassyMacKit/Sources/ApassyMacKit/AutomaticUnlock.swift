import Foundation

/// When the lock screen of the main window starts Touch ID by itself (owner decision 2026-12-18).
///
/// Touch ID starts once when the owner comes to the locked window: the window opens, or it becomes
/// active while the vault is locked. A lock while the owner uses the window (Lock, the timer, the CLI)
/// does not start it, so an unlock prompt never follows a lock at once. After a cancel, Touch ID
/// starts again only when the owner leaves the window and comes back. Leaving while a Touch ID unlock
/// runs does not count, because the Touch ID prompt can take the focus of the window.
public struct AutomaticUnlock: Equatable, Sendable {
    private var armed = true
    private var active = false
    private var leftIdle = false
    private var state: Session.State?

    public init() {}

    /// When this turns true, the lock screen asks `take()`.
    public var isArmed: Bool { armed && active }

    /// The vault session has this state. The window and the lock screen both report it, so the
    /// result does not depend on the order in which SwiftUI runs their change handlers. An unknown
    /// state (a failed read) keeps the last known one, so unlocked, unknown, locked is a lock too.
    public mutating func observe(_ new: Session.State?) {
        guard let new, new != .unknown else { return }
        if state == .unlocked, new == .locked { armed = false }
        state = new
    }

    /// The window became active or inactive. `busy` is true while an unlock or a lock runs.
    public mutating func windowActive(_ isActive: Bool, busy: Bool) {
        guard isActive != active else { return }
        active = isActive
        if isActive {
            if leftIdle { armed = true }
            leftIdle = false
        } else {
            leftIdle = !busy
        }
    }

    /// True at most once for each arrival: the lock screen starts Touch ID now.
    public mutating func take() -> Bool {
        guard armed, active else { return false }
        armed = false
        return true
    }
}
