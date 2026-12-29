import Foundation

/// When the lock screen of the main window starts Touch ID by itself (owner decision 2026-12-18).
///
/// Touch ID starts once when the owner comes to the locked window: the window opens, or it becomes
/// active again after the owner left it, while the vault is locked. It also starts after the owner
/// switches to another vault. It does not start:
/// - after a lock while the owner uses the window (Lock, the timer, the CLI), until the owner leaves
///   the window and comes back;
/// - after the owner's own Lock in another window (the menu bar, ⌘L in Settings), when the main
///   window becomes active again within `lockPause`, until the owner leaves it and comes back; the
///   owner who comes to the window later, after that lock, starts it;
/// - for a window that the core brings up for a CLI command or the browser extension, because an
///   agent can run those;
/// - for a setup link, because any website can open one;
/// - again after a cancel, until the owner leaves the window and comes back. Leaving while a Touch
///   ID unlock runs does not count, because the Touch ID prompt can take the focus of the window.
public struct AutomaticUnlock: Equatable, Sendable {
    private var armed = true
    private var active = false
    private var leftIdle = false
    private var lockedAt: ContinuousClock.Instant?
    private var state: Session.State?
    private var vault: String?

    /// How long after the owner's own Lock the window that becomes active again counts as part of
    /// the lock (the menu closes, Settings gives back the focus), not as an arrival.
    public static let lockPause: Duration = .seconds(2)

    public init() {}

    /// When this turns true, the lock screen asks `take()`.
    public var isArmed: Bool { armed && active }

    /// The vault session has this state, for the vault at `vault` (its path). The window and the
    /// lock screen both report it, so the result does not depend on the order in which SwiftUI runs
    /// their change handlers. An unknown state (a failed read) keeps the last known one, so
    /// unlocked, unknown, locked is a lock too.
    public mutating func observe(_ new: Session.State?, vault path: String? = nil) {
        guard let new, new != .unknown else { return }
        if let path, let vault, path != vault {
            // The owner opened another vault: its lock screen is a new arrival.
            armed = new == .locked
        } else if state == .unlocked, new == .locked {
            armed = false
        }
        state = new
        if let path { vault = path }
    }

    /// The owner locked the vault with Lock or ⌘L, in this window or in another one.
    public mutating func ownerLocked(at now: ContinuousClock.Instant = .now) {
        armed = false
        lockedAt = now
    }

    /// A link from a website or another app arrived. At a cold start the window can become active
    /// before the link comes, so `requested` cannot tell that the owner did not come by themselves.
    public mutating func linkArrived() { armed = false }

    /// The window became active or inactive. `busy` is true while an unlock or a lock runs.
    /// `requested` is true when the core brought the window up for a CLI command or the extension.
    public mutating func windowActive(
        _ isActive: Bool, busy: Bool, requested: Bool = false, at now: ContinuousClock.Instant = .now
    ) {
        guard isActive != active else { return }
        active = isActive
        if isActive {
            let justLocked = lockedAt.map { now - $0 < Self.lockPause } ?? false
            if requested {
                armed = false
            } else if leftIdle, !justLocked {
                armed = true
            }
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
