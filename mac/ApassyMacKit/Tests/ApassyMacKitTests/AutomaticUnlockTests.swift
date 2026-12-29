import Testing
@testable import ApassyMacKit

// `#expect` cannot call the mutating `take()` on its operand, so each test reads it first.
struct AutomaticUnlockTests {
    @Test func aWindowThatOpensLockedStartsTouchIDOnce() {
        var unlock = AutomaticUnlock()
        unlock.observe(nil)
        unlock.observe(.locked)
        // The window is not active yet.
        #expect(!unlock.isArmed)
        var started = unlock.take()
        #expect(!started)
        unlock.windowActive(true, busy: false)
        #expect(unlock.isArmed)
        started = unlock.take()
        #expect(started)
        #expect(!unlock.isArmed)
        started = unlock.take()
        #expect(!started)
    }

    @Test func aSetupLinkAtAColdStartStartsNoTouchIDUntilTheOwnerComesBack() {
        var unlock = AutomaticUnlock()
        // The window is active before the link comes, and the vault state comes last.
        unlock.windowActive(true, busy: false)
        unlock.linkArrived()
        unlock.observe(.locked)
        var started = unlock.take()
        #expect(!started)
        unlock.windowActive(false, busy: false)
        unlock.windowActive(true, busy: false)
        started = unlock.take()
        #expect(started)
    }

    @Test func aLockInTheActiveWindowStartsTouchIDOnlyAfterTheOwnerComesBack() {
        var unlock = AutomaticUnlock()
        unlock.observe(.unlocked)
        unlock.windowActive(true, busy: false)
        unlock.observe(.locked)
        var started = unlock.take()
        #expect(!started)
        // The window and the lock screen both report the lock.
        unlock.observe(.locked)
        started = unlock.take()
        #expect(!started)
        unlock.windowActive(false, busy: false)
        unlock.windowActive(true, busy: false)
        started = unlock.take()
        #expect(started)
    }

    @Test func aLockWhileTheOwnerIsAwayStartsTouchIDOnReturn() {
        var unlock = AutomaticUnlock()
        unlock.observe(.unlocked)
        unlock.windowActive(true, busy: false)
        unlock.windowActive(false, busy: false)
        unlock.observe(.locked)
        var started = unlock.take()
        #expect(!started)
        unlock.windowActive(true, busy: false)
        started = unlock.take()
        #expect(started)
    }

    @Test func theFocusOfTheTouchIDPromptDoesNotStartItAgain() {
        var unlock = AutomaticUnlock()
        unlock.observe(.locked)
        unlock.windowActive(true, busy: false)
        var started = unlock.take()
        #expect(started)
        // The prompt takes the focus while the unlock runs, and the owner cancels it.
        unlock.windowActive(false, busy: true)
        unlock.windowActive(true, busy: false)
        #expect(!unlock.isArmed)
        started = unlock.take()
        #expect(!started)
    }

    @Test func aLockAfterAnUnknownStateIsALockInTheWindow() {
        var unlock = AutomaticUnlock()
        unlock.observe(.unlocked)
        unlock.windowActive(true, busy: false)
        #expect(unlock.isArmed)
        unlock.observe(.unknown)
        unlock.observe(.locked)
        let started = unlock.take()
        #expect(!started)
    }

    @Test func theOwnersLockInAnotherWindowDoesNotStartTouchIDWhenTheWindowReturns() {
        var unlock = AutomaticUnlock()
        let lock = ContinuousClock.now
        unlock.observe(.unlocked)
        unlock.windowActive(true, busy: false, at: lock - .seconds(60))
        // The menu-bar window or Settings takes the focus, and the owner locks there.
        unlock.windowActive(false, busy: false, at: lock - .seconds(1))
        unlock.ownerLocked(at: lock)
        unlock.observe(.locked)
        // The menu closes, and the main window becomes active again at once.
        unlock.windowActive(true, busy: false, at: lock + .milliseconds(300))
        var started = unlock.take()
        #expect(!started)
        unlock.windowActive(false, busy: false, at: lock + .seconds(5))
        unlock.windowActive(true, busy: false, at: lock + .seconds(6))
        started = unlock.take()
        #expect(started)
    }

    @Test func theOwnerWhoComesBackLaterAfterALockInAnotherWindowStartsTouchID() {
        var unlock = AutomaticUnlock()
        let lock = ContinuousClock.now
        unlock.observe(.unlocked)
        unlock.windowActive(true, busy: false, at: lock - .seconds(600))
        // The main window waits in the background. The owner locks from the menu bar.
        unlock.windowActive(false, busy: false, at: lock - .seconds(300))
        unlock.ownerLocked(at: lock)
        unlock.observe(.locked)
        // An hour later the owner opens the main window.
        unlock.windowActive(true, busy: false, at: lock + .seconds(3600))
        let started = unlock.take()
        #expect(started)
    }

    @Test func aWindowThatTheCoreBringsUpDoesNotStartTouchID() {
        var unlock = AutomaticUnlock()
        unlock.observe(.locked)
        // `apassy unlock` or the browser extension shows the window.
        unlock.windowActive(true, busy: false, requested: true)
        #expect(!unlock.isArmed)
        var started = unlock.take()
        #expect(!started)
        unlock.windowActive(false, busy: false)
        unlock.windowActive(true, busy: false)
        started = unlock.take()
        #expect(started)
    }

    @Test func anotherVaultStartsTouchIDAndTheSameVaultDoesNot() {
        var unlock = AutomaticUnlock()
        unlock.observe(.unlocked, vault: "/vaults/a")
        unlock.windowActive(true, busy: false)
        unlock.observe(.locked, vault: "/vaults/b")
        var started = unlock.take()
        #expect(started)
        unlock.observe(.unlocked, vault: "/vaults/b")
        unlock.observe(.locked, vault: "/vaults/b")
        started = unlock.take()
        #expect(!started)
    }

    @Test @MainActor func aWindowThatTheCoreAsksForIsMarkedForItsNextActivationOnly() {
        let router = AppRouter()
        var shown = 0
        router.presentMain = { shown += 1 }
        #expect(!router.showsMainOnRequest)
        router.showMain()
        #expect(shown == 1)
        #expect(!router.takeMainRequest())
        router.showMainOnRequest()
        #expect(shown == 2)
        #expect(router.showsMainOnRequest)
        #expect(router.takeMainRequest())
        // The next activation is the owner's.
        #expect(!router.takeMainRequest())
        #expect(!router.showsMainOnRequest)
    }
}
