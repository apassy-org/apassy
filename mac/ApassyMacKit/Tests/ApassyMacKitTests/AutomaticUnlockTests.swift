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
        unlock.observe(.unlocked)
        unlock.windowActive(true, busy: false)
        // The menu-bar window or Settings takes the focus, and the owner locks there.
        unlock.windowActive(false, busy: false)
        unlock.ownerLocked()
        unlock.observe(.locked)
        unlock.windowActive(true, busy: false)
        var started = unlock.take()
        #expect(!started)
        unlock.windowActive(false, busy: false)
        unlock.windowActive(true, busy: false)
        started = unlock.take()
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

    @Test @MainActor func aWindowThatTheCoreAsksForIsMarkedForTwoSeconds() {
        let router = AppRouter()
        var shown = 0
        router.presentMain = { shown += 1 }
        #expect(!router.showsMainOnRequest)
        router.showMain()
        #expect(shown == 1)
        #expect(!router.showsMainOnRequest)
        router.showMainOnRequest()
        #expect(shown == 2)
        #expect(router.showsMainOnRequest)
    }
}
