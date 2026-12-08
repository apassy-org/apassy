import AppKit
import CoreFoundation

/// Request AppKit termination from a run-loop callback, including from async code.
@MainActor
public func requestQuit() {
    let runLoop = CFRunLoopGetMain()
    CFRunLoopPerformBlock(runLoop, RunLoop.Mode.common.rawValue as NSString) {
        MainActor.assumeIsolated { NSApp.terminate(nil) }
    }
    CFRunLoopWakeUp(runLoop)
}

/// Coordinates a deferred AppKit termination reply.
@MainActor
public final class CoreTermination {
    private var started = false
    private var reply: (() -> Void)?
    private var deadline: Task<Void, Never>?

    public init() {}

    public func begin(
        core: MacCore, timeout: Duration = .seconds(20),
        stop: () -> Void, reply: @escaping () -> Void
    ) {
        guard !started else { return }
        started = true
        self.reply = reply
        stop()
        deadline = Task {
            try? await Task.sleep(for: timeout)
            if !Task.isCancelled { finish() }
        }
        Task {
            await core.shutdown()
            finish()
        }
    }

    private func finish() {
        guard let reply else { return }
        self.reply = nil
        deadline?.cancel()
        deadline = nil
        reply()
    }
}
