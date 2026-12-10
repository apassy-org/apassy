import Foundation
import Testing
@testable import ApassyMacKit

@MainActor
@Test func windowVisibilitySendsEachChangeOnceAndInOrder() async throws {
    let transport = RecordingVisibilityTransport()
    let signal = WindowVisibilitySignal(core: MacCore(transport: transport))
    let tasks = [signal.update(true), signal.update(true), signal.update(false), signal.update(false), signal.update(true)]
    #expect(tasks.map { $0 == nil } == [false, true, false, true, false])
    for task in tasks.compactMap({ $0 }) { await task.value }
    #expect(transport.requests() == [
        #"{"op":"window_visibility","visible":true}"#,
        #"{"op":"window_visibility","visible":false}"#,
        #"{"op":"window_visibility","visible":true}"#,
    ])
}

@MainActor
@Test func aCoreWithoutTheSignalDoesNotBreakTheApp() async {
    let signal = WindowVisibilitySignal(core: MacCore(transport: FailingVisibilityTransport()))
    await signal.update(true)?.value
    await signal.update(false)?.value
}

private final class RecordingVisibilityTransport: CoreTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [String] = []
    let events = AsyncStream<String> { $0.finish() }

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        let text = try bytes.consume { String(decoding: $0.dropLast(), as: UTF8.self) }
        lock.withLock { recorded.append(text) }
        return #"{"ok":true,"result":{}}"#
    }

    func requests() -> [String] { lock.withLock { recorded } }
}

private struct FailingVisibilityTransport: CoreTransport {
    let events = AsyncStream<String> { $0.finish() }

    func call(_ bytes: CoreRequestBytes) async throws -> String {
        #"{"ok":false,"error":{"code":"invalid_input","message":"Unknown operation."}}"#
    }
}
