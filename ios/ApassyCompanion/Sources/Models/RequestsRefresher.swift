import Observation

/// The refresh of the Requests tab, for the button and the pull. Only one runs at a time: a second
/// call waits for the first one, so the spinner of the pull stays until the list is read.
@MainActor
@Observable
final class RequestsRefresher {
    var isRefreshing: Bool { running != nil }
    private var running: Task<Void, Never>?

    /// Read the requests of the relay, then those of the Mac on Wi-Fi.
    func refresh(questions: QuestionsModel?, session: SessionModel?) async {
        await run {
            await questions?.refresh(manual: true)
            await session?.refresh()
        }
    }

    func run(_ work: @escaping @MainActor () async -> Void) async {
        if let running { return await running.value }
        // A task of its own: a pull that the list cancels does not stop the read half way.
        let task = Task {
            await work()
            running = nil
        }
        running = task
        await task.value
    }
}
