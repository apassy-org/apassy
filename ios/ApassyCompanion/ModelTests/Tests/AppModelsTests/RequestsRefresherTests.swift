import Testing

@testable import AppModels

/// The button and the pull of the Requests tab.
@MainActor
@Suite("Refresh of Requests")
struct RequestsRefresherTests {
    @Test("a second refresh joins the one that runs, and a later one runs again")
    func joins() async {
        let refresher = RequestsRefresher()
        let gate = VaultCallGate()
        var runs = 0
        let first = Task { await refresher.run { runs += 1; await gate.wait() } }
        #expect(await waitUntil { gate.isWaiting })
        #expect(refresher.isRefreshing)

        var joined = false
        let second = Task {
            await refresher.run { runs += 1 }
            joined = true
        }
        try? await Task.sleep(for: .milliseconds(30))
        #expect(!joined, "The spinner of the pull stays until the list is read")
        gate.release()
        await first.value
        await second.value
        #expect(runs == 1)
        #expect(!refresher.isRefreshing)

        await refresher.run { runs += 1 }
        #expect(runs == 2)
    }

    @Test("a pull that the list cancels does not stop the refresh")
    func cancelled() async {
        let refresher = RequestsRefresher()
        let gate = VaultCallGate()
        var wasCancelled: Bool?
        let pull = Task { await refresher.run { await gate.wait(); wasCancelled = Task.isCancelled } }
        #expect(await waitUntil { gate.isWaiting })
        pull.cancel()
        gate.release()
        await pull.value
        #expect(wasCancelled == false)
        #expect(!refresher.isRefreshing)
    }

    @Test("without a connection the refresh ends")
    func nothingToRead() async {
        let refresher = RequestsRefresher()
        await refresher.refresh(questions: nil, session: nil)
        #expect(!refresher.isRefreshing)
    }
}
