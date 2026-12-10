@MainActor
public final class CoreEventReload {
    private var pending: Set<String> = []
    private var task: Task<Void, Never>?

    public init() {}

    func hasPending(_ topic: String) -> Bool {
        pending.contains(topic)
    }

    /// Keep one reload active. The same handler receives any topics that arrive
    /// before it completes.
    @discardableResult
    public func schedule(
        _ event: CoreEvent, reload: @escaping @MainActor (CoreEvent) async -> Void
    ) -> Task<Void, Never> {
        pending.formUnion(event.topics)
        if let task { return task }
        let next = Task { [weak self] in
            while !Task.isCancelled, let self {
                if self.pending.isEmpty {
                    self.task = nil
                    return
                }
                let topics = self.pending.sorted()
                self.pending.removeAll()
                await reload(CoreEvent(topics: topics))
            }
        }
        task = next
        return next
    }

    public func cancel() {
        task?.cancel()
        task = nil
        pending.removeAll()
    }
}
