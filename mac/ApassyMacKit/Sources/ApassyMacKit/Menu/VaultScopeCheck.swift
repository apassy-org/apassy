extension SessionModel {
    /// The vault that this model shows. Nil while it is locked or the session changes.
    public var vaultScope: VaultScope? {
        guard session?.state == .unlocked, !isWorking, let path = session?.vault?.path else { return nil }
        return VaultScope(path: path, unlockID: nil)
    }

    /// Whether a record of `scope` can open now. This model learns of a lock or a switch that the core
    /// started only from an event, so the core must confirm the scope. A failed read is a no.
    public func isCurrent(_ scope: VaultScope) async -> Bool {
        guard vaultScope?.path == scope.path,
              let current = try? await core.vaultScope(), scope.matches(current) else { return false }
        return !Task.isCancelled && vaultScope?.path == scope.path
    }
}
