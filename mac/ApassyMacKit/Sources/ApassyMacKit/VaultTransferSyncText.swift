import Foundation

/// The sync of a move in words. It says "synced" only for a vault that the core called synced.
public struct VaultTransferSyncText: Sendable {
    public let source: String
    public let destination: String
    /// The item left the source, or can have left it. False: the source still has it.
    public let sourceDeleted: Bool

    public init(source: String, destination: String, sourceDeleted: Bool = true) {
        self.source = source
        self.destination = destination
        self.sourceDeleted = sourceDeleted
    }

    public func status(destination sync: VaultTransferSync) -> String { status(sync.destination.state) }

    public func status(source sync: VaultTransferSync) -> String {
        sync.source.state == .waiting && sync.destination.state == .waiting
            ? "Waits for \(destination)" : status(sync.source.state)
    }

    private func status(_ state: VaultTransferSync.State) -> String {
        switch state {
        case .local: "Does not sync"
        case .waiting: "Waiting to sync"
        case .synced: "Synced"
        case .unknown: "Sync not known"
        }
    }

    /// Why the next vault waits. The text of the core says "this vault", so the name goes first.
    public func reason(_ sync: VaultTransferSync) -> String? {
        guard let turn = sync.turn, let message = sync.message, !message.isEmpty else { return nil }
        return "\(turn == sync.destination ? destination : source): \(message)"
    }

    /// What the owner must do, or what the other devices have.
    public func advice(_ state: VaultTransferSyncState) -> String {
        switch state {
        case .unknown:
            "Apassy cannot tell if the vaults have synced. Keep Apassy open and both vaults unlocked, "
                + "and check the item on your other devices before you rely on it there."
        case .thisMacOnly:
            "Neither vault syncs, so the change is only on this Mac."
        case .reported(let sync):
            advice(sync)
        }
    }

    private func advice(_ sync: VaultTransferSync) -> String {
        switch (sync.destination.state, sync.source.state) {
        case (.waiting, .waiting):
            "Keep Apassy open and both vaults unlocked until both have synced."
                + (sourceDeleted
                    ? " If you quit Apassy first, other devices can lose the item from \(source) "
                        + "before they get the copy in \(destination)."
                    : " Other devices do not have the copy in \(destination) yet.")
        case (.unknown, _), (_, .unknown):
            advice(.unknown)
        case (.waiting, _):
            "Other devices do not have the copy in \(destination) yet. "
                + "Keep Apassy open and \(destination) unlocked until it has synced."
        case (let copy, .waiting):
            (copy == .synced ? "\(destination) has synced. " : "\(destination) does not sync. ")
                + (sourceDeleted ? "Other devices can still show the item in \(source). " : "")
                + "Keep Apassy open and \(source) unlocked until it has synced."
        case (.synced, .synced):
            "Both vaults have synced. Other devices get the change when they sync next."
        case (.synced, .local):
            "\(destination) has synced. \(source) does not sync."
        case (.local, .synced):
            "\(source) has synced. \(destination) does not sync, so the copy is only on this Mac."
        case (.local, .local):
            advice(.thisMacOnly)
        }
    }
}
