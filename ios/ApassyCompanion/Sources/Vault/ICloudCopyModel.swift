import ApassyVaultKit
import Foundation
import Observation

/// "Save to iCloud Drive" for a vault that is only on this iPhone: after its creation, and in
/// Settings > Sync and backup. A failure changes nothing about the vault on this iPhone.
@MainActor
@Observable
final class ICloudCopyModel {
    private(set) var isWorking = false
    private(set) var isSaved = false
    private(set) var message: String?
    /// An earlier try did not finish: it can go on in the same folder.
    private(set) var canContinue = false
    @ObservationIgnored private let save: @MainActor (URL?, String) async throws -> Void
    @ObservationIgnored private let hasUnfinished: @MainActor () async -> Bool

    init(
        save: @escaping @MainActor (_ folder: URL?, _ passphrase: String) async throws -> Void,
        hasUnfinished: @escaping @MainActor () async -> Bool
    ) {
        self.save = save
        self.hasUnfinished = hasUnfinished
    }

    func refresh() async { canContinue = await hasUnfinished() }

    /// `folder`: the choice of the owner; nil: the folder of the earlier try.
    func save(folder: URL?, passphrase: String) async {
        guard !isWorking, !isSaved else { return }
        guard !passphrase.isEmpty else {
            message = "Type the passphrase."
            return
        }
        isWorking = true
        message = nil
        defer { isWorking = false }
        do {
            try await save(folder, passphrase)
            isSaved = true
            canContinue = false
        } catch {
            message = error.localizedDescription
            await refresh()
        }
    }
}
