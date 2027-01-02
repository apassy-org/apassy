import ApassyVaultKit
import Foundation
import Observation

/// A vault that comes to this iPhone without a Mac: an existing iCloud file opens in place, or
/// the owner makes a new vault. Both then offer Face ID and AutoFill; a new vault also offers its
/// first iCloud file. No relay join is started.
@MainActor
@Observable
final class ICloudVaultModel {
    enum Origin { case iCloudFile, new }

    enum Step: Equatable {
        case create
        case instructions
        case passphrase(URL)
        case faceID(VaultEntry)
        case done(VaultEntry)
        /// "Save to iCloud Drive" of a new vault, or "Not now".
        case copy(VaultEntry)
        case cancelled
    }

    private(set) var step: Step
    /// The first iCloud file of a new vault, at the step `copy`.
    private(set) var copy: ICloudCopyModel?
    private(set) var message: String?
    private(set) var isWorking = false
    let biometry: Biometry
    /// OS readback, never inferred from opening Settings.
    private(set) var autoFillEnabled: Bool?
    private(set) var autoFillMessage: String?
    private(set) var cleanupPending = false
    @ObservationIgnored private let readAutoFillEnabled: @MainActor () async -> Bool
    @ObservationIgnored private let openAutoFillSettings: @MainActor () async throws -> Void
    @ObservationIgnored private let origin: Origin
    @ObservationIgnored private let service: any VaultService
    @ObservationIgnored private let store: any PassphraseStore
    @ObservationIgnored private let settings: VaultSettings
    @ObservationIgnored private let isAway: @MainActor () -> Bool
    @ObservationIgnored private let onFinished: @MainActor (VaultEntry) -> Void
    @ObservationIgnored private let onCancel: @MainActor () -> Void
    @ObservationIgnored private var openedWith: String?
    @ObservationIgnored private var openedVault: VaultEntry?
    @ObservationIgnored private var operation: Task<Void, Never>?
    @ObservationIgnored private var ended = false
    @ObservationIgnored private var away = false
    @ObservationIgnored private var backgroundEpoch = 0
    @ObservationIgnored private var autoFillReadEpoch = 0

    init(
        origin: Origin = .iCloudFile,
        service: any VaultService, passphraseStore: any PassphraseStore, settings: VaultSettings,
        biometry: Biometry, isAway: @escaping @MainActor () -> Bool = { false },
        readAutoFillEnabled: @escaping @MainActor () async -> Bool = { false },
        openAutoFillSettings: @escaping @MainActor () async throws -> Void = {},
        onFinished: @escaping @MainActor (VaultEntry) -> Void, onCancel: @escaping @MainActor () -> Void
    ) {
        self.origin = origin
        step = origin == .new ? .create : .instructions
        self.service = service
        store = passphraseStore
        self.settings = settings
        self.biometry = biometry
        self.readAutoFillEnabled = readAutoFillEnabled
        self.openAutoFillSettings = openAutoFillSettings
        self.isAway = isAway
        self.onFinished = onFinished
        self.onCancel = onCancel
    }

    func selectFile(_ url: URL) {
        guard !isWorking, !ended, openedVault == nil else { return }
        guard url.pathExtension.lowercased() == "apassy" else {
            message = "Select an .apassy file in Files > iCloud Drive > Apassy."
            return
        }
        message = nil
        step = .passphrase(url)
    }

    func chooseAnotherFile() {
        guard !isWorking, !ended, openedVault == nil else { return }
        message = nil
        step = .instructions
    }

    func open(passphrase: String) async {
        guard case .passphrase(let url) = step, !isWorking, !ended, !away, !isAway() else { return }
        guard !passphrase.isEmpty else {
            message = "Type the passphrase."
            return
        }
        let name = url.deletingPathExtension().lastPathComponent
        await run(keeping: passphrase) { [service] in
            try await service.openICloudVault(url: url, name: name, passphrase: passphrase)
        } failure: { error in
            if let problem = error as? VaultError,
                problem.code == .wrongPassphrase || problem.code == .needsPassphrase
            {
                return problem.message + " Try the passphrase that opens this vault on your Mac."
            }
            return error.localizedDescription
        }
    }

    // MARK: A new vault

    static let defaultName = "Personal"
    static let minimumPassphraseBytes = 12

    /// Why the form cannot make a vault, or nil. The rules are those of the core and of the Mac.
    static func problem(name: String, passphrase: String, repeated: String) -> String? {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines).unicodeScalars
        if name.isEmpty { return "Type a name." }
        if name.count > 40 || name.contains(where: { $0.properties.generalCategory == .control }) {
            return "Type a name of 1 to 40 characters."
        }
        if passphrase.utf8.count < minimumPassphraseBytes { return "Use at least 12 characters." }
        if passphrase != repeated { return "The two passphrases differ." }
        return nil
    }

    enum Field { case name, passphrase, repeated }

    /// The field that `problem` is about, or nil without a problem.
    static func problemField(name: String, passphrase: String, repeated: String) -> Field? {
        let valid = String(repeating: "x", count: minimumPassphraseBytes)
        if problem(name: name, passphrase: valid, repeated: valid) != nil { return .name }
        if problem(name: defaultName, passphrase: passphrase, repeated: passphrase) != nil { return .passphrase }
        return passphrase == repeated ? nil : .repeated
    }

    func create(name: String, passphrase: String, repeated: String) async {
        guard case .create = step, !isWorking, !ended, !away, !isAway() else { return }
        if let problem = Self.problem(name: name, passphrase: passphrase, repeated: repeated) {
            message = problem
            return
        }
        await run(keeping: passphrase) { [service] in
            try await service.createLocalVault(name: name, passphrase: passphrase)
        } failure: { error in
            (error as? VaultError)?.code == .cancelled
                ? "Apassy closed before the vault was ready. Try again." : error.localizedDescription
        }
    }

    // MARK: Both

    private func run(
        keeping passphrase: String, _ work: @escaping @Sendable () async throws -> VaultEntry,
        failure: @escaping @MainActor (any Error) -> String
    ) async {
        isWorking = true
        message = nil
        let epoch = backgroundEpoch
        let task = Task { [self] in
            defer {
                isWorking = false
                operation = nil
            }
            do {
                let entry = try await work()
                openedVault = entry
                if ended || away || isAway() || backgroundEpoch != epoch {
                    try? await service.lock()
                    openedWith = nil
                    if !ended { step = .done(entry) }
                    return
                }
                if biometry != .none {
                    openedWith = passphrase
                    step = .faceID(entry)
                } else {
                    step = .done(entry)
                }
            } catch {
                guard !ended else { return }
                message = failure(error)
            }
        }
        operation = task
        await task.value
    }

    /// An opened iCloud vault can go again with Cancel: its file stays. A new vault cannot.
    var canCancelSetup: Bool { origin == .iCloudFile }

    func turnOnFaceID() {
        guard case .faceID(let entry) = step, !ended, !away, !isAway() else { return }
        defer { openedWith = nil }
        guard let passphrase = openedWith else { return }
        do {
            try store.save(passphrase, vaultID: entry.id)
            settings.setFaceIDUnlock(true, vaultID: entry.id)
            step = .done(entry)
        } catch {
            message = error.localizedDescription
            step = .done(entry)
        }
    }

    func notNow() {
        guard case .faceID(let entry) = step, !ended else { return }
        openedWith = nil
        step = .done(entry)
    }

    func refreshAutoFillState() async {
        guard case .done = step, !ended, !away, !isAway() else { return }
        autoFillReadEpoch += 1
        let readEpoch = autoFillReadEpoch
        let epoch = backgroundEpoch
        let enabled = await readAutoFillEnabled()
        guard case .done = step, !ended, !away, !isAway(),
            readEpoch == autoFillReadEpoch, epoch == backgroundEpoch
        else { return }
        autoFillEnabled = enabled
    }

    func enableAutoFill() async {
        guard case .done = step, !ended, !away, !isAway() else { return }
        autoFillMessage = nil
        do {
            try await openAutoFillSettings()
        } catch {
            autoFillMessage =
                "AutoFill settings could not open. Open Settings > General > AutoFill & Passwords and turn on Apassy."
        }
        await refreshAutoFillState()
    }

    func complete() {
        guard case .done(let entry) = step, !ended, !isWorking else { return }
        guard origin == .new else { return finish(entry) }
        openedWith = nil
        message = nil
        copy = ICloudCopyModel(
            save: { [weak self] folder, passphrase in
                // Without the flow nothing was saved, so this is never a success.
                guard let self else { throw VaultError(.cancelled, "Apassy closed. Try again.") }
                try await self.saveCopy(of: entry, folder: folder, passphrase: passphrase)
            }, hasUnfinished: { [service] in await service.hasUnfinishedICloudSave(vaultID: entry.id) })
        step = .copy(entry)
    }

    /// "Not now", or the end after the iCloud file is there. The vault is on this iPhone either way.
    func finishCopy() {
        guard case .copy(let entry) = step, !ended, copy?.isWorking != true else { return }
        finish(entry)
    }

    private func finish(_ entry: VaultEntry) {
        ended = true
        openedWith = nil
        copy = nil
        onFinished(entry)
    }

    /// The AutoFill settings of iOS close the vault: the typed passphrase opens it again.
    private func saveCopy(of entry: VaultEntry, folder: URL?, passphrase: String) async throws {
        let vault = service.bound(to: entry.id)
        if try await !vault.info().unlocked { try await vault.unlock(passphrase: passphrase, keep: false) }
        defer { if away || isAway() { Task { try? await service.lock() } } }
        guard !away, !isAway() else { throw VaultError(.cancelled, "Apassy closed. Try again.") }
        _ = try await vault.saveToICloudDrive(vaultID: entry.id, folder: folder, passphrase: passphrase)
    }

    /// A new vault never goes with a cancel: before it is in the list the lock ends its creation,
    /// and after that it is the only copy, so the owner deletes it in Settings.
    private func cancelNew() async {
        openedWith = nil
        if isWorking, openedVault == nil {
            ended = true
            try? await service.lock()
            await operation?.value
            guard let entry = openedVault else {
                step = .cancelled
                return onCancel()
            }
            ended = false
            step = .done(entry)
        } else if openedVault == nil {
            ended = true
            step = .cancelled
            onCancel()
        }
    }

    func cancel() async {
        guard !ended else { return }
        guard origin == .iCloudFile else { return await cancelNew() }
        ended = true
        openedWith = nil
        step = .cancelled
        // Wait for key derivation to end before the root can resume another vault.
        await operation?.value
        if let entry = openedVault {
            try? await service.lock()
            // Imports reject existing IDs. Remove only this new local entry, never the cloud file.
            do {
                _ = try await service.removeVault(id: entry.id, force: true)
                store.remove(vaultID: entry.id)
                settings.forget(vaultID: entry.id)
                openedVault = nil
            } catch {
                cleanupPending = true
                message =
                    "The vault is closed. Apassy could not remove its local copy. "
                    + error.localizedDescription
                ended = false
                step = .done(entry)
                return
            }
        }
        onCancel()
    }

    func enterBackground() {
        away = true
        backgroundEpoch += 1
        openedWith = nil
        if case .faceID(let entry) = step { step = .done(entry) }
        if openedVault != nil {
            Task { try? await service.lock() }
        }
    }

    func enterForeground() { away = false }
}

/// Repair a missing or stale iCloud bookmark without importing another vault.
@MainActor
@Observable
final class ICloudReconnectModel {
    private(set) var isWorking = false
    private(set) var message: String?
    @ObservationIgnored private let service: any VaultService
    @ObservationIgnored private let vaultID: String

    init(service: any VaultService, vaultID: String) {
        self.service = service
        self.vaultID = vaultID
    }

    func reconnect(_ url: URL) async -> Bool {
        guard !isWorking else { return false }
        isWorking = true
        defer { isWorking = false }
        do {
            try await service.reconnectICloudVault(url: url, vaultID: vaultID)
            message = nil
            return true
        } catch {
            message = error.localizedDescription + " Select the same vault file in Files > iCloud Drive > Apassy."
            return false
        }
    }
}
