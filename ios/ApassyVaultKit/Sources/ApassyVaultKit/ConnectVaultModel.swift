import Foundation
import Observation

/// "Apassy Connect" of "Add a vault": choose a vault of the account of this iPhone, take its
/// checked copy, and open it with its passphrase. No Mac has to be there.
///
/// Leaving the app drops the copy and the typed passphrase; the list comes again on the return.
@MainActor @Observable
public final class ConnectVaultModel {
    public enum Step: Equatable, Sendable {
        case loading
        /// This iPhone is on no Connect account.
        case notSignedIn
        case choose([ConnectVault])
        /// The list did not come.
        case failed(String)
        case downloading(ConnectVault)
        case passphrase(ConnectVault)
        /// The vault is on this iPhone. Face ID unlock is offered.
        case faceID(VaultEntry)
        case done(VaultEntry)
        case cancelled
    }

    public private(set) var step: Step = .loading
    /// Why the last action did not work.
    public private(set) var message: String?
    public private(set) var isWorking = false
    public let biometry: Biometry

    @ObservationIgnored private let service: any ConnectVaultOpening
    /// Keep the passphrase of a vault behind Face ID.
    @ObservationIgnored private let keepPassphrase: @MainActor (_ passphrase: String, _ vaultID: String) throws -> Void
    @ObservationIgnored private let onFinished: @MainActor (VaultEntry) -> Void
    @ObservationIgnored private let onCancel: @MainActor () -> Void
    @ObservationIgnored private var vaults: [ConnectVault] = []
    /// Counts each start of a step and each end: an answer of an earlier one shows nothing.
    @ObservationIgnored private var attempt = 0
    @ObservationIgnored private var opening: Task<Void, Never>?
    /// The cancel in the core that a new step waits for.
    @ObservationIgnored private var cleanup: Task<Void, Never>?
    @ObservationIgnored private var openedWith: String?
    @ObservationIgnored private var openedVault: VaultEntry?
    @ObservationIgnored private var ended = false
    @ObservationIgnored private var away = false
    @ObservationIgnored private var needsReload = false
    /// The failed opening ended the copy: the owner chooses again.
    @ObservationIgnored private var needsList = false

    public init(
        service: any ConnectVaultOpening, biometry: Biometry,
        keepPassphrase: @escaping @MainActor (_ passphrase: String, _ vaultID: String) throws -> Void,
        onFinished: @escaping @MainActor (VaultEntry) -> Void, onCancel: @escaping @MainActor () -> Void
    ) {
        self.service = service
        self.biometry = biometry
        self.keepPassphrase = keepPassphrase
        self.onFinished = onFinished
        self.onCancel = onCancel
    }

    // MARK: The list

    /// Read the vaults of the account: at the start, and for "Try again".
    public func load() async {
        guard !ended, !away, !isWorking, openedVault == nil else { return }
        await load(keeping: nil)
    }

    /// `note`: the reason of a failed step, which stays above the new list.
    private func load(keeping note: String?) async {
        attempt += 1
        let current = attempt
        step = .loading
        message = nil
        await cleanup?.value
        do {
            let list = try await service.connectVaults()
            guard current == attempt else { return }
            vaults = list.vaults
            step = list.signedIn ? .choose(vaults) : .notSignedIn
            message = note
        } catch {
            guard current == attempt else { return }
            step = .failed(note ?? error.localizedDescription)
        }
    }

    // MARK: The copy

    public func choose(_ vault: ConnectVault) async {
        guard case .choose = step, vault.state == .ready, !ended, !away else { return }
        attempt += 1
        let current = attempt
        message = nil
        step = .downloading(vault)
        await cleanup?.value
        guard current == attempt else { return }
        do {
            try await service.connectVaultDownload(teamID: vault.teamID)
            guard current == attempt else { return }
            step = .passphrase(vault)
        } catch {
            guard current == attempt else { return }
            // What the account offers may have changed: the list comes again with the reason.
            await load(keeping: error.localizedDescription)
        }
    }

    /// Back to the list from the download or the passphrase.
    public func chooseAnother() {
        guard !isWorking, !ended else { return }
        switch step {
        case .downloading, .passphrase: break
        default: return
        }
        attempt += 1
        message = nil
        dropCopy()
        step = .choose(vaults)
    }

    private func dropCopy() {
        let previous = cleanup
        cleanup = Task { [service] in
            await previous?.value
            try? await service.connectVaultCancel()
        }
    }

    // MARK: The passphrase

    public func open(passphrase: String) async {
        guard case .passphrase(let vault) = step, !isWorking, !ended, !away else { return }
        guard !passphrase.isEmpty else {
            message = "Type the passphrase."
            return
        }
        isWorking = true
        message = nil
        let current = attempt
        let task = Task {
            await finishOpening(vault, passphrase: passphrase, attempt: current)
            isWorking = false
            opening = nil
        }
        opening = task
        await task.value
        // The copy is gone, or the vault came here in another way: choose again.
        if needsList, !ended, !away {
            needsList = false
            await load(keeping: message)
        }
    }

    private func finishOpening(_ vault: ConnectVault, passphrase: String, attempt current: Int) async {
        do {
            let opened = try await service.connectVaultOpen(teamID: vault.teamID, passphrase: passphrase)
            openedVault = opened.vault
            attempt += 1
            needsReload = false
            if ended || away || current != attempt - 1 {
                // The vault is added; it must not stay open behind the lock.
                try? await service.lock()
                if !ended { step = .done(opened.vault) }
                return
            }
            if opened.unlocked, biometry != .none {
                openedWith = passphrase
                step = .faceID(opened.vault)
            } else {
                step = .done(opened.vault)
            }
        } catch {
            guard current == attempt, !ended else { return }
            message = error.localizedDescription
            switch (error as? VaultError)?.code {
            case .invalidInput, .exists, .cancelled, .locked, .removed: needsList = true
            default: break
            }
        }
    }

    // MARK: Face ID

    public func turnOnFaceID() {
        guard case .faceID(let entry) = step, !ended, !away else { return }
        defer { openedWith = nil }
        if let passphrase = openedWith {
            do {
                try keepPassphrase(passphrase, entry.id)
            } catch {
                message = error.localizedDescription
            }
        }
        step = .done(entry)
    }

    public func notNow() {
        guard case .faceID(let entry) = step, !ended else { return }
        openedWith = nil
        step = .done(entry)
    }

    // MARK: Ending

    public func complete() {
        guard case .done(let entry) = step, !ended, !isWorking else { return }
        ended = true
        onFinished(entry)
    }

    /// Leave without a vault. A vault whose opening ended during the cancel leaves this iPhone
    /// again; the copy at Connect stays as it is.
    public func cancel() async {
        guard !ended, openedVault == nil else { return }
        ended = true
        attempt += 1
        openedWith = nil
        message = nil
        step = .cancelled
        dropCopy()
        await cleanup?.value
        // The key derivation ends before the root selects another vault.
        await opening?.value
        if let entry = openedVault {
            _ = try? await service.removeVault(id: entry.id, force: true)
        }
        onCancel()
    }

    public func enterBackground() {
        guard !away else { return }
        away = true
        openedWith = nil
        guard !ended else { return }
        if openedVault != nil {
            if case .faceID(let entry) = step { step = .done(entry) }
            Task { [service] in try? await service.lock() }
            return
        }
        attempt += 1
        message = nil
        needsReload = true
        step = .loading
        dropCopy()
    }

    /// The app is active again, also after a moment in which it only was inactive.
    public func enterForeground() async {
        away = false
        guard needsReload, !ended else { return }
        // An opening that still runs decides first whether the vault is here.
        await opening?.value
        guard needsReload, !ended, !away, openedVault == nil else { return }
        needsReload = false
        await load(keeping: nil)
    }
}
