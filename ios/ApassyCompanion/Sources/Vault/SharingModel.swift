import ApassyVaultKit
import Foundation
import Observation

/// Who can open the vault, one folder, or one item: the people of the vault and the public links.
/// The rows of the vault show first; then Apassy Connect adds the people and the state of the links.
/// The answer belongs to the open session: a lock, the background, or another vault drops it, and a
/// late answer never comes back.
@MainActor
@Observable
final class SharingModel {
    enum Phase: Equatable {
        case loading
        case loaded
        /// The core of this app has no sharing calls.
        case unsupported
        case failed(String)
    }

    private(set) var phase: Phase = .loading
    private(set) var info: SharingInfo?
    /// Apassy Connect is being asked.
    private(set) var isChecking = false
    /// The link that a revoke runs for.
    private(set) var revoking: String?
    /// The message of a failed revoke. The screen shows it: the alert of the tabs cannot show above
    /// a sheet.
    var alert: String?

    let target: SharingTarget
    /// The vault that was open when the screen opened. The screen never shows another one.
    let vaultID: String?
    @ObservationIgnored let vault: VaultModel
    /// A load that is not the last one is dropped.
    @ObservationIgnored private var turn = 0
    @ObservationIgnored private var sessionWork: Int?

    init(vault: VaultModel, target: SharingTarget) {
        self.vault = vault
        self.target = target
        vaultID = vault.vault?.id
    }

    private var service: (any VaultSharingService)? { vault.service as? any VaultSharingService }

    var people: SharingPeople { info.map { SharingPeople($0.connect) } ?? .checking }

    /// The name of the target, also while it loads.
    var name: String {
        if let info { return info.name }
        guard vault.vault?.id == vaultID else { return "" }
        switch target {
        case .vault: return vault.vault?.name ?? ""
        case .folder(let uuid): return vault.folderTree.folder(uuid)?.name ?? ""
        case .item(let id): return vault.item(id)?.title ?? ""
        }
    }

    func links(_ relation: SharedLink.Relation) -> [SharedLink] {
        info?.links.filter { $0.relation == relation } ?? []
    }

    /// The link as the last answer has it; nil when it is gone.
    func link(_ uuid: String) -> SharedLink? { info?.links.first { $0.uuid == uuid } }

    // MARK: Loading

    /// Read the vault, then ask Apassy Connect. What is on the screen stays while it is read again.
    func load() async {
        self.turn += 1
        let turn = self.turn
        isChecking = false
        guard let service else {
            phase = .unsupported
            return
        }
        guard let vaultID, let session = vault.currentSession, session.vaultID == vaultID else {
            drop()
            return
        }
        vault.endSessionWork(sessionWork)
        sessionWork = vault.whenSessionEnds(session) { [weak self] in self?.drop() }
        if info == nil {
            phase = .loading
            guard await read(service, vaultID, connect: false, turn, session) else { return }
        }
        isChecking = true
        defer { if turn == self.turn { isChecking = false } }
        _ = await read(service, vaultID, connect: true, turn, session)
    }

    /// True when the answer is on the screen.
    private func read(
        _ service: any VaultSharingService, _ vaultID: String, connect: Bool, _ turn: Int, _ session: VaultModel.Session
    ) async -> Bool {
        do {
            let fresh = try await service.sharing(vaultID: vaultID, target: target, connect: connect)
            guard turn == self.turn, vault.isOpen(session), fresh.vaultID == vaultID else { return false }
            info = fresh
            phase = .loaded
            return true
        } catch {
            guard turn == self.turn, vault.isOpen(session) else { return false }
            failed(error, connect: connect)
            return false
        }
    }

    private func failed(_ error: any Error, connect: Bool) {
        let code = (error as? VaultError)?.code
        if code == .locked {
            vault.report(error)
        } else if let vaultError = error as? VaultError, VaultModel.lacksFolders(vaultError), info == nil {
            // An older core answers that it does not know the call.
            phase = .unsupported
        } else if connect, info != nil, code != .notFound, code != .wrongVault {
            // The links of the vault stay; the people and the states are not known.
            info?.connect = SharingConnect(state: .unavailable, message: error.localizedDescription)
        } else {
            info = nil
            phase = .failed(error.localizedDescription)
        }
    }

    /// The session ended: nothing that was read stays, and a running load is dropped.
    private func drop() {
        turn += 1
        info = nil
        isChecking = false
        alert = nil
        phase = .loading
    }

    // MARK: Revoking a link

    /// End a link after the owner confirmed it on the screen. It takes access away, so it asks for no
    /// owner check. True when the link is over.
    func revoke(_ link: SharedLink) async -> Bool {
        guard revoking == nil, let service, let vaultID, let info,
            SharingText.revokeRefusal(link, connect: info.connect) == nil,
            let session = vault.currentSession, session.vaultID == vaultID
        else { return false }
        revoking = link.uuid
        defer { revoking = nil }
        do {
            try await service.revokeLink(vaultID: vaultID, uuid: link.uuid)
        } catch let error as VaultError where error.code == .locked {
            vault.report(error)
            return false
        } catch {
            if vault.isOpen(session) { alert = error.localizedDescription }
            return false
        }
        guard vault.isOpen(session) else { return true }
        // A load that started before the revoke must not bring the link back.
        turn += 1
        isChecking = false
        self.info?.links.removeAll { $0.uuid == link.uuid }
        vault.scheduleSync()
        return true
    }
}
