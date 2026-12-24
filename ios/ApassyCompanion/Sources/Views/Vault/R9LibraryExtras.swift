import ApassyVaultKit
import Foundation
import Observation

/// What the end of a row shows and the row of the core does not have. Plain fields only.
struct RowExtra: Equatable, Sendable {
    /// "Staging": an environment that the owner or a signal set. Production is in the row itself.
    var environment: String?
    /// "09/28" of a card, "2031" of a document, "1.8 MB" of a file.
    var trailing: String?

    init(_ detail: ItemDetail) {
        environment = CredentialLooks.environmentCap(detail).flatMap { $0.red ? nil : $0.label }
        trailing = CredentialLooks.trailing(detail)
    }
}

/// The extras of the rows on the screen, read once for each revision of an item. A vault that
/// closes takes its extras with it (`keep`). No secret is read: an item gives its protected
/// fields without their values.
@MainActor
@Observable
final class RowExtras {
    struct Key: Hashable {
        let id: LibraryID
        let revision: UInt64
    }

    private var known: [Key: RowExtra] = [:]
    @ObservationIgnored private var asked: Set<Key> = []

    func known(_ record: LibraryID?, _ item: ItemRow) -> RowExtra? {
        record.flatMap { known[Key(id: $0, revision: item.revision)] }
    }

    func load(_ record: LibraryID?, _ item: ItemRow, from vault: VaultModel) async {
        guard let record, Self.canHaveExtra(item), vault.isVaultOpen(record.vault) else { return }
        let key = Key(id: record, revision: item.revision)
        guard asked.insert(key).inserted else { return }
        guard let detail = try? await vault.service.bound(to: record.vault).item(id: item.id),
            vault.isVaultOpen(record.vault)
        else {
            asked.remove(key)
            return
        }
        known[key] = RowExtra(detail)
    }

    /// Forget what belongs to a vault that is not open any more.
    func keep(_ open: [String]) {
        known = known.filter { open.contains($0.key.id.vault) }
        asked = asked.filter { open.contains($0.id.vault) }
    }

    private static func canHaveExtra(_ item: ItemRow) -> Bool {
        switch R9TemplateType(item).template {
        case .card?, .identity?, .file?: true
        case .note?, .bank?, .wifi?: false
        // The core says whether it is production only for a credential that has an environment.
        case nil: item.production == false && item.kind != .login
        }
    }
}

/// Who has each open vault, for "Shared with" on the screen of an item. An answer of Apassy Connect
/// is good for a minute: a Mac can share the vault meanwhile. The sharing screen always asks again.
@MainActor
@Observable
final class VaultAudiences {
    private var known: [String: [SharingPerson]] = [:]
    @ObservationIgnored private var asked: [String: ContinuousClock.Instant] = [:]
    private static let lifetime = Duration.seconds(60)

    /// The other people of the vault; nil when they are not known.
    func others(in vaultID: String) -> [SharingPerson]? {
        known[vaultID].map { people in people.filter { !$0.isMe } }
    }

    func load(_ vault: VaultModel) async {
        guard let session = vault.currentSession, let service = vault.service as? any VaultSharingService
        else { return }
        if let last = asked[session.vaultID], .now - last < Self.lifetime { return }
        asked[session.vaultID] = .now
        let info = try? await service.sharing(vaultID: session.vaultID, target: .vault, connect: true)
        guard vault.isOpen(session), let info, info.vaultID == session.vaultID else {
            // An old answer is no answer: "Only you" may be wrong by now.
            known[session.vaultID] = nil
            asked[session.vaultID] = nil
            return
        }
        switch SharingPeople(info.connect) {
        // A list that can miss a person gives no number.
        case .people(let people, let complete): known[session.vaultID] = complete ? people : nil
        case .notShared: known[session.vaultID] = []
        case .checking, .unknown: known[session.vaultID] = nil
        }
    }

    func keep(_ open: [String]) {
        known = known.filter { open.contains($0.key) }
        asked = asked.filter { open.contains($0.key) }
    }
}
