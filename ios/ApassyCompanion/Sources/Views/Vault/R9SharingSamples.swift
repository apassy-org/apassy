#if DEBUG
import ApassyVaultDemo
import ApassyVaultKit
import Foundation

/// Synthetic people and links for the previews of the sharing and the move screens. The app never
/// shows them.
enum R9SharingSamples {
    private static let now = Int64(Date().timeIntervalSince1970)
    private static let day: Int64 = 86_400

    static let connect = SharingConnect(
        state: .account, linksCheckedAt: now,
        vault: VaultShare(
            state: .owner,
            people: [
                SharingPerson(
                    accountID: "synthetic-account-1", name: "Test Owner", role: .owner, isMe: true,
                    fingerprint: "0000 1111 2222 3333"),
                SharingPerson(
                    accountID: "synthetic-account-2", name: "Test Member", role: .member,
                    fingerprint: "4444 5555 6666 7777"),
                SharingPerson(accountID: "synthetic-account-3", name: "", role: .member, ending: true),
            ]))

    static let links = [
        PreviewLink(
            link: SharedLink(
                uuid: "synthetic-link-1", root: .item, name: "GitHub", relation: .direct, createdAt: now - 2 * day,
                expiresAt: now + 5 * day, oneTime: true, addresses: ["person@example.com"], mine: true, opens: 0),
            root: .item(100)),
        PreviewLink(
            link: SharedLink(
                uuid: "synthetic-link-2", root: .folder, name: "Acme", path: ["Acme"], relation: .direct,
                createdAt: now - 20 * day, expiresAt: now + 10 * day, mine: true, opens: 4, lastOpenedAt: now - day),
            root: .folder(PreviewOrganize.FolderID.acme)),
        PreviewLink(
            link: SharedLink(
                uuid: "synthetic-link-3", root: .folder, name: "Billing", path: ["Acme", "Billing"],
                relation: .direct, createdAt: now - 40 * day, expiresAt: now - 10 * day, mine: false, state: .expired),
            root: .folder(PreviewOrganize.FolderID.billing)),
    ]

    private struct Check: OwnerCheck {
        var biometry: Biometry { .none }
        func confirm(reason: String) async -> Bool { false }
    }

    /// A vault model over `service`, with settings and passphrases in memory.
    @MainActor
    static func vault(_ service: PreviewVaultService) -> VaultModel {
        VaultModel(
            service: service, settings: VaultSettings(defaults: MemorySettingsStore([:])),
            gate: OwnerGate(check: Check(), service: service),
            passphraseStore: DemoPassphraseStore(stored: [:], confirm: { _ in false }))
    }
}
#endif
