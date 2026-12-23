import ApassyMacKit
import SwiftUI

struct AccessSection: View {
    let item: ItemDetails

    @Environment(SharingModel.self) private var model: SharingModel?

    var body: some View {
        if let model {
            let people = model.people?.people.contains { !$0.you } == true ? model.people?.people ?? [] : []
            let direct = model.inspectedItem == item.id ? model.itemLinks.filter { $0.state == .live } : []
            let inherited = model.inspectedItem == item.id ? model.folderLinks.filter { $0.state == .live } : []
            VStack(alignment: .leading, spacing: DS.s2) {
                if people.isEmpty && direct.isEmpty && inherited.isEmpty {
                    HStack {
                        Text(model.inspectedItem == item.id ? model.accessSummary : "Not checked")
                            .foregroundStyle(R9.mut)
                        Spacer()
                        ShareButton(item: item)
                    }
                }
                if !people.isEmpty {
                    R9SectionHeader("People · Synced access")
                    ForEach(people) { person in
                        PersonAccessRow(
                            person: person.accessPerson,
                            detail: person.detail(source: "Via \(model.vaultName ?? "this") vault")
                        ) {
                            Text(person.roleTitle).font(.system(size: 13)).foregroundStyle(R9.mut)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
                if !direct.isEmpty {
                    R9SectionHeader("Links · Copies of this item")
                    ForEach(direct) { row in PublicLinkAccessRow(row: row, model: model) }
                }
                ForEach(inherited) { row in
                    let name = model.tree?.folders.first { $0.uuid == row.root.uuid }?.name ?? row.name
                    R9SectionHeader("Link · Copy of the \(name) folder")
                    PublicLinkAccessRow(row: row, model: model)
                }
            }
        }
    }
}

struct ScopedAgentAccessSection: View {
    struct Context: Hashable {
        let vault: String
        let item: Int64
    }

    private struct Refresh: Equatable {
        let event: Int
        let change: Int
    }

    let context: Context
    let session: SessionModel
    @State private var grants: [ScopedAccessGrant]?
    /// The unlock that `grants` were read in.
    @State private var grantsUnlockID: String?
    @State private var loadFailed = false
    @State private var revokeFailed = false
    @State private var revoking = false
    @State private var changeRevision = 0

    private var refresh: Refresh {
        Refresh(event: session.accessGrantsRevision, change: changeRevision)
    }

    private var isCurrent: Bool {
        session.canInteractWithDetail && session.selection == context.item &&
            session.session?.vault?.path == context.vault
    }

    var body: some View {
        let request = refresh
        let expiry = grants?.compactMap(\.expiresAt).min()
        Section {
            ForEach(grants ?? []) { grant in
                VStack(alignment: .leading, spacing: DS.s1) {
                    LabeledContent(grant.agent, value: duration(grant))
                    Text(verbatim: "\(grant.action.capitalized) · \(grant.project)")
                    Text(verbatim: grant.folder)
                    Text(verbatim: grant.hosts.joined(separator: ", "))
                    if !grant.available {
                        Text("Currently unavailable").foregroundStyle(.secondary)
                    }
                    Button("Revoke Grant", role: .destructive) {
                        let unlock = grantsUnlockID ?? session.shownUnlockID
                        Task { await revoke(grant, in: unlock) }
                    }
                    .disabled(revoking)
                }
            }
            if loadFailed {
                Text("Apassy could not load agent access grants.").foregroundStyle(.secondary)
            } else if grants == nil {
                Text("Loading agent access grants…").foregroundStyle(.secondary)
            } else if grants?.isEmpty == true {
                Text("No agent access grants.").foregroundStyle(.secondary)
            }
            if revokeFailed {
                Text("Apassy could not revoke this grant.").foregroundStyle(.secondary)
            }
        } header: {
            Text("Agent Access Grants")
                .task(id: request) { await load(request) }
                .task(id: expiry) {
                    guard let expiry else { return }
                    let delay = TimeInterval(expiry) - Date().timeIntervalSince1970
                    if delay > 0 { try? await Task.sleep(for: .seconds(delay)) }
                    guard !Task.isCancelled, isCurrent else { return }
                    changeRevision &+= 1
                }
        }
    }

    private func duration(_ grant: ScopedAccessGrant) -> String {
        if grant.choice == "allow_once" { return "Once" }
        if let end = grant.expiresAt {
            return "Until \(Date(timeIntervalSince1970: TimeInterval(end)).formatted())"
        }
        return grant.choice == "until_lock" ? "Until Apassy Locks" : "Always"
    }

    private func load(_ request: Refresh) async {
        guard !Task.isCancelled, isCurrent, request == refresh else { return }
        do {
            // Before the grants, so that grants of a later vault never get a usable unlock.
            let unlock = session.shownUnlockID
            let entries = try await session.core.scopedAccessGrants(item: context.item)
            guard !Task.isCancelled, isCurrent, request == refresh else { return }
            grants = entries
            grantsUnlockID = unlock
            loadFailed = false
        } catch {
            guard !Task.isCancelled, isCurrent, request == refresh else { return }
            grants = nil
            loadFailed = true
        }
    }

    private func revoke(_ grant: ScopedAccessGrant, in unlockID: String?) async {
        guard isCurrent, !revoking else { return }
        revoking = true
        defer { revoking = false }
        do {
            try await VaultFence.$unlockID.withValue(unlockID) {
                try await session.core.revokeScopedAccessGrant(item: context.item, grant: grant)
            }
            guard isCurrent else { return }
            grants?.removeAll { $0.id == grant.id }
            revokeFailed = false
        } catch {
            guard isCurrent else { return }
            revokeFailed = true
        }
        changeRevision &+= 1
    }
}

struct PublicLinkAccessRow: View {
    let row: LinkRow
    let model: SharingModel
    /// The unlock that a sheet kept. Nil on the card of an item: a click then uses the vault on the screen.
    var unlockID: String?
    @State private var copyFeedback = LinkCopyFeedback()

    private var expiryDate: String {
        EffectSentence.date(Date(timeIntervalSince1970: TimeInterval(row.expiresAt)))
    }

    private var opens: String {
        "opened \(row.opens) \(row.opens == 1 ? "time" : "times")"
    }

    private var audience: String {
        row.addresses.isEmpty ? "Anyone with the link" : row.addresses.joined(separator: ", ")
    }

    var body: some View {
        HStack(spacing: DS.s2) {
            Tile(icon: "link").accessibilityHidden(true)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(audience).lineLimit(1).help(audience)
                Text(copyFeedback.isVisible ? "Link copied. Clears in 2 minutes." : "Until \(expiryDate) · \(opens)")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: DS.s1)
            IconButton(icon: "copy", label: "Copy link") {
                let unlock = unlockID ?? model.unlockID
                Task { await copyFeedback.copy(row.uuid, model: model, in: unlock) }
            }
            if row.mine {
                Button("Revoke Link", role: .destructive) {
                    let unlock = unlockID ?? model.unlockID
                    Task { await model.revoke(row.uuid, in: unlock) }
                }
                .accessibilityLabel("Revoke link, until \(expiryDate)")
            }
        }
        .disabled(model.isWorking)
        .task(id: copyFeedback.expiresAt) { await copyFeedback.clearAfterExpiry() }
    }
}

@MainActor @Observable
final class LinkCopyFeedback {
    private(set) var expiresAt: ContinuousClock.Instant?

    var isVisible: Bool { expiresAt != nil }

    func copy(_ uuid: String, model: SharingModel, in unlockID: String?) async {
        guard await model.copy(uuid, in: unlockID) else { return }
        expiresAt = .now.advanced(by: .seconds(120))
        AccessibilityNotification.Announcement("Link copied. Clears in 2 minutes.").post()
    }

    func clearAfterExpiry() async {
        guard let deadline = expiresAt else { return }
        do {
            try await Task.sleep(until: deadline, clock: .continuous)
            if !Task.isCancelled, expiresAt == deadline { expiresAt = nil }
        } catch {
            // A new copy or a closed view cancels this timer.
        }
    }
}

#if DEBUG
#Preview("Access · Light") {
    SharingPreview { session, _ in
        if let item = session.selectedItem { Form { AccessSection(item: item) }.formStyle(.grouped) }
    }
    .frame(width: 380, height: 180)
    .preferredColorScheme(.light)
}

#Preview("Access · Dark") {
    SharingPreview { session, _ in
        if let item = session.selectedItem { Form { AccessSection(item: item) }.formStyle(.grouped) }
    }
    .frame(width: 380, height: 180)
    .preferredColorScheme(.dark)
}
#endif
