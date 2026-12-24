import ApassyVaultKit
import SwiftUI

/// What the owner confirms before an item moves to another vault: the item, both places, all that
/// moves or ends, and everyone with a change of access. Only rows: the owner of the view adds the
/// margins, the scrolling, the title, and the actions.
struct R9TransferReview: View {
    let preview: VaultTransferPreview
    /// The item as the library has it, for its tile.
    var row: ItemRow?
    /// The folders that the item leaves; nil when they are not known.
    var fromPaths: [String]?
    let sourceName: String
    let destinationName: String

    private var source: String { R9TransferText.vaults(sourceName, destinationName).source }
    private var destination: String { R9TransferText.vaults(sourceName, destinationName).destination }
    private var kind: ItemKind { ItemKind(rawValue: preview.kind.rawValue) ?? .custom }
    /// The copy is in the destination already, and only the source is deleted.
    private var finishing: Bool { preview.finishesEarlier }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // The confirmed name is the one of the preview: a sync can rename the row meanwhile.
            if let row, row.title == preview.title {
                R9SharingItemIdentity(row: row, detail: CredentialLooks.moveLine(row), margin: 15)
            } else {
                R9Identity(symbol: kind.symbol, title: R9TransferText.title(preview), subtitle: kind.label)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            TransferLine()
            if finishing {
                TransferNoteRow(
                    symbol: "arrow.clockwise", color: R9.warn, title: "Finish an earlier move",
                    detail: "The copy is already in \(destination). This step only deletes the item from \(source)."
                )
            }
            TransferRow {
                R9MovePaths(
                    title: "From", vaultName: source,
                    paths: fromPaths.map { $0.isEmpty ? [FolderTree.noFolder] : $0 } ?? [""])
            }
            TransferRow {
                R9MovePaths(
                    title: finishing ? "Copy is now in" : "To", vaultName: destination,
                    paths: [R9TransferText.folder(preview)])
            }
            access
            warnings
            contents
            removed
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: Contents

    @ViewBuilder private var contents: some View {
        TransferHeader(title: finishing ? "Already in \(destination)" : "What moves")
        TransferNoteRow(
            symbol: "list.bullet", title: R9TransferText.contents(preview),
            detail: "Notes, tags and the history of the item are included. Values stay hidden here."
        )
        ForEach(Array(preview.fields.enumerated()), id: \.offset) { _, field in
            TransferFieldRow(name: field.name, value: field.secret ? "Secret" : "Not secret", secret: field.secret)
        }
        if preview.hasPasskey {
            TransferFieldRow(name: "Passkey", value: "Secret", secret: true)
        }
        if preview.alwaysAsk {
            TransferNoteRow(
                symbol: "hand.raised", title: "Always ask me stays on",
                detail: "Agents in \(destination) need your approval for each use."
            )
        }
        if preview.archived {
            TransferNoteRow(
                symbol: "archivebox", title: "The item stays archived", detail: "Agents cannot use it until you restore it."
            )
        }
    }

    @ViewBuilder private var removed: some View {
        TransferHeader(title: "What ends in \(source)")
        TransferNoteRow(
            symbol: "folder.badge.minus", title: "Old folders and direct shares",
            detail: "The item leaves all its folders in \(source), and its direct shares end. They do not move."
        )
        TransferNoteRow(
            symbol: "key.slash", title: "Agent permissions for this item",
            detail: "Permissions, exceptions and remembered answers in \(source) end. They do not move."
        )
    }

    // MARK: Access

    @ViewBuilder private var access: some View {
        let change = preview.access
        if change.gains.isEmpty, change.keeps.isEmpty, change.loses.isEmpty {
            TransferHeader(title: "Access")
            TransferNoteRow(
                symbol: "person", title: "No other access found",
                detail: "Neither vault lists another person, device or agent with access to this item."
            )
        } else {
            ForEach(R9TransferText.Effect.allCases, id: \.self) { effect in
                ForEach(Self.kinds, id: \.self) { kind in
                    group(R9TransferText.parties(change, effect).filter { $0.kind == kind }, kind, effect)
                }
            }
            if !change.loses.isEmpty {
                TransferNoteRow(
                    symbol: "info.circle", title: "Copies can remain",
                    detail: "Anyone who loses access keeps what they already saw or copied. "
                        + "Change the secrets if that matters."
                )
            }
        }
    }

    private static let kinds: [VaultTransferPreview.PartyKind] = [.person, .device, .approvalDevice, .agent]

    @ViewBuilder private func group(
        _ parties: [VaultTransferPreview.Party], _ kind: VaultTransferPreview.PartyKind,
        _ effect: R9TransferText.Effect
    ) -> some View {
        if !parties.isEmpty {
            TransferHeader(title: R9TransferText.heading(effect, kind, finishing: finishing))
            ForEach(Array(parties.enumerated()), id: \.offset) { _, party in
                TransferPartyRow(
                    kind: kind,
                    name: R9TransferText.name(party),
                    detail: R9TransferText.detail(
                        party, effect, vault: effect == .loses ? source : destination, in: preview.access),
                    change: R9TransferText.change(party, effect, finishing: finishing),
                    effect: effect
                )
            }
        }
    }

    // MARK: Warnings

    @ViewBuilder private var warnings: some View {
        if !preview.warnings.isEmpty {
            TransferHeader(title: finishing ? "Check before you finish" : "Check before you move")
            ForEach(Array(preview.warnings.enumerated()), id: \.offset) { _, warning in
                let text = R9TransferText.warning(warning, source: source, destination: destination)
                TransferNoteRow(
                    symbol: "exclamationmark.triangle", color: R9.warn, title: text.title, detail: text.detail,
                    spoken: "Warning"
                )
            }
        }
    }
}

// MARK: - Rows

private struct TransferLine: View {
    var body: some View {
        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
    }
}

private struct TransferHeader: View {
    let title: String

    var body: some View {
        R9SectionHeader(title).padding(.top, 20).padding(.bottom, 8)
    }
}

/// The full width, the height of a data row, and the line below it.
private struct TransferRow<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(spacing: 0) {
            content
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
                .accessibilityElement(children: .combine)
            TransferLine()
        }
    }
}

private struct TransferPathRow: View {
    let title: String
    let path: String

    var body: some View {
        TransferRow {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: title).modifier(TransferFont(.detail)).foregroundStyle(R9.mut)
                Text(verbatim: path).modifier(TransferFont(.strong)).foregroundStyle(R9.fg)
            }
            .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// A fact in words. The symbol only decorates it, except for `spoken`.
private struct TransferNoteRow: View {
    let symbol: String
    var color = R9.mut
    let title: String
    let detail: String
    /// What VoiceOver says for the symbol.
    var spoken: String?

    var body: some View {
        TransferRow {
            HStack(alignment: .firstTextBaseline, spacing: R9RowIcon.spacing) {
                Image(systemName: symbol)
                    .modifier(TransferFont(.detail))
                    .foregroundStyle(color)
                    .frame(minWidth: 18)
                    .accessibilityLabel(spoken ?? "")
                    .accessibilityHidden(spoken == nil)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: title).modifier(TransferFont(.strong)).foregroundStyle(R9.fg)
                    Text(verbatim: detail).modifier(TransferFont(.detail)).foregroundStyle(R9.mut)
                }
                .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// The name of a field, never its value.
private struct TransferFieldRow: View {
    let name: String
    let value: String
    let secret: Bool

    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
            : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 12))
        TransferRow {
            layout {
                Text(verbatim: name.isEmpty ? "Unnamed field" : name)
                    .modifier(TransferFont(.body))
                    .foregroundStyle(R9.fg)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                HStack(spacing: 4) {
                    if secret { Image(systemName: "lock").accessibilityHidden(true) }
                    Text(verbatim: value)
                }
                .modifier(TransferFont(.detail))
                .foregroundStyle(R9.mut)
            }
        }
    }
}

private struct TransferPartyRow: View {
    let kind: VaultTransferPreview.PartyKind
    let name: String
    let detail: String
    let change: String
    let effect: R9TransferText.Effect

    @Environment(\.dynamicTypeSize) private var typeSize
    @ScaledMetric(relativeTo: .body) private var tile: CGFloat = 32

    var body: some View {
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
            : AnyLayout(HStackLayout(alignment: .center, spacing: 12))
        TransferRow {
            layout {
                icon
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: name).modifier(TransferFont(.strong)).foregroundStyle(R9.fg)
                    Text(verbatim: detail).modifier(TransferFont(.detail)).foregroundStyle(R9.mut)
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                HStack(spacing: 4) {
                    Image(systemName: effectSymbol).accessibilityHidden(true)
                    Text(verbatim: change).fixedSize(horizontal: false, vertical: true)
                }
                .modifier(TransferFont(.detail))
                .foregroundStyle(color)
            }
        }
    }

    /// People have their initials, agents their mark, and devices a square with a symbol.
    @ViewBuilder
    private var icon: some View {
        switch kind {
        case .person: R9Avatar(name: name)
        case .agent: R9AgentMark(name: name, size: 32)
        case .device, .approvalDevice:
            let size = min(tile, 48)
            RoundedRectangle(cornerRadius: size / 4, style: .continuous)
                .fill(R9.raised)
                .frame(width: size, height: size)
                .overlay { Image(systemName: symbol).font(.system(size: size * 0.45)) }
                .foregroundStyle(R9.mut)
                .accessibilityHidden(true)
        }
    }

    private var symbol: String {
        switch kind {
        case .person: "person"
        case .device: "laptopcomputer"
        case .approvalDevice: "iphone"
        case .agent: "cpu"
        }
    }

    private var effectSymbol: String {
        switch effect {
        case .gains: "plus.circle"
        case .loses: "minus.circle"
        case .keeps: "checkmark.circle"
        }
    }

    private var color: Color {
        switch effect {
        case .gains: R9.warn
        case .loses: R9.bad
        case .keeps: R9.mut
        }
    }
}

/// The text styles of the system, so the rows follow Dynamic Type.
private struct TransferFont: ViewModifier {
    enum Role { case body, strong, detail }

    private let role: Role

    init(_ role: Role) {
        self.role = role
    }

    func body(content: Content) -> some View {
        switch role {
        case .body: content.font(.body)
        case .strong: content.font(.body.weight(.medium))
        case .detail: content.font(.subheadline)
        }
    }
}

/// The words of a move to another vault. The Mac and the iPhone use the same text.
enum R9TransferText {
    enum Effect: CaseIterable {
        case gains, loses, keeps
    }

    // MARK: Failures

    /// Says that nothing changed only when that is certain.
    static func message(_ failure: VaultTransferFailure) -> String {
        switch failure.reason {
        case .locked(.source):
            "The source vault is locked. \(unchanged) Unlock it and review the move again."
        case .locked(.destination):
            "The destination vault is locked. \(unchanged) Unlock it and review the move again."
        case .sameVault:
            "Both are copies of the same vault. \(unchanged) Choose another destination vault."
        case .folderGone:
            "The chosen folder is no longer in the destination vault. \(unchanged) Choose another folder."
        case .audience(.source):
            audience("source")
        case .audience(.destination):
            audience("destination")
        case .refused(let refusals):
            refused(refusals)
        case .changed:
            "The item, the destination or the access changed after this review. \(unchanged) Review the move again."
        case .unconfirmed, .unknown:
            "Apassy cannot confirm the result of the move. The item is in at least one of the two vaults, "
                + "and it can be in both. Unlock both vaults and look for it before you try again. "
                + "Do not delete either copy until you have checked."
        case .vault(let error):
            vault(error)
        }
    }

    private static let unchanged = "Nothing changed in either vault."

    /// Why an item stays in, or out of, a vault that syncs with iCloud Drive.
    static let iCloudReaders =
        "Apassy cannot see who can open a vault file in iCloud Drive, so items cannot move to or from it. "
        + "You can still move items between folders inside that vault."

    /// A connection problem has its own message, so this one names no such cause.
    private static func audience(_ side: String) -> String {
        "Apassy cannot confirm everyone who can open the \(side) vault. \(unchanged) "
            + "Each vault must be only on this iPhone, or in your own Apassy Connect account with a verified "
            + "list of people. A vault in iCloud Drive, on another relay, or shared with you by someone else "
            + "has no such list on this iPhone."
    }

    private static func refused(_ refusals: [VaultTransferFailure.Refusal]) -> String {
        let start = "This item cannot move as it is. \(unchanged)"
        switch refusals.count {
        case 0: return start
        case 1: return "\(start) \(reason(refusals[0]))"
        default: return ([start] + refusals.map { "• \(reason($0))" }).joined(separator: "\n")
        }
    }

    private static func reason(_ refusal: VaultTransferFailure.Refusal) -> String {
        switch refusal {
        case .unsupportedRecord:
            "It has data that this version of Apassy cannot move without loss."
        case .unreadablePasskey:
            "Its passkey cannot be read."
        case .mirror:
            "It is a read-only copy of an item in a shared vault."
        case .memberKey:
            "It is a key that a team host made for one member."
        case .hasMemberKeys:
            "Keys of team members come from this item."
        case .needsReview:
            "It came from a restored backup. Review its agent settings first."
        case .conflictCopy:
            "It is a copy from a sync conflict. Resolve the conflict first."
        case .hasConflictCopies:
            "Copies from a sync conflict still hold its secrets. Resolve the conflict first."
        case .publicLinks(let names) where names.isEmpty:
            "It has open public links. Revoke them first."
        case .publicLinks(let names):
            "It has open public links. Revoke them first: \(quoted(names))."
        case .variableTaken(let name):
            "Another item in the destination vault uses the variable name “\(name)”."
        case .passkeyTaken(let title):
            "“\(title)” in the destination vault has the same passkey."
        case .copyDiffers:
            "A copy from an earlier move is in the destination vault, and it no longer matches this item. "
                + "Compare both, keep the right one and delete the other."
        case .filesFull:
            "The destination vault has no room for this file. All files of a vault can have up to 18 MB together. "
                + "Delete a file there that you do not need, or choose another vault."
        case .unknown:
            "This version of Apassy does not know the reason. Update Apassy before you try again."
        }
    }

    private static func vault(_ error: VaultTransferFailure.VaultError) -> String {
        switch error {
        case .locked:
            "A vault is locked. \(unchanged) Unlock both vaults and review the move again."
        case .alreadyExists:
            "The destination vault already has a matching record. \(unchanged)"
        case .notFound:
            "The item or the folder is no longer there. \(unchanged) Choose again."
        case .conflict:
            "The vault changed during the move. \(unchanged) Review the move again."
        case .invalidInput:
            "The vault did not accept this move. \(unchanged)"
        case .wrongKeyOrCorrupt:
            "A vault cannot be read with its key, or it is damaged. \(unchanged)"
        case .unsupportedSchema:
            "This version of Apassy cannot use the format of a vault. \(unchanged) Update Apassy and try again."
        case .busy:
            "A vault is busy. \(unchanged) Try again in a moment."
        case .io, .storage:
            "Apassy cannot read or write a vault file. \(unchanged) Check the free space and try again."
        case .expired:
            "The time for this step is over. \(unchanged) Review the move again."
        case .damaged:
            "A vault is damaged. \(unchanged)"
        case .otherVault:
            "A vault file is not the one that Apassy expected. \(unchanged) Open both vaults again."
        case .unknown:
            "A vault reported an error that this version of Apassy does not know. "
                + "Unlock both vaults and check the item before you try again."
        }
    }

    // MARK: Review

    static func title(_ preview: VaultTransferPreview) -> String {
        preview.title.isEmpty ? "Untitled item" : preview.title
    }

    /// The names of the two vaults. Two vaults can have the same name.
    static func vaults(_ source: String, _ destination: String) -> (source: String, destination: String) {
        let from = source.isEmpty ? "the source vault" : source
        let to = destination.isEmpty ? "the destination vault" : destination
        return from == to ? ("\(from) (source)", "\(to) (destination)") : (from, to)
    }

    static func folder(_ preview: VaultTransferPreview) -> String {
        if !preview.folderPath.isEmpty { return preview.folderPath.joined(separator: " / ") }
        return preview.folder == nil ? FolderTree.noFolder : "Folder without a name"
    }

    /// "3 fields, 2 of them secret, and a passkey".
    static func contents(_ preview: VaultTransferPreview) -> String {
        let count = preview.fields.count
        let secrets = preview.fields.count(where: \.secret)
        let fields = switch count {
        case 0: "No fields"
        case 1: secrets == 1 ? "1 field, which is secret" : "1 field, not secret"
        default: "\(count) fields, \(secrets == 0 ? "none" : "\(secrets)") of them secret"
        }
        return preview.hasPasskey ? "\(fields), and a passkey" : fields
    }

    static func warning(_ warning: VaultTransferPreview.Warning, source: String, destination: String)
        -> (title: String, detail: String)
    {
        switch warning {
        case .sameTitle(let count):
            (
                count == 1 ? "1 item has the same name" : "\(count) items have the same name",
                "In \(destination). Apassy keeps them as separate items."
            )
        case .folderLink(let name, let expiresAt):
            (
                "A public link can still show an old copy",
                "Folder link “\(name)”, until \(date(expiresAt)). The move does not end this link."
            )
        case .sharesEnd(let vaults):
            (
                "Shares with other vaults end",
                vaults.isEmpty
                    ? "This item is no longer shared from \(source)."
                    : "This item is no longer shared from \(source) with \(quoted(vaults))."
            )
        case .previousValueLost(let field):
            (
                "A previous value is lost",
                "The value of “\(field)” before its last replacement does not move. You cannot restore it later."
            )
        }
    }

    static func parties(_ access: VaultTransferPreview.AccessChange, _ effect: Effect) -> [VaultTransferPreview.Party] {
        switch effect {
        case .gains: access.gains
        case .loses: access.loses
        case .keeps: access.keeps
        }
    }

    /// The heading of a group: the effect and one kind, so an agent is never among the people.
    static func heading(_ effect: Effect, _ kind: VaultTransferPreview.PartyKind, finishing: Bool) -> String {
        let group = switch kind {
        case .person: "People"
        case .device: "Synced devices"
        case .approvalDevice: "Approval devices"
        case .agent: "Agents"
        }
        let change = switch (effect, kind) {
        case (.gains, .approvalDevice): finishing ? "already answer requests" : "start answering requests"
        case (.keeps, .approvalDevice): "keep answering requests"
        case (.loses, .approvalDevice): "stop answering requests"
        case (.gains, _): finishing ? "already added by the earlier move" : "gain access"
        case (.keeps, _): "in both vaults"
        case (.loses, _): "lose access"
        }
        return "\(group) · \(change)"
    }

    /// The effect at the end of a row. It is clear without its color.
    static func change(_ party: VaultTransferPreview.Party, _ effect: Effect, finishing: Bool) -> String {
        switch (effect, party.access) {
        case (.gains, .answersRequests): finishing ? "Answers" : "Starts answering"
        case (.keeps, .answersRequests): "Keeps answering"
        case (.loses, .answersRequests): "Stops answering"
        // The access is that of the destination, where this account did not join yet.
        case (.gains, .mayJoin), (.keeps, .mayJoin): "Access after joining"
        case (.gains, .archived), (.keeps, .archived): "No use while archived"
        case (.gains, _): finishing ? "Has access" : "Gains access"
        case (.keeps, _): "Keeps access"
        case (.loses, _): "Loses access"
        }
    }

    static func name(_ party: VaultTransferPreview.Party) -> String {
        guard party.name.isEmpty else { return party.name }
        return switch party.kind {
        case .person: "Unnamed person"
        case .device: "Unnamed device"
        case .approvalDevice: "Unnamed approval device"
        case .agent: "Unnamed agent"
        }
    }

    /// What the party is, and its access in `vault`: the destination, or the source for a loss.
    static func detail(
        _ party: VaultTransferPreview.Party, _ effect: Effect, vault: String,
        in access: VaultTransferPreview.AccessChange
    ) -> String {
        let role = switch party.kind {
        case .person: party.access == .mayJoin ? "Invited to \(vault)" : "Shares \(vault)"
        case .device: "Syncs \(vault)"
        case .approvalDevice: "Approval device of \(vault)"
        case .agent: "Agent in \(vault)"
        }
        let before = effect == .loses
        let use = switch party.access {
        case .readsVault: before ? "Could read this item there" : "Can read every secret in that vault"
        case .mayJoin: before ? "Could read this item after joining" : "Can read every secret there after joining"
        case .answersRequests: before ? "Allowed or denied use by agents" : "Allows or denies use by agents"
        case .bouncerDecides: before ? "The bouncer decided each use" : "The bouncer decides each use"
        case .alwaysAsk: before ? "Each use waited for you" : "Each use waits for you"
        case .archived: "No use while the item is archived"
        }
        let parts = [role, use, needsID(party, effect, in: access) ? "ID \(party.id)" : nil]
        return parts.compactMap(\.self).joined(separator: " · ")
    }

    /// A name that is missing, or that two parties have, needs the ID. The numbers of agents are
    /// those of one vault, so agents compare only inside one group.
    private static func needsID(
        _ party: VaultTransferPreview.Party, _ effect: Effect, in access: VaultTransferPreview.AccessChange
    ) -> Bool {
        if party.name.isEmpty { return true }
        let others = party.kind == .agent
            ? parties(access, effect)
            : access.gains + access.keeps + access.loses
        return others.contains { $0.kind == party.kind && $0.name == party.name && $0.id != party.id }
    }

    private static func quoted(_ names: [String]) -> String {
        names.map { "“\($0)”" }.joined(separator: ", ")
    }

    private static func date(_ seconds: UInt64) -> String {
        Date(timeIntervalSince1970: TimeInterval(seconds)).formatted(date: .abbreviated, time: .shortened)
    }
}

#if DEBUG
#Preview("Transfer review · Light") {
    TransferReviewSample().preferredColorScheme(.light)
}

#Preview("Transfer review · Dark") {
    TransferReviewSample().preferredColorScheme(.dark)
}

/// Synthetic data in the form of the contract.
private struct TransferReviewSample: View {
    private static let json = """
        {"digest": "00", "item_id": 7, "title": "Example mail", "kind": "login", "revision": 3,
         "fields": [{"name": "username", "secret": false}, {"name": "password", "secret": true}],
         "has_passkey": true, "archived": false, "always_ask": true,
         "folder": "f0", "folder_path": ["Work", "Servers"],
         "access": {
           "gains": [{"kind": "person", "id": "acc-1", "name": "Alice Example", "access": "reads_vault"},
                     {"kind": "agent", "id": "4", "name": "Builder", "access": "always_ask"}],
           "keeps": [{"kind": "device", "id": "dev-1", "name": "", "access": "reads_vault"}],
           "loses": [{"kind": "approval_device", "id": "dev-2", "name": "Phone", "access": "answers_requests"},
                     {"kind": "agent", "id": "4", "name": "Deployer", "access": "bouncer_decides"}]},
         "warnings": [{"code": "same_title", "count": 2}, {"code": "previous_value_lost", "field": "password"}],
         "finishes_earlier": false}
        """

    var body: some View {
        ScrollView {
            if let preview = try? JSONDecoder().decode(VaultTransferPreview.self, from: Data(Self.json.utf8)) {
                R9TransferReview(preview: preview, sourceName: "Studio", destinationName: "Personal")
                    .padding(.horizontal, R9.inset)
            }
        }
        .background(R9.panel)
    }
}
#endif
