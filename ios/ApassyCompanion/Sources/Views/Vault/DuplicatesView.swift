import ApassyVaultKit
import SwiftUI

/// "Duplicates" of the active vault, from a route of the Vault stack.
struct DuplicatesScreen: View {
    @Environment(VaultModel.self) private var vault

    var body: some View {
        DuplicatesView(vault: vault)
            .navigationSubtitle(vault.openVaults.count > 1 ? vault.vault?.name ?? "" : "")
    }
}

/// "Duplicates": the groups of items that hold the same credential, with the item to keep and
/// a merge after the owner check. Folders and tools, a conflict copy, and a finished import push it. It shows titles,
/// kinds, times, and the labels of the fields that differ, never a value.
struct DuplicatesView: View {
    @State private var model: DuplicatesModel
    /// The group whose merge waits for the confirmation.
    @State private var confirming: DuplicateGroup?
    @State private var confirmingAll = false

    init(vault: VaultModel) {
        _model = State(initialValue: DuplicatesModel(vault: vault))
    }

    var body: some View {
        content
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .r9SurfaceBackground()
            .navigationTitle("Duplicates")
            .navigationBarTitleDisplayMode(.inline)
            .task { await model.load() }
            .refreshable { await model.load() }
            .interactiveDismissDisabled(model.isMerging)
            // Alerts: a dialog of iOS 26 shows no Cancel.
            .alert(
                confirming.map { model.confirmationTitle(for: $0) } ?? "",
                isPresented: Binding(get: { confirming != nil }, set: { if !$0 { confirming = nil } }),
                presenting: confirming
            ) { group in
                Button("Merge") { merge(group) }
                Button("Cancel", role: .cancel) {}
            } message: { group in
                Text(model.mergeMessage(for: group))
            }
            .alert(model.mergeAllTitle, isPresented: $confirmingAll) {
                Button("Merge") { mergeAll() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(DuplicatesModel.mergeAllMessage)
            }
            .alert(
                "Apassy could not finish",
                isPresented: Binding(get: { model.alert != nil }, set: { if !$0 { model.alert = nil } })
            ) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(model.alert ?? "")
            }
    }

    @ViewBuilder
    private var content: some View {
        switch model.phase {
        case .loading:
            ProgressView("Looking for duplicates…")
        case .failed(let message):
            ContentUnavailableView {
                Label("Apassy could not look for duplicates", systemImage: "exclamationmark.triangle")
            } description: {
                Text(message)
            } actions: {
                Button("Try again") { Task { await model.load() } }
                    .buttonStyle(R9SecondaryButtonStyle())
            }
        case .loaded:
            if model.groups.isEmpty {
                ContentUnavailableView {
                    Label("No duplicates found.", systemImage: "checkmark.circle")
                } description: {
                    Text("No two items in this vault hold the same credential.")
                }
            } else {
                list
            }
        }
    }

    private var list: some View {
        VaultUtilityPage {
            ForEach(model.groups) { group in
                groupCard(group)
            }
            if !model.identicalGroups.isEmpty {
                VaultUtilityCard {
                    Text("Keeps one item of each group with the same values. You can restore the others from the archive.")
                    .font(.subheadline)
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.vertical, 12)
                    Button("Merge all identical", systemImage: "square.on.square") { confirmingAll = true }
                        .buttonStyle(R9PrimaryButtonStyle())
                        .disabled(model.isMerging)
                        .padding(.vertical, 12)
                }
            }
        }
        .disabled(model.isMerging)
    }

    private func groupCard(_ group: DuplicateGroup) -> some View {
        VaultUtilityCard(footer: footer(group)) {
            ForEach(group.items) { member in
                memberRow(member, in: group)
            }
            Label(group.differenceSummary, systemImage: group.identical ? "equal.circle" : "notequal.circle")
                .font(.subheadline)
                .foregroundStyle(R9.mut)
                .padding(.vertical, 12)
            if group.mergeable {
                if model.canChoose(in: group) {
                    VaultUtilityField("Keep") {
                        Picker(
                            "Keep",
                            selection: Binding(
                                get: { model.keepID(for: group) ?? group.keep },
                                set: { model.choose($0, for: group) })
                        ) {
                            ForEach(group.keepable) { member in
                                Text(model.name(of: member, in: group)).tag(member.id)
                            }
                        }
                        .pickerStyle(.menu)
                        .labelsHidden()
                        .tint(R9.link)
                    }
                } else if let kept = model.keptMember(of: group) {
                    VaultUtilityField("Keep") { Text(model.name(of: kept, in: group)) }
                        .padding(.vertical, 12)
                        .accessibilityElement(children: .combine)
                }
                Button("Merge", systemImage: "arrow.triangle.merge") { confirming = group }
                    .buttonStyle(R9SecondaryButtonStyle())
                    .padding(.vertical, 12)
            }
        }
    }

    /// Why a group cannot merge, or what a merge does.
    private func footer(_ group: DuplicateGroup) -> String? {
        if !group.mergeable, let reason = group.reason { return reason }
        let notes = [
            group.items.contains(where: \.hasPasskey)
                ? "The item with the passkey is kept: a passkey stays in its own item." : nil,
            group.mergeable ? model.mergeMessage(for: group) : nil,
        ].compactMap { $0 }
        return notes.isEmpty ? nil : notes.joined(separator: " ")
    }

    private func memberRow(_ member: DuplicateMember, in group: DuplicateGroup) -> some View {
        HStack(spacing: 12) {
            R9Identity(symbol: member.kind.symbol, title: model.name(of: member, in: group), subtitle: model.detail(of: member))
            Spacer(minLength: 4)
            if member.hasPasskey {
                Image(systemName: "person.badge.key.fill")
                    .foregroundStyle(R9.link)
                    .accessibilityLabel("Has a passkey")
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func merge(_ group: DuplicateGroup) {
        Task {
            if let kept = await model.merge(group) {
                Toast.shared.show("Merged into “\(kept.title)”. The rest is in the archive.", seconds: 4)
            }
        }
    }

    private func mergeAll() {
        Task {
            let count = await model.mergeAllIdentical()
            if count > 0 {
                Toast.shared.show(count == 1 ? "Merged 1 group." : "Merged \(count) groups.")
            }
        }
    }
}
