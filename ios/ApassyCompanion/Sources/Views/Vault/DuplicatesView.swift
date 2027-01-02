import ApassyVaultKit
import SwiftUI

/// "Find duplicates": the groups of items that hold the same credential, with the item to keep and
/// a merge after the owner check. Settings › Manage vault and a finished import push it. It shows titles,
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
            .confirmationDialog(
                confirming.map { model.confirmationTitle(for: $0) } ?? "",
                isPresented: Binding(get: { confirming != nil }, set: { if !$0 { confirming = nil } }),
                titleVisibility: .visible, presenting: confirming
            ) { group in
                Button("Merge") { merge(group) }
                Button("Cancel", role: .cancel) {}
            } message: { _ in
                Text(DuplicatesModel.mergeMessage)
            }
            .confirmationDialog(model.mergeAllTitle, isPresented: $confirmingAll, titleVisibility: .visible) {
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
                    Text(
                        "Merges each group whose items have the same values. Merged items go to the archive, where you can restore them."
                    )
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
                memberRow(member)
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
                                Text(member.title).tag(member.id)
                            }
                        }
                        .pickerStyle(.menu)
                        .labelsHidden()
                        .tint(R9.link)
                    }
                } else if let kept = model.keptMember(of: group) {
                    VaultUtilityField("Keep") { Text(kept.title) }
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
            group.mergeable ? DuplicatesModel.mergeMessage : nil,
        ].compactMap { $0 }
        return notes.isEmpty ? nil : notes.joined(separator: " ")
    }

    private func memberRow(_ member: DuplicateMember) -> some View {
        HStack(spacing: 12) {
            R9Identity(symbol: member.kind.symbol, title: member.title, subtitle: detail(member))
            Spacer(minLength: 4)
            if member.hasPasskey {
                Image(systemName: "person.badge.key.fill")
                    .foregroundStyle(R9.link)
                    .accessibilityLabel("Has a passkey")
            }
        }
        .accessibilityElement(children: .combine)
    }

    /// "Login · Changed 3 Nov 2026".
    private func detail(_ member: DuplicateMember) -> String {
        guard member.changedAt > 0 else { return member.kind.label }
        let date = Date(timeIntervalSince1970: TimeInterval(member.changedAt)).formatted(date: .abbreviated, time: .omitted)
        return "\(member.kind.label) · Changed \(date)"
    }

    private func merge(_ group: DuplicateGroup) {
        Task {
            if let kept = await model.merge(group) {
                Toast.shared.show("Merged into “\(kept.title)”.")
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
