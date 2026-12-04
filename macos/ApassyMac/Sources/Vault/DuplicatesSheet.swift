import SwiftUI

/// A group of items that look like the same account (`duplicates` in
/// `src/desktop/headless/organize.rs`): titles and labels only.
struct DuplicateGroup: Codable, Hashable, Identifiable, Sendable {
    struct Choice: Codable, Hashable, Sendable {
        var id: UInt64
        var label: String
    }

    /// The ID of the group's first item: the name of the group in a merge.
    var group: UInt64
    var ids: [UInt64]
    var titles: String
    /// "API key · Same values", "Login · Differs: Notes".
    var summary: String
    var identical: Bool
    /// The suggested item to keep; nil when the group cannot merge.
    var keep: UInt64?
    var choices: [Choice]
    /// Why the group cannot merge.
    var reason: String?

    var id: UInt64 { group }
}

struct DuplicateGroups: Codable, Sendable {
    var groups: [DuplicateGroup]
}

extension VaultModel {
    /// "Find Duplicates…".
    func findDuplicates() { showingDuplicates = true }

    func loadDuplicates() async {
        guard let found: DuplicateGroups = try? await app.call("duplicates", as: DuplicateGroups.self) else { return }
        duplicateGroups = found.groups
    }

    /// The credentials of the "Possible Duplicates" filter.
    var duplicateIDs: Set<UInt64> { Set(duplicateGroups.flatMap(\.ids)) }

    /// The active credentials that a duplicate group names.
    var duplicateCount: Int { listing.items.filter { !$0.archived && duplicateIDs.contains($0.id) }.count }

    /// One list section for each group, named by its titles, for the filter.
    func duplicateSections(_ rows: [ItemRow]) -> [Group] {
        duplicateGroups.compactMap { group in
            let members = rows.filter { group.ids.contains($0.id) }
            return members.count > 1 ? Group(id: "duplicates-\(group.group)", title: group.summary, items: members) : nil
        }
    }

    /// Merge `group` into `keep`: the others are archived, not deleted. Throws for the
    /// sheet to show the message.
    func merge(_ group: DuplicateGroup, keep: UInt64) async throws {
        let found = try await app.call("merge_duplicates", ["group": JSONValue(group.group), "keep": JSONValue(keep)],
                                       as: DuplicateGroups.self)
        duplicateGroups = found.groups
        await reload()
    }

    func mergeIdentical() async throws {
        let found = try await app.call("merge_identical", as: DuplicateGroups.self)
        duplicateGroups = found.groups
        await reload()
    }
}

/// Find Duplicates (`ui::duplicates`): each group, what differs, the item to keep, and
/// Merge. The kept item takes the fields of the others; the others are archived.
struct DuplicatesSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    /// The item to keep that the owner picked, by group.
    @State private var keep: [UInt64: UInt64] = [:]
    @State private var busy = false
    @State private var message: String?

    var body: some View {
        let groups = model.duplicateGroups
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Find Duplicates")
                    .font(.headline)
                Text("Credentials that look like the same account: the same username with the same website or the same name, or the same secret values. Merge keeps one credential, adds what the others have, and archives the others.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding([.horizontal, .top], 20)
            .padding(.bottom, 8)
            if groups.isEmpty {
                ContentUnavailableView("No Duplicates Found", systemImage: "checkmark.circle")
            } else {
                Form {
                    ForEach(groups) { group in
                        Section { row(group) }
                    }
                }
                .formStyle(.grouped)
            }
            if let message {
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .font(.callout)
                    .padding(.horizontal, 20)
            }
            HStack {
                Button("Merge All Identical") { act { try await model.mergeIdentical() } }
                    .disabled(busy || !groups.contains { $0.identical && $0.keep != nil })
                    .help("Merge each group whose credentials have the same values")
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(20)
        }
        .frame(minWidth: 480, idealWidth: 560, minHeight: 360, idealHeight: 500)
        .presentationSizing(.fitted)
        // Escape closes it, as "Done" does.
        .onExitCommand { dismiss() }
        .task { await model.loadDuplicates() }
    }

    @ViewBuilder private func row(_ group: DuplicateGroup) -> some View {
        LabeledContent {
            EmptyView()
        } label: {
            Text(group.titles)
            Text(group.summary)
        }
        if let suggested = group.keep, !group.choices.isEmpty {
            let chosen = keep[group.group].flatMap { id in group.choices.contains { $0.id == id } ? id : nil } ?? suggested
            HStack {
                Picker("Keep", selection: Binding(get: { chosen }, set: { keep[group.group] = $0 })) {
                    ForEach(group.choices, id: \.id) { choice in
                        Text(choice.label).tag(choice.id)
                    }
                }
                Button("Merge") { act { try await model.merge(group, keep: chosen) } }
                    .disabled(busy)
            }
        } else {
            Label(group.reason ?? "Cannot merge", systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
        }
    }

    private func act(_ work: @escaping @MainActor () async throws -> Void) {
        busy = true
        message = nil
        Task {
            do {
                try await work()
            } catch {
                message = (error as? BackendError)?.message ?? "Apassy could not merge the items."
                await model.loadDuplicates()
            }
            busy = false
        }
    }
}
