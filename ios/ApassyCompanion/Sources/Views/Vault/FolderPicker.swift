import ApassyVaultKit
import SwiftUI

/// A choice of a folder: "No folder" (the top level), then each folder in tree order, indented by
/// its level. The current places have a checkmark. Choosing calls `onPick` and closes the sheet;
/// when the move fails, the sheet stays open with the core's message (the alert of the tabs cannot
/// show above a sheet).
struct FolderPicker: View {
    let title: String
    /// The current places: nil for the top level. A credential may be in several folders; choosing
    /// one of them moves it there alone.
    let selected: Set<String?>
    /// The folders that can be chosen, in tree order (`FolderTree.choices` or `moveTargets`).
    let choices: [FolderChoice]
    /// The name of the top level: "No folder" for a credential, "Top level" for a folder.
    var topLabel = FolderTree.noFolder
    /// The move. Its failure goes to `VaultModel.report`, which `capturingAlert` hands to the sheet.
    let onPick: (String?) async -> Void
    @Environment(VaultModel.self) private var vault
    @Environment(\.dismiss) private var dismiss
    @State private var picking = false
    /// The message of a failed move.
    @State private var error: String?

    var body: some View {
        NavigationStack {
            List {
                Group {
                    if let error { FolderPickerError(message: error) }
                    row(nil, name: topLabel, level: 0, symbol: "tray")
                    ForEach(choices) { choice in
                        row(choice.folder.uuid, name: choice.folder.name, level: choice.level, symbol: "folder")
                    }
                }
                .r9DetailRow()
            }
            .folderPickerList()
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) { dismiss() }
                }
            }
            .disabled(picking)
        }
        .interactiveDismissDisabled(picking)
    }

    private func row(_ uuid: String?, name: String, level: Int, symbol: String) -> some View {
        Button {
            guard selected != [uuid] else {
                dismiss()
                return
            }
            picking = true
            error = nil
            Task {
                let failure = await vault.capturingAlert { await onPick(uuid) }
                picking = false
                if let failure {
                    error = failure
                } else {
                    dismiss()
                }
            }
        } label: {
            FolderPickerLabel(
                name: name, level: level, symbol: symbol, top: uuid == nil, checked: selected.contains(uuid))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected.contains(uuid) ? .isSelected : [])
    }
}

/// "Add to Folder…": each folder in tree order, a checkmark on the folders of the credential. A tap
/// adds the credential to a folder, or takes it out of a checked one; its other folders stay. The
/// sheet stays open until Done; a failure shows in it.
struct FolderAddPicker: View {
    let item: UInt64
    let choices: [FolderChoice]
    @Environment(VaultModel.self) private var vault
    @Environment(\.dismiss) private var dismiss
    @State private var picking = false
    @State private var error: String?

    var body: some View {
        let current = Set(vault.item(item).map { vault.folderTree.folders(of: $0) } ?? [])
        NavigationStack {
            List {
                Group {
                    if let error { FolderPickerError(message: error) }
                    ForEach(choices) { choice in
                        let checked = current.contains(choice.folder.uuid)
                        Button {
                            toggle(choice.folder.uuid, checked: checked)
                        } label: {
                            FolderPickerLabel(
                                name: choice.folder.name, level: choice.level, symbol: "folder", top: false,
                                checked: checked)
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(checked ? .isSelected : [])
                    }
                }
                .r9DetailRow()
            }
            .folderPickerList()
            .navigationTitle("Add to Folder")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            .disabled(picking)
        }
        .interactiveDismissDisabled(picking)
    }

    private func toggle(_ folder: String, checked: Bool) {
        picking = true
        error = nil
        Task {
            error = await vault.capturingAlert {
                if checked {
                    await vault.removeFromFolder(item, folder: folder)
                } else {
                    await vault.addToFolder(item, folder: folder)
                }
            }
            picking = false
        }
    }
}

extension View {
    /// The list of a picker: one surface with full-width rows, as the item screen.
    fileprivate func folderPickerList() -> some View {
        listStyle(.plain)
            .scrollContentBackground(.hidden)
            .environment(\.defaultMinListRowHeight, R9.rowHeight)
            .r9SurfaceBackground()
    }
}

/// The core's message of a failed change, above the folders of a picker.
private struct FolderPickerError: View {
    let message: String

    var body: some View {
        Label(message, systemImage: "exclamationmark.triangle.fill")
            .foregroundStyle(R9.bad)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// A folder in a picker: its symbol and name, indented by its level, and a checkmark.
private struct FolderPickerLabel: View {
    let name: String
    let level: Int
    let symbol: String
    /// The top level, in gray.
    let top: Bool
    let checked: Bool
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: symbol)
                .foregroundStyle(checked ? R9.link : R9.mut)
                .frame(minWidth: 24)
                .accessibilityHidden(true)
            Text(verbatim: name)
                .foregroundStyle(top ? R9.mut : R9.fg)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            if checked {
                Image(systemName: "checkmark")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(R9.link)
                    .accessibilityHidden(true)
            }
        }
        // Large text needs the width more than the levels.
        .padding(.leading, CGFloat(level) * (typeSize.isAccessibilitySize ? 8 : 20))
        .frame(minHeight: 40)
        .contentShape(.rect)
    }
}
