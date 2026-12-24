import SwiftUI

/// "View options" of the library: folder rows, and how a folder opens. A change shows at once.
struct R9LibraryOptionsView: View {
    @Environment(VaultUI.self) private var ui
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        @Bindable var ui = ui
        NavigationStack {
            List {
                Group {
                    Toggle(isOn: $ui.libraryOptions.showsFolders) {
                        Text("Show folders").foregroundStyle(R9.fg)
                    }
                    .tint(R9.blue)
                    .frame(minHeight: 40)
                    .listRowSeparator(.hidden, edges: .top)
                    R9SectionHeader("Open folders")
                        .padding(.top, 8)
                        .listRowSeparator(.hidden, edges: .bottom)
                    Group {
                        option("Expand in list", expands: true)
                        option("Open separately", expands: false)
                    }
                    .disabled(!ui.libraryOptions.showsFolders)
                }
                .r9SurfaceRow()
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            .environment(\.defaultMinListRowHeight, 44)
            .r9BarLine(inset: 0)
            .r9SurfaceBackground()
            .navigationTitle("View options")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { R9CloseButton { dismiss() } }
            .r9Footer {
                Button("Done") { dismiss() }
                    .buttonStyle(R9PrimaryButtonStyle())
            }
        }
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
    }

    private func option(_ title: String, expands: Bool) -> some View {
        let isSelected = ui.libraryOptions.expandsFolders == expands
        return Button {
            ui.libraryOptions.expandsFolders = expands
        } label: {
            HStack(spacing: 12) {
                Text(title).foregroundStyle(R9.fg).frame(maxWidth: .infinity, alignment: .leading)
                if isSelected {
                    Image(systemName: "checkmark")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(R9.link)
                        .accessibilityHidden(true)
                }
            }
            .frame(minHeight: 40)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}
