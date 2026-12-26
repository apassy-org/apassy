import ApassyVaultKit
import SwiftUI

/// The text of a secure note: hidden until the owner check, then its paragraphs with Hide and Copy.
struct R9DetailNoteRow: View {
    private enum Focus { case text, show }

    let field: FieldView
    let model: ItemDetailModel
    @AccessibilityFocusState private var focus: Focus?
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if let text = model.revealed[field.name] {
                Text(verbatim: text)
                    .foregroundStyle(R9.fg)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityFocused($focus, equals: .text)
                actions {
                    button("Hide note", symbol: "eye.slash") { model.hide(field) }
                    copyButton
                }
            } else {
                let layout =
                    typeSize.isAccessibilitySize
                    ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4)) : AnyLayout(HStackLayout(spacing: 12))
                layout {
                    HStack(spacing: 8) {
                        Image(systemName: "lock").font(.system(size: 18)).accessibilityHidden(true)
                        Text("Protected text").font(.subheadline)
                    }
                    .foregroundStyle(R9.mut)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    if model.working.contains(field.name) { ProgressView() }
                    button("Show note", symbol: "eye") { Task { await model.reveal(field) } }
                        .accessibilityFocused($focus, equals: .show)
                }
            }
        }
        .accessibilityElement(children: .contain)
        // Copy without showing the text first.
        .contextMenu { Button("Copy note", systemImage: "square.on.square") { Task { await model.copy(field) } } }
        .onChange(of: model.isRevealed(field)) { _, shows in focus = shows ? .text : .show }
    }

    private var copyButton: some View {
        button("Copy note", symbol: "square.on.square") { Task { await model.copy(field) } }
    }

    private func actions<Content: View>(@ViewBuilder _ content: () -> Content) -> some View {
        FlowLayout(spacing: 20) { content() }
    }

    private func button(_ title: String, symbol: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            R9ButtonLabel(title, symbol: symbol)
                .font(.callout.weight(.semibold))
                .frame(minHeight: 44)
                .contentShape(.rect)
        }
        // In a list row, a button without a style of its own takes the taps of the whole row.
        .buttonStyle(.borderless)
        .foregroundStyle(R9.link)
    }
}

/// Preview and Export of a stored file. Each one has its own owner check. The contents are never a
/// row, because they are stored as encoded text.
struct R9DetailFileActions: View {
    let model: ItemDetailModel
    /// Opens the choice of a folder. Nothing is read before it.
    let export: () -> Void
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            let layout =
                typeSize.isAccessibilitySize
                ? AnyLayout(VStackLayout(spacing: 8)) : AnyLayout(HStackLayout(spacing: 12))
            layout {
                if model.filePreviewKind != nil {
                    Button {
                        Task { await model.previewFile() }
                    } label: {
                        R9ButtonLabel("Preview", symbol: "eye")
                    }
                    .buttonStyle(R9PrimaryButtonStyle())
                    .accessibilityLabel("Preview the file")
                }
                Button(action: export) {
                    R9ButtonLabel("Export…", symbol: "square.and.arrow.down")
                }
                .buttonStyle(R9SecondaryButtonStyle())
                .accessibilityLabel("Export the file")
            }
            .disabled(model.isFileBusy)
            if model.filePreviewKind == nil { footnote("Apassy has no preview for this format.") }
            footnote("An exported copy is not encrypted. It gets the name of this item.")
            if let notice = model.fileNotice {
                Label(notice.text, systemImage: notice.isProblem ? "exclamationmark.triangle" : "checkmark.circle")
                    .font(.footnote)
                    .foregroundStyle(notice.isProblem ? R9.bad : R9.ok)
            }
        }
        .padding(.vertical, 4)
        .onChange(of: model.fileNotice) { _, notice in
            if let notice { AccessibilityNotification.Announcement(notice.text).post() }
        }
    }

    private func footnote(_ text: String) -> some View {
        Text(verbatim: text)
            .font(.footnote)
            .foregroundStyle(R9.mut)
            .fixedSize(horizontal: false, vertical: true)
    }
}
