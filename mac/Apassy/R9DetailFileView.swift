import AppKit
import ApassyMacKit
import SwiftUI

/// Preview and Export of a file item. The owner check appears in the row of `ItemActions` below it.
struct R9DetailFileActions: View {
    let item: ItemDetails

    @Environment(ItemEditModel.self) private var model: ItemEditModel?
    @Environment(ItemSheetState.self) private var presentation: ItemSheetState?
    @State private var access = R9DetailFileAccess(isActive: { NSApplication.shared.isActive })
    @State private var panel: NSSavePanel?
    @AccessibilityFocusState private var previewFocused: Bool

    private struct Version: Equatable {
        let id: Int64
        let revision: UInt64
    }

    var body: some View {
        if let model {
            R9DetailRow {
                VStack(alignment: .leading, spacing: DS.s2) {
                    buttons(model)
                    if let notice = access.notice {
                        Text(verbatim: notice.text)
                            .font(.system(size: 13))
                            .foregroundStyle(notice.isProblem ? R9.warn : R9.mut)
                            .fixedSize(horizontal: false, vertical: true)
                    } else if !R9DetailFileName.canPreview(item) {
                        Text("Apassy cannot preview this format.")
                            .font(.system(size: 13))
                            .foregroundStyle(R9.mut)
                    }
                }
                .padding(.vertical, DS.s1)
            }
            .onChange(of: model.status) { access.update(item: item, model: model) }
            .onChange(of: model.revealed.map { ObjectIdentifier($0) }) { access.update(item: item, model: model) }
            .onChange(of: Version(id: item.id, revision: item.revision)) { stop(model) }
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
                access.discardContents(model)
            }
            .onDisappear { stop(model) }
            .sheet(isPresented: isPreviewing(model), onDismiss: { previewFocused = true }) {
                R9DetailFilePreviewSheet(item: item, access: access, model: model)
            }
        }
    }

    private func buttons(_ model: ItemEditModel) -> some View {
        HStack(spacing: DS.s2) {
            Button {
                begin(.preview, model)
            } label: {
                HStack(spacing: DS.s2) {
                    Icon(name: "eye")
                    Text("Preview")
                }
            }
            .buttonStyle(R9PrimaryButtonStyle())
            .disabled(!R9DetailFileName.canPreview(item))
            .accessibilityLabel("Preview the file of \(item.name)")
            .accessibilityFocused($previewFocused)
            Button {
                chooseDestination(model)
            } label: {
                HStack(spacing: DS.s2) {
                    Icon(name: "download")
                    Text("Export…")
                }
            }
            .buttonStyle(R9SecondaryButtonStyle())
            .help("Save a copy that is not encrypted")
            .accessibilityLabel("Export the file of \(item.name)")
            if access.isBusy, !model.isWorking {
                ProgressView().controlSize(.small)
            }
        }
        .disabled(!isReady(model))
    }

    /// The core knows this revision of the item, and nothing else waits for the owner.
    private func isReady(_ model: ItemEditModel) -> Bool {
        guard let actions = model.actions, actions.id == item.id, actions.revision == item.revision else { return false }
        return !model.isWorking && !access.isBusy && panel == nil
    }

    private func isPreviewing(_ model: ItemEditModel) -> Binding<Bool> {
        Binding { access.preview(in: model) != nil } set: { isPresented in
            if !isPresented { access.discardContents(model) }
        }
    }

    private func begin(_ purpose: R9DetailFileAccess.Purpose, _ model: ItemEditModel) {
        let item = item
        // The check belongs to this part of the card, and no protected row shows a value for it.
        presentation?.origin = .fields
        presentation?.revealedField = nil
        Task { await access.start(purpose, item: item, model: model) }
    }

    /// The place comes before the owner check, so no contents wait in memory behind the dialog.
    private func chooseDestination(_ model: ItemEditModel) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = R9DetailFileName.suggested(for: item)
        panel.prompt = "Export"
        panel.message = R9DetailFileNewName.message
        let newName = R9DetailFileNewName()
        panel.delegate = newName
        panel.isExtensionHidden = false
        panel.canCreateDirectories = true
        self.panel = panel
        Task {
            let response = if let window = NSApplication.shared.keyWindow {
                await panel.beginSheetModal(for: window)
            } else {
                await panel.begin()
            }
            // The panel does not keep its delegate.
            withExtendedLifetime(newName) {}
            // `stop` closed the dialog, or the item changed below it.
            guard self.panel === panel else { return }
            self.panel = nil
            guard response == .OK, let url = panel.url else { return }
            begin(.export(url), model)
        }
    }

    private func stop(_ model: ItemEditModel) {
        let dialog = panel
        panel = nil
        dialog?.cancel(nil)
        access.reset(model)
    }
}

/// Keeps the save dialog open while its name is in use. The answer comes before the dialog offers to
/// replace the file, which an export never does.
@MainActor
private final class R9DetailFileNewName: NSObject, NSOpenSavePanelDelegate {
    static let message =
        "Export saves a new file and never replaces one. The copy is not encrypted. Apassy asks you to confirm first."

    func panel(_ sender: Any, userEnteredFilename filename: String, confirmed okFlag: Bool) -> String? {
        guard okFlag, let panel = sender as? NSSavePanel, let folder = panel.directoryURL else { return filename }
        // The Finder shows a colon in a stored name as a slash.
        let stored = filename.replacingOccurrences(of: "/", with: ":")
        guard R9DetailFileWriter.isTaken(folder.appendingPathComponent(stored, isDirectory: false)) else {
            panel.message = Self.message
            return filename
        }
        panel.message = Self.taken(filename)
        NSSound.beep()
        return nil
    }

    /// The dialog shows this error itself and stays open.
    func panel(_ sender: Any, validate url: URL) throws {
        if R9DetailFileWriter.isTaken(url) { throw R9TemplateError(Self.taken(url.lastPathComponent)) }
    }

    private static func taken(_ name: String) -> String {
        "“\(name)” is already in this folder. Enter a new name. Apassy does not replace files."
    }
}

/// The contents of the file inside the app. There is no copy, selection, drag, or link here: the
/// only way out is Export on the card.
private struct R9DetailFilePreviewSheet: View {
    let item: ItemDetails
    let access: R9DetailFileAccess
    let model: ItemEditModel

    var body: some View {
        // Read on each update: when the contents are gone, a sheet that still closes is empty.
        let preview = access.preview(in: model)
        VStack(alignment: .leading, spacing: 0) {
            R9Identity(symbol: R9Template.file.symbol, title: item.name, subtitle: subtitle(preview))
                .accessibilityAddTraits(.isHeader)
                .padding(.horizontal, R9.inset)
            divider
            contents(preview)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(R9.bg)
            divider
            HStack(spacing: DS.s3) {
                if let seconds = model.revealed?.seconds {
                    Text("Apassy closes the preview after \(seconds) seconds.")
                        .font(.system(size: 13))
                        .foregroundStyle(R9.mut)
                }
                Spacer(minLength: DS.s3)
                Button("Close") { access.discardContents(model) }
                    .buttonStyle(R9SecondaryButtonStyle())
                    .keyboardShortcut(.cancelAction)
            }
            .padding(.horizontal, R9.inset)
            .padding(.vertical, DS.s3)
        }
        .frame(minWidth: 520, idealWidth: 720, minHeight: 400, idealHeight: 620)
        .background(R9.panel)
    }

    private var divider: some View {
        Rectangle().fill(R9.stroke).frame(height: 1).accessibilityHidden(true)
    }

    @ViewBuilder private func contents(_ preview: R9DetailFilePreview?) -> some View {
        switch preview {
        case .text(let text):
            ScrollView {
                Text(verbatim: text)
                    .font(.system(size: 13, design: .monospaced))
                    .foregroundStyle(R9.fg)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(R9.inset)
            }
        case .image(let page):
            ScrollView {
                picture(page, label: "Picture").padding(R9.inset)
            }
        case .document(let pages, _):
            ScrollView {
                LazyVStack(spacing: DS.s4) {
                    ForEach(pages) { picture($0, label: "Page \($0.id)") }
                }
                .padding(R9.inset)
            }
        case nil:
            Color.clear
        }
    }

    /// White is below the picture, because transparent parts often expect it.
    private func picture(_ page: R9DetailFilePage, label: String) -> some View {
        Image(page.image, scale: 1, label: Text(verbatim: label))
            .resizable()
            .scaledToFit()
            .background(.white)
            .frame(maxWidth: CGFloat(page.image.width))
            .frame(maxWidth: .infinity)
    }

    private func subtitle(_ preview: R9DetailFilePreview?) -> String {
        switch preview {
        case .text: "Text"
        case .image: "Picture"
        case .document(let pages, let count) where pages.count < count:
            "PDF · First \(pages.count) of \(count) pages"
        case .document(_, let count): count == 1 ? "PDF · 1 page" : "PDF · \(count) pages"
        case nil: R9Template.file.marker
        }
    }
}
