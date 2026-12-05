import SwiftUI
import UniformTypeIdentifiers

/// The preview or the result of a 1Password import (`import_*` in
/// `src/desktop/headless/organize.rs`): titles and labels, never a value.
struct ImportAnswer: Codable, Sendable {
    struct Preview: Codable, Sendable {
        struct Item: Codable, Hashable, Identifiable, Sendable {
            var index: Int
            var title: String
            /// "Engineering · API Credential → API key".
            var line: String
            var kind: String?
            var duplicate: Bool
            var skipReason: String?
            var warnings: [String]
            var canImport: Bool
            var selected: Bool

            var id: Int { index }
        }

        var subtitle: String
        var items: [Item]
    }

    struct Report: Codable, Sendable {
        struct Failure: Codable, Hashable, Sendable {
            var title: String
            var reason: String
        }

        var imported: Int
        var failed: [Failure]
        var file: String?
        var deleted: Bool?
        var deleteError: String?
        var duplicates: Bool
    }

    var preview: Preview?
    var report: Report?
}

extension VaultModel {
    /// "Import from 1Password…".
    func importFromOnePassword() { showingImport = true }
}

/// Import from 1Password (`ui::import`): choose the export file, see each item before
/// anything goes into the vault, then the result with the problems and "Delete the
/// Export File". The parsed export lives in the backend; closing the sheet drops it.
struct ImportSheet: View {
    @Environment(VaultModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    @State private var answer = ImportAnswer()
    @State private var selected: Set<Int> = []
    @State private var choosing = false
    @State private var busy = false
    @State private var message: String?
    @State private var showingDuplicates = false
    @State private var confirmingFileDelete = false
    @State private var started = false

    private static let types: [UTType] = [UTType(filenameExtension: "1pux") ?? .data, .commaSeparatedText]

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let report = answer.report {
                reportView(report)
            } else if let preview = answer.preview {
                previewView(preview)
            } else {
                fileView
            }
        }
        .frame(minWidth: 540, idealWidth: 560, minHeight: 400, idealHeight: 520)
        .presentationSizing(.fitted)
        .navigationTitle("Import from 1Password")
        .onAppear(perform: demo)
        .onDisappear {
            // The parsed export holds secrets: it goes with the sheet.
            Task { _ = await model.app.run("import_close", as: Empty.self) }
        }
        .fileImporter(isPresented: $choosing, allowedContentTypes: Self.types) { result in
            if case .success(let url) = result { read(url) }
        }
        .sheet(isPresented: $showingDuplicates) { DuplicatesSheet().ownerCheckSheet(window: "sheet").scrollContentBackground(.hidden) }
    }

    // MARK: Step 1: the export file

    private var fileView: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Import from 1Password")
                .font(.headline)
            Text("Apassy reads the export file and shows what it finds. Nothing goes into the vault until you click Import.")
                .foregroundStyle(.secondary)
            GroupBox {
                VStack(spacing: 10) {
                    Image(systemName: "doc.badge.arrow.up")
                        .font(.largeTitle)
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                    Button("Choose Export File…") { choosing = true }
                        .controlSize(.large)
                        .disabled(busy)
                    Text("Or drop the file here.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    if busy { ProgressView().controlSize(.small) }
                }
                .frame(maxWidth: .infinity, minHeight: 160)
            }
            .dropDestination(for: URL.self) { urls, _ in
                guard let url = urls.first else { return false }
                read(url)
                return true
            }
            Text("In 1Password 8, choose File > Export, select the account, and choose 1PUX. 1PUX keeps API credentials, SSH keys, databases, and servers. CSV has logins and passwords only.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            errorLine
            Spacer()
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
    }

    // MARK: Step 2: the preview

    private func previewView(_ preview: ImportAnswer.Preview) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Import from 1Password")
                    .font(.headline)
                Text(preview.subtitle)
                    .foregroundStyle(.secondary)
            }
            .padding([.horizontal, .top], 20)
            .padding(.bottom, 8)
            if preview.items.isEmpty {
                ContentUnavailableView("The Export Has No Items", systemImage: "tray")
            } else {
                Form {
                    Section {
                        ForEach(preview.items) { item in
                            ImportItemRow(item: item, on: Binding(
                                get: { selected.contains(item.index) },
                                set: { if $0 { selected.insert(item.index) } else { selected.remove(item.index) } }
                            ))
                        }
                    }
                }
                .formStyle(.grouped)
            }
            errorLine.padding(.horizontal, 20)
            HStack {
                Button("Select All") { selected = Set(preview.items.filter(\.canImport).map(\.index)) }
                Button("Select None") { selected = [] }
                Spacer()
                Button("Back") {
                    answer = ImportAnswer()
                    Task { _ = await model.app.run("import_close", as: Empty.self) }
                }
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button(selected.count == 1 ? "Import 1 Credential" : "Import \(selected.count) Credentials", action: run)
                    .keyboardShortcut(.defaultAction)
                    .disabled(selected.isEmpty || busy)
            }
            .padding(20)
        }
    }

    // MARK: Step 3: the result

    private func reportView(_ report: ImportAnswer.Report) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Form {
                Section {
                    Label {
                        Text(report.imported == 1 ? "Imported 1 credential." : "Imported \(report.imported) credentials.")
                    } icon: {
                        Image(systemName: report.failed.isEmpty ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(report.failed.isEmpty ? .green : .orange)
                    }
                    .font(.headline)
                    Text("The export file holds your secrets in plain text. Delete it when you don’t need it.")
                        .foregroundStyle(.secondary)
                }
                if !report.failed.isEmpty {
                    Section("Problems") {
                        ForEach(report.failed, id: \.self) { failure in
                            LabeledContent {
                                EmptyView()
                            } label: {
                                Text(failure.title)
                                Text(failure.reason).foregroundStyle(.red)
                            }
                        }
                    }
                }
                if report.duplicates {
                    Section {
                        LabeledContent("Some items look like the same account.") {
                            Button("Find Duplicates…") { showingDuplicates = true }
                        }
                    } header: {
                        Text("Duplicates")
                    } footer: {
                        Text("Merge keeps one credential and archives the others.")
                    }
                }
                if let file = report.file {
                    Section {
                        LabeledContent("File") {
                            Text(file)
                                .font(.system(.callout, design: .monospaced))
                                .textSelection(.enabled)
                                .lineLimit(2)
                                .truncationMode(.middle)
                        }
                        if report.deleted == true {
                            Label("The export file is deleted.", systemImage: "checkmark.circle.fill")
                                .foregroundStyle(.green)
                        } else {
                            if let error = report.deleteError {
                                Label(error, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.red)
                            }
                            Button("Delete Export File…", role: .destructive) { confirmingFileDelete = true }
                                .confirmationDialog("Delete the Export File?", isPresented: $confirmingFileDelete) {
                                    Button("Delete", role: .destructive) {
                                        Task {
                                            if let new: ImportAnswer = await model.app.run("import_delete_file") { answer = new }
                                        }
                                    }
                                } message: {
                                    Text("Apassy deletes the file at once. It doesn’t go to the Trash. You can’t undo this.")
                                }
                        }
                    } header: {
                        Text("The Export File")
                    } footer: {
                        Text("On an SSD, a deletion is not a secure wipe: the data can stay on the disk until the disk reuses the space. FileVault keeps it encrypted. If the file is also in the Trash or in a backup, delete it there too.")
                    }
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(20)
        }
        // Escape closes the report, as "Done" does.
        .onExitCommand { dismiss() }
    }

    @ViewBuilder private var errorLine: some View {
        if let message {
            Label(message, systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.red)
                .font(.callout)
        }
    }

    // MARK: Actions

    private func read(_ url: URL) {
        busy = true
        message = nil
        let scoped = url.startAccessingSecurityScopedResource()
        Task {
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            await read(path: url.path(percentEncoded: false))
        }
    }

    private func read(path: String) async {
        do {
            answer = try await model.app.call("import_read", ["path": .string(path)], as: ImportAnswer.self)
            selected = Set(answer.preview?.items.filter(\.selected).map(\.index) ?? [])
        } catch {
            message = (error as? BackendError)?.message ?? "Apassy cannot read the file."
        }
        busy = false
    }

    private func run() {
        busy = true
        Task {
            if let new: ImportAnswer = await model.app.run("import_run", ["selected": .array(selected.sorted().map { .number(Double($0)) })]) {
                answer = new
                await model.reload()
            }
            busy = false
        }
    }

    /// `-ApassyDemoImport preview|report`: the sheet at one step, for the snapshot tool.
    private func demo() {
        guard model.app.isDemo, !started else { return }
        started = true
        let arguments = CommandLine.arguments
        guard let index = arguments.firstIndex(of: "-ApassyDemoImport"), index + 1 < arguments.count else { return }
        let step = arguments[index + 1]
        guard step != "file" else { return }
        Task {
            await read(path: "/Users/demo/Downloads/1PasswordExport.1pux")
            if step == "report" { run() }
        }
    }
}

/// One item of the preview: its checkbox (a choice in a list, not a setting: no switch),
/// its title, where it comes from, what it becomes, and its notes.
private struct ImportItemRow: View {
    let item: ImportAnswer.Preview.Item
    @Binding var on: Bool

    var body: some View {
        Toggle(isOn: $on) {
            VStack(alignment: .leading, spacing: 2) {
                Text(item.title)
                Text(item.line)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                if item.duplicate {
                    Label("Already in the vault", systemImage: "exclamationmark.triangle.fill")
                        .font(.callout)
                        .foregroundStyle(.orange)
                }
                if let reason = item.skipReason {
                    Text(reason).font(.callout).foregroundStyle(.secondary)
                }
                ForEach(item.warnings, id: \.self) { warning in
                    Label(warning, systemImage: "exclamationmark.triangle.fill")
                        .font(.callout)
                        .foregroundStyle(.orange)
                }
            }
        }
        .toggleStyle(.checkbox)
        .disabled(!item.canImport)
    }
}
