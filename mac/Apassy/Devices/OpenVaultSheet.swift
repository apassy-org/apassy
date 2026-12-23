import AppKit
import ApassyMacKit
import SwiftUI
import UniformTypeIdentifiers

let openVaultTitle = "Use a Vault from Another Mac"

enum VaultFileTypes {
    static let all: [UTType] = [
        UTType(filenameExtension: "apassy") ?? UTType(exportedAs: "com.wydrox.apassy.sync-copy"),
        UTType(filenameExtension: "db") ?? .database
    ]
}

/// The first-run form has its own sheet. All other entry points use the
/// main window, including requests from the Settings scene.
struct OpenVaultPresentation: ViewModifier {
    let session: SessionModel
    var insideCreateSheet = false
    var hasEdits = false
    @Environment(DevicesModel.self) private var devices: DevicesModel?
    @Environment(AppRouter.self) private var router: AppRouter?
    @State private var displayed: OpenVaultModel.Presentation?
    @State private var hostWindow: NSWindow?
    @State private var refusal: OpenVaultModel.Refusal?

    func body(content: Content) -> some View {
        let model = devices?.openVault
        content
            .environment(\.openVaultFile, fileAction(model))
            .background(OpenVaultWindowProbe { window in hostWindow = window })
            .onAppear {
                // The router stays valid while this window is closed; Settings uses it
                // to bring the main window back for the sheet.
                guard let model, let router else { return }
                model.showMain = { [weak router] in router?.showMain() }
            }
            .onChange(of: model?.presentation, initial: true) { _, presentation in
                guard let model else { return }
                if let presentation { display(presentation, model: model) }
                else { displayed = nil }
            }
            .onChange(of: session.isLocking) { _, locking in
                // The main window hides its content at the lock click. Close the
                // sheet then too, so a typed passphrase does not wait for Rust.
                if locking { model?.close() }
            }
            .onChange(of: hostWindow) {
                guard let model, let presentation = model.presentation, displayed == nil else { return }
                display(presentation, model: model)
            }
            .sheet(item: $displayed, onDismiss: { model?.close() }) { request in
                if let model {
                    OpenVaultSheet(model: model, presentation: request, accountAvailable: ConnectRoot.isAvailable) {
                        model.close()
                        router?.openSettings(section: "connect")
                    }
                }
            }
            .alert(refusal?.title ?? "", isPresented: Binding(
                get: { refusal != nil },
                set: { if !$0 { refusal = nil } }
            )) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(refusal?.message ?? "")
            }
    }

    private func fileAction(_ model: OpenVaultModel?) -> OpenVaultFileAction? {
        guard let model else { return nil }
        let session = session
        return OpenVaultFileAction { url in await model.openFile(url, session: session) }
    }

    private func display(_ request: OpenVaultModel.Presentation, model: OpenVaultModel) {
        guard insideCreateSheet == (session.session?.state == .noVault) else { return }
        guard !session.isLocking else {
            model.close()
            return
        }
        guard let hostWindow else { return }
        router?.showMain()
        guard let reason = OpenVaultModel.refusal(
            otherSheet: hostWindow.attachedSheet != nil, unsavedEdits: hasEdits || hostWindow.isDocumentEdited,
            sessionBusy: session.isWorking
        ) else {
            model.markDisplayed(request)
            displayed = request
            return
        }
        model.close()
        if let sheet = hostWindow.attachedSheet {
            // AppKit places this message in the current sheet. Leave that
            // sheet open and leave its values in place.
            let alert = NSAlert()
            alert.messageText = reason.title
            alert.informativeText = reason.message
            alert.beginSheetModal(for: sheet)
        } else {
            refusal = reason
        }
    }
}

extension OpenVaultModel.Refusal {
    var title: String {
        switch self {
        case .otherSheet, .unsavedEdits: "Close the current form first"
        case .sessionBusy: "Apassy is busy"
        }
    }

    var message: String {
        switch self {
        case .otherSheet, .unsavedEdits: "Save or close the current form. Then try again."
        case .sessionBusy: "Wait until the current vault action ends. Then try again."
        }
    }
}

/// Opens a local vault file through the main window's session model. A synced
/// copy goes to "Use a Vault from Another Mac". Set by `OpenVaultPresentation`.
struct OpenVaultFileAction {
    let open: @MainActor (URL) async -> Bool

    @discardableResult @MainActor
    func callAsFunction(_ url: URL) async -> Bool { await open(url) }
}

extension EnvironmentValues {
    @Entry var openVaultFile: OpenVaultFileAction? = nil
}

private struct OpenVaultWindowProbe: NSViewRepresentable {
    let changed: (NSWindow?) -> Void

    final class Probe: NSView {
        var changed: ((NSWindow?) -> Void)?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            Task { @MainActor [weak self] in self?.changed?(self?.window) }
        }
    }

    func makeNSView(context: Context) -> Probe {
        let view = Probe()
        view.changed = changed
        return view
    }

    func updateNSView(_ view: Probe, context: Context) { view.changed = changed }
}

struct OpenVaultEntry: View {
    @Environment(DevicesModel.self) private var devices: DevicesModel?
    var disabled = false

    var body: some View {
        if let model = devices?.openVault, model.isAvailable {
            Button("\(openVaultTitle)…") { model.presentOpenVault(file: nil) }
                .disabled(disabled)
        }
    }
}

struct OpenVaultSheet: View {
    let model: OpenVaultModel
    let presentation: OpenVaultModel.Presentation
    let accountAvailable: Bool
    let addAccount: () -> Void
    @State private var choosesFile = false
    @State private var fileFailed = false

    var body: some View {
        DeviceFlowSheet(title: openVaultTitle, icon: "folder-open") {
            if model.priorSession?.state == .locked, let vault = model.priorSession?.vault {
                Text("“\(deviceDisplayText(vault.name))” stays locked.")
                    .font(.callout).foregroundStyle(R9.mut)
            }
            content
            if model.status?.step != "passphrase", let failure = model.failure, failure.code != "cancelled" {
                DeviceFeedback(text: deviceDisplayText(failure.message))
            }
            if fileFailed { DeviceFeedback(text: "Apassy could not select the file.") }
        } tray: {
            if let check = model.owner.ownerCheck {
                DeviceFlowOwnerCheck(check: check, owner: model.owner, allowsPassphrase: model.allowsPassphraseCheck)
            } else if model.status?.step == "passphrase" {
                let revision = model.secretRevision
                PassphraseRow(
                    action: "Open", error: error, isWorking: model.busy,
                    submit: { secret in Task { await model.submit(secret, revision: revision) } },
                    cancel: { model.close() }
                )
                .id(model.secretRevision)
            } else {
                HStack(spacing: DS.s2) {
                    if model.status?.step == "choose", !model.busy {
                        Button("Choose File…") { choosesFile = true }
                        Spacer()
                    }
                    if model.status?.step == "done" {
                        DevicePrimaryButton(title: "Done") { model.close() }
                    } else {
                        Button("Cancel", role: .cancel) { model.close() }.keyboardShortcut(.cancelAction)
                    }
                    if !model.busy, model.status?.step == "confirm" {
                        Button("Use This Copy…") { Task { await model.confirm() } }
                            .buttonStyle(R9PrimaryButtonStyle())
                    }
                    if !model.busy, model.status?.step == "failed" || (model.status == nil && model.failure != nil) {
                        Button("Try Again") { Task { await model.retry() } }
                            .buttonStyle(R9PrimaryButtonStyle())
                    }
                }
            }
        }
        .task(id: presentation.id) { await model.begin(presentation) }
        .onDisappear { if model.presentation?.id == presentation.id { model.close() } }
        .fileImporter(isPresented: $choosesFile, allowedContentTypes: VaultFileTypes.all) { result in
            switch result {
            case .success(let url):
                fileFailed = false
                Task { await model.chooseFile(url) }
            case .failure:
                fileFailed = true
            }
        }
    }

    private var error: String? {
        guard let failure = model.failure else { return nil }
        return failure.code == "wrong_passphrase" ? "The passphrase is incorrect." : deviceDisplayText(failure.message)
    }

    @ViewBuilder private var content: some View {
        let step = model.status?.step
        let text = model.status?.text.map { deviceDisplayText($0) }
        switch step {
        case nil, "listing":
            if model.failure == nil { ProgressView("Find synced vaults…").controlSize(.small) }
        case "choose":
            choices
        case "downloading":
            ProgressView(text ?? model.name.map { "Downloading “\(deviceDisplayText($0))”…" } ?? "Download the vault…")
                .controlSize(.small)
        case "waiting":
            ProgressView(text ?? "Waiting for iCloud Drive…").controlSize(.small)
        case "confirm":
            Text(text ?? "This copy can contain changes from a removed device or changes without earlier history.")
        case "passphrase":
            Text(model.name.map { "Enter the passphrase of “\(deviceDisplayText($0))”." }
                 ?? text ?? "Enter the passphrase of this vault.")
        case "opening":
            ProgressView(text ?? "Open the vault…").controlSize(.small)
        case "done":
            Label { Text("The vault opened on this Mac.") } icon: { Icon(name: "circle-check").foregroundStyle(R9.ok) }
        case "failed":
            if model.failure == nil { Text(text ?? "Apassy could not open this copy.") }
        default:
            if let text { Text(text) }
        }
    }

    @ViewBuilder private var choices: some View {
        if let status = model.status {
            if status.places.isEmpty {
                Text("No synced vaults found. Turn on sync on your other Mac first.")
            } else {
                VStack(spacing: 0) {
                    ForEach(status.places) { place in
                        Button { Task { await model.choose(place) } } label: {
                            placeRow(place)
                        }
                        .buttonStyle(.plain)
                        .disabled(model.busy || !["here", "ready"].contains(place.state))
                        if place.id != status.places.last?.id { Divider().overlay(R9.stroke) }
                    }
                }
            }
            if status.account == "needs_key" {
                if model.busy {
                    ProgressView("Open the account…").controlSize(.small)
                } else {
                    Button("Show Apassy Connect Vaults") { Task { await model.openAccount() } }
                        .buttonStyle(R9SecondaryButtonStyle())
                }
            } else if status.account == "none", accountAvailable {
                Button("Add This Mac to an Account…") { addAccount() }.buttonStyle(.link)
            }
        }
    }

    private func placeRow(_ place: OpenVaultPlace) -> some View {
        HStack(spacing: DS.s3) {
            Tile(icon: "shield-check", tint: R9.mut)
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(deviceDisplayText(place.name)).fontWeight(.medium)
                Text(deviceDisplayText(place.place)).font(.callout).foregroundStyle(R9.mut)
                if let at = place.at { Text(syncDate(at)).font(.callout).foregroundStyle(R9.mut) }
                if place.state == "waiting" {
                    Text("Open this vault on your other Mac once. Then it appears here.")
                        .font(.callout).foregroundStyle(R9.mut)
                }
            }
            Spacer(minLength: DS.s1)
            if place.state == "here" { Tag(text: "On this Mac") }
            if place.state == "ready" { Icon(name: "chevron-right").foregroundStyle(R9.mut).accessibilityHidden(true) }
        }
        .padding(.vertical, DS.s2)
        .frame(minHeight: R9.rowHeight)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}
