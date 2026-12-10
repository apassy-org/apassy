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
    @State private var blocked = false

    func body(content: Content) -> some View {
        let model = devices?.openVault
        content
            .background(OpenVaultWindowProbe { window in hostWindow = window })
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
            .alert("Close the current form first", isPresented: $blocked) {
                Button("OK", role: .cancel) {}
            } message: {
                Text("Save or close the current form. Then try again.")
            }
    }

    private func display(_ request: OpenVaultModel.Presentation, model: OpenVaultModel) {
        guard insideCreateSheet == (session.session?.state == .noVault) else { return }
        guard !session.isLocking else {
            model.close()
            return
        }
        guard let hostWindow else { return }
        if OpenVaultModel.canPresent(
            otherSheet: hostWindow.attachedSheet != nil, unsavedEdits: hasEdits || hostWindow.isDocumentEdited,
            sessionBusy: session.isWorking
        ) {
            router?.showMain()
            displayed = request
        } else {
            router?.showMain()
            model.close()
            if hostWindow.attachedSheet != nil {
                // AppKit places this message in the current sheet. Leave that
                // sheet open and leave its values in place.
                let alert = NSAlert()
                alert.messageText = "Close the current form first"
                alert.informativeText = "Save or close the current form. Then try again."
                alert.beginSheetModal(for: hostWindow.attachedSheet ?? hostWindow)
            } else {
                blocked = true
            }
        }
    }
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
                    .font(.callout).foregroundStyle(.secondary)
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
                        PrimaryButton(title: "Done") { model.close() }
                    } else {
                        Button("Cancel", role: .cancel) { model.close() }.keyboardShortcut(.cancelAction)
                    }
                    if !model.busy, model.status?.step == "confirm" {
                        Button("Use This Copy…") { Task { await model.confirm() } }
                    }
                    if !model.busy, model.status?.step == "failed" || (model.status == nil && model.failure != nil) {
                        Button("Try Again") { Task { await model.retry() } }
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
            Label { Text("The vault opened on this Mac.") } icon: { Icon(name: "circle-check") }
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
                        .buttonStyle(.borderless)
                        .disabled(model.busy || !["here", "ready"].contains(place.state))
                    }
                }
            }
            if status.account == "needs_key" {
                if model.busy {
                    ProgressView("Open the account…").controlSize(.small)
                } else {
                    Button("Show Apassy Connect Vaults") { Task { await model.openAccount() } }
                }
            } else if status.account == "none", accountAvailable {
                Button("Add This Mac to an Account…") { addAccount() }.buttonStyle(.link)
            }
        }
    }

    private func placeRow(_ place: OpenVaultPlace) -> some View {
        HStack(spacing: DS.s3) {
            Tile(icon: "shield-check")
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(deviceDisplayText(place.name)).fontWeight(.medium)
                Text(deviceDisplayText(place.place)).font(.callout).foregroundStyle(.secondary)
                if let at = place.at { Text(syncDate(at)).font(.callout).foregroundStyle(.secondary) }
                if place.state == "waiting" {
                    Text("Open this vault on your other Mac once. Then it appears here.")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: DS.s1)
            if place.state == "here" { Tag(text: "On this Mac") }
        }
        .padding(.vertical, DS.s1)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}
