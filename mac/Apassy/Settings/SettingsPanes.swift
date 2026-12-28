import AppKit
import ApassyMacKit
import SwiftUI
import WebKit

struct GeneralPane: View {
    let notifications: SettingsSnapshot.Notifications
    let model: SettingsModel
    @State private var supportChatOpen = false

    var body: some View {
        Form {
            if supportChatURL != nil {
            Section("Support") {
                Button("Support chat…") { supportChatOpen = true }
                Text("AI helps with general questions. Other requests go to our team. Never share secrets or vault data.").font(.caption)
            }
            }
            Section {
                LabeledContent("Status") {
                    Text(notifications.text).foregroundStyle(R9.mut)
                }
                if notifications.canAllow || notifications.canOpen || notifications.canRefresh {
                    LabeledContent("Permission") {
                        HStack(spacing: DS.s2) {
                            if notifications.canAllow {
                                Button("Allow…") { Task { await model.notifications(.allow) } }
                            }
                            if notifications.canOpen {
                                Button("Open System Settings…") { Task { await model.notifications(.open) } }
                            }
                            if notifications.canRefresh {
                                Button("Check Again") { Task { await model.notifications(.refresh) } }
                            }
                        }
                    }
                    .disabled(model.action != nil)
                }
            } header: {
                Text("Notifications")
            } footer: {
                if let detail = notifications.detail { Text(detail) }
            }
        }
        .formStyle(.grouped)
        .sheet(isPresented: $supportChatOpen) {
            VStack(alignment: .trailing) {
                Button("Close") { supportChatOpen = false }.padding(8)
                if let url = supportChatURL {
                    SupportChatWebView(url: url).frame(minWidth: 420, minHeight: 540)
                }
            }
        }
    }
}

struct SecurityPane: View {
    let security: SettingsSnapshot.Security
    let model: SettingsModel
    let session: SessionModel
    let present: (SettingsSheet) -> Void

    private var unlocked: Bool { session.session?.state == .unlocked }

    var body: some View {
        Form {
            Section("Unlock") {
                Toggle("Unlock with Touch ID", isOn: Binding(
                    get: { security.touchIDUnlock.on },
                    set: { on in
                        if on {
                            present(.enableTouchID)
                        } else {
                            Task { await model.setTouchID(false) }
                        }
                    }
                ))
                .disabled(model.action != nil || (!security.touchIDUnlock.on && (!unlocked || !security.touchIDUnlock.available)))
                Picker(selection: Binding(
                    get: { security.lockAfter.value },
                    set: { value in Task { await model.setLockAfter(value) } }
                )) {
                    ForEach(security.lockAfter.options) { Text($0.label).tag($0.code) }
                } label: {
                    Text("Lock after")
                }
                .disabled(model.action != nil || !security.lockAfter.storable)
            }
            Section("Owner checks") {
                Picker(selection: Binding(
                    get: { security.askTouchID.value },
                    set: { value in Task { await model.setAskTouchID(value) } }
                )) {
                    ForEach(security.askTouchID.options) { Text($0.label).tag($0.code) }
                } label: {
                    Text("Ask for Touch ID")
                    Text("One owner check can cover more actions during this time. Some actions always need a new check.")
                }
                .accessibilityLabel("Ask for Touch ID")
                .accessibilityHint("Some actions always need a new owner check.")
                .disabled(model.action != nil || !unlocked || !security.askTouchID.storable)
                if model.action == .askTouchID, let check = model.ownerCheck {
                    SettingsOwnerCheck(check: check, model: model)
                }
                if !security.askTouchID.storable {
                    Text("Apassy cannot save this setting. Every time is active.")
                        .font(.callout)
                        .foregroundStyle(R9.mut)
                }
            }
            Section("Vault passphrase") {
                LabeledContent {
                    Button("Change…") { present(.changePassphrase) }
                        .accessibilityLabel("Change Passphrase")
                        .disabled(model.action != nil || !unlocked)
                } label: {
                    Text("Passphrase")
                    Text("No one, including Apassy, can recover it.")
                }
            }
        }
        .formStyle(.grouped)
    }
}

struct ApprovalsPane: View {
    let approvals: SettingsSnapshot.Approvals
    let model: SettingsModel
    @Environment(AppRouter.self) private var router
    @State private var confirmStop = false

    var body: some View {
        Form {
            Section("Automatic decisions") {
                LabeledContent {
                    HStack(spacing: DS.s2) {
                        Tag(text: approvals.text, tone: approvals.state == .ready ? .success : .neutral)
                        if approvals.canStop {
                            Button("Stop…") { confirmStop = true }
                                .accessibilityLabel("Stop Automatic Decisions")
                                .disabled(model.action != nil)
                        } else if approvals.canStart {
                            Button("Start") { Task { await model.setBouncer(true) } }
                                .accessibilityLabel("Start Automatic Decisions")
                                .disabled(model.action != nil)
                        }
                    }
                } label: {
                    Text("Apassy decides")
                    Text("Apassy can allow known requests without an owner check.")
                }
                LabeledContent {
                    Text("Always asks").foregroundStyle(R9.mut)
                } label: {
                    Text("Production changes and deleting")
                    Text(approvals.alwaysAsks)
                }
                if let learning = approvals.learning {
                    LabeledContent("Learning") {
                        Text("\(learning.active) active · \(learning.learning) need more answers")
                            .foregroundStyle(R9.mut)
                    }
                }
            }
            ModelInstallSection(progress: approvals.install, model: model)
            if let today = approvals.today {
                Section {
                    metric("Decided by Apassy", today.byApassy)
                    metric("Asked you", today.asked)
                    metric("Failed", today.failed)
                    LabeledContent("All decisions") {
                        Button("Open History") { router.openHistory() }
                    }
                } header: {
                    Text("Today")
                }
            }
            if let reasons = approvals.reasons, !reasons.isEmpty {
                Section("Since Apassy started") {
                    ForEach(reasons.indices, id: \.self) { index in
                        metric(reasons[index].text, reasons[index].count)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .confirmationDialog("Stop automatic approvals?", isPresented: $confirmStop, titleVisibility: .visible) {
            Button("Stop", role: .destructive) { Task { await model.setBouncer(false) } }
        } message: {
            Text("Requests that need the model will ask you until the model starts again.")
        }
    }

    private func metric(_ label: String, _ count: Int) -> some View {
        LabeledContent(label) {
            Text(count.formatted()).monospacedDigit().foregroundStyle(R9.mut)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(label)
        .accessibilityValue(count.formatted())
    }
}

struct VaultPane: View {
    let vault: SettingsSnapshot.Vault?
    let model: SettingsModel
    let present: (SettingsSheet) -> Void

    var body: some View {
        Form {
            if let vault {
                Section("Open vault") {
                    LabeledContent("Name", value: vault.name)
                    LabeledContent("Passphrase") {
                        Button("Change…") { present(.changePassphrase) }
                            .accessibilityLabel("Change Passphrase")
                            .disabled(model.action != nil)
                    }
                }
            }
            SyncSection()
            Section("Backup") {
                LabeledContent {
                    Button("Back Up…") { selectBackupDestination() }
                        .disabled(model.action != nil || vault?.canBackUp != true)
                } label: {
                    Text("Back up this vault")
                    Text("The vault locks after a backup.")
                }
                LabeledContent {
                    Button("Restore…") { present(.restore) }
                        .disabled(model.action != nil)
                } label: {
                    Text("Restore a backup")
                    Text("Apassy adds it as a new vault. Your open vault does not change.")
                }
            }
        }
        .formStyle(.grouped)
    }

    private func selectBackupDestination() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "apassy.backup"
        panel.prompt = "Back Up"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        present(.backup(url.path))
    }
}

private struct SupportChatWebView: NSViewRepresentable {
    let url: URL
    func makeNSView(context: Context) -> WKWebView {
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        let view = WKWebView(frame: .zero, configuration: configuration)
        view.navigationDelegate = context.coordinator
        view.load(URLRequest(url: url))
        return view
    }
    func updateNSView(_ view: WKWebView, context: Context) {}
    func makeCoordinator() -> Coordinator { Coordinator() }
    final class Coordinator: NSObject, WKNavigationDelegate {
        func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            guard let url = navigationAction.request.url, url.scheme == "https" else { decisionHandler(.cancel); return }
            if url.host == "support.wyderka.cc" { decisionHandler(.allow) }
            else {
                if navigationAction.navigationType == .linkActivated { NSWorkspace.shared.open(url) }
                decisionHandler(.cancel)
            }
        }
    }
}

private var supportChatURL: URL? {
    // Public website routing identifier for the anonymous Chatwoot chat. No account data or history token is added.
    var components = URLComponents(string: "https://support.wyderka.cc/widget")
    components?.queryItems = [URLQueryItem(name: "website_token", value: "1G77JQjoyawaWRbaym4AmqwY")]
    return components?.url
}
