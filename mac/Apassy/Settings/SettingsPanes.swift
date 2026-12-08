import AppKit
import ApassyMacKit
import SwiftUI

struct GeneralPane: View {
    let notifications: SettingsSnapshot.Notifications
    let model: SettingsModel

    var body: some View {
        Form {
            Section {
                LabeledContent("Notifications") {
                    Text(notifications.text).foregroundStyle(.secondary)
                }
                if notifications.canAllow || notifications.canOpen || notifications.canRefresh {
                    HStack {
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
                    .disabled(model.action != nil)
                }
            } footer: {
                if let detail = notifications.detail { Text(detail) }
            }
        }
        .formStyle(.grouped)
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
            Section("Answers") {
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
                        .foregroundStyle(.secondary)
                }
            }
            Section {
                LabeledContent("Passphrase") {
                    Button("Change…") { present(.changePassphrase) }
                        .disabled(model.action != nil || !unlocked)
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
            Section {
                HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Apassy decides")
                        Text("Apassy can allow known requests without an owner check.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityElement(children: .combine)
                    Spacer(minLength: DS.s2)
                    Tag(text: approvals.text, tone: approvals.state == .ready ? .success : .neutral)
                    if approvals.canStop {
                        Button("Stop…") { confirmStop = true }
                            .disabled(model.action != nil)
                    } else if approvals.canStart {
                        Button("Start") { Task { await model.setBouncer(true) } }
                            .disabled(model.action != nil)
                    }
                }
                .accessibilityElement(children: .contain)
            }
            ModelInstallSection(progress: approvals.install, model: model)
            if let today = approvals.today {
                Section {
                    metric("Decided by Apassy", today.byApassy)
                    metric("Asked you", today.asked)
                    metric("Failed", today.failed)
                } header: {
                    Text("Today")
                } footer: {
                    Button("Open History") { router.openHistory() }.buttonStyle(.link)
                }
            }
            if let reasons = approvals.reasons, !reasons.isEmpty {
                Section("Since Apassy started") {
                    ForEach(reasons.indices, id: \.self) { index in
                        metric(reasons[index].text, reasons[index].count)
                    }
                }
            }
            if let learning = approvals.learning {
                Section {
                    LabeledContent("Learning") {
                        Text("\(learning.active) active · \(learning.learning) need more answers")
                            .foregroundStyle(.secondary)
                    }
                }
            }
            Section {
                LabeledContent {
                    Text("Always asks").foregroundStyle(.secondary)
                } label: {
                    Text("Production changes and deleting")
                    Text(approvals.alwaysAsks)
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
            Text(count.formatted()).monospacedDigit().foregroundStyle(.secondary)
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

    @Environment(SettingsRestoreModel.self) private var restoreRequests: SettingsRestoreModel?
    @Environment(SessionModel.self) private var session: SessionModel?
    @State private var restoreRequest: SettingsRestoreModel.Request?

    var body: some View {
        Form {
            Section {
                if let vault {
                    LabeledContent("Vault", value: vault.name)
                }
                LabeledContent("Backup") {
                    Button("Backup…") { selectBackupDestination() }
                        .disabled(model.action != nil || vault?.canBackUp != true)
                }
                LabeledContent("Restore") {
                    Button("Restore…") { present(.restore) }
                        .disabled(model.action != nil)
                }
                LabeledContent("Passphrase") {
                    Button("Change Passphrase…") { present(.changePassphrase) }
                        .disabled(model.action != nil || vault == nil)
                }
            } footer: {
                Text("The vault locks after a backup.")
            }
            SyncSection()
        }
        .formStyle(.grouped)
        .onChange(of: restoreRequests?.pending, initial: true) { _, _ in presentRestoreRequest() }
        .onChange(of: model.action) { _, _ in presentRestoreRequest() }
        .sheet(item: $restoreRequest, onDismiss: { presentRestoreRequest() }) { request in
            if let session {
                RestoreSheet(
                    model: model, session: session, vaultName: session.session?.vault?.name,
                    initialPath: request.path
                )
            }
        }

    }

    private func presentRestoreRequest() {
        guard session != nil, restoreRequest == nil, model.action == nil,
              let request = restoreRequests?.take() else { return }
        model.clearFeedback()
        restoreRequest = request
    }

    private func selectBackupDestination() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "apassy.backup"
        panel.prompt = "Back Up"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        present(.backup(url.path))
    }
}
