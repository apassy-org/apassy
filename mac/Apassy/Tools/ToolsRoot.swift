import AppKit
import AuthenticationServices
import ApassyMacKit
import SwiftUI

struct ToolsRoot: View, AppDomain {
    static let isAvailable = ToolsDomain.isAvailable
    private static var model: ToolsModel?
    private static var restore: SettingsRestoreModel?

    @Environment(ToolsModel.self) private var tools: ToolsModel?
    @Environment(SettingsModel.self) private var settings: SettingsModel?
    @Environment(\.openURL) private var openURL
    @State private var installLinks = false

    static func start(_ context: DomainContext) {
        guard model == nil else { return }
        model = ToolsModel(core: context.core)
        restore = SettingsRestoreModel(core: context.core) { context.router.openSettings(section: "vault") }
    }

    static func receive(_ event: CoreEvent) async {
        model?.receive(event)
        restore?.receive(event)
    }

    static func stop() {
        model?.hide()
        model = nil
        restore?.stop()
        restore = nil
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        start(context)
        return ToolsEnvironment(tools: model, restore: restore, session: context.session)
    }

    var body: some View {
        if let tools {
            Form {
                if let snapshot = tools.snapshot {
                    commandLine(snapshot.cli, tools: tools)
                    browsers(snapshot, tools: tools)
                    waitingForTrust(snapshot, tools: tools)
                    profiles(snapshot, tools: tools)
                    autofill(tools.autofill)
                } else if tools.failure == nil {
                    ProgressView().frame(maxWidth: .infinity)
                } else {
                    Button("Try Again") { Task { await tools.load() } }
                }
                if let failure = tools.failure {
                    Text(verbatim: failure.message)
                        .foregroundStyle(Color.productionText)
                        .onAppear { AccessibilityNotification.Announcement(failure.message).post() }
                } else if let message = tools.message {
                    Text(verbatim: message)
                        .foregroundStyle(.secondary)
                        .onAppear { AccessibilityNotification.Announcement(message).post() }
                }
            }
            .formStyle(.grouped)
            .task {
                await tools.show()
                while !Task.isCancelled {
                    do { try await Task.sleep(for: .seconds(5)) } catch { break }
                    await tools.loadActivity()
                }
            }
            .task { await tools.loadAutoFill() }
            .onDisappear { tools.hide() }
            // The owner may have moved a file, installed a browser, or changed AutoFill.
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                Task {
                    await tools.load()
                    await tools.loadAutoFill()
                }
            }
            .confirmationDialog("Install the Terminal commands?", isPresented: $installLinks, titleVisibility: .visible) {
                Button("Install Commands") { Task { await tools.installLinks() } }
            } message: {
                if let path = tools.snapshot?.cli.path {
                    Text("Apassy adds links to its commands in \(path). It replaces no file.")
                }
            }
            .disabled(tools.busy)
        }
    }

    private func commandLine(_ cli: ToolsSnapshot.CLI, tools: ToolsModel) -> some View {
        Section("Terminal commands") {
            LabeledContent("apassy, apassy-mcp, apassy-hook, apassy-sandbox") {
                if cli.canInstall {
                    Button("Install…") { installLinks = true }
                        .accessibilityLabel("Install Terminal Commands")
                } else {
                    Text(cli.installed ? "Installed" : cli.conflict == nil ? "Not available in this session" : "Not installed")
                        .foregroundStyle(.secondary)
                }
            }
            if let conflict = cli.conflict {
                LabeledContent("Another file has this name") { path(conflict) }
                Text("Apassy does not replace it. Move or rename this file, then come back to this window.")
                    .foregroundStyle(.secondary)
            } else if cli.installed, let location = cli.path {
                LabeledContent("Folder") { path(location) }
                Text("Add ~/.local/bin to PATH. Then run in Terminal:")
                    .foregroundStyle(.secondary)
                Text(verbatim: #"eval "$(apassy login)""#)
                    .monospaced().textSelection(.enabled)
            }
            if let activity = tools.activity, activity.cliSessions > 0 {
                LabeledContent("Open sessions") {
                    Text(activity.cliSessions.formatted()).monospacedDigit()
                    Button("End All") { Task { await tools.endSessions() } }
                        .accessibilityLabel("End All Terminal Sessions")
                }
            }
            if let problem = tools.activity?.cliProblem {
                Text(verbatim: problem).foregroundStyle(Color.productionText)
            }
        }
    }

    private func browsers(_ snapshot: ToolsSnapshot, tools: ToolsModel) -> some View {
        Section("Browser extension") {
            if let note = snapshot.browserSetup {
                // This session cannot see the browsers: only the reason.
                Text(verbatim: note).foregroundStyle(.secondary)
            } else if snapshot.presentBrowsers.isEmpty {
                Text("No supported browser is on this Mac. Use Chrome, Brave, Edge, Arc, Vivaldi, or Helium.")
                    .foregroundStyle(.secondary)
            }
            ForEach(snapshot.presentBrowsers) { browser in
                LabeledContent {
                    Text(browserLabel(browser.state, tools: tools)).foregroundStyle(.secondary)
                    if snapshot.browserSetup == nil {
                        switch browser.state {
                        case .connected:
                            if snapshot.canOpenStore == true, waitingForExtension(tools) {
                                Button("Open Store") { Task { await tools.openStore(browser: browser.id) } }
                                    .accessibilityLabel("Open Store in \(browser.name)")
                            }
                            Button("Disconnect") { Task { await tools.setConnected(false, browser: browser.id) } }
                                .accessibilityLabel("Disconnect \(browser.name)")
                        case .notConnected:
                            Button("Connect") { Task { await tools.setConnected(true, browser: browser.id) } }
                                .accessibilityLabel("Connect \(browser.name)")
                        case .missing, .unavailable, .conflict:
                            EmptyView()
                        }
                    }
                } label: {
                    Text(verbatim: browser.name)
                    if browser.state == .conflict, let location = browser.path {
                        path(location)
                        Text("Another program uses this file. Apassy does not replace it. Remove it, then come back to this window.")
                    }
                }
            }
            if let old = snapshot.oldChromium {
                // The manifest of an older Apassy: removed, or a warning if it stayed.
                LabeledContent {
                    Text(old.error == nil ? "Removed" : "Not removed")
                        .foregroundStyle(old.error == nil ? Color.secondary : Color.warningText)
                } label: {
                    Text("Chromium")
                    Text(verbatim: old.text)
                    if let error = old.error {
                        path(old.path)
                        Text(verbatim: error)
                    }
                }
            }
            LabeledContent("Last request", value: lastRequest(tools.activity?.lastRequestSeconds))
            if let problem = tools.activity?.browserProblem {
                Text(verbatim: problem).foregroundStyle(Color.productionText)
            }
            Link("Open Extension Page", destination: snapshot.storeURL)
        }
    }

    /// A browser instance that asks for trust. It is not trusted yet, so it has its
    /// own section.
    @ViewBuilder
    private func waitingForTrust(_ snapshot: ToolsSnapshot, tools: ToolsModel) -> some View {
        let candidate = tools.activity?.untrusted
        if let untrusted = candidate.flatMap({ snapshot.profiles.contains($0) ? nil : $0 }), let settings {
            Section {
                LabeledContent {
                    Button("Trust…") {
                        Task {
                            await settings.trustBrowser(untrusted)
                            await tools.load()
                        }
                    }
                    .accessibilityLabel("Trust \(untrusted.description)")
                    .disabled(tools.activity?.canTrust != true || settings.action != nil || snapshot.profilesUnavailable)
                } label: {
                    Text(verbatim: untrusted.description)
                    if tools.activity?.canTrust != true {
                        Text("Unlock the vault to trust it.")
                    }
                }
                if settings.action == .trustBrowser, let check = settings.ownerCheck {
                    SettingsOwnerCheck(check: check, model: settings)
                }
            } header: {
                Text("Browser with remote debugging")
            } footer: {
                Text("Trust it only if you started this browser for agents. Agents can then fill in all its profiles.")
            }
        }
    }

    @ViewBuilder
    private func profiles(_ snapshot: ToolsSnapshot, tools: ToolsModel) -> some View {
        if snapshot.profilesUnavailable || !snapshot.profiles.isEmpty {
            Section {
                if snapshot.profilesUnavailable {
                    Text("Apassy cannot read the protected browser settings.")
                        .foregroundStyle(.secondary)
                }
                ForEach(snapshot.profiles) { profile in
                    LabeledContent {
                        Button("Remove") { Task { await tools.remove(profile) } }
                            .accessibilityLabel("Remove \(profile.description)")
                            .disabled(settings?.action == .trustBrowser)
                    } label: {
                        Text(verbatim: profile.description)
                    }
                }
            } header: {
                Text("Trusted browser instances")
            } footer: {
                Text("Agents can fill in all profiles of a trusted browser instance when remote debugging is on.")
            }
        }
    }

    private func autofill(_ status: ToolsAutoFill?) -> some View {
        Section("Passkeys") {
            LabeledContent("macOS AutoFill") {
                if let status {
                    Text(autoFillLabel(status.state)).foregroundStyle(.secondary)
                    if status.state == .off || status.state == .unknown {
                        Button("Open System Settings…") {
                            Task {
                                do { try await ASSettingsHelper.openCredentialProviderAppSettings() }
                                catch { openURL(status.settingsURL) }
                            }
                        }
                    }
                } else {
                    ProgressView().controlSize(.small)
                }
            }
            if status?.state == .off {
                Text("Turn on Apassy in AutoFill & Passwords to use its passkeys.")
                    .foregroundStyle(.secondary)
            } else if status?.state == .absent {
                Text("Install Apassy in the Applications folder to use its passkeys in other apps.")
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func path(_ value: String) -> some View {
        Text(verbatim: value).foregroundStyle(.secondary).textSelection(.enabled)
    }

    private func browserLabel(_ state: ToolsSnapshot.Browser.State, tools: ToolsModel) -> String {
        switch state {
        case .missing: "Not on this Mac"
        case .notConnected: "Not connected"
        case .connected: waitingForExtension(tools) ? "Waiting for the extension" : "Connected"
        case .conflict: "Blocked by another file"
        case .unavailable: "Unavailable"
        }
    }

    /// No request since Apassy started. The time is not per browser: a request does
    /// not say which browser sent it.
    private func waitingForExtension(_ tools: ToolsModel) -> Bool {
        tools.activity?.lastRequestSeconds == nil
    }

    private func autoFillLabel(_ state: ToolsAutoFill.State) -> String {
        switch state {
        case .on: "On"
        case .off: "Off"
        case .unknown: "Unknown"
        case .absent: "Not in this copy of Apassy"
        }
    }

    private func lastRequest(_ seconds: UInt64?) -> String {
        guard let seconds else { return "No request yet" }
        if seconds < 60 { return "Less than a minute ago" }
        if seconds < 3600 { return "\(seconds / 60) min ago" }
        return "\(seconds / 3600) h ago"
    }
}

private struct ToolsEnvironment: ViewModifier {
    let tools: ToolsModel?
    let restore: SettingsRestoreModel?
    let session: SessionModel

    func body(content: Content) -> some View {
        content.environment(tools).environment(restore).environment(session)
    }
}
