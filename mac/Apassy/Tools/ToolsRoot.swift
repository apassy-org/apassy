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
            .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                Task { await tools.loadAutoFill() }
            }
            .confirmationDialog("Install command-line links?", isPresented: $installLinks, titleVisibility: .visible) {
                Button("Install Links") { Task { await tools.installLinks() } }
            } message: {
                if let path = tools.snapshot?.cli.path {
                    Text(verbatim: path)
                }
            }
            .disabled(tools.busy)
        }
    }

    private func commandLine(_ cli: ToolsSnapshot.CLI, tools: ToolsModel) -> some View {
        Section("Command line") {
            LabeledContent("CLI links") {
                if cli.canInstall {
                    Button("Install Links…") { installLinks = true }
                } else {
                    Text(cli.installed ? "Installed" : cli.conflict == nil ? "Unavailable" : "File conflict")
                }
            }
            if let conflict = cli.conflict {
                LabeledContent("Existing file") { path(conflict) }
            } else if cli.installed, let location = cli.path {
                LabeledContent("Folder") { path(location) }
                Text("Add ~/.local/bin to PATH. Then run in Terminal.")
                    .foregroundStyle(.secondary)
                Text(verbatim: #"eval "$(apassy login)""#)
                    .monospaced().textSelection(.enabled)
            }
            if let activity = tools.activity, activity.cliSessions > 0 {
                LabeledContent("Open sessions") {
                    Text(activity.cliSessions.formatted()).monospacedDigit()
                    Button("End All") { Task { await tools.endSessions() } }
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
                Text(verbatim: note).foregroundStyle(.secondary)
            }
            ForEach(snapshot.browsers.filter { $0.state != .unavailable }) { browser in
                LabeledContent {
                    Text(browserLabel(browser.state)).foregroundStyle(.secondary)
                    if snapshot.browserSetup == nil {
                        switch browser.state {
                        case .connected:
                            Button("Disconnect") { Task { await tools.setConnected(false, browser: browser.id) } }
                        case .notConnected:
                            Button("Connect") { Task { await tools.setConnected(true, browser: browser.id) } }
                        case .missing, .unavailable, .conflict:
                            EmptyView()
                        }
                    }
                } label: {
                    Text(verbatim: browser.name)
                    if let location = browser.path { path(location) }
                }
            }
            LabeledContent("Last request", value: lastRequest(tools.activity?.lastRequestSeconds))
            Link("Open Extension Store", destination: snapshot.storeURL)
        }
    }

    @ViewBuilder
    private func profiles(_ snapshot: ToolsSnapshot, tools: ToolsModel) -> some View {
        let candidate = tools.activity?.untrusted
        let untrusted = candidate.flatMap { profile in snapshot.profiles.contains(profile) ? nil : profile }
        if snapshot.profilesUnavailable || !snapshot.profiles.isEmpty || untrusted != nil {
            Section {
                if snapshot.profilesUnavailable {
                    Text("Apassy cannot read the protected browser settings.")
                        .foregroundStyle(.secondary)
                }
                if let untrusted, let settings {
                    LabeledContent {
                        Button("Trust…") {
                            Task {
                                await settings.trustBrowser(untrusted)
                                await tools.load()
                            }
                        }
                        .disabled(tools.activity?.canTrust != true || settings.action != nil || snapshot.profilesUnavailable)
                    } label: {
                        Text(verbatim: untrusted.description)
                    }
                    if settings.action == .trustBrowser, let check = settings.ownerCheck {
                        SettingsOwnerCheck(check: check, model: settings)
                    }
                }
                ForEach(snapshot.profiles) { profile in
                    LabeledContent {
                        Button("Remove") { Task { await tools.remove(profile) } }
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
        }
    }

    private func path(_ value: String) -> some View {
        Text(verbatim: value).foregroundStyle(.secondary).textSelection(.enabled)
    }

    private func browserLabel(_ state: ToolsSnapshot.Browser.State) -> String {
        switch state {
        case .missing: "Browser folder missing"
        case .notConnected: "Not connected"
        case .connected: "Connected"
        case .conflict: "Manifest conflict"
        case .unavailable: "Unavailable"
        }
    }

    private func autoFillLabel(_ state: ToolsAutoFill.State) -> String {
        switch state {
        case .on: "On"
        case .off: "Off"
        case .unknown: "Unknown"
        case .absent: "Provider unavailable"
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
