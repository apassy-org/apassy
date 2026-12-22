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
            ScrollView {
                VStack(alignment: .leading, spacing: DS.s6) {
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
                            .buttonStyle(R9SecondaryButtonStyle())
                    }
                    if let failure = tools.failure {
                        problem(failure.message)
                            .onAppear { AccessibilityNotification.Announcement(failure.message).post() }
                    } else if let message = tools.message {
                        detail(message)
                            .onAppear { AccessibilityNotification.Announcement(message).post() }
                    }
                }
                .labeledContentStyle(ToolsRowStyle())
                .padding(R9.inset)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .background(R9.bg)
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
        ToolsCard(title: "Terminal commands") {
            LabeledContent {
                if cli.canInstall {
                    Button("Install…") { installLinks = true }
                        .buttonStyle(R9SecondaryButtonStyle())
                        .fixedSize()
                        .accessibilityLabel("Install Terminal Commands")
                }
            } label: {
                Text("apassy, apassy-mcp, apassy-hook, apassy-sandbox")
                    .font(.system(size: 13, design: .monospaced))
                if !cli.canInstall {
                    detail(cli.installed ? "Installed" : cli.conflict == nil ? "Not available in this session" : "Not installed")
                }
            }
            if let conflict = cli.conflict {
                VStack(alignment: .leading, spacing: DS.s1) {
                    Text("Another file has this name")
                    path(conflict)
                    detail("Apassy does not replace it. Move or rename this file, then come back to this window.")
                }
            } else if cli.installed, let location = cli.path {
                LabeledContent("Folder") { path(location) }
                VStack(alignment: .leading, spacing: DS.s1) {
                    detail("Add ~/.local/bin to PATH. Then run in Terminal:")
                    Text(verbatim: #"eval "$(apassy login)""#)
                        .font(.system(size: 13, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            if let activity = tools.activity, activity.cliSessions > 0 {
                LabeledContent("Open sessions") {
                    Text(activity.cliSessions.formatted()).monospacedDigit()
                    Button("End All", role: .destructive) { Task { await tools.endSessions() } }
                        .buttonStyle(R9SecondaryButtonStyle())
                        .fixedSize()
                        .accessibilityLabel("End All Terminal Sessions")
                }
            }
            if let text = tools.activity?.cliProblem {
                problem(text)
            }
        }
    }

    private func browsers(_ snapshot: ToolsSnapshot, tools: ToolsModel) -> some View {
        ToolsCard(title: "Browser extension") {
            if let note = snapshot.browserSetup {
                // This session cannot see the browsers: only the reason.
                detail(note)
            } else if snapshot.presentBrowsers.isEmpty {
                detail("No supported browser is on this Mac. Use Chrome, Brave, Edge, Arc, Vivaldi, or Helium.")
            }
            ForEach(snapshot.presentBrowsers) { browser in
                LabeledContent {
                    if snapshot.browserSetup == nil {
                        browserActions(browser, snapshot: snapshot, tools: tools)
                            .buttonStyle(R9SecondaryButtonStyle())
                            .fixedSize()
                    }
                } label: {
                    Text(verbatim: browser.name)
                    detail(browserLabel(browser.state, tools: tools))
                    if browser.state == .conflict, let location = browser.path {
                        path(location)
                        detail("Another program uses this file. Apassy does not replace it. Remove it, then come back to this window.")
                    }
                }
            }
            if let old = snapshot.oldChromium {
                // The manifest of an older Apassy: removed, or a warning if it stayed.
                LabeledContent {
                    Text(old.error == nil ? "Removed" : "Not removed")
                        .foregroundStyle(old.error == nil ? R9.mut : R9.warn)
                } label: {
                    Text("Chromium")
                    detail(old.text)
                    if let error = old.error {
                        path(old.path)
                        detail(error)
                    }
                }
            }
            LabeledContent("Last request", value: lastRequest(tools.activity?.lastRequestSeconds))
            if let text = tools.activity?.browserProblem {
                problem(text)
            }
            Link("Open Extension Page", destination: snapshot.storeURL)
                .foregroundStyle(R9.link)
        }
    }

    @ViewBuilder
    private func browserActions(
        _ browser: ToolsSnapshot.Browser, snapshot: ToolsSnapshot, tools: ToolsModel
    ) -> some View {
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

    /// A browser instance that asks for trust. It is not trusted yet, so it has its
    /// own section.
    @ViewBuilder
    private func waitingForTrust(_ snapshot: ToolsSnapshot, tools: ToolsModel) -> some View {
        let candidate = tools.activity?.untrusted
        if let untrusted = candidate.flatMap({ snapshot.profiles.contains($0) ? nil : $0 }), let settings {
            ToolsCard(
                title: "Browser with remote debugging",
                footer: "Trust it only if you started this browser for agents. Agents can then fill in all its profiles."
            ) {
                LabeledContent {
                    Button("Trust…") {
                        Task {
                            await settings.trustBrowser(untrusted)
                            await tools.load()
                        }
                    }
                    .buttonStyle(R9PrimaryButtonStyle())
                    .fixedSize()
                    .accessibilityLabel("Trust \(untrusted.description)")
                    .disabled(tools.activity?.canTrust != true || settings.action != nil || snapshot.profilesUnavailable)
                } label: {
                    Text(verbatim: untrusted.description)
                    if tools.activity?.canTrust != true {
                        detail("Unlock the vault to trust it.")
                    }
                }
                if settings.action == .trustBrowser, let check = settings.ownerCheck {
                    SettingsOwnerCheck(check: check, model: settings)
                }
            }
        }
    }

    @ViewBuilder
    private func profiles(_ snapshot: ToolsSnapshot, tools: ToolsModel) -> some View {
        if snapshot.profilesUnavailable || !snapshot.profiles.isEmpty {
            ToolsCard(
                title: "Trusted browser instances",
                footer: "Agents can fill in all profiles of a trusted browser instance when remote debugging is on."
            ) {
                if snapshot.profilesUnavailable {
                    detail("Apassy cannot read the protected browser settings.")
                }
                ForEach(snapshot.profiles) { profile in
                    LabeledContent {
                        Button("Remove", role: .destructive) { Task { await tools.remove(profile) } }
                            .buttonStyle(R9SecondaryButtonStyle())
                            .fixedSize()
                            .accessibilityLabel("Remove \(profile.description)")
                            .disabled(settings?.action == .trustBrowser)
                    } label: {
                        Text(verbatim: profile.description)
                    }
                }
            }
        }
    }

    private func autofill(_ status: ToolsAutoFill?) -> some View {
        ToolsCard(title: "Passkeys") {
            LabeledContent {
                if let status {
                    if status.state == .off || status.state == .unknown {
                        Button("Open System Settings…") {
                            Task {
                                do { try await ASSettingsHelper.openCredentialProviderAppSettings() }
                                catch { openURL(status.settingsURL) }
                            }
                        }
                        .buttonStyle(R9SecondaryButtonStyle())
                        .fixedSize()
                    }
                } else {
                    ProgressView().controlSize(.small)
                }
            } label: {
                Text("macOS AutoFill")
                if let status {
                    detail(autoFillLabel(status.state))
                    if status.state == .off {
                        detail("Turn on Apassy in AutoFill & Passwords to use its passkeys.")
                    } else if status.state == .absent {
                        detail("Install Apassy in the Applications folder to use its passkeys in other apps.")
                    }
                }
            }
        }
    }

    /// The second line of a row: a status or an explanation.
    private func detail(_ value: String) -> some View {
        Text(verbatim: value)
            .font(.system(size: 13))
            .foregroundStyle(R9.mut)
            .fixedSize(horizontal: false, vertical: true)
    }

    private func path(_ value: String) -> some View {
        detail(value).textSelection(.enabled)
    }

    private func problem(_ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: DS.s1_5) {
            Image(systemName: "exclamationmark.circle.fill").accessibilityHidden(true)
            Text(verbatim: value).fixedSize(horizontal: false, vertical: true)
        }
        .font(.system(size: 13))
        .foregroundStyle(R9.bad)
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

/// A named card. Each view of the content is a row; a line separates the rows.
private struct ToolsCard<Content: View>: View {
    let title: String
    var footer: String?
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            R9SectionHeader(title).padding(.horizontal, R9.inset)
            R9Card {
                Group(subviews: content) { rows in
                    ForEach(rows) { row in
                        if row.id != rows.first?.id {
                            Rectangle().fill(R9.stroke).frame(height: 1)
                                .padding(.horizontal, R9.inset)
                                .accessibilityHidden(true)
                        }
                        row
                            .padding(.horizontal, R9.inset)
                            .padding(.vertical, DS.s2)
                            .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
                    }
                }
            }
            .font(.system(size: 14))
            .foregroundStyle(R9.fg)
            if let footer {
                Text(verbatim: footer)
                    .font(.system(size: 13))
                    .foregroundStyle(R9.mut)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, R9.inset)
            }
        }
    }
}

/// The name and its explanation at the left edge, the value or the action at the right edge.
private struct ToolsRowStyle: LabeledContentStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: DS.s3) {
            VStack(alignment: .leading, spacing: DS.s0_5) { configuration.label }
            Spacer(minLength: DS.s3)
            HStack(spacing: DS.s2) { configuration.content }
                .foregroundStyle(R9.mut)
        }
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
