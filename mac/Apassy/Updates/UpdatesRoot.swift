import AppKit
import ApassyMacKit
import SwiftUI

struct UpdatesRoot: View, AppDomain {
    static let isAvailable = UpdatesDomain.isAvailable
    private static var model: UpdatesModel?
    private static var activity: UpdateActivity?

    @Environment(UpdatesModel.self) private var updates: UpdatesModel?

    static func start(_ context: DomainContext) {
        guard model == nil else { return }
        let activity = UpdateActivity(context: context)
        let model = UpdatesModel(
            core: context.core,
            restartBlock: { [weak activity] in activity?.restartBlock() },
            holdInput: { [weak activity] in activity?.holdInput = $0 }
        )
        self.model = model
        self.activity = activity
        activity.watch(model)
    }

    static func stop() {
        activity?.stop()
        activity = nil
        model?.stop()
        model = nil
    }

    static func receive(_ event: CoreEvent) async {
        model?.receive(event)
    }

    static func inject(_ context: DomainContext) -> some ViewModifier {
        start(context)
        return UpdatesEnvironment(model: model)
    }

    var body: some View {
        if let updates {
            if let status = updates.status {
                settings(status, updates)
            } else if let failure = updates.failure {
                ContentUnavailableView {
                    Text("Updates are unavailable.")
                } description: {
                    Text(failure)
                } actions: {
                    Button("Try Again") { Task { await updates.retry() } }
                }
            } else {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                    .accessibilityLabel("Read update status")
            }
        }
    }

    private func settings(_ status: UpdateStatus, _ model: UpdatesModel) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: DS.s5) {
                LabeledContent("Version", value: status.version)
                if let build = status.build {
                    LabeledContent("Build") {
                        Text(build).monospacedDigit()
                        if let date = status.buildDate {
                            Text(Date(timeIntervalSince1970: date), style: .date)
                                .foregroundStyle(.secondary)
                        }
                    }
                } else {
                    LabeledContent("Build", value: "Development build")
                }
                Divider()
                VStack(alignment: .leading, spacing: DS.s2) {
                    Text(status.updateTitle).font(.headline)
                    if let blocked = status.blocked {
                        Text(blocked).foregroundStyle(.secondary)
                    }
                    if let failure = model.failure ?? status.error {
                        Text(failure).foregroundStyle(Color.productionText)
                    }
                    if status.state == .downloading, let total = status.total, total > 0 {
                        ProgressView(value: Double(status.received ?? 0), total: Double(total))
                            .accessibilityLabel("Download progress")
                    } else if status.inProgress {
                        ProgressView().controlSize(.small).accessibilityLabel(status.updateTitle)
                    }
                    actions(status, model)
                }
                if status.enabled {
                    Divider()
                    VStack(alignment: .leading, spacing: DS.s3) {
                        Toggle("Check for updates automatically", isOn: Binding(
                            get: { status.autoCheck }, set: { value in Task { await model.set(autoCheck: value) } }
                        ))
                        Toggle("Download and install automatically", isOn: Binding(
                            get: { status.autoInstall }, set: { value in Task { await model.set(autoInstall: value) } }
                        ))
                    }
                    .disabled(model.working)
                    if let date = status.lastCheck {
                        LabeledContent("Last check") {
                            Text(Date(timeIntervalSince1970: date), format: .dateTime)
                        }
                    }
                    if let result = status.lastResult, status.state != .idle,
                       status.state != .requiresMacos, result != status.error {
                        Text(result).foregroundStyle(.secondary)
                    }
                    if let install = status.lastInstall {
                        LabeledContent("Last install", value: install.message)
                    }
                }
                Link("What’s New in Apassy", destination: status.changelogURL)
            }
            .padding(DS.s6)
            .frame(maxWidth: 650, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    @ViewBuilder private func actions(_ status: UpdateStatus, _ model: UpdatesModel) -> some View {
        if status.enabled, !status.inProgress {
            HStack(spacing: DS.s2) {
                switch status.state {
                case .available:
                    if status.blocked != nil {
                        Link("Open Download Page", destination: status.downloadURL)
                    } else {
                        Button("Download Now") { Task { await model.download() } }
                    }
                case .ready:
                    Button("Restart Now") { Task { await model.restart() } }
                        .buttonStyle(.borderedProminent)
                        .disabled(!status.canRestart)
                case .image:
                    Button("Open Disk Image") { Task { await model.open() } }
                default: EmptyView()
                }
                if status.state == .requiresMacos {
                    Button("Check Now") { Task { await model.check() } }
                } else if status.restartProblem == nil, status.state == .error || status.error != nil {
                    // A restart problem asks for Restart Now; another check would not answer it.
                    Button("Try Again") { Task { await model.retry() } }
                } else {
                    Button("Check Now") { Task { await model.check() } }
                }
            }
            .disabled(model.working)
        }
    }
}

private struct UpdatesEnvironment: ViewModifier {
    let model: UpdatesModel?
    func body(content: Content) -> some View { content.environment(model) }
}

extension UpdateStatus {
    var updateTitle: String {
        switch state {
        case .disabled: "Updates are available in the installed app."
        case .idle: lastResult ?? "No update check yet."
        case .checking: "Update check in progress."
        case .available: "Apassy \(offeredVersion ?? version) is available."
        case .downloading: "Download in progress."
        case .verifying: "Update verification in progress."
        case .ready: "Apassy \(offeredVersion ?? version) is ready."
        case .image: "The disk image for Apassy \(offeredVersion ?? version) is ready."
        case .restarting: "Apassy will restart."
        case .error: "The update operation failed."
        case .requiresMacos: "This version needs macOS \(minimumMacos ?? "26")."
        }
    }
}

struct UpdatesBanner: View {
    @Environment(UpdatesModel.self) private var updates: UpdatesModel?
    @Environment(AppRouter.self) private var router: AppRouter?

    var body: some View {
        if let updates, let status = updates.status,
           status.showBanner || status.showInstallReport || status.showRestartProblem {
            VStack(spacing: 0) {
                content(status, updates)
                Divider()
            }
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func content(_ status: UpdateStatus, _ model: UpdatesModel) -> some View {
        VStack(alignment: .leading, spacing: DS.s1) {
            HStack(spacing: DS.s3) {
                Icon(name: icon(status, model))
                Text(title(status)).font(.callout.weight(.medium))
                Spacer(minLength: DS.s2)
                // An update can wait; a report or a problem is only dismissed.
                Button(status.showBanner ? "Later" : "Dismiss") { Task { await model.later() } }
                action(status, model)
            }
            Group {
                if status.showInstallReport && (status.showBanner || status.showRestartProblem) {
                    Text(installTitle(status)).font(.callout).foregroundStyle(.secondary)
                }
                if let failure = visibleProblem(status, model) {
                    Text(failure).font(.callout).foregroundStyle(.secondary).lineLimit(3)
                }
            }
            // Later lines start under the title, not under the icon.
            .padding(.leading, DS.icon + DS.s3)
        }
        .padding(.horizontal, DS.s4)
        .padding(.vertical, DS.s2)
        .background(.bar)
        .disabled(model.working)
    }

    @ViewBuilder private func action(_ status: UpdateStatus, _ model: UpdatesModel) -> some View {
        if status.showBanner, status.state == .image {
            Button("Open Disk Image") { Task { await model.open() } }
        } else if status.showBanner, status.state == .ready {
            Button("Restart Now") { Task { await model.restart() } }
                .buttonStyle(.borderedProminent)
                .disabled(!status.canRestart)
        } else if status.showRestartProblem || status.lastInstall?.ok != true {
            Button("Open Updates") { router?.openSettings(section: SettingsSection.updates.rawValue) }
        }
    }

    private func icon(_ status: UpdateStatus, _ model: UpdatesModel) -> String {
        if visibleProblem(status, model) != nil || (status.showInstallReport && status.lastInstall?.ok != true) {
            return "circle-alert"
        }
        return status.showBanner ? "badge-check" : "circle-check"
    }

    private func title(_ status: UpdateStatus) -> String {
        if status.showBanner { return status.updateTitle }
        if status.showRestartProblem { return "The update could not start." }
        return installTitle(status)
    }

    private func visibleProblem(_ status: UpdateStatus, _ model: UpdatesModel) -> String? {
        let problem = status.showRestartProblem ? status.restartProblem : nil
        return model.failure ?? problem ?? (status.showBanner ? status.error : nil)
    }

    private func installTitle(_ status: UpdateStatus) -> String {
        status.lastInstall?.ok == true ? "Apassy is updated to \(status.version)." : "The last update did not install."
    }
}

#if DEBUG
private struct UpdatesPreview: View {
    let scheme: ColorScheme
    @State private var models: [String: UpdatesModel] = [:]
    @State private var phase = UpdateStatus.Phase.ready.rawValue

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s2) {
            Picker("Update state", selection: $phase) {
                ForEach(UpdateStatus.Phase.allCases, id: \.rawValue) { state in
                    Text(state.rawValue).tag(state.rawValue)
                }
                Text("Available with a refusal").tag("blocked")
            }
            .padding(DS.s3)
            VStack(spacing: 0) {
                UpdatesBanner()
                UpdatesRoot()
                UpdatesMenuRow()
            }
            .environment(models[phase])
        }
        .environment(AppRouter())
        .frame(width: 520, height: 530)
        .preferredColorScheme(scheme)
        .task {
            for state in UpdateStatus.Phase.allCases { await add(state, key: state.rawValue) }
            await add(.available, key: "blocked", blocked: true)
        }
    }

    private func add(_ state: UpdateStatus.Phase, key: String, blocked: Bool = false) async {
        let fake = FakeTransport(state: .locked)
        await fake.useUpdatesFixture(state, blocked: blocked)
        let model = UpdatesModel(core: MacCore(transport: fake), quit: {})
        await model.load()
        models[key] = model
    }
}

#Preview("Update States · Light") { UpdatesPreview(scheme: .light) }
#Preview("Update States · Dark") { UpdatesPreview(scheme: .dark) }
#endif
