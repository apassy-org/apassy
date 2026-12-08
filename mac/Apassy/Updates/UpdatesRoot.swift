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
        let model = UpdatesModel(core: context.core)
        self.model = model
        activity = UpdateActivity(context: context, updates: model)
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
                    if let failure = status.error ?? model.failure {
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
                    if let result = status.lastResult, status.state != .idle, result != status.error {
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
                if status.state == .error || status.error != nil || model.failure != nil {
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
        }
    }
}

struct UpdatesBanner: View {
    @Environment(UpdatesModel.self) private var updates: UpdatesModel?

    var body: some View {
        if let updates, let status = updates.status, status.showBanner {
            VStack(alignment: .leading, spacing: DS.s1) {
                HStack(spacing: DS.s3) {
                    Icon(name: "badge-check")
                    Text(status.updateTitle).font(.callout.weight(.medium))
                    Spacer(minLength: DS.s2)
                    Button("Later") { Task { await updates.later() } }
                    if status.state == .image {
                        Button("Open Disk Image") { Task { await updates.open() } }
                    } else {
                        Button("Restart Now") { Task { await updates.restart() } }
                            .disabled(!status.canRestart)
                    }
                }
                if let failure = status.error ?? updates.failure {
                    Text(failure).font(.callout).foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, DS.s4)
            .padding(.vertical, DS.s2)
            .background(.bar)
            .disabled(updates.working)
            Divider()
        }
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
