import AppKit
import SwiftUI

/// Settings › Bouncer: the bouncer brain (where it runs, its state and action, how it
/// starts), today's counts, and calibration and learning (ADR 0024, 0026 §2, 0035).
struct BouncerSettingsView: View {
    @Environment(AppModel.self) private var app
    @State private var model = BouncerModel()

    var body: some View {
        @Bindable var model = model
        Group {
            if let data = model.data {
                ScrollViewReader { proxy in
                    form(data)
                        .task {
                            if let section = BouncerModel.demoScroll {
                                try? await Task.sleep(for: .milliseconds(300))
                                proxy.scrollTo(section, anchor: .top)
                            }
                        }
                }
            } else if let failure = model.loadFailure {
                ContentUnavailableView("Bouncer Settings Did Not Load", systemImage: "exclamationmark.triangle",
                                       description: Text(failure))
            } else {
                ProgressView()
            }
        }
        .task {
            model.app = app
            await model.reload()
            await model.showDemoSheet()
        }
        .onChange(of: app.state?.changes) { Task { await model.reload() } }
        // The model server changes on its own threads and wakes nobody: read it again,
        // each second while something runs, as the egui page repainted.
        .task(id: model.busy) {
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(model.busy ? 1 : 5))
                await model.reload()
            }
        }
        .sheet(item: $model.hosting, onDismiss: { Task { await model.hostingClosed() } }) { _ in
            BouncerHostingSheet(model: model)
        }
        .confirmationDialog(
            "Remove This Pattern?",
            isPresented: Binding(get: { model.removing != nil }, set: { if !$0 { model.removing = nil } }),
            presenting: model.removing
        ) { pattern in
            Button("Remove Pattern", role: .destructive) {
                Task { await model.act("bouncer_pattern_remove", ["id": .number(Double(pattern.id))]) }
            }
            Button("Cancel", role: .cancel) {}
        } message: { pattern in
            Text("Runs that match “\(pattern.display)” ask you again.")
        }
        .alert(isPresented: Binding(get: { model.error != nil }, set: { if !$0 { model.error = nil } }),
               error: model.error) {
            Button("OK") { model.error = nil }
        }
    }

    private func form(_ data: BouncerData) -> some View {
        Form {
            brainSection(data)
            if let today = data.today {
                activitySection(today, data.reasons)
            }
            if let learning = data.learning {
                BouncerLearningSections(model: model, learning: learning)
            }
        }
        .formStyle(.grouped)
    }

    // MARK: The bouncer brain

    @ViewBuilder
    private func brainSection(_ data: BouncerData) -> some View {
        Section("Bouncer Brain") {
            if let runsOn = data.runsOn {
                runsOnRows(runsOn)
            }
            if let brain = data.brain {
                BouncerBrainRows(model: model, brain: brain)
            } else {
                LabeledContent("Status") {
                    Text("Brain not ready").foregroundStyle(.secondary)
                }
            }
            if let broker = data.broker {
                BouncerWarning(text: broker.text, tone: broker.tone)
            }
        }
    }

    @ViewBuilder
    private func runsOnRows(_ runsOn: BouncerData.RunsOn) -> some View {
        if let error = runsOn.error {
            BouncerWarning(text: error, tone: "warning")
        } else {
            LabeledContent {
                HStack {
                    if runsOn.kind == "own_server" {
                        Button("Change Server…") { Task { await model.openHosting() } }
                    }
                    Picker("Runs On", selection: Binding(
                        get: { runsOn.kind ?? "this_mac" },
                        set: { choose($0) }
                    )) {
                        Text(runsOn.thisMac ?? "This Mac").tag("this_mac")
                        Text(runsOn.kind == "own_server" ? "My Server" : "My Server…").tag("own_server")
                        Divider()
                        Text("Apassy Connect (Coming with Connect)").tag("connect")
                            .selectionDisabled(runsOn.kind != "connect")
                    }
                    .labelsHidden()
                    .fixedSize()
                }
            } label: {
                Text("Runs on")
                Text(runsOn.note ?? "Nothing leaves this Mac. The bouncer gate here decides every run; no answer means Apassy asks you.")
            }
            if let problem = runsOn.problem {
                BouncerWarning(text: problem.headline, tone: "warning", note: problem.reason)
            }
        }
    }

    private func choose(_ kind: String) {
        Task {
            switch kind {
            case "this_mac": await model.act("bouncer_this_mac")
            case "own_server": await model.openHosting()
            default: break
            }
        }
    }

    // MARK: Today

    private func activitySection(_ today: BouncerData.Today, _ reasons: BouncerData.Reasons?) -> some View {
        Section("Activity") {
            if let error = today.error {
                BouncerWarning(text: error, tone: "warning")
            } else {
                LabeledContent("Today") {
                    Text("\(today.allowed ?? 0) allowed · \(today.asked ?? 0) asked you · \(today.failed ?? 0) failed")
                }
                .help(today.help ?? "")
                .accessibilityHint(today.help ?? "")
            }
            if let reasons {
                DisclosureGroup("Why it asked") {
                    Text(reasons.summary).font(.callout).foregroundStyle(.secondary)
                    ForEach(reasons.rows, id: \.self) { row in
                        LabeledContent(row.reason) { Text(row.count, format: .number) }
                    }
                }
            }
        }
    }
}

/// The state of the brain with its action, the install, and how it starts.
private struct BouncerBrainRows: View {
    let model: BouncerModel
    let brain: BouncerData.Brain

    var body: some View {
        LabeledContent {
            HStack {
                if let action = brain.action {
                    actionButton(action)
                }
                moreMenu
            }
        } label: {
            Label {
                Text(brain.state)
            } icon: {
                if brain.busy, brain.progress == nil {
                    ProgressView().controlSize(.mini)
                } else {
                    Image(systemName: "circle.fill")
                        .foregroundStyle(SettingsData.color(brain.tone))
                        .imageScale(.small)
                }
            }
            if let note = brain.note { Text(note) }
        }
        if let progress = brain.progress {
            if progress.of > 0 {
                ProgressView(value: Double(progress.step), total: Double(progress.of)) {
                    Text("Step \(progress.step) of \(progress.of): \(progress.label)")
                }
            } else {
                ProgressView { Text("Preparing the install…") }
            }
        }
        ForEach(brain.warnings, id: \.self) { warning in
            BouncerWarning(text: warning.text, tone: warning.tone)
        }
        if let note = brain.envNote {
            Text(note).font(.callout).foregroundStyle(.secondary)
        }
        if let start = brain.start {
            Picker("Start the brain", selection: Binding(
                get: { start.value },
                set: { mode in Task { await model.act("bouncer_start_mode", ["mode": .string(mode)]) } }
            )) {
                ForEach(start.options, id: \.self) { option in
                    Text(option.label).tag(option.code)
                }
            }
        }
        if let idle = brain.idle {
            Picker("Stop after", selection: Binding(
                get: { idle.value },
                set: { minutes in Task { await model.act("bouncer_idle", ["minutes": .number(Double(minutes))]) } }
            )) {
                ForEach(idle.options, id: \.self) { minutes in
                    Text("\(minutes) minutes without a run").tag(minutes)
                }
            }
        }
        ForEach(brain.launchAgents, id: \.self) { agent in
            LabeledContent {
                Button("Copy Remove Commands") { copy(agent.commands) }
                    .help("Apassy does not change the LaunchAgent. Paste the commands in Terminal to remove it.")
            } label: {
                Label(agent.text, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            }
        }
    }

    @ViewBuilder
    private func actionButton(_ action: String) -> some View {
        switch action {
        case "install":
            Button("Install") { run(action) }
                .buttonStyle(.borderedProminent)
                .help(brain.installHelp ?? "")
        case "cancel_install":
            Button("Cancel Install") { run(action) }
        case "stop":
            Button("Stop") { run(action) }
        case "start":
            Button("Start") { run(action) }
                .buttonStyle(.borderedProminent)
        default:
            EmptyView()
        }
    }

    /// The rare actions: the logs and the Terminal commands.
    private var moreMenu: some View {
        Menu {
            Button("Open Log") { run("open_log") }.help(brain.log)
            Button("Open Install Log") { run("open_install_log") }.help(brain.installLog)
            if let commands = brain.commands {
                Divider()
                Button("Copy Terminal Commands") { copy(commands.text) }.help(commands.label)
            }
        } label: {
            Label("More Bouncer Actions", systemImage: "ellipsis.circle")
        }
        .labelStyle(.iconOnly)
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .help("More Bouncer Actions")
    }

    private func run(_ action: String) {
        Task { await model.act("bouncer_brain", ["action": .string(action)]) }
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

/// A warning row: an orange (or red, for a problem) symbol and its text.
struct BouncerWarning: View {
    let text: String
    let tone: String
    var note: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Label {
                Text(text)
            } icon: {
                Image(systemName: tone == "critical" ? "xmark.octagon.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(tone == "critical" ? .red : .orange)
            }
            if let note {
                Text(note).font(.callout).foregroundStyle(.secondary)
            }
        }
    }
}
