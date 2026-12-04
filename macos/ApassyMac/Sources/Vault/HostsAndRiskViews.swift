import SwiftUI

/// A sheet of "Hosts and Risk" (`ui::items`): the declaration, the command settings, or
/// the connector of one credential. Each saves after the owner check.
enum HostsSheet: Identifiable, Hashable {
    /// `environment`: the choice of the Environment row of a credential without a
    /// declaration; the sheet starts with it.
    case declaration(UInt64, environment: String?)
    case variable(UInt64)
    case connector(UInt64)

    var id: String {
        switch self {
        case .declaration(let id, let environment): "declaration-\(id)-\(environment ?? "")"
        case .variable(let id): "variable-\(id)"
        case .connector(let id): "connector-\(id)"
        }
    }
}

/// The rows under "Hosts and Risk" (`hosts_and_risk`).
struct HostsAndRisk: Codable, Equatable, Sendable {
    struct Declaration: Codable, Equatable, Sendable {
        var set: Bool
        var subtitle: String
        var value: String
    }

    struct Value: Codable, Equatable, Sendable {
        var value: String
    }

    var note: String
    var declaration: Declaration
    var variable: Value?
    var connector: Value?
}

struct DeclarationForm: Codable, Sendable {
    struct Suggested: Codable, Sendable {
        var value: String
        var conflict: Bool
        var reason: String
    }

    struct Suggestions: Codable, Sendable {
        var environment: Suggested?
        var risk: Suggested?
        var scope: Suggested?
        var reversibility: Suggested?
    }

    struct Options: Codable, Sendable {
        var environment: [String]
        var risk: [String]
        var scope: [String]
        var reversibility: [String]
    }

    struct Provider: Codable, Hashable, Sendable {
        var id: String
        var label: String
        var knownHosts: [String]
    }

    var id: UInt64
    var stored: Bool
    var hasSuggestion: Bool
    var project: String
    var provider: String?
    var environment: String
    var risk: String
    var scope: String
    var reversibility: String
    var suggestedProvider: String?
    var suggested: Suggestions
    var options: Options
    var providers: [Provider]
    var reasons: [String]
    var acceptance: String
}

struct VariableForm: Codable, Sendable {
    struct Field: Codable, Hashable, Sendable {
        var name: String
        var label: String
    }

    var id: UInt64
    var envName: String
    var field: String
    var fields: [Field]
    var placeholder: Bool
    var hosts: String
    var hasBinding: Bool
    var placeholderHint: String
    var realValueHint: String
}

struct ConnectorForm: Codable, Sendable {
    var id: UInt64
    var profile: String
    var baseUrl: String
    var hasConnector: Bool
}

extension VaultModel {
    func hostsAndRisk(_ id: UInt64) async -> HostsAndRisk? {
        await app.run("hosts_and_risk", ["id": JSONValue(id)])
    }

    /// Save a sheet of "Hosts and Risk": the answer is `state` with the owner check. The
    /// sheet closes first, so the window shows the check. Throws for the sheet to show a
    /// refused input.
    func saveHostsSheet(_ method: String, _ fields: [String: JSONValue]) async throws {
        let state = try await app.call(method, fields, as: BackendState.self)
        hostsSheet = nil
        try? await Task.sleep(for: .milliseconds(300))
        app.apply(state)
        await reload()
    }

    /// Remove the variable or the connector: it takes access away, so no owner check.
    func removeHostsSetting(_ method: String, _ id: UInt64) async {
        hostsSheet = nil
        if await app.runState(method, ["id": JSONValue(id)]) { await reload() }
    }
}

/// "Hosts and Risk" in the Agent Access section: the known hosts, and under the
/// disclosure the declaration, the command settings, and the connector.
struct HostsAndRiskRow: View {
    @Environment(VaultModel.self) private var model
    let detail: ItemDetail
    let access: ItemDetail.Access

    @State private var open = false
    @State private var rows: HostsAndRisk?

    var body: some View {
        DisclosureGroup(isExpanded: $open) {
            if let rows {
                // One block with dividers: the rows of a disclosure in a grouped form have
                // no separators or padding of their own.
                VStack(alignment: .leading, spacing: 8) {
                    settingRow("Declaration", rows.declaration.subtitle, rows.declaration.value, warn: !rows.declaration.set) {
                        model.hostsSheet = .declaration(detail.id, environment: nil)
                    }
                    if let variable = rows.variable {
                        Divider()
                        settingRow("Command Settings", "Optional variable name, secret field, and delivery settings.", variable.value) {
                            model.hostsSheet = .variable(detail.id)
                        }
                    }
                    if let connector = rows.connector {
                        Divider()
                        settingRow("Connector", "Agents can call an HTTP API. Apassy adds the token.", connector.value) {
                            model.hostsSheet = .connector(detail.id)
                        }
                    }
                    Divider()
                    Text(rows.note)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 4)
            } else {
                ProgressView().controlSize(.small)
            }
        } label: {
            LabeledContent {
                Text(access.hosts.count == 1 ? access.hosts[0] : access.hosts.isEmpty ? "Not set" : "\(access.hosts.count) hosts")
                    .help(access.hosts.joined(separator: ", "))
            } label: {
                Text("Hosts and Risk")
                if let note = access.hostsNote { Text(note) }
            }
        }
        .task(id: open ? detail : nil) {
            guard open else { return }
            rows = await model.hostsAndRisk(detail.id)
        }
        .onAppear {
            if model.app.isDemo, CommandLine.arguments.contains("-ApassyDemoHostsOpen") { open = true }
        }
    }

    private func settingRow(_ title: String, _ subtitle: String, _ value: String, warn: Bool = false,
                            action: @escaping () -> Void) -> some View {
        LabeledContent {
            HStack(spacing: 8) {
                Text(value)
                    .foregroundStyle(warn ? AnyShapeStyle(.orange) : AnyShapeStyle(.secondary))
                    .lineLimit(1)
                Button("Edit…", action: action)
                    .accessibilityLabel("Edit \(title)")
            }
        } label: {
            Text(title)
            Text(subtitle)
        }
    }
}

/// The sheet of one "Hosts and Risk" setting.
struct HostsAndRiskSheet: View {
    let sheet: HostsSheet

    var body: some View {
        switch sheet {
        case .declaration(let id, let environment): DeclarationSheet(id: id, environment: environment)
        case .variable(let id): VariableSheet(id: id)
        case .connector(let id): ConnectorSheet(id: id)
        }
    }
}

/// The buttons and the message line of a setting sheet.
private struct SheetFooter<Leading: View>: View {
    @Environment(\.dismiss) private var dismiss
    let message: String?
    let ready: Bool
    let save: () -> Void
    @ViewBuilder let leading: Leading

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let message {
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                leading
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Save", action: save)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!ready)
            }
        }
        .padding([.horizontal, .bottom], 20)
        .padding(.top, 8)
    }
}

private func titleCase(_ value: String) -> String { value.prefix(1).uppercased() + value.dropFirst() }

/// "Declaration" (`declaration_sheet`): how sensitive the credential is. The bouncer
/// uses these values for each agent request.
private struct DeclarationSheet: View {
    @Environment(VaultModel.self) private var model
    let id: UInt64
    let environment: String?

    @State private var form: DeclarationForm?
    @State private var project = ""
    @State private var provider = ""
    @State private var values: [String: String] = [:]
    @State private var message: String?
    @State private var saving = false

    private static let fields: [(key: String, label: String)] = [
        ("environment", "Environment"), ("risk", "Risk"), ("scope", "Scope"), ("reversibility", "Reversibility"),
    ]

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Declaration").font(.headline)
                Text("How sensitive is this credential? The bouncer uses these values for each agent request. Production, high risk, or irreversible means that a command that changes state waits for you.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding([.horizontal, .top], 20)
            if let form {
                Form { sections(form) }
                    .formStyle(.grouped)
            } else {
                ProgressView().frame(maxHeight: .infinity)
            }
            SheetFooter(message: message, ready: form != nil && !saving, save: save) { EmptyView() }
        }
        .frame(minWidth: 520, idealWidth: 580, minHeight: 480, idealHeight: 620)
        .presentationSizing(.fitted)
        .task {
            var fields: [String: JSONValue] = ["id": JSONValue(id)]
            if let environment { fields["environment"] = .string(environment) }
            guard let loaded: DeclarationForm = await model.app.run("declaration_form", fields) else { return }
            project = loaded.project
            provider = loaded.provider ?? ""
            values = ["environment": loaded.environment, "risk": loaded.risk, "scope": loaded.scope,
                      "reversibility": loaded.reversibility]
            form = loaded
        }
    }

    @ViewBuilder private func sections(_ form: DeclarationForm) -> some View {
        if !form.stored {
            Section {
                Label("Not Saved Yet", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                    .font(.headline)
                Text("No declaration. Every agent run with this credential waits for you.")
                Text(form.hasSuggestion
                     ? "Apassy suggests the values below from the credential. Confirm or change each value, then save."
                     : "Apassy found no signal in the credential. The form starts with the most sensitive values.")
                    .foregroundStyle(.secondary)
            }
        }
        Section {
            TextField("Project", text: $project, prompt: Text("odealo"))
            Picker(selection: $provider) {
                Text("None").tag("")
                ForEach(form.providers, id: \.id) { provider in
                    Text(provider.label).tag(provider.id)
                }
            } label: {
                Text("Provider")
                Text(providerHint(form))
            }
            ForEach(Self.fields, id: \.key) { field in
                Picker(selection: Binding(get: { values[field.key] ?? "" }, set: { values[field.key] = $0 })) {
                    ForEach(options(form, field.key), id: \.self) { option in
                        Text(titleCase(option)).tag(option)
                    }
                } label: {
                    Text(field.label)
                    if let hint = hint(form, field.key) {
                        Text(hint).foregroundStyle(.orange)
                    }
                }
                // A pop-up menu, as the Environment of the credential's page: segments
                // wrapped under a label with a hint and jumped when the hint came.
                .pickerStyle(.menu)
            }
        } footer: {
            Text("A command that sends the secret of this credential to a host outside the known hosts of its provider and the global list waits for you.")
        }
        if !form.reasons.isEmpty {
            Section {
                DisclosureGroup("Why These Values?") {
                    ForEach(form.reasons, id: \.self) { Text($0) }
                }
            }
        }
        Section {} footer: { Text(form.acceptance) }
    }

    private func options(_ form: DeclarationForm, _ key: String) -> [String] {
        switch key {
        case "environment": form.options.environment
        case "risk": form.options.risk
        case "scope": form.options.scope
        default: form.options.reversibility
        }
    }

    /// A hint only when the owner changed the suggested value or the signals disagree.
    private func hint(_ form: DeclarationForm, _ key: String) -> String? {
        let suggested: DeclarationForm.Suggested? = switch key {
        case "environment": form.suggested.environment
        case "risk": form.suggested.risk
        case "scope": form.suggested.scope
        default: form.suggested.reversibility
        }
        guard let suggested else { return nil }
        if suggested.value != values[key] { return "Apassy suggested \(suggested.value). You changed it." }
        return suggested.conflict ? "Signals disagree. \(suggested.reason)" : nil
    }

    /// The known hosts of the chosen provider, and the suggestion when the owner chose another.
    private func providerHint(_ form: DeclarationForm) -> String {
        let chosen = form.providers.first { $0.id == provider }
        var text = switch chosen {
        case let chosen? where !chosen.knownHosts.isEmpty:
            "Known hosts of \(chosen.label): \(chosen.knownHosts.joined(separator: ", "))."
        case let chosen?: "\(chosen.label) has no known hosts."
        case nil: "No provider. Apassy uses the global known hosts only."
        }
        if let suggested = form.suggestedProvider, suggested != provider {
            let label = form.providers.first { $0.id == suggested }?.label ?? suggested
            text += " Apassy suggested \(label). You changed it."
        }
        return text
    }

    private func save() {
        guard !saving else { return }
        saving = true
        message = nil
        var fields: [String: JSONValue] = ["id": JSONValue(id), "project": .string(project), "provider": JSONValue(provider.isEmpty ? nil : provider)]
        for (key, value) in values { fields[key] = .string(value) }
        Task {
            do {
                try await model.saveHostsSheet("save_declaration", fields)
            } catch {
                message = (error as? BackendError)?.message ?? "The declaration did not change."
            }
            saving = false
        }
    }
}

/// "Command Settings" (`variable_sheet`): the secret field and how commands use it.
private struct VariableSheet: View {
    @Environment(VaultModel.self) private var model
    let id: UInt64

    @State private var form: VariableForm?
    @State private var envName = ""
    @State private var field = ""
    @State private var placeholder = false
    @State private var hosts = ""
    @State private var message: String?
    @State private var saving = false

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Command Settings").font(.headline)
                Text("Choose the secret field and how commands use it. A variable name is optional. The agent never receives the value.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding([.horizontal, .top], 20)
            if let form {
                Form {
                    Section {
                        LabeledContent("Variable name") {
                            TextField("Variable name", text: $envName, prompt: Text("Automatic"))
                                .labelsHidden()
                                .multilineTextAlignment(.trailing)
                                .font(.system(.body, design: .monospaced))
                        }
                        if form.fields.count > 1 {
                            Picker("Secret field", selection: $field) {
                                ForEach(form.fields, id: \.name) { Text($0.label).tag($0.name) }
                            }
                        }
                    } footer: {
                        Text("Leave the variable name empty for automatic use. Set a name only when a command needs a specific one.")
                    }
                    Section {
                        Picker("Value", selection: $placeholder) {
                            Text("Placeholder").tag(true)
                            Text("Real Value").tag(false)
                        }
                        .pickerStyle(.segmented)
                        if placeholder {
                            TextField("Hosts", text: $hosts, prompt: Text(verbatim: "api.example.com"))
                        }
                    } header: {
                        Text("What the Program Gets")
                    } footer: {
                        Text(placeholder ? form.placeholderHint : form.realValueHint)
                    }
                }
                .formStyle(.grouped)
            } else {
                ProgressView().frame(maxHeight: .infinity)
            }
            SheetFooter(message: message, ready: form != nil && !saving, save: save) {
                if form?.hasBinding == true {
                    Button("Remove Variable", role: .destructive) {
                        Task { await model.removeHostsSetting("remove_variable", id) }
                    }
                }
            }
        }
        .frame(minWidth: 460, idealWidth: 520, minHeight: 400, idealHeight: 520)
        .presentationSizing(.fitted)
        .task {
            guard let loaded: VariableForm = await model.app.run("variable_form", ["id": JSONValue(id)]) else { return }
            envName = loaded.envName
            field = loaded.field
            placeholder = loaded.placeholder
            hosts = loaded.hosts
            form = loaded
        }
    }

    private func save() {
        guard !saving else { return }
        saving = true
        message = nil
        Task {
            do {
                try await model.saveHostsSheet("save_variable", [
                    "id": JSONValue(id), "env_name": .string(envName), "field": .string(field),
                    "placeholder": .bool(placeholder), "hosts": .string(hosts),
                ])
            } catch {
                message = (error as? BackendError)?.message ?? "The command settings did not change."
            }
            saving = false
        }
    }
}

/// "Connector" (`connector_sheet`): the address that permitted agents call; the broker
/// adds the token.
private struct ConnectorSheet: View {
    @Environment(VaultModel.self) private var model
    let id: UInt64

    @State private var form: ConnectorForm?
    @State private var address = ""
    @State private var message: String?
    @State private var saving = false

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Connector").font(.headline)
                Text("The broker adds this token to requests for permitted agents. The agent never receives the token.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding([.horizontal, .top], 20)
            if let form {
                Form {
                    Section {
                        LabeledContent("Profile", value: form.profile)
                        TextField("Address", text: $address, prompt: Text(verbatim: "http://127.0.0.1:8787"))
                    } footer: {
                        Text("Use https://, or http:// on this computer only. The broker does not follow redirects. To let an agent use an operation, run apassy grant operation AGENT ITEM OPERATION.")
                    }
                }
                .formStyle(.grouped)
            } else {
                ProgressView().frame(maxHeight: .infinity)
            }
            SheetFooter(message: message, ready: form != nil && !saving && !address.trimmingCharacters(in: .whitespaces).isEmpty,
                        save: save) {
                if form?.hasConnector == true {
                    Button("Remove Connector", role: .destructive) {
                        Task { await model.removeHostsSetting("remove_connector", id) }
                    }
                }
            }
        }
        .frame(minWidth: 440, idealWidth: 500, minHeight: 300, idealHeight: 340)
        .presentationSizing(.fitted)
        .task {
            guard let loaded: ConnectorForm = await model.app.run("connector_form", ["id": JSONValue(id)]) else { return }
            address = loaded.baseUrl
            form = loaded
        }
    }

    private func save() {
        guard !saving else { return }
        saving = true
        message = nil
        Task {
            do {
                try await model.saveHostsSheet("save_connector", ["id": JSONValue(id), "base_url": .string(address)])
            } catch {
                message = (error as? BackendError)?.message ?? "The connector did not change."
            }
            saving = false
        }
    }
}
