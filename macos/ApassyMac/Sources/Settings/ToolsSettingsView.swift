import SwiftUI

/// Settings > Tools: the command line, the browser extension, and Mac AutoFill
/// (`ui::settings::command_line_section`, `ui::browser_settings`, `ui::autofill_provider`).
struct ToolsSettingsView: View {
    @Environment(SettingsModel.self) private var settings
    let tools: SettingsData.Tools

    @State private var ending = false

    var body: some View {
        Form {
            commandLine
            browser
            if let debugging = tools.browser.debugging, debugging.untrusted != nil || !debugging.trusted.isEmpty || debugging.error {
                browserDebugging(debugging)
            }
            if let autofill = tools.autofill {
                Section("Passkeys") {
                    LabeledContent("macOS AutoFill") {
                        HStack {
                            Text(autofill.value).foregroundStyle(SettingsData.color(autofill.tone))
                            if autofill.button {
                                Button("Open System Settings…") { Task { await settings.act("autofill_open_settings") } }
                                    .help("Turn on Apassy in AutoFill & Passwords.")
                            }
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .confirmationDialog("End all command-line sessions?", isPresented: $ending) {
            Button("End All", role: .destructive) { Task { await settings.act("cli_end_sessions") } }
        } message: {
            Text("Each terminal signs in again with apassy login.")
        }
    }

    private var commandLine: some View {
        Section {
            LabeledContent("apassy") {
                HStack {
                    Text(tools.cli.value).foregroundStyle(.secondary)
                    if tools.cli.install {
                        Button("Install Tools…") { Task { await settings.act("cli_install") } }
                            .help("Install links in ~/.local/bin. Existing commands are not replaced.")
                    }
                }
            }
            if tools.cli.sessions > 0 {
                LabeledContent("Sessions") {
                    HStack {
                        Text(tools.cli.sessions == 1 ? "1 open" : "\(tools.cli.sessions) open").foregroundStyle(.secondary)
                        Button("End All…") { ending = true }
                    }
                }
            }
            if let problem = tools.cli.problem {
                Label(problem, systemImage: "exclamationmark.octagon.fill").foregroundStyle(.red)
            }
        } header: {
            Text("Command Line")
        } footer: {
            Text(tools.cli.footer)
        }
    }

    private var browser: some View {
        Section {
            if !tools.browser.available {
                LabeledContent("Chrome extension", value: "Needs Apassy.app")
                if let note = tools.browser.note {
                    Text(note).font(.callout).foregroundStyle(.secondary)
                }
            } else {
                ForEach(tools.browser.rows) { row in
                    LabeledContent {
                        HStack {
                            Text(row.status).foregroundStyle(SettingsData.color(row.tone))
                            ForEach(row.buttons, id: \.self) { button in
                                Button(button.label) {
                                    Task { await settings.act("browser_action", ["browser": .string(row.id), "action": .string(button.action)]) }
                                }
                                .help(button.help ?? "")
                            }
                        }
                    } label: {
                        Text(row.name)
                        if let note = row.note { Text(note) }
                    }
                }
                if tools.browser.rows.isEmpty {
                    Text("No Chromium browser is on this Mac.").foregroundStyle(.secondary)
                }
                ForEach(tools.browser.warnings, id: \.self) { warning in
                    Label(warning, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                }
                if let seen = tools.browser.lastSeen {
                    LabeledContent("Extension", value: seen)
                }
                if let problem = tools.browser.problem {
                    Label(problem, systemImage: "exclamationmark.octagon.fill").foregroundStyle(.red)
                }
            }
        } header: {
            Text("Browser Extension")
        } footer: {
            Text("Fills ask for Touch ID as set in Security. Agents never get the password.")
        }
    }

    private func browserDebugging(_ debugging: SettingsData.Debugging) -> some View {
        Section {
            if let untrusted = debugging.untrusted {
                LabeledContent(untrusted) {
                    Button("Trust…") { Task { await settings.act("browser_trust") } }
                }
            }
            ForEach(Array(debugging.trusted.enumerated()), id: \.offset) { index, instance in
                LabeledContent(instance) {
                    Button("Remove") { Task { await settings.act("browser_untrust", ["index": .number(Double(index))]) } }
                        .help("Remove the trust of \(instance)")
                }
            }
            if debugging.error {
                Label("Protected device setting unavailable. Agent fills are refused.", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
            }
        } header: {
            Text("Browser Debugging")
        } footer: {
            Text("Browser instances that agents may fill in with remote debugging. Trust covers all profiles of the instance.")
        }
    }
}
