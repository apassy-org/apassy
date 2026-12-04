import SwiftUI

/// Settings > Updates: the version with Check Now, the state with its action, and the
/// two switches (`ui::updates`, ADR 0015).
struct UpdatesSettingsView: View {
    @Environment(SettingsModel.self) private var settings
    let updates: SettingsData.Updates

    var body: some View {
        Form {
            Section {
                LabeledContent("Version") {
                    HStack {
                        Text(updates.version).foregroundStyle(.secondary).textSelection(.enabled)
                        if updates.supported {
                            Button("Check Now") { action("check_now") }
                                .disabled(updates.busy == true || updates.running != true)
                        }
                    }
                }
                if updates.supported {
                    status
                }
            } footer: {
                Text(updates.footer)
            }
            if updates.supported {
                Section {
                    Toggle("Check for updates automatically", isOn: auto("check", updates.autoCheck ?? false))
                        .help("At the start of Apassy and every 6 hours.")
                    Toggle("Download and install automatically", isOn: auto("install", updates.autoInstall ?? false))
                        .help("A new version installs when the vault locks or you quit Apassy.")
                } footer: {
                    if let install = updates.lastInstall {
                        if install.ok {
                            Text(install.text)
                        } else {
                            Label(install.text, systemImage: "xmark.octagon.fill").foregroundStyle(.red)
                        }
                    }
                }
                Section {
                    LabeledContent("Release notes") {
                        Button("What’s New in Apassy") { action("open_changelog") }
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    private var status: some View {
        VStack(alignment: .leading, spacing: 6) {
            LabeledContent {
                if let button = updates.button {
                    if button.action == "open_download_page" {
                        Button(button.label) { action(button.action) }.help(button.help)
                    } else {
                        Button(button.label) { action(button.action) }.help(button.help)
                            .buttonStyle(.borderedProminent)
                    }
                }
            } label: {
                HStack(spacing: 6) {
                    if updates.busy == true, updates.progress == nil { ProgressView().controlSize(.small) }
                    if updates.tone == "critical" {
                        Label(updates.line ?? "", systemImage: "xmark.octagon.fill").foregroundStyle(.red)
                    } else {
                        Text(updates.line ?? "")
                    }
                }
                if let checked = updates.lastCheck { Text(checked) }
            }
            if let progress = updates.progress {
                ProgressView(value: progress)
            }
            if let note = updates.note {
                Text(note.text).font(.callout)
                    .foregroundStyle(note.tone == "neutral" ? .secondary : SettingsData.color(note.tone))
            }
        }
    }

    private func action(_ name: String) {
        Task { await settings.act("update_action", ["action": .string(name)]) }
    }

    private func auto(_ key: String, _ value: Bool) -> Binding<Bool> {
        Binding { value } set: { on in Task { await settings.act("update_auto", [key: .bool(on)]) } }
    }
}
