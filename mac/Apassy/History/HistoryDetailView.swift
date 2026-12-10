import ApassyMacKit
import SwiftUI

struct HistoryDetailView: View {
    let detail: PastDetail
    let model: HistoryModel
    var simulatedTouchID = false

    @Environment(AppRouter.self) private var router: AppRouter?

    var body: some View {
        Form {
            Section {
                LabeledContent("Agent", value: placeholder(detail.facts.agent))
                LabeledContent("Project · action", value: projectAction)
                LabeledContent(detail.facts.hosts.count > 1 ? "Hosts" : "Host", value: placeholder(detail.facts.hosts.joined(separator: ", ")))
            } header: {
                HStack(spacing: DS.s3) {
                    Tile(icon: "key-round", size: DS.lead)
                    VStack(alignment: .leading, spacing: DS.s0_5) {
                        Text(detail.facts.credentials.isEmpty ? "Decision" : detail.facts.credentials.joined(separator: " · "))
                            .font(.system(size: 20, weight: .bold))
                            .foregroundStyle(.primary)
                        HistoryStatus(
                            outcome: detail.facts.outcome, device: detail.facts.device, timestamp: model.timestamp(detail.facts.at)
                        )
                    }
                }
                .accessibilityAddTraits(.isHeader)
            }
            .textCase(nil)
            Section("Why") {
                Text(detail.reason)
                    .help(detail.note)
                    .textSelection(.enabled)
                if !detail.command.isEmpty {
                    DisclosureGroup("Command") {
                        Text(detail.command).font(.system(.body, design: .monospaced))
                            .textSelection(.enabled)
                    }
                }
                if !detail.details.isEmpty {
                    DisclosureGroup("Details") {
                        ForEach(Array(detail.details.enumerated()), id: \.offset) { _, fact in
                            if fact.label.isEmpty { Text(fact.value) }
                            else { LabeledContent(fact.label, value: fact.value) }
                        }
                        .textSelection(.enabled)
                    }
                }
            }
            if !detail.next.isEmpty || model.isChecking || model.message != nil {
                Section {
                    ForEach(Array(detail.next.enumerated()), id: \.offset) { _, row in
                        nextRow(row)
                    }
                    check
                    if let message = model.actionMessage {
                        Text(message.text)
                            .foregroundStyle(message.tone == .success ? Color.successText : Color.warningText)
                    }
                } header: {
                    Text("Next time")
                } footer: {
                    Text("Tightening never asks for Touch ID. Loosening always does.")
                }
            }
        }
        .formStyle(.grouped)
    }

    private var projectAction: String {
        let values = [detail.facts.project, detail.facts.action.capitalized].filter { !$0.isEmpty }
        return placeholder(values.joined(separator: " · "))
    }

    private func placeholder(_ value: String) -> String {
        value.isEmpty ? "—" : value
    }

    private func nextRow(_ row: NextRow) -> some View {
        LabeledContent {
            HStack(spacing: DS.s2) {
                ForEach(row.buttons) { button in
                    Button(role: button.role == .destructive ? .destructive : nil) {
                        if let item = button.target?.item {
                            router?.openItem(item)
                        } else if let settings = button.target?.settings {
                            router?.openSettings(section: settings)
                        } else {
                            Task { await model.act(button.id) }
                        }
                    } label: {
                        Text(button.label)
                    }
                    .buttonStyle(.bordered)
                    .fixedSize()
                    .accessibilityLabel(button.spoken)
                    .accessibilityHint(row.detail ?? "")
                }
            }
        } label: {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                Text(row.text)
                if let detail = row.detail {
                    Text(detail).font(.callout).foregroundStyle(.secondary)
                }
            }
        }
        .disabled(model.isSending || model.isChecking)
    }

    @ViewBuilder private var check: some View {
        switch model.machine.strip {
        case .touch(let check):
            HStack(spacing: DS.s2) {
                TouchIDGlyph(check: check, model: model, label: check.title, simulated: simulatedTouchID)
                OwnerCheckStrip(check: check, model: model, title: check.title)
            }
            .id(check.checkID)
        case .passphrase(let check):
            PassphraseRow(action: "Confirm", check: check, model: model)
            .id(check.checkID)
        case nil:
            if model.isChecking {
                HStack {
                    ProgressView().controlSize(.small)
                    Text("Apassy checks the action.")
                }
            }
        }
    }
}
