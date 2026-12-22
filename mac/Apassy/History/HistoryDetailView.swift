import ApassyMacKit
import SwiftUI

/// The rows below an open decision: the facts, the reason, and what the owner can change.
struct HistoryDetailView: View {
    let detail: PastDetail
    let model: HistoryModel

    @Environment(AppRouter.self) private var router: AppRouter?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if detail.facts.credentials.count > 1 {
                fact("Credentials", detail.facts.credentials.joined(separator: ", "))
            }
            fact("Project", detail.facts.project)
            fact("Action", detail.facts.action.capitalized)
            fact(detail.facts.hosts.count > 1 ? "Hosts" : "Host", detail.facts.hosts.joined(separator: ", "))
            fact("Reason", detail.reason).help(detail.note)
            if !detail.command.isEmpty {
                HistoryRow { R9RequestCommand(command: detail.command) }
            }
            ForEach(Array(detail.details.enumerated()), id: \.offset) { _, fact in
                if fact.label.isEmpty { HistoryTextRow(text: fact.value) } else { self.fact(fact.label, fact.value) }
            }
            if !detail.next.isEmpty || model.message != nil { next }
        }
    }

    private func fact(_ label: String, _ value: String) -> some View {
        HistoryRow {
            HStack(alignment: .firstTextBaseline, spacing: DS.s3) {
                Text(verbatim: label).foregroundStyle(R9.mut).frame(width: 120, alignment: .leading)
                Text(verbatim: value.isEmpty ? "—" : value)
                    .foregroundStyle(R9.fg)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .font(.system(size: 14))
            .accessibilityElement(children: .combine)
        }
    }

    @ViewBuilder private var next: some View {
        HistoryRow {
            VStack(alignment: .leading, spacing: DS.s0_5) {
                R9SectionHeader("Next time")
                Text("Tightening never asks for Touch ID. Loosening always does.")
                    .font(.system(size: 13))
                    .foregroundStyle(R9.mut)
            }
        }
        ForEach(Array(detail.next.enumerated()), id: \.offset) { _, row in nextRow(row) }
        if let message = model.actionMessage {
            HistoryRow {
                Text(message.text)
                    .font(.system(size: 14))
                    .foregroundStyle(message.tone == .success ? R9.ok : R9.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func nextRow(_ row: NextRow) -> some View {
        HistoryRow {
            HStack(spacing: DS.s3) {
                VStack(alignment: .leading, spacing: DS.s0_5) {
                    Text(row.text).font(.system(size: 14)).foregroundStyle(R9.fg)
                    if let detail = row.detail {
                        Text(detail).font(.system(size: 13)).foregroundStyle(R9.mut)
                    }
                }
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: DS.s3)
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
                    .buttonStyle(R9SecondaryButtonStyle())
                    .fixedSize()
                    .accessibilityLabel(button.spoken)
                    .accessibilityHint(row.detail ?? "")
                }
            }
        }
        .disabled(model.isSending || model.isChecking)
    }
}

/// A row of the details with the line above it.
struct HistoryRow<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        content
            .padding(.vertical, DS.s2)
            .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
            .overlay(alignment: .top) { R9RequestDivider() }
            .padding(.horizontal, DS.s4)
    }
}

struct HistoryTextRow: View {
    let text: String

    var body: some View {
        HistoryRow {
            Text(verbatim: text.isEmpty ? "No more details." : text)
                .font(.system(size: 14))
                .foregroundStyle(R9.fg)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// The owner check for a rule change. It is outside the table: a row that scrolls away would take
/// its Touch ID view with it and end the check.
struct HistoryCheckBar: View {
    let model: HistoryModel
    var simulatedTouchID = false

    var body: some View {
        if model.machine.strip != nil || model.isChecking {
            R9RequestActionBar { check }
                .background(R9.panel)
        }
    }

    @ViewBuilder private var check: some View {
        switch model.machine.strip {
        case .touch(let check):
            HStack(spacing: DS.s3) {
                TouchIDGlyph(check: check, model: model, label: check.title, simulated: simulatedTouchID)
                OwnerCheckStrip(check: check, model: model, title: check.title)
            }
            .id(check.checkID)
        case .passphrase(let check):
            PassphraseRow(action: "Confirm", check: check, model: model)
                .id(check.checkID)
        case nil:
            HStack(spacing: DS.s3) {
                ProgressView().controlSize(.small)
                Text("Apassy checks the action.").font(.system(size: 14)).foregroundStyle(R9.fg)
                Spacer(minLength: 0)
            }
        }
    }
}
