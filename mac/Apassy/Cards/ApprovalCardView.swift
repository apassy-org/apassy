import ApassyMacKit
import SwiftUI

struct ApprovalCardView: View {
    let model: QuestionsModel
    let question: Question
    let card: CardRequest
    let simulatedTouchID: Bool
    @State private var reviewedMail = false
    @State private var factsHeight: CGFloat = 0
    @State private var selectedChoice: Int?

    private var needsChoice: Bool { card.choices.count > 1 }
    private var maxFactsHeight: CGFloat { needsChoice ? 88 : 236 }

    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .top, spacing: DS.s3) {
                Tile(icon: card.source.icon, size: DS.lead)
                VStack(alignment: .leading, spacing: DS.s0_5) {
                    Text(verbatim: card.title)
                        .font(.system(size: 15, weight: .semibold))
                        .lineLimit(2)
                        .accessibilityAddTraits(.isHeader)
                    if let device = card.device {
                        Text(verbatim: "Request from \(device)")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    if let deadline = model.deadline(for: question.id), !ended {
                        RequestCountdown(deadline: deadline, showsDot: true)
                    }
                }
                Spacer(minLength: DS.s2)
                if model.tray.state == .answers {
                    IconButton(icon: "x", label: "Later (Esc)") { Task { await model.later(for: question) } }
                }
            }
            .padding(.horizontal, DS.s4)
            .padding(.top, DS.s4)
            .padding(.bottom, DS.s2)

            if !ended {
                ScrollView {
                    VStack(alignment: .leading, spacing: DS.s2) {
                        if card.choices.count == 1, let choice = card.choices.first {
                            accountText(choice)
                        }
                        ForEach(Array(card.facts.enumerated()), id: \.offset) { _, fact in
                            Text(verbatim: fact)
                                .font(.callout)
                                .lineLimit(card.source == .mail ? nil : 8)
                                .fixedSize(horizontal: false, vertical: true)
                                .textSelection(.enabled)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.trailing, DS.s2)
                    .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { factsHeight = $0 }
                }
                .defaultScrollAnchor(.top)
                .onScrollGeometryChange(for: Bool.self) { geometry in
                    geometry.contentSize.height > 0 && geometry.visibleRect.maxY >= geometry.contentSize.height - 2
                } action: { _, atEnd in
                    if atEnd { reviewedMail = true }
                }
                .frame(height: min(max(factsHeight, 24), maxFactsHeight))
                .padding(.leading, DS.text)
                .padding(.trailing, DS.s3)
                .padding(.bottom, DS.s3)
                if needsChoice {
                    accountList
                }
            }

            tray
                .padding(.horizontal, DS.s4)
                .frame(maxWidth: .infinity)
                .frame(height: DS.tray)
                .background(.quaternary.opacity(0.6))
        }
    }

    private var accountList: some View {
        List(selection: $selectedChoice) {
            ForEach(card.choices.indices, id: \.self) { index in
                accountText(card.choices[index]).tag(index)
            }
        }
        .listStyle(.inset)
        .accessibilityLabel("Accounts")
        .frame(height: min(CGFloat(card.choices.count) * 48 + 8, 156))
        .padding(.horizontal, DS.s3)
        .padding(.bottom, DS.s2)
        .disabled(model.tray.state != .answers || model.tray.answer != nil || model.isSending)
    }

    private func accountText(_ choice: CardChoice) -> some View {
        VStack(alignment: .leading, spacing: DS.s0_5) {
            Text(verbatim: choice.label).font(.callout.weight(.medium)).lineLimit(1)
            if !choice.detail.isEmpty {
                Text(verbatim: choice.detail).font(.caption).lineLimit(2)
            }
        }
    }

    private var canAllowMail: Bool {
        reviewedMail || (factsHeight > 0 && factsHeight <= maxFactsHeight)
    }

    private var ended: Bool {
        switch model.tray.state {
        case .closed, .success: true
        default: false
        }
    }

    @ViewBuilder private var tray: some View {
        switch model.tray.state {
        case .answers:
            VStack(alignment: .trailing, spacing: DS.s0_5) {
                if let message = model.message {
                    Text(message).font(.caption).foregroundStyle(Color.warningText).lineLimit(1)
                }
                HStack(spacing: DS.s2) {
                    if let queue = question.queueLabel {
                        Text(queue).font(.callout).monospacedDigit().foregroundStyle(.secondary)
                    }
                    if let check = model.tray.check, check.method == .touchID {
                        TouchIDGlyph(check: check, model: model, label: check.title, simulated: simulatedTouchID)
                    }
                    Spacer()
                    if card.readOnly {
                        Button("Close") { Task { await model.later(for: question) } }
                    } else {
                        Button("Deny") { Task { await model.answer(.deny, for: question) } }
                            .disabled(model.isSending)
                        Button(card.source == .access ? "Allow Once" : "Allow") {
                            let choice = selectedChoice
                            Task { await model.answer(.once, choice: choice, for: question) }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(
                            model.isSending || !card.canAllow || (needsChoice && selectedChoice == nil) ||
                            (card.source == .mail && !canAllowMail)
                        )
                        .help(card.source == .mail ? "Read the full task before you allow it." : "")
                    }
                }
            }
        case .touch(let check):
            HStack(spacing: DS.s3) {
                TouchIDGlyph(check: check, model: model, label: check.title, simulated: simulatedTouchID)
                OwnerCheckStrip(check: check, model: model, title: check.title)
            }
        case .passphrase(let check):
            PassphraseRow(action: "Allow", check: check, model: model).id(check.checkID)
        case .waitingCore:
            HStack(spacing: DS.s3) {
                ProgressView().controlSize(.small)
                Text("Apassy checks the answer.").font(.callout)
                Spacer()
            }
        case .success(let answer):
            status(answer == .deny ? "Denied" : "Allowed", icon: answer == .deny ? "x" : "check")
        case .closed(let closed):
            switch closed.kind {
            case .vaultLocked: status("Vault locked", icon: "lock")
            case .expired: status("Request expired", icon: "hourglass")
            default: status(model.message ?? "Request ended", icon: "x")
            }
        case .locked, .unlockPassphrase:
            status("Vault locked", icon: "lock")
        }
    }

    private func status(_ text: String, icon: String) -> some View {
        HStack(spacing: DS.s3) {
            Tile(icon: icon, size: DS.lead)
            Text(text).font(.system(size: 13, weight: .semibold)).lineLimit(2)
            Spacer()
        }
        .accessibilityElement(children: .combine)
    }
}
