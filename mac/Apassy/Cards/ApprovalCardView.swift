import ApassyMacKit
import SwiftUI

struct ApprovalCardView: View {
    let model: QuestionsModel
    let question: Question
    let card: CardRequest
    let simulatedTouchID: Bool
    @State private var mailReview = MailReviewProgress()
    @State private var detailsOpen = false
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
                factsPane
                if needsChoice { accountList }
                warnings
            }

            tray
                .padding(.horizontal, DS.s4)
                .frame(maxWidth: .infinity)
                .frame(height: DS.tray)
                .background(.quaternary.opacity(0.6))
        }
    }

    private var factsPane: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: DS.s2) {
                rows(card.rows.filter { $0.kind != .detail })
                if card.choices.count == 1, let choice = card.choices.first {
                    HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
                        rowLabel("Account")
                        accountText(choice)
                    }
                }
                ForEach(Array(card.facts.enumerated()), id: \.offset) { _, fact in
                    Text(verbatim: fact)
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
                let details = card.rows.filter { $0.kind == .detail }
                if !details.isEmpty {
                    DisclosureGroup("Details", isExpanded: $detailsOpen) {
                        rows(details).padding(.top, DS.s2)
                    }
                    .font(.callout)
                    .foregroundStyle(.secondary)
                }
                if let body = card.mailBody {
                    VStack(alignment: .leading, spacing: DS.s1) {
                        Text("Body").font(.caption.weight(.medium)).foregroundStyle(.secondary)
                        Text(verbatim: body)
                            .font(.callout)
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(DS.s2)
                    .overlay(RoundedRectangle(cornerRadius: DS.rSm).strokeBorder(.quaternary))
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.trailing, DS.s2)
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { factsHeight = $0 }
        }
        .defaultScrollAnchor(.top)
        .onScrollGeometryChange(for: ScrollGeometry.self) { $0 } action: { _, geometry in
            if card.mailBody != nil {
                mailReview.observe(
                    visibleBottom: Double(geometry.visibleRect.maxY),
                    contentHeight: Double(geometry.contentSize.height)
                )
            }
        }
        .frame(height: min(max(factsHeight, 24), maxFactsHeight))
        .padding(.leading, DS.text)
        .padding(.trailing, DS.s3)
        .padding(.bottom, needsChoice ? DS.s1 : DS.s3)
        .onChange(of: card.mailBody) { _, _ in mailReview = MailReviewProgress() }
    }

    private func rows(_ values: [CardRow]) -> some View {
        VStack(alignment: .leading, spacing: DS.s1) {
            ForEach(Array(values.enumerated()), id: \.offset) { _, row in
                HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
                    rowLabel(row.label)
                    switch row.kind {
                    case .production:
                        Tag(text: row.value, tone: .production)
                    case .delete:
                        Label { Text(verbatim: row.value).fontWeight(.semibold) } icon: {
                            Icon(name: "circle-alert").foregroundStyle(Color.productionText)
                        }
                    default:
                        CardRowValue(row: row, showFullValue: card.source == .mail)
                    }
                }
                .font(.callout)
                .accessibilityElement(children: .combine)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func rowLabel(_ label: String) -> some View {
        Text(verbatim: label).font(.callout).foregroundStyle(.secondary)
            .frame(width: 105, alignment: .leading)
    }

    private var warnings: some View {
        VStack(alignment: .leading, spacing: DS.s1) {
            ForEach(Array(card.warnings.enumerated()), id: \.offset) { _, warning in
                HStack(alignment: .top, spacing: DS.s2) {
                    Icon(name: "circle-alert")
                    Text(verbatim: warning).font(.callout).fixedSize(horizontal: false, vertical: true)
                }
                .foregroundStyle(Color.warningText)
                .accessibilityElement(children: .combine)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.leading, DS.text)
        .padding(.trailing, DS.s4)
        .padding(.bottom, card.warnings.isEmpty ? 0 : DS.s3)
    }

    private var accountList: some View {
        List(selection: $selectedChoice) {
            ForEach(card.choices.indices, id: \.self) { index in
                HStack {
                    accountText(card.choices[index])
                    Spacer(minLength: DS.s2)
                    if selectedChoice == index { Icon(name: "check") }
                }
                .tag(index)
                .listRowInsets(EdgeInsets(top: DS.s0_5, leading: DS.s2, bottom: DS.s0_5, trailing: DS.s2))
            }
        }
        .listStyle(.plain)
        .accessibilityLabel("Accounts")
        .frame(height: min(CGFloat(card.choices.count) * 38 + 4, 126))
        .padding(.leading, DS.text)
        .padding(.trailing, DS.s4)
        .padding(.bottom, DS.s2)
        .disabled(model.tray.state != .answers || model.tray.answer != nil || model.isSending)
    }

    private func accountText(_ choice: CardChoice) -> some View {
        VStack(alignment: .leading, spacing: DS.s0_5) {
            Text(verbatim: choice.label).font(.callout.weight(.medium)).fixedSize(horizontal: false, vertical: true)
            if !choice.detail.isEmpty {
                Text(verbatim: choice.detail).font(.caption).fixedSize(horizontal: false, vertical: true)
            }
        }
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
                            (card.source == .mail && !mailReview.endWasVisible)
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
            PassphraseRow(action: "Allow", check: check, model: model) {
                model.engagePassphrase(checkID: check.checkID)
            }
            .id(check.checkID)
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


private struct CardRowValue: View {
    let row: CardRow
    let showFullValue: Bool
    @State private var expanded = false
    @State private var fullHeight: CGFloat = 0
    @State private var shownHeight: CGFloat = 0

    private var lineLimit: Int? {
        switch row.kind {
        case .target, .recipient, .destinations: nil
        case .origin: 1
        default:
            if row.label == "Project identity" { 2 } else { showFullValue ? nil : 2 }
        }
    }

    private var text: some View {
        Text(verbatim: row.value)
            .truncationMode(row.kind == .origin ? .head : .tail)
            .fixedSize(horizontal: false, vertical: true)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: DS.s0_5) {
            text.lineLimit(expanded ? nil : lineLimit)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { shownHeight = $0 }
                .background(alignment: .topLeading) {
                    if lineLimit != nil && !expanded {
                        text.lineLimit(nil).hidden()
                            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { fullHeight = $0 }
                            .accessibilityHidden(true)
                    }
                }
            if expanded || fullHeight > shownHeight + 1 {
                Button(expanded ? "Show less" : "Show more") { expanded.toggle() }
                    .buttonStyle(.link)
                    .font(.caption)
            }
        }
    }
}
