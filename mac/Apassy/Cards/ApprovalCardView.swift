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
    @State private var anchorBottom: CGFloat?
    @State private var visibleBottom: CGFloat = 0
    @State private var targetsSeen = false

    @State private var credentialValues: [String] = []
    @State private var chosen: RequestDurations.Entry?
    @State private var unseen: RequestSummaryView.Target?

    private var credentialReady: Bool {
        card.credentialFields.isEmpty || (
            credentialValues.count == card.credentialFields.count &&
            zip(card.credentialFields, credentialValues).allSatisfy { field, value in
                value.trimmingCharacters(in: .whitespacesAndNewlines).utf8.count >= (field.secret ? 4 : 1)
            }
        )
    }

    /// A list of accounts, where the owner must choose one. An access request has a default answer.
    private var needsChoice: Bool { card.choices.count > 1 && card.defaultChoice == nil }
    private var maxFactsHeight: CGFloat { needsChoice ? 88 : 236 }

    var body: some View {
        VStack(spacing: 0) {
            if let request = card.request {
                RequestSummaryView(
                    summary: RequestSummary(request, rows: card.rows, facts: card.facts), device: card.device,
                    queue: ended ? nil : question.queueLabel,
                    deadline: ended ? nil : model.deadline(for: question.id), later: later,
                    warnings: ended ? [] : card.warnings,
                    unseen: { target in
                        unseen = target
                        if !card.readOnly { model.setTargetsSeen(target == nil, for: question.id) }
                    }
                )
            } else {
                service
            }
            R9RequestActionBar { tray }
        }
        .onAppear { credentialValues = Array(repeating: "", count: card.credentialFields.count) }
        .onDisappear { credentialValues.removeAll() }
    }

    private var later: (() -> Void)? {
        model.tray.state == .answers ? { Task { await model.later(for: question) } } : nil
    }

    /// The card of a service: a browser, AutoFill, a mail task, or a connection.
    @ViewBuilder private var service: some View {
        R9RequestPanelHeader(
            device: card.device, queue: ended ? nil : question.queueLabel,
            deadline: ended ? nil : model.deadline(for: question.id), later: later
        )
        R9RequestSubject(icon: card.source.icon, title: card.title)
            .padding(.horizontal, R9.inset)
            .padding(.vertical, DS.s4)
        if !ended {
            R9RequestDivider(inset: R9.inset).padding(.bottom, DS.s3)
            factsPane
            if needsChoice { accountList }
            if !card.credentialFields.isEmpty { credentialForm }
            warnings
        }
    }

    private var factsPane: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: DS.s2) {
                rows(card.rows.filter { $0.kind != .detail }, anchored: anchor == .row)
                if card.choices.count == 1, let choice = card.choices.first {
                    HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
                        rowLabel("Account")
                        accountText(choice)
                    }
                    .modifier(TargetAnchor(active: anchor == .account, bottom: $anchorBottom))
                }
                ForEach(Array(card.facts.enumerated()), id: \.offset) { index, fact in
                    Text(verbatim: fact)
                        .font(.system(size: 14))
                        .foregroundStyle(R9.fg)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                        .modifier(TargetAnchor(
                            active: anchor == .fact && index == card.facts.count - 1, bottom: $anchorBottom
                        ))
                }
                let details = card.rows.filter { $0.kind == .detail }
                if !details.isEmpty {
                    DisclosureGroup("Details", isExpanded: $detailsOpen) {
                        rows(details).padding(.top, DS.s2)
                    }
                    .font(.system(size: 14))
                    .foregroundStyle(R9.mut)
                }
                if let body = card.mailBody {
                    VStack(alignment: .leading, spacing: DS.s1) {
                        Text("Body").font(.system(size: 13)).foregroundStyle(R9.mut)
                        Text(verbatim: body)
                            .font(.system(size: 14))
                            .foregroundStyle(R9.fg)
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.top, DS.s2)
                    .overlay(alignment: .top) { R9RequestDivider() }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.trailing, DS.s2)
            .coordinateSpace(.named(TargetAnchor.space))
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { factsHeight = $0 }
        }
        .defaultScrollAnchor(.top)
        .onScrollGeometryChange(for: ScrollGeometry.self) { $0 } action: { _, geometry in
            visibleBottom = geometry.visibleRect.maxY
            updateTargetsSeen()
            if card.mailBody != nil {
                mailReview.observe(
                    visibleBottom: Double(geometry.visibleRect.maxY),
                    contentHeight: Double(geometry.contentSize.height)
                )
            }
        }
        .frame(height: min(max(factsHeight, 24), maxFactsHeight))
        .padding(.leading, R9.inset)
        .padding(.trailing, DS.s3)
        .padding(.bottom, needsChoice ? DS.s2 : DS.s4)
        .onChange(of: card.mailBody) { _, _ in mailReview = MailReviewProgress() }
        .onChange(of: anchorBottom) { _, _ in updateTargetsSeen() }
        .onChange(of: factsHeight) { _, _ in updateTargetsSeen() }
    }

    private enum Anchor { case none, row, account, fact }

    /// The last value in the scroll area that names a target. Untyped service facts count,
    /// because a service can put a target in one.
    private var anchor: Anchor {
        if !card.facts.isEmpty { return .fact }
        if card.choices.count == 1 { return .account }
        return card.rows.contains { $0.kind != .detail && $0.kind.isTarget } ? .row : .none
    }

    /// Allow waits until the last target was visible once. The automatic Touch ID starts at once.
    private func updateTargetsSeen() {
        guard !targetsSeen, !card.readOnly, factsHeight > 0 else { return }
        let fits = factsHeight <= maxFactsHeight + 0.5
        let seen = anchor == .none || fits || anchorBottom.map { visibleBottom >= $0 - 1 } ?? false
        if seen { targetsSeen = true }
        model.setTargetsSeen(seen, for: question.id)
    }

    private var scrollHint: String {
        switch unseen {
        case .hosts?: return "Show every host before you allow."
        case .command?: return "Scroll to the end of the command before you allow."
        case nil: break
        }
        var best: (count: Int, noun: String)?
        for group in targetGroups(card.rows.filter { $0.kind != .detail }) where group.count > 1 {
            if group.count > best?.count ?? 1 { best = (group.count, group.noun) }
        }
        if card.facts.count > best?.count ?? 1 { best = (card.facts.count, "items") }
        guard let best else { return "Scroll to see the whole request." }
        return "Scroll to see all \(best.count) \(best.noun)."
    }

    private func rows(_ values: [CardRow], anchored: Bool = false) -> some View {
        let counts = groupCounts(values)
        let last = anchored ? values.lastIndex { $0.kind.isTarget } : nil
        return VStack(alignment: .leading, spacing: DS.s2) {
            ForEach(Array(values.enumerated()), id: \.offset) { index, row in
                HStack(alignment: .firstTextBaseline, spacing: DS.s2) {
                    rowLabel(counts[index].map { "\(row.label) (\($0))" } ?? row.label)
                    CardRowValue(row: row, showFullValue: card.source == .mail)
                }
                .font(.system(size: 14))
                .foregroundStyle(R9.fg)
                .accessibilityElement(children: .combine)
                .modifier(TargetAnchor(active: index == last, bottom: $anchorBottom))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    /// The count for the first row of each target group with more than one value.
    private func groupCounts(_ values: [CardRow]) -> [Int?] {
        var counts = [Int?](repeating: nil, count: values.count)
        for group in targetGroups(values) where group.count > 1 { counts[group.start] = group.count }
        return counts
    }

    private func targetGroups(_ values: [CardRow]) -> [CardRow.TargetGroup] {
        CardRow.targetGroups(values)
    }

    private func rowLabel(_ label: String) -> some View {
        Text(verbatim: label).font(.system(size: 14)).foregroundStyle(R9.mut)
            .frame(width: 112, alignment: .leading)
    }

    @ViewBuilder private var warnings: some View {
        if !card.warnings.isEmpty {
            R9RequestAlarm(title: "Check this request", text: card.warnings.joined(separator: "\n"))
                .padding(.horizontal, R9.inset)
                .padding(.bottom, DS.s4)
        }
    }

    private var credentialForm: some View {
        ScrollView {
            VStack(spacing: DS.s2) {
                ForEach(card.credentialFields.indices, id: \.self) { index in
                    if credentialValues.indices.contains(index) {
                        let field = card.credentialFields[index]
                        if field.secret {
                            SecureField(field.name, text: $credentialValues[index])
                        } else {
                            TextField(field.name, text: $credentialValues[index])
                        }
                    }
                }
            }
        }
        .textFieldStyle(.roundedBorder)
        .frame(maxHeight: 150)
        .padding(.horizontal, R9.inset)
        .padding(.bottom, DS.s4)
        .disabled(model.tray.state != .answers || model.tray.answer != nil || model.isSending)
    }

    private var accountList: some View {
        List(selection: $selectedChoice) {
            ForEach(card.choices.indices, id: \.self) { index in
                HStack {
                    accountText(card.choices[index])
                    Spacer(minLength: DS.s2)
                    if selectedChoice == index { Icon(name: "check").foregroundStyle(R9.link) }
                }
                .tag(index)
                .listRowBackground(selectedChoice == index ? R9.selection : Color.clear)
                .listRowInsets(EdgeInsets(top: DS.s0_5, leading: DS.s2, bottom: DS.s0_5, trailing: DS.s2))
            }
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .accessibilityLabel("Accounts")
        .frame(height: min(CGFloat(card.choices.count) * R9.rowHeight + 4, 136))
        .padding(.horizontal, R9.inset)
        .padding(.bottom, DS.s4)
        .disabled(model.tray.state != .answers || model.tray.answer != nil || model.isSending)
    }

    private func accountText(_ choice: CardChoice) -> some View {
        VStack(alignment: .leading, spacing: DS.s0_5) {
            Text(verbatim: choice.label).font(.system(size: 14, weight: .medium)).foregroundStyle(R9.fg).fixedSize(horizontal: false, vertical: true)
            if !choice.detail.isEmpty {
                Text(verbatim: choice.detail).font(.system(size: 12)).foregroundStyle(R9.mut).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var ended: Bool {
        switch model.tray.state {
        case .closed, .success: true
        default: false
        }
    }

    /// The only answer of the card is for one time. With durations, their menu says "Once".
    private var allowsOnce: Bool { card.request != nil && durations == nil }

    private var durations: RequestDurations? { RequestDurations(card: card) }

    private var allowButton: some View {
        Button(!card.credentialFields.isEmpty ? "Send Credential" : (allowsOnce ? "Allow Once" : "Allow")) {
            let choice = selectedChoice
            if card.credentialFields.isEmpty {
                Task { await model.answer(.once, choice: choice, for: question) }
            } else {
                let inputs = credentialValues.map(SecretInput.init)
                credentialValues = Array(repeating: "", count: card.credentialFields.count)
                Task { await model.answerRemoteCredential(question, values: inputs) }
            }
        }
        .buttonStyle(R9PrimaryButtonStyle())
        .fixedSize()
        .disabled(
            model.isSending || !card.canAllow || !credentialReady || (needsChoice && selectedChoice == nil) ||
            model.unseenTargets.contains(question.id) ||
            (card.source == .mail && !mailReview.endWasVisible)
        )
        .help(card.source == .mail ? "Read the full task before you allow it." : "")
        .modifier(R9RequestAllowGuard())
    }

    @ViewBuilder private var tray: some View {
        switch model.tray.state {
        case .answers, .touch:
            VStack(alignment: .leading, spacing: DS.s2) {
                if case .touch = model.tray.state { reach }
                if case .touch = model.tray.state {
                    // The check has the place of the answers.
                } else if let message = model.message {
                    Text(message).font(.system(size: 13)).foregroundStyle(R9.warn)
                        .fixedSize(horizontal: false, vertical: true)
                } else if !card.readOnly, model.tray.automaticTouch == nil, model.unseenTargets.contains(question.id) {
                    // A check that started by itself does not wait for the end, so there is no hint.
                    Text(scrollHint).font(.system(size: 13)).foregroundStyle(R9.mut)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if card.readOnly {
                    HStack(spacing: DS.s3) {
                        if let device = card.device, card.source != .access {
                            Text(verbatim: "Answer on \(device).")
                                .font(.system(size: 14)).foregroundStyle(R9.mut).lineLimit(2)
                        }
                        Spacer(minLength: DS.s2)
                        Button("Close") { Task { await model.later(for: question) } }
                            .buttonStyle(R9SecondaryButtonStyle())
                            .fixedSize()
                    }
                } else {
                    RequestAnswerRow(
                        model: model, question: question, durations: durations,
                        automaticTitle: allowsOnce ? "Touch ID to allow once" : "Touch ID to allow",
                        checkTitle: card.request == nil
                            ? model.tray.check?.title ?? "Touch ID to allow" : "Touch ID to allow once",
                        simulatedTouchID: simulatedTouchID, chosen: $chosen
                    ) { allowButton }
                }
            }
        case .passphrase(let check):
            VStack(alignment: .leading, spacing: DS.s3) {
                reach
                PassphraseRow(action: "Allow", check: check, model: model, stacked: true) {
                    model.engagePassphrase(checkID: check.checkID)
                }
                .id(check.checkID)
            }
        case .waitingCore:
            HStack(spacing: DS.s3) {
                ProgressView().controlSize(.small)
                Text("Apassy checks the answer.").font(.system(size: 14)).foregroundStyle(R9.fg)
                Spacer()
            }
        case .success(let answer):
            if card.device != nil {
                status("Answer sent to the requesting Mac", icon: "check")
            } else {
                status(answer == .deny ? "Denied" : "Allowed", icon: answer == .deny ? "x" : "check",
                       tint: answer == .deny ? nil : R9.ok)
            }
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

    /// The lasting answer that the owner confirms now, in full.
    @ViewBuilder private var reach: some View {
        if let text = RequestDurations.reach(chosen, of: card) {
            RequestScrollBox(maxHeight: 132, hint: "Scroll to see everything that you allow.") {
                Text(verbatim: text)
                    .font(.system(size: 14))
                    .foregroundStyle(R9.fg)
                    .fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
        }
    }

    private func status(_ text: String, icon: String, tint: Color? = nil) -> some View {
        R9RequestResult(icon: icon, title: text, tint: tint)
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
        case .target, .recipient: nil
        case .origin: 1
        default:
            showFullValue ? nil : 2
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
                    .foregroundStyle(R9.link)
                    .font(.system(size: 12))
            }
        }
    }
}

/// Reports the bottom of the last target value in the card body's coordinate space.
private struct TargetAnchor: ViewModifier {
    static let space = "card-body"
    let active: Bool
    @Binding var bottom: CGFloat?

    func body(content: Content) -> some View {
        if active {
            content.onGeometryChange(for: CGFloat.self) {
                $0.frame(in: .named(Self.space)).maxY
            } action: { bottom = $0 }
        } else {
            content
        }
    }
}
