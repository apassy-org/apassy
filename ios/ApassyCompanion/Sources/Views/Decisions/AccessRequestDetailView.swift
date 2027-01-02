import ApassyVaultKit
import SwiftUI

/// An access request, on the layout of the question page (`QuestionDetailView`): what it does, who
/// gets which key for which hosts, what the agent says, and the answers at the fixed place at the
/// bottom. The full folder and the exact identities are behind a
/// closed "Details", but what an approval covers is not.
struct AccessRequestDetailView: View {
  let model: AccessRequestsModel
  let identity: String
  var history = false
  @Environment(\.scenePhase) private var scenePhase
  /// The last answer that the owner chose here. Only `isSent` says that it went out.
  @State private var chosen: AccessChoice?
  private var request: RelayAccessRequest? {
    (history ? model.history : model.requests).first { $0.id == identity }
  }
  private var title: String { history ? "Access consent history" : "Access request" }

  var body: some View {
    TimelineView(.periodic(from: .now, by: 1)) { time in
      if let request {
        detail(request, at: time.date)
      } else {
        ContentUnavailableView("This access request is unavailable", systemImage: "clock")
          .frame(maxWidth: .infinity, maxHeight: .infinity)
          .r9SurfaceBackground()
      }
    }
    .navigationTitle(title)
    .navigationBarTitleDisplayMode(.inline)
    // The answers take the place of the tab bar, as on the question page.
    .toolbarVisibility(.hidden, for: .tabBar)
    .onDisappear { model.cancel(clear: false) }
    .onChange(of: scenePhase) { _, phase in
      if phase == .background { model.cancel(clear: true) }
    }
  }

  private func detail(_ r: RelayAccessRequest, at date: Date) -> some View {
    let c = r.card
    let open = !history && r.receipt == nil
    let expired = r.receipt == nil && date.timeIntervalSince1970 >= Double(c.expires_at)
    let deadline = Date(timeIntervalSince1970: TimeInterval(c.expires_at))
    let summary = RequestSummary(c, receipt: r.receipt)
    return DecisionPage(
      title: title, device: escaped(c.asker.name),
      deadline: open && !expired ? Decisions.lastMinute(deadline, now: date) : nil,
      showsActions: open
    ) {
      RequestHero(headline: summary.headline, why: summary.why, tone: summary.tone)
    } content: {
      RequestSummaryContent(summary: summary) { status(r, at: date, expired: expired) }
    } actions: {
      actions(r, at: date)
    }
  }

  /// What happened, or why an answer cannot be given here: right under the headline.
  @ViewBuilder
  private func status(_ r: RelayAccessRequest, at date: Date, expired: Bool) -> some View {
    let c = r.card
    let needsOwnerCheck =
      !history && r.receipt == nil && !model.canAllow(r) && c.valid_answers.contains(.allow_once)
    if r.receipt != nil || expired || model.unavailable != nil || c.local_review_reason != nil
      || needsOwnerCheck || model.statusText(r, at: date) != nil || history
    {
      VStack(alignment: .leading, spacing: 8) {
        if let receipt = r.receipt {
          outcome(receipt, card: c, at: date)
        } else if let message = model.statusText(r, at: date) {
          if let chosen, model.isSent(r) { Text("Your answer: \(chosen.title)").font(.headline) }
          Text(verbatim: message).accessibilityIdentifier("access.answer.status")
        } else if expired {
          Text("Access expired")
        } else if history || r.state != "open" {
          Text("Not confirmed. Check on \(escaped(c.asker.name)).")
        }
        if let reason = model.unavailable { Text(verbatim: reason) }
        if let reason = c.local_review_reason {
          Text("Review access on \(escaped(c.asker.name)): \(escaped(reason))")
        }
        if needsOwnerCheck {
          Text("Allow once needs Face ID and this iPhone's answer key. Deny here, or review on the Mac.")
            .foregroundStyle(R9.mut)
        }
      }
      .font(.callout)
      .foregroundStyle(R9.fg)
      .fixedSize(horizontal: false, vertical: true)
      .padding(16)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(R9.raised, in: .rect(cornerRadius: 12, style: .continuous))
    }
  }

  @ViewBuilder
  private func outcome(_ receipt: AccessReceipt, card c: RelayAccessCard, at date: Date) -> some View {
    if let device = AccessRequestPresentation.answerDevice(receipt) {
      Text("Answered on \(escaped(device))").font(.headline)
    }
    switch receipt.outcome {
    case "allowed_once":
      Text(
        "Allowed for one attempt before \(Date(timeIntervalSince1970: TimeInterval(receipt.expires_at)).formatted(date: .omitted, time: .shortened)). It may be used already: check on \(escaped(c.asker.name))."
      )
    case "denied":
      DecisionOutcomeLabel(outcome: QuestionOutcome(text: "Denied", tone: .denied))
    case "scoped_grant":
      DecisionOutcomeLabel(
        outcome: QuestionOutcome(
          text: receipt.kind.flatMap(AccessChoice.init(rawValue:))?.title ?? "Scoped access", tone: .allowed))
      if let end = receipt.grant_expires_at {
        Text("Ends \(Date(timeIntervalSince1970: TimeInterval(end)).formatted())")
      }
      Text("Manage this grant on \(escaped(c.asker.name)).")
    case "granted_on_mac":
      DecisionOutcomeLabel(
        outcome: QuestionOutcome(text: "Durable access granted on the Mac", tone: .allowed))
      Text("Check on \(escaped(c.asker.name)) for current availability. The request deadline does not expire this grant.")
    case "expired": Text("Access expired")
    case "invalidated": Text("Access request invalidated. Review on the Mac.")
    default: Text("Outcome not reported. Check on \(escaped(c.asker.name)).")
    }
    if AccessRequestPresentation.showsExpiredAccess(receipt, at: date) { Text("Access expired") }
  }

  /// The answers: Allow once, the longer grants that the Mac offers, then Deny.
  @ViewBuilder
  private func actions(_ r: RelayAccessRequest, at date: Date) -> some View {
    let c = r.card
    let canAllowOnce = c.valid_answers.contains(.allow_once) && model.canAllow(r)
    let ready = model.actionable(r, at: date) && model.busy == nil
    if canAllowOnce, model.busy != r.id {
      Button { answer(r, .allow_once) } label: {
        Label("Allow once with \(OwnerCheckName.current.name)", systemImage: OwnerCheckName.current.symbol)
      }
      .buttonStyle(R9PrimaryButtonStyle())
      .disabled(!ready)
      .accessibilityIdentifier("access.allow-once")
    }
    if model.busy == r.id {
      // It takes the place of the main answer while the check waits.
      Button("Cancel Face ID") { model.cancel(clear: false) }
        .buttonStyle(R9SecondaryButtonStyle())
    }
    if let durations = r.duration_choices, !durations.isEmpty, model.canAllow(r) {
      Menu {
        if durations.contains(.today) {
          Section("Today ends at midnight on \(escaped(c.asker.name))") { choices(durations, of: r) }
        } else {
          choices(durations, of: r)
        }
      } label: {
        Label("More durations", systemImage: "clock")
          .font(.body)
          .foregroundStyle(R9.link)
          .frame(maxWidth: .infinity, minHeight: R9.buttonHeight)
          .contentShape(.rect)
      }
      .disabled(!ready)
      .accessibilityIdentifier("access.durations")
    }
    Button("Deny", role: .destructive) { answer(r, .deny) }
      .buttonStyle(R9SecondaryButtonStyle())
      .disabled(!model.actionable(r, at: date) && model.busy != r.id)
      .accessibilityIdentifier("access.deny")
  }

  private func choices(_ durations: [AccessChoice], of r: RelayAccessRequest) -> some View {
    ForEach(durations, id: \.rawValue) { duration in
      Button(duration.title) { answer(r, duration) }
    }
  }

  private func answer(_ r: RelayAccessRequest, _ choice: AccessChoice) {
    chosen = choice
    Task { await model.answer(r, choice: choice) }
  }

  /// `AccessText.escaped`: the same rules as the watch, with U+2028 and U+2029.
  private func escaped(_ text: String) -> String { AccessText.escaped(text) }
}
