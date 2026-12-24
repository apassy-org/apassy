import ApassyVaultKit
import SwiftUI

/// An access request, on the layout of the question page (`QuestionDetailView`): who asks for which
/// credential, what the agent says, the facts that the answer needs, and the answers at the fixed
/// place at the bottom. The rules of "Allow once", the full folder, and the exact identities are
/// behind a closed "Details".
struct AccessRequestDetailView: View {
  let model: AccessRequestsModel
  let identity: String
  var history = false
  @Environment(\.scenePhase) private var scenePhase
  @State private var showsDetails = false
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
    let agent = escaped(c.agent.name)
    let item = escaped(c.item.name)
    let name = DecisionName(item)
    let action = c.action.map { escaped($0).capitalized } ?? "Action not reported"
    return DecisionPage(
      title: title, device: escaped(c.asker.name),
      deadline: open && !expired ? Date(timeIntervalSince1970: TimeInterval(c.expires_at)) : nil,
      showsActions: open
    ) {
      DecisionHeader(
        agent: agent, tile: .credential(item),
        sentence: open && !expired ? "Allow \(agent) to use \(name.short)?" : "\(agent) asked to use \(name.short)",
        detail: [name.rest, action].compactMap { $0 }.joined(separator: " · "),
        environment: escaped(c.item.environment).capitalized)
      status(r, at: date, expired: expired)
      if c.item.delivery == "real_value" {
        DecisionNotice(
          tone: .warning, title: "The real value reaches the process",
          text: "The hosts below do not limit it.")
      }
      DecisionText("The agent says", escaped(c.reason))
      VStack(alignment: .leading, spacing: 8) {
        R9SectionHeader("Hosts")
        ForEach(c.hosts, id: \.self) { host in
          Text(verbatim: host).font(.callout.monospaced()).foregroundStyle(R9.fg).textSelection(.enabled)
        }
        if c.item.delivery != "real_value" {
          DecisionNote(text: "A placeholder that works only on these hosts, until it expires.")
        }
      }
      VStack(spacing: 0) {
        DecisionDivider()
        DecisionFact("Project", c.project.map { escaped($0.label) } ?? "Incomplete")
        DecisionFact("Variables", escaped(c.item.binding_name), monospaced: true)
        DecisionFact("Vault", escaped(c.vault_name))
        DecisionFact("Asked on", escaped(c.asker.name))
      }
      DisclosureGroup(isExpanded: $showsDetails) {
        details(r)
      } label: {
        Text("Details").foregroundStyle(R9.fg).frame(minHeight: 44)
      }
      .disclosureGroupStyle(R9DisclosureStyle())
    } actions: {
      actions(r, at: date)
    }
  }

  /// What happened, or why an answer cannot be given here: right under the header.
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
    if canAllowOnce {
      DecisionNote(
        text: r.duration_choices?.isEmpty == false
          ? "Today ends at midnight on \(escaped(c.asker.name)). Apassy checks each command."
          : "Allow once covers one attempt. Apassy checks each command.")
      if model.busy != r.id {
        Button { Task { await model.answer(r, choice: .allow_once) } } label: {
          Label("Allow once", systemImage: OwnerCheckName.current.symbol)
        }
        .buttonStyle(R9PrimaryButtonStyle())
        .disabled(!ready)
        .accessibilityIdentifier("access.allow-once")
      }
    }
    if model.busy == r.id {
      // It takes the place of the main answer while the check waits.
      Button("Cancel Face ID") { model.cancel(clear: false) }
        .buttonStyle(R9SecondaryButtonStyle())
    }
    if let durations = r.duration_choices, !durations.isEmpty, model.canAllow(r) {
      Menu {
        ForEach(durations, id: \.rawValue) { duration in
          Button(duration.title) { Task { await model.answer(r, choice: duration) } }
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
    Button("Deny", role: .destructive) { Task { await model.answer(r, choice: .deny) } }
      .buttonStyle(DecisionTextButtonStyle())
      .disabled(!model.actionable(r, at: date) && model.busy != r.id)
      .accessibilityIdentifier("access.deny")
  }

  /// Behind "Details": the rules of the answer, the agent host, the folder, and the exact identities.
  private func details(_ r: RelayAccessRequest) -> some View {
    let c = r.card
    return VStack(alignment: .leading, spacing: 12) {
      if r.receipt == nil || r.receipt?.outcome == "allowed_once" {
        DecisionNote(
          text:
            "Allow once permits one scoped use attempt, which can make several network calls. It saves no durable grant, remembered answer, production allowance or evaluation permission."
        )
      }
      if let host = c.agent.host {
        fact(
          c.agent.host_source == "agent_claimed"
            ? "Agent-reported host (not verified)" : "Connection label (not executable attestation)", host)
      } else {
        fact("Agent host", "unknown")
      }
      fact(
        "Request deadline",
        Date(timeIntervalSince1970: TimeInterval(c.expires_at)).formatted(date: .omitted, time: .standard))
      fact("Project identity", c.project?.key ?? "Incomplete")
      fact("Full folder", c.cwd)
      fact("Agent id", c.agent.id)
      fact("Mac id", c.asker.device)
      fact("Vault id", c.vault_id)
      fact("Credential id", "\(c.item.local_id) / \(c.item.uuid)")
      fact("Revision", c.item.revision)
      fact("Request id", c.request_id)
    }
    .padding(.top, 8)
    .frame(maxWidth: .infinity, alignment: .leading)
  }

  private func fact(_ name: String, _ value: String) -> some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(name).font(.footnote).foregroundStyle(R9.mut)
      Text(verbatim: escaped(value)).font(.callout).foregroundStyle(R9.fg).textSelection(.enabled)
    }
    .accessibilityElement(children: .combine)
  }
  /// `AccessText.escaped`: the same rules as the watch, with U+2028 and U+2029.
  private func escaped(_ text: String) -> String { AccessText.escaped(text) }
}
