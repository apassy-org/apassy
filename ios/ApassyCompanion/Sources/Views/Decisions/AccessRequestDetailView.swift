import ApassyVaultKit
import SwiftUI

/// An access request, on the layout of the question page (`QuestionDetailView`): who asks for which
/// credential, the facts that the answer needs, what the agent says, and Deny / Allow once in the
/// fixed bar at the bottom. The rules of "Allow once", the full folder, and the exact identities
/// are behind a closed "Details".
struct AccessRequestDetailView: View {
  let model: AccessRequestsModel
  let identity: String
  var history = false
  @Environment(\.scenePhase) private var scenePhase
  @Environment(\.dynamicTypeSize) private var typeSize
  @State private var showsDetails = false
  private var request: RelayAccessRequest? {
    (history ? model.history : model.requests).first { $0.id == identity }
  }
  var body: some View {
    TimelineView(.periodic(from: .now, by: 1)) { time in
      if let request {
        detail(request, at: time.date)
      } else {
        ContentUnavailableView("This access request is unavailable", systemImage: "clock")
      }
    }
    .navigationTitle(history ? "Access consent history" : "Access request")
    .navigationBarTitleDisplayMode(.inline)
    // The bar takes the place of the tab bar, as on the question page.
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
    return List {
      Section {
        DecisionHeader(
          agent: escaped(c.agent.name),
          sentence: "\(escaped(c.agent.name)) wants to use \(escaped(c.item.name))",
          detail: c.project.map { escaped($0.label) },
          deadline: open && !expired ? Date(timeIntervalSince1970: TimeInterval(c.expires_at)) : nil)
      }
      .listRowBackground(Color.clear)
      .listRowInsets(EdgeInsets(top: 0, leading: 16, bottom: 0, trailing: 16))
      status(r, at: date, expired: expired)
      Section {
        LabeledContent("Vault", value: escaped(c.vault_name))
        LabeledContent("Asked on", value: escaped(c.asker.name))
        LabeledContent("Environment", value: escaped(c.item.environment))
        LabeledContent("Action", value: escaped(c.action ?? "Incomplete"))
        LabeledContent("Variables", value: escaped(c.item.binding_name))
        if c.project == nil { LabeledContent("Project", value: "Incomplete") }
      }
      Section {
        ForEach(c.hosts, id: \.self) { host in
          Text(verbatim: host).font(.body.monospaced()).textSelection(.enabled)
        }
      } header: {
        Text("Hosts")
      } footer: {
        if c.item.delivery == "real_value" {
          Label("The real value reaches the process. These hosts do not limit it.", systemImage: "exclamationmark.triangle")
            .foregroundStyle(.orange)
        } else {
          Text("A placeholder that works only on these hosts, until it expires.")
        }
      }
      Section("The agent says") { Text(verbatim: escaped(c.reason)) }
      Section {
        DisclosureGroup("Details", isExpanded: $showsDetails) {
          details(r)
        }
      }
    }
    .contentMargins(.bottom, 24, for: .scrollContent)
    .safeAreaInset(edge: .bottom) {
      if open { actions(r, at: date) }
    }
  }

  /// What happened, or why an answer cannot be given here: right under the header.
  @ViewBuilder
  private func status(_ r: RelayAccessRequest, at date: Date, expired: Bool) -> some View {
    let c = r.card
    let lines = !history && r.receipt == nil && !model.canAllow(r) && c.valid_answers.contains(.allow_once)
    if r.receipt != nil || expired || model.unavailable != nil || c.local_review_reason != nil || lines
      || model.statusText(r, at: date) != nil || history
    {
      Section {
        if let receipt = r.receipt {
          if let device = AccessRequestPresentation.answerDevice(receipt) {
            Text("Answered on \(escaped(device))").font(.headline)
          }
          switch receipt.outcome {
          case "allowed_once":
            Text(
              "Allowed for one attempt before \(Date(timeIntervalSince1970: TimeInterval(receipt.expires_at)).formatted(date: .omitted, time: .shortened)). It may be used already: check on \(escaped(c.asker.name))."
            )
          case "denied": Text("Denied")
          case "scoped_grant":
            Text(receipt.kind.flatMap(AccessChoice.init(rawValue:))?.title ?? "Scoped access")
            if let end = receipt.grant_expires_at {
              LabeledContent("Ends", value: Date(timeIntervalSince1970: TimeInterval(end)).formatted())
            }
            Text("Manage this grant on \(escaped(c.asker.name)).")
          case "granted_on_mac":
            Text("Durable access granted on the Mac")
            Text("Check on \(escaped(c.asker.name)) for current availability. The request deadline does not expire this grant.")
          case "expired": Text("Access expired")
          case "invalidated": Text("Access request invalidated. Review on the Mac.")
          default: Text("Outcome not reported. Check on \(escaped(c.asker.name)).")
          }
          if AccessRequestPresentation.showsExpiredAccess(receipt, at: date) { Text("Access expired") }
        } else if let message = model.statusText(r, at: date) {
          Text(message).accessibilityIdentifier("access.answer.status")
        } else if expired {
          Text("Access expired")
        } else if history || r.state != "open" {
          Text("Not confirmed. Check on \(escaped(c.asker.name)).")
        }
        if let reason = model.unavailable { Text(reason) }
        if let reason = c.local_review_reason {
          Text("Review access on \(escaped(c.asker.name)): \(escaped(reason))")
        }
        if lines {
          Text("Allow once needs Face ID and this iPhone's answer key. Deny here, or review on the Mac.")
            .font(.footnote).foregroundStyle(.secondary)
        }
      }
    }
  }

  /// The fixed bar of the question page: Deny and Allow once, 50 points high.
  private func actions(_ r: RelayAccessRequest, at date: Date) -> some View {
    let c = r.card
    let layout = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(spacing: 8)) : AnyLayout(HStackLayout(spacing: 8))
    return DecisionBar {
      if model.busy == r.id {
        Button { model.cancel(clear: false) } label: { Text("Cancel Face ID") }
          .decisionButton(.secondary)
      }
      layout {
        Button(role: .destructive) { Task { await model.answer(r, choice: .deny) } } label: {
          Text("Deny")
        }
        .decisionButton(.deny)
        .disabled(!model.actionable(r, at: date) && model.busy != r.id)
        .accessibilityIdentifier("access.deny")
        if c.valid_answers.contains(.allow_once), model.canAllow(r) {
          Button { Task { await model.answer(r, choice: .allow_once) } } label: {
            Label("Allow Once", systemImage: "faceid")
          }
          .decisionButton(.primary)
          .disabled(!model.actionable(r, at: date) || model.busy != nil)
          .accessibilityIdentifier("access.allow-once")
        }
      }
      if let durations = r.duration_choices, !durations.isEmpty, model.canAllow(r) {
        Menu {
          ForEach(durations, id: \.rawValue) { duration in
            Button(duration.title) { Task { await model.answer(r, choice: duration) } }
          }
        } label: {
          Label("More durations", systemImage: "clock")
        }
        .disabled(!model.actionable(r, at: date) || model.busy != nil)
        .accessibilityIdentifier("access.durations")
      }
      if c.valid_answers.contains(.allow_once), model.canAllow(r) {
        Text(r.duration_choices?.isEmpty == false
          ? "Today ends at midnight on \(escaped(c.asker.name)). Apassy checks each command."
          : "Allow Once covers one attempt. Apassy checks each command.")
          .font(.footnote)
          .foregroundStyle(.secondary)
          .frame(maxWidth: .infinity, alignment: .leading)
      }
    }
  }

  /// Behind "Details": the rules of the answer, the agent host, the folder, and the exact identities.
  @ViewBuilder
  private func details(_ r: RelayAccessRequest) -> some View {
    let c = r.card
    if r.receipt == nil || r.receipt?.outcome == "allowed_once" {
      Text(
        "Allow once permits one scoped use attempt, which can make several network calls. It saves no durable grant, remembered answer, production allowance or evaluation permission."
      )
      .font(.footnote).foregroundStyle(.secondary)
    }
    if let host = c.agent.host {
      fact(
        c.agent.host_source == "agent_claimed"
          ? "Agent-reported host (not verified)" : "Connection label (not executable attestation)", host)
    } else {
      fact("Agent host", "unknown")
    }
    LabeledContent(
      "Request deadline",
      value: Date(timeIntervalSince1970: TimeInterval(c.expires_at)).formatted(date: .omitted, time: .standard))
    fact("Project identity", c.project?.key ?? "Incomplete")
    fact("Full folder", c.cwd)
    fact("Agent id", c.agent.id)
    fact("Mac id", c.asker.device)
    fact("Vault id", c.vault_id)
    fact("Credential id", "\(c.item.local_id) / \(c.item.uuid)")
    fact("Revision", c.item.revision)
    fact("Request id", c.request_id)
  }

  private func fact(_ name: String, _ value: String) -> some View {
    VStack(alignment: .leading, spacing: 4) {
      Text(name).font(.caption).foregroundStyle(.secondary)
      Text(verbatim: escaped(value)).textSelection(.enabled)
    }
    .accessibilityElement(children: .combine)
  }
  /// `AccessText.escaped`: the same rules as the watch, with U+2028 and U+2029.
  private func escaped(_ text: String) -> String { AccessText.escaped(text) }
}
