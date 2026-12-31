import ApassyVaultKit
import SwiftUI

/// A declaration request of an agent (ADR 0053): every value before and after, what the change
/// does, and Approve / Deny at the fixed place at the bottom. Agent text is plain text.
struct DeclarationRequestDetailView: View {
  let model: DeclarationRequestsModel
  let identity: String
  @Environment(\.scenePhase) private var scenePhase
  private var request: RelayDeclarationRequest? { model.requests.first { $0.id == identity } }

  var body: some View {
    TimelineView(.periodic(from: .now, by: 1)) { time in
      if let request {
        detail(request, at: time.date)
      } else {
        ContentUnavailableView("This request is unavailable", systemImage: "clock")
          .frame(maxWidth: .infinity, maxHeight: .infinity)
          .r9SurfaceBackground()
      }
    }
    .navigationTitle("Declaration request")
    .navigationBarTitleDisplayMode(.inline)
    .toolbarVisibility(.hidden, for: .tabBar)
    .onDisappear { model.cancel(clear: false) }
    .onChange(of: scenePhase) { _, phase in
      if phase == .background { model.cancel(clear: true) }
    }
  }

  private func detail(_ r: RelayDeclarationRequest, at date: Date) -> some View {
    let c = r.card
    let open =
      r.state == "open" && r.receipt == nil
      && date.timeIntervalSince1970 < Double(c.expires_at)
    let agent = AccessText.escaped(c.agent.name)
    let name = AccessText.escaped(c.item.name)
    let weaker = r.effects.filter(\.weaker).map(\.text)
    return DecisionPage(
      title: "Declaration request", device: AccessText.escaped(c.asker.name),
      deadline: open ? Date(timeIntervalSince1970: TimeInterval(c.expires_at)) : nil,
      showsActions: open
    ) {
      DecisionHeader(
        agent: agent, tile: .credential(name),
        sentence: open
          ? "Change how Apassy protects \(name)?" : "\(agent) asked to change \(name)",
        detail: "\(agent) asks", environment: DeclarationWords.value(c.after.environment))
      if let status = model.statusText(r, at: date) {
        DecisionNotice(tone: .plain, title: status)
          .accessibilityIdentifier("declaration.status")
      }
      if !weaker.isEmpty {
        DecisionNotice(
          tone: .warning, title: "Less protection", text: weaker.joined(separator: "\n"))
          .accessibilityIdentifier("declaration.weaker")
      }
      VStack(spacing: 0) {
        DecisionDivider()
        ForEach(DeclarationWords.rows(c)) { DeclarationRowView(row: $0) }
      }
      DecisionText("The agent says", AccessText.escaped(c.reason))
      VStack(alignment: .leading, spacing: 8) {
        ForEach(r.effects.filter { !$0.weaker }, id: \.text) { DecisionNote(text: $0.text) }
      }
      VStack(spacing: 0) {
        DecisionDivider()
        if !c.project.isEmpty { DecisionFact("Agent works in", AccessText.escaped(c.project)) }
        DecisionFact("Vault", AccessText.escaped(c.vault_name))
        DecisionFact("Asked on", AccessText.escaped(c.asker.name))
      }
    } actions: {
      actions(r, at: date)
    }
  }

  /// Approve asks for Face ID; Deny does not.
  @ViewBuilder
  private func actions(_ r: RelayDeclarationRequest, at date: Date) -> some View {
    if model.busy == r.id {
      Button("Cancel Face ID") { model.cancel(clear: false) }
        .buttonStyle(R9SecondaryButtonStyle())
    } else {
      if !model.canSign(r) {
        DecisionNote(
          text:
            "Approve needs Face ID and this iPhone's answer key. Set it on \(AccessText.escaped(r.card.asker.name)), or deny."
        )
      }
      Button { Task { await model.approve(r) } } label: {
        Label("Approve Change", systemImage: OwnerCheckName.current.symbol)
      }
      .buttonStyle(R9PrimaryButtonStyle())
      .disabled(!model.actionable(r, at: date) || !model.canSign(r))
      .accessibilityIdentifier("declaration.approve")
    }
    Button("Deny", role: .destructive) { Task { await model.deny(r) } }
      .buttonStyle(DecisionTextButtonStyle())
      .disabled(!model.actionable(r, at: date) && model.busy != r.id)
      .accessibilityIdentifier("declaration.deny")
  }
}

/// One value: its name, the value before, and the value after. An unchanged value shows once.
private struct DeclarationRowView: View {
  let row: DeclarationRow
  @Environment(\.dynamicTypeSize) private var typeSize

  private var spoken: String {
    let change =
      row.changes ? "from \(row.before ?? "not set") to \(row.after)" : "\(row.after), no change"
    return [row.label, change, row.note].compactMap { $0 }.joined(separator: ", ")
  }

  var body: some View {
    let large = typeSize.isAccessibilitySize
    let layout =
      large
      ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4))
      : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 16))
    VStack(spacing: 0) {
      layout {
        Text(verbatim: row.label).foregroundStyle(R9.mut)
        VStack(alignment: large ? .leading : .trailing, spacing: 4) {
          if row.changes {
            Text(
              "\(Text(verbatim: row.before ?? "Not set").foregroundStyle(R9.mut)) → \(Text(verbatim: row.after).fontWeight(.semibold).foregroundStyle(R9.fg))"
            )
            .foregroundStyle(R9.mut)
          } else {
            Text(verbatim: row.after).foregroundStyle(R9.fg)
          }
          if let note = row.note {
            Text(verbatim: note).font(.footnote).foregroundStyle(R9.mut)
          }
        }
        .multilineTextAlignment(large ? .leading : .trailing)
        .frame(maxWidth: .infinity, alignment: large ? .leading : .trailing)
      }
      .fixedSize(horizontal: false, vertical: true)
      .padding(.vertical, 12)
      .frame(maxWidth: .infinity, minHeight: R9.rowHeight, alignment: .leading)
      DecisionDivider()
    }
    .accessibilityElement(children: .ignore)
    .accessibilityLabel(Text(verbatim: spoken))
  }
}
