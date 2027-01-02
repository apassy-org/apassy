import ApassyVaultKit
import SwiftUI

/// A declaration request of an agent (ADR 0053): what the change does, every value before and after,
/// the reason, and Approve / Deny at the fixed place at the bottom. Agent text is plain text.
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
    let summary = DeclarationSummary(r, open: open)
    return DecisionPage(
      title: "Declaration request", device: AccessText.escaped(c.asker.name),
      deadline: open ? Date(timeIntervalSince1970: TimeInterval(c.expires_at)) : nil,
      showsActions: open
    ) {
      RequestHero(
        headline: summary.headline, why: summary.sentence, tone: summary.isWeaker ? .caution : .calm)
    } content: {
      if let status = model.statusText(r, at: date) {
        DecisionNotice(tone: .plain, title: status)
          .accessibilityIdentifier("declaration.status")
          .padding(.top, 12)
      }
      VStack(alignment: .leading, spacing: 16) {
        if summary.isWeaker {
          lines(summary.weaker).accessibilityIdentifier("declaration.weaker").padding(.top, 12)
        }
        VStack(spacing: 0) {
          DecisionDivider()
          ForEach(summary.changed) { DeclarationRowView(row: $0) }
        }
        lines(summary.effects).accessibilityIdentifier("declaration.effects")
        DecisionText(summary.reasonLabel, summary.reason)
      }
      .decisionFacts()
      VStack(spacing: 0) {
        DecisionDivider()
        ForEach(summary.unchanged) { DeclarationRowView(row: $0) }
        if !c.project.isEmpty { DecisionFact("Agent works in", AccessText.escaped(c.project)) }
        DecisionFact("Vault", AccessText.escaped(c.vault_name))
        DecisionFact("Asked on", AccessText.escaped(c.asker.name))
      }
    } actions: {
      actions(r, at: date)
    }
  }

  private func lines(_ texts: [String]) -> some View {
    VStack(alignment: .leading, spacing: 4) {
      ForEach(texts, id: \.self) { Text(verbatim: $0).font(.subheadline).foregroundStyle(R9.fg) }
    }
    .fixedSize(horizontal: false, vertical: true)
    .frame(maxWidth: .infinity, alignment: .leading)
    .accessibilityElement(children: .combine)
  }

  /// Approve asks for Face ID; Deny does not.
  @ViewBuilder
  private func actions(_ r: RelayDeclarationRequest, at date: Date) -> some View {
    if model.busy != r.id, !model.canSign(r) {
      DecisionNote(
        text:
          "Approve needs Face ID and this iPhone's answer key. Set it on \(AccessText.escaped(r.card.asker.name)), or deny."
      )
    }
    DecisionButtonRow {
      Button("Deny", role: .destructive) { Task { await model.deny(r) } }
        .buttonStyle(R9SecondaryButtonStyle())
        .disabled(!model.actionable(r, at: date) && model.busy != r.id)
        .accessibilityIdentifier("declaration.deny")
      if model.busy == r.id {
        Button("Cancel Face ID") { model.cancel(clear: false) }
          .buttonStyle(R9SecondaryButtonStyle())
      } else {
        Button { Task { await model.approve(r) } } label: {
          Label("Approve", systemImage: OwnerCheckName.current.symbol)
        }
        .buttonStyle(R9PrimaryButtonStyle())
        .disabled(!model.actionable(r, at: date) || !model.canSign(r))
        .accessibilityLabel("Approve change")
        .accessibilityIdentifier("declaration.approve")
      }
    }
  }
}

/// One value: its name, the value before, and the value after. An unchanged value shows once.
private struct DeclarationRowView: View {
  let row: DeclarationRow
  @Environment(\.dynamicTypeSize) private var typeSize

  private var spoken: String {
    [row.label, row.spoken, row.note].compactMap { $0 }.joined(separator: ", ")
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
      .padding(.vertical, 8)
      .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
      DecisionDivider()
    }
    .accessibilityElement(children: .ignore)
    .accessibilityLabel(Text(verbatim: spoken))
  }
}
