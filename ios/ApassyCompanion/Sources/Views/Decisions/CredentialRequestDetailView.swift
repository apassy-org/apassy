import ApassyVaultKit
import SwiftUI

/// A credential request of an agent (ADR 0049), on the layout of the access request: what is
/// asked and for whom, where to get it, one field per field of the card, and Save / Dismiss at the
/// fixed place at the bottom. Agent text is plain text: the "Get it at" place is never a link.
struct CredentialRequestDetailView: View {
  let model: CredentialRequestsModel
  let identity: String
  @Environment(\.scenePhase) private var scenePhase
  private var request: RelayCredentialRequest? { model.requests.first { $0.id == identity } }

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
    .navigationTitle("Credential request")
    .navigationBarTitleDisplayMode(.inline)
    // The answers take the place of the tab bar, as on the question page.
    .toolbarVisibility(.hidden, for: .tabBar)
    .onDisappear { model.cancel(clear: false) }
    .onChange(of: scenePhase) { _, phase in
      if phase == .background { model.cancel(clear: true) }
    }
  }

  private func detail(_ r: RelayCredentialRequest, at date: Date) -> some View {
    let c = r.card
    let open = r.state == "open" && r.receipt == nil
      && date.timeIntervalSince1970 < Double(c.expires_at)
    let agent = escaped(c.agent.name)
    let name = escaped(c.name)
    return DecisionPage(
      title: "Credential request", device: escaped(c.asker.name),
      deadline: open ? Date(timeIntervalSince1970: TimeInterval(c.expires_at)) : nil,
      showsActions: open
    ) {
      DecisionHeader(
        agent: agent, tile: .credential(name),
        sentence: open ? "\(agent) asks for \(name)" : "\(agent) asked for \(name)",
        detail: c.project.isEmpty ? nil : escaped(c.project))
      if let status = model.statusText(r, at: date) {
        Text(verbatim: status)
          .font(.callout)
          .foregroundStyle(R9.fg)
          .fixedSize(horizontal: false, vertical: true)
          .padding(16)
          .frame(maxWidth: .infinity, alignment: .leading)
          .background(R9.raised, in: .rect(cornerRadius: 12, style: .continuous))
          .accessibilityIdentifier("credential.status")
      }
      DecisionText("The agent says", escaped(c.purpose))
      if let domain = c.where_domain {
        DecisionText("Get it at", escaped(domain))
      } else if !c.where_to_get.isEmpty {
        DecisionText("Get it at", escaped(c.where_to_get))
      }
      if open {
        VStack(alignment: .leading, spacing: 16) {
          ForEach(Array(c.fields.enumerated()), id: \.offset) { index, field in
            fieldRow(r, field, at: index)
          }
        }
      }
      VStack(spacing: 0) {
        DecisionDivider()
        DecisionFact("Vault", escaped(c.vault_name))
        DecisionFact("Asked on", escaped(c.asker.name))
      }
    } actions: {
      actions(r, at: date)
    }
  }

  /// One field: its name, the variable name in secondary text, and a masked field with a paste
  /// button for a secret.
  private func fieldRow(_ r: RelayCredentialRequest, _ field: CredentialField, at index: Int)
    -> some View
  {
    let text = Binding(
      get: { model.value(r, at: index) },
      set: { model.setValue($0, for: r, at: index) })
    let label = escaped(field.name)
    return VStack(alignment: .leading, spacing: 8) {
      VStack(alignment: .leading, spacing: 2) {
        Text(verbatim: label).font(.subheadline.weight(.medium)).foregroundStyle(R9.fg)
        if let env = field.env_name {
          Text(verbatim: escaped(env)).font(.footnote.monospaced()).foregroundStyle(R9.mut)
        }
      }
      HStack {
        if field.secret {
          SecureField(label, text: text)
          PasteButton(payloadType: String.self) { strings in
            guard let pasted = strings.first else { return }
            Task { @MainActor in model.setValue(pasted, for: r, at: index) }
          }
          .labelStyle(.iconOnly)
          .buttonBorderShape(.capsule)
        } else {
          TextField(label, text: text)
            .keyboardType(field.kind == "url" ? .URL : .default)
        }
      }
      .foregroundStyle(R9.fg)
      .padding(.horizontal, 12)
      .padding(.vertical, 6)
      .frame(minHeight: R9.buttonHeight)
      .background(R9.raised, in: .rect(cornerRadius: 12, style: .continuous))
      .textInputAutocapitalization(.never)
      .autocorrectionDisabled()
      .disabled(!model.actionable(r))
    }
    .accessibilityIdentifier("credential.field.\(index)")
  }

  /// The answers: Save asks for Face ID, Dismiss sends no value.
  @ViewBuilder
  private func actions(_ r: RelayCredentialRequest, at date: Date) -> some View {
    if model.busy != r.id, !model.canSign(r) {
      DecisionNote(
        text: "Save needs Face ID and this iPhone's answer key. Paste it on \(escaped(r.card.asker.name)), or dismiss.")
    }
    DecisionButtonRow {
      Button("Dismiss", role: .destructive) { Task { await model.dismiss(r) } }
        .buttonStyle(R9SecondaryButtonStyle())
        .disabled(!model.actionable(r, at: date) && model.busy != r.id)
        .accessibilityIdentifier("credential.dismiss")
      if model.busy == r.id {
        Button("Cancel Face ID") { model.cancel(clear: false) }
          .buttonStyle(R9SecondaryButtonStyle())
      } else {
        Button { Task { await model.save(r) } } label: {
          Label("Save", systemImage: OwnerCheckName.current.symbol)
        }
        .buttonStyle(R9PrimaryButtonStyle())
        .disabled(!model.canSave(r, at: date))
        .accessibilityIdentifier("credential.save")
      }
    }
  }

  /// `AccessText.escaped`: control, format, and separator characters shown, not obeyed.
  private func escaped(_ text: String) -> String { AccessText.escaped(text) }
}
